/*
Copyright 2026 The external-databases-operator Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/cloud"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

const secretKeyPassword = "password"

// TokenSource gets tokens for the operator's own identity at a cloud provider.
type TokenSource interface {
	RDS(ctx context.Context, request cloud.RDSRequest) (string, error)
	Entra(ctx context.Context, request cloud.EntraRequest) (string, error)
}

// Engines maps the enabled engines to their implementation.
type Engines map[externaldatabasesv1alpha1.Engine]engine.Engine

// ServerAccess finds the server a resource references, and gathers what is needed to log in to it.
type ServerAccess struct {
	client.Client
	Engines Engines
	// ClientCA signs the certificates of users.
	ClientCA *ClientCAStore
	// OperatorNamespace holds the Secrets and ConfigMaps referenced by cluster-wide servers.
	OperatorNamespace string
	Tokens            TokenSource
	// IdentityNamespaces lists where a DatabaseServer may use the operator's cloud identity. Those that are
	// cluster-wide always may.
	IdentityNamespaces []string
}

// server is a resolved reference to a DatabaseServer or ClusterDatabaseServer.
type server struct {
	spec *externaldatabasesv1alpha1.DatabaseServerSpec
	// refNamespace is where the server's Secrets and ConfigMaps are.
	refNamespace string
	// allowed is nil for a DatabaseServer, which is only visible in its own namespace anyway.
	allowed     *externaldatabasesv1alpha1.AllowedNamespaces
	clusterWide bool
	deleting    bool
}

// getServer returns nil when the server does not exist.
func (r *ServerAccess) getServer(ctx context.Context, kind, namespace, name string) (*server, error) {
	if kind == kindClusterDatabaseServer {
		obj := &externaldatabasesv1alpha1.ClusterDatabaseServer{}
		if err := r.Get(ctx, client.ObjectKey{Name: name}, obj); err != nil {
			return nil, client.IgnoreNotFound(err)
		}
		return &server{
			spec:         &obj.Spec.DatabaseServerSpec,
			refNamespace: r.OperatorNamespace,
			allowed:      obj.Spec.AllowedNamespaces,
			clusterWide:  true,
			deleting:     !obj.DeletionTimestamp.IsZero(),
		}, nil
	}
	obj := &externaldatabasesv1alpha1.DatabaseServer{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	return &server{spec: &obj.Spec, refNamespace: namespace, deleting: !obj.DeletionTimestamp.IsZero()}, nil
}

// usableServer returns the server a resource in namespace may use. With an error, it still returns
// the server if it exists. The namespace is empty for cluster-wide resources.
func (r *ServerAccess) usableServer(ctx context.Context, kind, namespace, name string) (*server, error) {
	server, err := r.getServer(ctx, kind, namespace, name)
	switch {
	case err != nil:
		return nil, err
	case server == nil:
		return nil, problemf(reasonServerNotFound, "%s %s does not exist", kind, name)
	case server.deleting:
		return server, problemf(reasonServerDeleting, "%s %s is being deleted", kind, name)
	case server.clusterWide && namespace != "":
		allowed, err := r.namespaceAllowed(ctx, server.allowed, namespace)
		if err != nil {
			return server, err
		}
		if !allowed {
			return server, problemf(reasonNamespaceNotAllowed, "%s %s does not allow namespace %s", kind, name, namespace)
		}
	}
	return server, nil
}

// namespaceAllowed reports whether a namespace may use a cluster-wide resource.
func (r *ServerAccess) namespaceAllowed(
	ctx context.Context, allowed *externaldatabasesv1alpha1.AllowedNamespaces, name string,
) (bool, error) {
	if allowed == nil {
		return false, nil
	}
	if slices.Contains(allowed.Names, name) {
		return true, nil
	}
	if allowed.Selector == nil {
		return false, nil
	}
	selector, err := metav1.LabelSelectorAsSelector(allowed.Selector)
	if err != nil {
		return false, problemf(reasonInvalidConfiguration, "invalid allowedNamespaces selector: %w", err)
	}
	namespace := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: name}, namespace); err != nil {
		return false, err
	}
	return selector.Matches(labels.Set(namespace.Labels)), nil
}

// connection returns the server's engine and what it needs to log in.
func (r *ServerAccess) connection(
	ctx context.Context, spec *externaldatabasesv1alpha1.DatabaseServerSpec, refNamespace string,
) (engine.Engine, engine.Config, error) {
	eng, ok := r.Engines[spec.Engine]
	if !ok {
		return nil, engine.Config{}, problemf(reasonEngineDisabled,
			"the %s engine is not enabled in this operator", spec.Engine)
	}
	cfg, err := r.engineConfig(ctx, spec, refNamespace)
	return eng, cfg, err
}

// engineConfig gathers everything needed to log in as the admin. Mistakes are returned as a
// problem.
func (r *ServerAccess) engineConfig(
	ctx context.Context, spec *externaldatabasesv1alpha1.DatabaseServerSpec, refNamespace string,
) (engine.Config, error) {
	cfg := engine.Config{Username: spec.Admin.Username, ClientCertificates: allowsMTLS(spec)}
	switch spec.Engine {
	case externaldatabasesv1alpha1.EnginePostgreSQL:
		cfg.MaintenanceDatabase = "postgres"
	case externaldatabasesv1alpha1.EngineSQLServer, externaldatabasesv1alpha1.EngineAzureSQLDatabase:
		cfg.MaintenanceDatabase = "master"
	case externaldatabasesv1alpha1.EngineMariaDB:
		if slices.Contains(spec.AuthMethods, externaldatabasesv1alpha1.AuthMethodPassword) {
			cfg.PasswordPlugin = string(externaldatabasesv1alpha1.MariaDBEd25519)
			if spec.MySQL != nil && spec.MySQL.PasswordPlugin != "" {
				cfg.PasswordPlugin = string(spec.MySQL.PasswordPlugin)
			}
		}
	}
	if spec.PostgreSQL != nil && spec.PostgreSQL.MaintenanceDatabase != "" {
		cfg.MaintenanceDatabase = spec.PostgreSQL.MaintenanceDatabase
	}
	if spec.MongoDB != nil {
		cfg.ReplicaSet, cfg.SRV = spec.MongoDB.ReplicaSet, spec.MongoDB.SRV
	}
	if spec.ClickHouse != nil {
		cfg.Cluster = spec.ClickHouse.Cluster
	}
	for _, e := range spec.Endpoints {
		endpoint := engine.Endpoint{Host: e.Host}
		if e.Port != nil {
			endpoint.Port = *e.Port
		}
		cfg.Endpoints = append(cfg.Endpoints, endpoint)
	}

	var err error
	if cfg.TLS, err = r.tlsConfig(ctx, spec.TLS, refNamespace); err != nil {
		return engine.Config{}, err
	}

	switch spec.Admin.AuthMethod {
	case externaldatabasesv1alpha1.AuthMethodAWSIAM, externaldatabasesv1alpha1.AuthMethodEntraID:
		cfg.Token, err = r.adminToken(ctx, spec, cfg, refNamespace)
		return cfg, err
	}
	ref := spec.Admin.SecretRef
	if ref == nil {
		return engine.Config{}, problemf(reasonInvalidConfiguration, "admin.secretRef is missing")
	}
	secret := &corev1.Secret{}
	if err := r.getReferenced(ctx, "Secret", refNamespace, ref.Name, secret); err != nil {
		return engine.Config{}, err
	}
	if ref.UsernameKey != "" {
		if cfg.Username = string(secret.Data[ref.UsernameKey]); cfg.Username == "" {
			return engine.Config{}, problemf(reasonInvalidConfiguration, "Secret %s/%s has no key %q",
				refNamespace, secret.Name, ref.UsernameKey)
		}
	}
	switch spec.Admin.AuthMethod {
	case externaldatabasesv1alpha1.AuthMethodPassword:
		key := cmp.Or(ref.PasswordKey, secretKeyPassword)
		if cfg.Password = string(secret.Data[key]); cfg.Password == "" {
			return engine.Config{}, problemf(reasonInvalidConfiguration, "Secret %s/%s has no key %q",
				refNamespace, secret.Name, key)
		}
	case externaldatabasesv1alpha1.AuthMethodMTLS:
		if cfg.TLS == nil {
			return engine.Config{}, problemf(reasonInvalidConfiguration, "MTLS cannot be used when TLS is disabled")
		}
		pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
		if err != nil {
			return engine.Config{}, problemf(reasonInvalidConfiguration, "Secret %s/%s has no valid %s and %s: %w",
				refNamespace, secret.Name, corev1.TLSCertKey, corev1.TLSPrivateKeyKey, err)
		}
		cfg.TLS.Certificates = []tls.Certificate{pair}
	default:
		return engine.Config{}, problemf(reasonInvalidConfiguration, "unsupported admin authentication method %q", spec.Admin.AuthMethod)
	}
	return cfg, nil
}

// adminToken gets a token for the operator's own identity. Anyone who can use that identity can manage
// every server that trusts it, so not everyone who can create a DatabaseServer may.
func (r *ServerAccess) adminToken(
	ctx context.Context, spec *externaldatabasesv1alpha1.DatabaseServerSpec, cfg engine.Config, refNamespace string,
) (string, error) {
	if refNamespace != r.OperatorNamespace && !slices.Contains(r.IdentityNamespaces, refNamespace) {
		return "", problemf(reasonNotAllowed, "the cloud identity of the operator can only be used by a "+
			"ClusterDatabaseServer, or in the namespaces that the operator is configured for")
	}
	if cfg.TLS == nil || cfg.TLS.InsecureSkipVerify {
		return "", problemf(reasonInvalidConfiguration, "%s needs TLS with a verified certificate", spec.Admin.AuthMethod)
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	endpoint := cfg.Endpoints[0]
	var token string
	var err error
	if spec.Admin.AuthMethod == externaldatabasesv1alpha1.AuthMethodAWSIAM {
		request := cloud.RDSRequest{Host: endpoint.Host, Port: endpoint.Port, Username: cfg.Username}
		if request.Port == 0 {
			request.Port = clientSettings[spec.Engine].port
		}
		if aws := spec.Admin.AWSIAM; aws != nil {
			request.Region, request.RoleARN = aws.Region, aws.RoleARN
		}
		token, err = r.Tokens.RDS(ctx, request)
	} else {
		request := cloud.EntraRequest{Host: endpoint.Host}
		switch spec.Engine {
		case externaldatabasesv1alpha1.EngineSQLServer, externaldatabasesv1alpha1.EngineAzureSQLDatabase:
			request.Service = cloud.AzureSQL
		}
		if entra := spec.Admin.EntraID; entra != nil {
			request.ClientID = entra.ClientID
		}
		token, err = r.Tokens.Entra(ctx, request)
	}
	if err != nil {
		return "", problemf(reasonIdentityUnavailable, "%w", err)
	}
	return token, nil
}

// tlsConfig returns nil only when TLS is explicitly disabled.
func (r *ServerAccess) tlsConfig(
	ctx context.Context, spec *externaldatabasesv1alpha1.ServerTLS, refNamespace string,
) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if spec == nil {
		return cfg, nil
	}
	switch spec.Insecure {
	case "":
	case externaldatabasesv1alpha1.InsecureDisableTLS:
		return nil, nil
	case externaldatabasesv1alpha1.InsecureSkipVerify:
		cfg.InsecureSkipVerify = true
		return cfg, nil
	default:
		return nil, problemf(reasonInvalidConfiguration, "unsupported insecure mode %q", spec.Insecure)
	}
	if spec.CARef == nil {
		return cfg, nil
	}

	caPEM, err := r.serverCA(ctx, spec, refNamespace)
	if err != nil {
		return nil, err
	}
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AppendCertsFromPEM(caPEM)
	return cfg, nil
}

// serverCA returns the CA certificate that signed the server's, or nil when none is configured.
func (r *ServerAccess) serverCA(
	ctx context.Context, spec *externaldatabasesv1alpha1.ServerTLS, refNamespace string,
) ([]byte, error) {
	if spec == nil || spec.CARef == nil {
		return nil, nil
	}
	ref := spec.CARef
	var caPEM []byte
	if ref.Kind == "ConfigMap" {
		configMap := &corev1.ConfigMap{}
		if err := r.getReferenced(ctx, ref.Kind, refNamespace, ref.Name, configMap); err != nil {
			return nil, err
		}
		caPEM = []byte(configMap.Data[ref.Key])
	} else {
		secret := &corev1.Secret{}
		if err := r.getReferenced(ctx, "Secret", refNamespace, ref.Name, secret); err != nil {
			return nil, err
		}
		caPEM = secret.Data[ref.Key]
	}
	if !x509.NewCertPool().AppendCertsFromPEM(caPEM) {
		return nil, problemf(reasonInvalidConfiguration, "%s %s/%s has no PEM certificate in key %q", ref.Kind, refNamespace, ref.Name, ref.Key)
	}
	return caPEM, nil
}

// getReferenced reads an object, and reports a missing one as a problem.
func (r *ServerAccess) getReferenced(
	ctx context.Context, kind, namespace, name string, into client.Object,
) error {
	err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, into)
	if apierrors.IsNotFound(err) {
		return problemf(reasonInvalidConfiguration, "%s %s/%s does not exist", kind, namespace, name)
	}
	return err
}
