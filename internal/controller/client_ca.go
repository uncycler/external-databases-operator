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
	"bytes"
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/ca"
)

const (
	// ClientCAName is the name of the Secret that holds the client CA, and of the ConfigMap that
	// publishes its certificate for database admins.
	ClientCAName = "external-databases-operator-client-ca"

	// The next CA only exists during a rotation.
	keyNextCert = "next.crt"
	keyNextKey  = "next.key"
	keyCACert   = "ca.crt"

	annotationRotateCA        = "external-databases.mautadine.com/rotate-ca"
	annotationRotateCAHandled = "external-databases.mautadine.com/rotate-ca-handled"

	clientCASyncInterval = time.Minute
)

// ClientCAStore keeps the CA that signs client certificates. An admin can supply their own by
// creating the Secret first. The operator then only reads it.
type ClientCAStore struct {
	client.Client
	// Namespace of the operator.
	Namespace string
	Now       func() time.Time
}

// clientCAs are the CAs in use. next is nil except during a rotation.
type clientCAs struct{ current, next *ca.Authority }

// forServer picks the CA that signs for the users of a server. The next one is only used once the
// platform team has confirmed that the server trusts it.
func (c clientCAs) forServer(server *externaldatabasesv1alpha1.DatabaseServerSpec) (*ca.Authority, error) {
	confirmed := ca.NormalizeFingerprint(server.ConfirmedClientCA)
	switch {
	case confirmed == "" || confirmed == c.current.Fingerprint():
		return c.current, nil
	case c.next != nil && confirmed == c.next.Fingerprint():
		return c.next, nil
	}
	return nil, problemf(reasonInvalidConfiguration,
		"confirmedClientCA of the server is not the fingerprint of a client CA of this operator")
}

func (s *ClientCAStore) key() client.ObjectKey {
	return client.ObjectKey{Namespace: s.Namespace, Name: ClientCAName}
}

// load returns the CAs, and creates the first one if needed.
func (s *ClientCAStore) load(ctx context.Context) (clientCAs, error) {
	secret, err := s.secret(ctx)
	if err != nil {
		return clientCAs{}, err
	}
	return parseClientCAs(secret)
}

func parseClientCAs(secret *corev1.Secret) (cas clientCAs, err error) {
	invalid := func(err error) (clientCAs, error) {
		return clientCAs{}, problemf(reasonClientCAUnavailable, "Secret %s/%s has no valid client CA: %w",
			secret.Namespace, secret.Name, err)
	}
	if cas.current, err = ca.Parse(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]); err != nil {
		return invalid(err)
	}
	if len(secret.Data[keyNextCert]) > 0 {
		if cas.next, err = ca.Parse(secret.Data[keyNextCert], secret.Data[keyNextKey]); err != nil {
			return invalid(fmt.Errorf("%s: %w", keyNextCert, err))
		}
	}
	return cas, nil
}

func (s *ClientCAStore) secret(ctx context.Context) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := s.Get(ctx, s.key(), secret)
	if !apierrors.IsNotFound(err) {
		return secret, err
	}

	// A CA whose certificate was published is trusted by servers. Replacing it silently would lock
	// every user out.
	err = s.Get(ctx, s.key(), &corev1.ConfigMap{})
	if err == nil {
		return nil, problemf(reasonClientCAUnavailable,
			"Secret %s/%s with the client CA is gone: restore it, or delete the ConfigMap with the same name to start over "+
				"with a new CA that every server must be told to trust", s.Namespace, ClientCAName)
	}
	if !apierrors.IsNotFound(err) {
		return nil, err
	}
	authority, err := s.newAuthority()
	if err != nil {
		return nil, err
	}
	secret = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: s.Namespace, Name: ClientCAName, Labels: map[string]string{labelManagedBy: managedBy},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{corev1.TLSCertKey: authority.CertPEM, corev1.TLSPrivateKeyKey: authority.KeyPEM},
	}
	return secret, s.Create(ctx, secret)
}

func (s *ClientCAStore) newAuthority() (*ca.Authority, error) {
	now := s.Now()
	// The date tells CAs apart when a server trusts several.
	return ca.New("external-databases-operator "+now.UTC().Format("2006-01-02T15:04:05Z"), now)
}

// Sync creates, rotates and publishes the CA.
func (s *ClientCAStore) Sync(ctx context.Context) error {
	secret, err := s.secret(ctx)
	if err != nil {
		return err
	}
	cas, err := parseClientCAs(secret)
	if err != nil {
		return err
	}
	if secret.Labels[labelManagedBy] == managedBy {
		if cas, err = s.rotate(ctx, secret, cas); err != nil {
			return err
		}
	}
	clientCAExpiry.Set(float64(cas.current.Certificate.NotAfter.Unix()))
	return s.publish(ctx, cas)
}

// rotate starts a rotation when it is requested, and ends it when every server is confirmed.
func (s *ClientCAStore) rotate(ctx context.Context, secret *corev1.Secret, cas clientCAs) (clientCAs, error) {
	request := secret.Annotations[annotationRotateCA]
	switch {
	case cas.next == nil && request != "" && request != secret.Annotations[annotationRotateCAHandled]:
		next, err := s.newAuthority()
		if err != nil {
			return clientCAs{}, err
		}
		secret.Annotations[annotationRotateCAHandled] = request
		secret.Data[keyNextCert], secret.Data[keyNextKey] = next.CertPEM, next.KeyPEM
		cas.next = next
	case cas.next != nil:
		waiting, err := s.unconfirmedServers(ctx, cas.next.Fingerprint())
		if err != nil {
			return clientCAs{}, err
		}
		if len(waiting) > 0 {
			logf.FromContext(ctx).Info("Client CA rotation waits for servers to be confirmed", "servers", waiting)
			return cas, nil
		}
		secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey] = cas.next.CertPEM, cas.next.KeyPEM
		delete(secret.Data, keyNextCert)
		delete(secret.Data, keyNextKey)
		cas = clientCAs{current: cas.next}
	default:
		return cas, nil
	}
	return cas, s.Update(ctx, secret)
}

// unconfirmedServers lists the servers that accept client certificates, but may not trust the CA with
// this fingerprint.
func (s *ClientCAStore) unconfirmedServers(ctx context.Context, fingerprint string) ([]string, error) {
	var waiting []string
	check := func(kind string, obj client.Object, spec *externaldatabasesv1alpha1.DatabaseServerSpec) {
		if allowsMTLS(spec) && ca.NormalizeFingerprint(spec.ConfirmedClientCA) != fingerprint {
			waiting = append(waiting, describe(kind, obj))
		}
	}
	servers := &externaldatabasesv1alpha1.DatabaseServerList{}
	if err := s.List(ctx, servers); err != nil {
		return nil, err
	}
	for i := range servers.Items {
		check(kindDatabaseServer, &servers.Items[i], &servers.Items[i].Spec)
	}
	clusterServers := &externaldatabasesv1alpha1.ClusterDatabaseServerList{}
	if err := s.List(ctx, clusterServers); err != nil {
		return nil, err
	}
	for i := range clusterServers.Items {
		check(kindClusterDatabaseServer, &clusterServers.Items[i], &clusterServers.Items[i].Spec.DatabaseServerSpec)
	}
	slices.Sort(waiting)
	return waiting, nil
}

// publish writes the certificates that servers must trust to the ConfigMap.
func (s *ClientCAStore) publish(ctx context.Context, cas clientCAs) error {
	bundle := bytes.TrimSpace(cas.current.CertPEM)
	if cas.next != nil {
		bundle = slices.Concat(bundle, []byte("\n"), bytes.TrimSpace(cas.next.CertPEM))
	}
	configMap := &corev1.ConfigMap{}
	err := s.Get(ctx, s.key(), configMap)
	exists := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	before := configMap.DeepCopy()
	configMap.Namespace, configMap.Name = s.Namespace, ClientCAName
	configMap.Data = map[string]string{keyCACert: string(bundle) + "\n"}
	if configMap.Labels == nil {
		configMap.Labels = map[string]string{}
	}
	configMap.Labels[labelManagedBy] = managedBy
	switch {
	case !exists:
		return s.Create(ctx, configMap)
	case equality.Semantic.DeepEqual(before, configMap):
		return nil
	default:
		return s.Update(ctx, configMap)
	}
}

// Start keeps the CA in sync until ctx ends. Polling a single Secret needs fewer permissions than
// watching it.
func (s *ClientCAStore) Start(ctx context.Context) error {
	log := logf.FromContext(ctx).WithName("client-ca")
	ctx = logf.IntoContext(ctx, log)
	ticker := time.NewTicker(clientCASyncInterval)
	defer ticker.Stop()
	for {
		if err := s.Sync(ctx); err != nil && ctx.Err() == nil {
			log.Error(err, "Failed to manage the client CA")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func allowsMTLS(spec *externaldatabasesv1alpha1.DatabaseServerSpec) bool {
	return slices.Contains(spec.AuthMethods, externaldatabasesv1alpha1.AuthMethodMTLS)
}
