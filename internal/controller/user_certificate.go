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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"software.sslmate.com/src/go-pkcs12"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/ca"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultCertificateLifetime = 90 * 24 * time.Hour

	keyCombinedPEM      = "tls.pem"
	keyKeystore         = "keystore.p12"
	keyKeystorePassword = "keystore.password"
)

// currentCertificate returns the certificate in the Secret, or nil if there is no usable one.
func currentCertificate(secret *corev1.Secret) *tls.Certificate {
	if secret == nil {
		return nil
	}
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return nil
	}
	return &pair
}

// certificateSubject returns what goes into the certificate of a user.
func certificateSubject(username string, kind externaldatabasesv1alpha1.Engine) pkix.Name {
	if kind == externaldatabasesv1alpha1.EngineMongoDB {
		return engine.MongoDBSubject(username)
	}
	return pkix.Name{CommonName: username}
}

// certificateValid reports whether a certificate can still be used, and needs no renewal yet.
func certificateValid(
	cert *x509.Certificate, subject pkix.Name, authority *ca.Authority, lifetime time.Duration, now time.Time,
) bool {
	return cert.Subject.String() == subject.String() &&
		cert.CheckSignatureFrom(authority.Certificate) == nil &&
		ca.Lifetime(cert) <= lifetime &&
		now.Before(ca.RenewAt(cert))
}

func certificateLifetime(user *externaldatabasesv1alpha1.DatabaseUser) time.Duration {
	if user.Spec.Certificate != nil && user.Spec.Certificate.Lifetime != nil {
		return user.Spec.Certificate.Lifetime.Duration
	}
	return defaultCertificateLifetime
}

// addFormats adds the certificate in the formats the user asked for.
func addFormats(
	data map[string][]byte, formats []externaldatabasesv1alpha1.SecretFormat, pair *tls.Certificate, existing *corev1.Secret,
	kind externaldatabasesv1alpha1.Engine,
) error {
	// The clients of MongoDB accept nothing else.
	if kind == externaldatabasesv1alpha1.EngineMongoDB || slices.Contains(formats, externaldatabasesv1alpha1.SecretFormatCombinedPEM) {
		data[keyCombinedPEM] = slices.Concat(data[corev1.TLSCertKey], data[corev1.TLSPrivateKeyKey])
	}
	if !slices.Contains(formats, externaldatabasesv1alpha1.SecretFormatPKCS12) {
		return nil
	}
	// The encoding is random, so a keystore that is still right must be kept, or the Secret would
	// change at every check.
	if existing != nil {
		keystore, password := existing.Data[keyKeystore], existing.Data[keyKeystorePassword]
		if _, cert, _, err := pkcs12.DecodeChain(keystore, string(password)); err == nil &&
			bytes.Equal(cert.Raw, pair.Leaf.Raw) {
			data[keyKeystore], data[keyKeystorePassword] = keystore, password
			return nil
		}
	}
	password := newPassword("")
	keystore, err := pkcs12.Modern.Encode(pair.PrivateKey, pair.Leaf, nil, password)
	if err != nil {
		return fmt.Errorf("encoding keystore: %w", err)
	}
	data[keyKeystore], data[keyKeystorePassword] = keystore, []byte(password)
	return nil
}

// checkSharedNames refuses names that would make a certificate valid for someone else. All servers
// trust the same CA, so the name in the certificate is the only thing that separates them.
func (r *userManager) checkSharedNames(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, server *server,
	method externaldatabasesv1alpha1.AuthMethod,
) error {
	if !allowsMTLS(server.spec) {
		return nil
	}
	name := username(user, server.spec.Engine)
	usesMTLS := method == externaldatabasesv1alpha1.AuthMethodMTLS
	if usesMTLS {
		if err := r.checkAdminNames(ctx, name, certificateSubject(name, server.spec.Engine).String()); err != nil {
			return err
		}
	}
	if user.Spec.AllowSharedUsername {
		return nil
	}

	users := &externaldatabasesv1alpha1.DatabaseUserList{}
	if err := r.List(ctx, users); err != nil {
		return err
	}
	for i := range users.Items {
		other := &users.Items[i]
		sameServer := other.Spec.ServerRef == user.Spec.ServerRef &&
			(other.Spec.ServerRef.Kind == kindClusterDatabaseServer || other.Namespace == user.Namespace)
		if other.UID == user.UID || sameServer || !comesFirst(other, user, name) {
			continue
		}
		otherServer, err := r.getServer(ctx, other.Spec.ServerRef.Kind, other.Namespace, other.Spec.ServerRef.Name)
		if err != nil {
			return err
		}
		if otherServer == nil || !allowsMTLS(otherServer.spec) || username(other, otherServer.spec.Engine) != name {
			continue
		}
		// One certificate is enough: it would also open the account that uses a password.
		otherMethod, err := authMethod(other, otherServer.spec)
		if usesMTLS || (err == nil && otherMethod == externaldatabasesv1alpha1.AuthMethodMTLS) {
			return problemf(reasonUsernameConflict, "%s already uses the name %q on another server, so a certificate "+
				"would work on both: choose another username, or set allowSharedUsername",
				describe(kindDatabaseUser, other), name)
		}
	}
	return nil
}

// comesFirst decides which of two users keeps a name. One that exists on its server wins, then the
// older one, so that exactly one of them is refused.
func comesFirst(a, b *externaldatabasesv1alpha1.DatabaseUser, name string) bool {
	aExists, bExists := a.Status.Username == name, b.Status.Username == name
	if aExists != bExists {
		return aExists
	}
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.UID < b.UID
}

// checkAdminNames compares the names of admin accounts with that of a user, and with the subject of its
// certificate, which is how MongoDB names an admin.
func (r *userManager) checkAdminNames(ctx context.Context, name, subject string) error {
	refuse := func(kind string, obj client.Object) error {
		return problemf(reasonUsernameConflict,
			"%q is the admin account of %s, and a certificate with this name could open it", name, describe(kind, obj))
	}
	// The status has names that come from a Secret.
	isAdmin := func(
		spec *externaldatabasesv1alpha1.DatabaseServerSpec, status *externaldatabasesv1alpha1.DatabaseServerStatus,
	) bool {
		for _, admin := range []string{spec.Admin.Username, status.AdminUsername} {
			if admin != "" && (admin == name || admin == subject) {
				return true
			}
		}
		return false
	}
	servers := &externaldatabasesv1alpha1.DatabaseServerList{}
	if err := r.List(ctx, servers); err != nil {
		return err
	}
	for i := range servers.Items {
		if isAdmin(&servers.Items[i].Spec, &servers.Items[i].Status) {
			return refuse(kindDatabaseServer, &servers.Items[i])
		}
	}
	clusterServers := &externaldatabasesv1alpha1.ClusterDatabaseServerList{}
	if err := r.List(ctx, clusterServers); err != nil {
		return err
	}
	for i := range clusterServers.Items {
		if isAdmin(&clusterServers.Items[i].Spec.DatabaseServerSpec, &clusterServers.Items[i].Status) {
			return refuse(kindClusterDatabaseServer, &clusterServers.Items[i])
		}
	}
	return nil
}
