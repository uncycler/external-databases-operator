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
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	labelManagedBy = "app.kubernetes.io/managed-by"
	managedBy      = "external-databases-operator"

	// These annotations of the Secret record the last password change. They are written together
	// with the password, so an interrupted rotation is completed instead of started again.
	annotationPasswordChangedAt = "external-databases.mautadine.com/password-changed-at"
	annotationRotateRequest     = "external-databases.mautadine.com/rotate-request"

	// These annotations of the Secret name the labels and annotations that come from the resource, so
	// that they can be removed again without touching those of others.
	annotationAppliedLabels      = "external-databases.mautadine.com/applied-labels"
	annotationAppliedAnnotations = "external-databases.mautadine.com/applied-annotations"

	// passwordOverlap is how long the previous password still works after a rotation, on servers that
	// can accept two. Pods need a minute or two to get the new Secret.
	passwordOverlap = time.Hour
)

const (
	postgresqlScheme = "postgresql"
	mysqlScheme      = "mysql"
	redisScheme      = "redis"
	mongoDBScheme    = "mongodb"
	sqlServerScheme  = "sqlserver"
	clickHouseScheme = "clickhouse"

	sslModeDisable = "disable"
	sslModeRequire = "require"
	httpScheme     = "http"
)

// clientSettings is what differs between engines for clients.
var clientSettings = map[externaldatabasesv1alpha1.Engine]struct {
	// name is the type in the Secret.
	name, scheme string
	port         int32
	// databases is set when users get access to databases.
	databases bool
	// twoPasswords is set when the previous password can keep working for a while.
	twoPasswords bool
	// passwordSuffix makes the generated passwords acceptable for servers that insist on several kinds of
	// characters.
	passwordSuffix string
	// certificateOnly keeps the username out of the URI next to a certificate. Clients would send it with an
	// empty password, and Elasticsearch then ignores the certificate.
	certificateOnly bool
}{
	externaldatabasesv1alpha1.EnginePostgreSQL:    {name: postgresqlScheme, scheme: postgresqlScheme, port: 5432, databases: true},
	externaldatabasesv1alpha1.EngineMySQL:         {name: mysqlScheme, scheme: mysqlScheme, port: 3306, databases: true, twoPasswords: true},
	externaldatabasesv1alpha1.EngineMariaDB:       {name: "mariadb", scheme: mysqlScheme, port: 3306, databases: true},
	externaldatabasesv1alpha1.EngineRedis:         {name: redisScheme, scheme: redisScheme, port: 6379, twoPasswords: true},
	externaldatabasesv1alpha1.EngineValkey:        {name: "valkey", scheme: redisScheme, port: 6379, twoPasswords: true},
	externaldatabasesv1alpha1.EngineOpenSearch:    {name: "opensearch", scheme: httpScheme, port: 9200, certificateOnly: true},
	externaldatabasesv1alpha1.EngineElasticsearch: {name: "elasticsearch", scheme: httpScheme, port: 9200, certificateOnly: true},
	externaldatabasesv1alpha1.EngineMongoDB:       {name: mongoDBScheme, scheme: mongoDBScheme, port: 27017, databases: true},
	externaldatabasesv1alpha1.EngineAmazonDocumentDB: {
		name: "documentdb", scheme: mongoDBScheme, port: 27017, databases: true,
	},
	externaldatabasesv1alpha1.EngineAzureDocumentDB: {
		name: "documentdb", scheme: mongoDBScheme, port: 10260, databases: true,
	},
	externaldatabasesv1alpha1.EngineSQLServer: {
		name: sqlServerScheme, scheme: sqlServerScheme, port: 1433, databases: true, passwordSuffix: "-a1",
	},
	externaldatabasesv1alpha1.EngineAzureSQLDatabase: {
		name: sqlServerScheme, scheme: sqlServerScheme, port: 1433, databases: true, passwordSuffix: "-a1",
	},
	externaldatabasesv1alpha1.EngineCosmosDB: {name: "cosmosdb", scheme: mongoDBScheme, port: 10255, databases: true},
	externaldatabasesv1alpha1.EngineClickHouse: {
		name: clickHouseScheme, scheme: httpScheme, port: 8443, databases: true, twoPasswords: true,
	},
}

// generatedPassword matches what newPassword returns, without the suffix. Anything else in the Secret was put there by
// someone, and is replaced.
var generatedPassword = regexp.MustCompile(`^[A-Z2-7]{26,}$`)

// newPassword returns a password with at least 128 bits of randomness, safe in URLs and shells.
func newPassword(suffix string) string { return rand.Text() + suffix }

// credentials is what goes into the Secret of a user.
type credentials struct {
	server   *externaldatabasesv1alpha1.DatabaseServerSpec
	ca       []byte
	username string
	password string // empty when the user logs in another way
	// identity is set when the user logs in with a cloud identity.
	identity *engine.Identity
	// region is where the server is, for users that log in with an identity of AWS.
	region   string
	cert     []byte
	key      []byte
	database string // empty when the user has no database
	// maintenance is the database in the URI of a user without one. Clients would otherwise try a
	// database named after the user.
	maintenance string
}

func tlsDisabled(server *externaldatabasesv1alpha1.DatabaseServerSpec) bool {
	return server.TLS != nil && server.TLS.Insecure == externaldatabasesv1alpha1.InsecureDisableTLS
}

// addresses returns the host and port of every endpoint.
func (c credentials) addresses(defaultPort int32) []string {
	if c.server.Engine == externaldatabasesv1alpha1.EngineClickHouse && tlsDisabled(c.server) {
		defaultPort = 8123
	}
	addresses := make([]string, 0, len(c.server.Endpoints))
	for _, endpoint := range c.server.Endpoints {
		port := defaultPort
		if endpoint.Port != nil {
			port = *endpoint.Port
		}
		addresses = append(addresses, net.JoinHostPort(endpoint.Host, strconv.Itoa(int(port))))
	}
	return addresses
}

// data returns the content of the Secret. The templates see the standard keys.
func (c credentials) data(templates map[string]string) (map[string][]byte, error) {
	settings := clientSettings[c.server.Engine]
	addresses := c.addresses(settings.port)
	host, port, err := net.SplitHostPort(addresses[0])
	if err != nil {
		return nil, problemf(reasonInvalidConfiguration, "invalid endpoint: %w", err)
	}
	values := map[string]string{
		"type":     settings.name,
		"host":     host,
		"port":     port,
		"username": c.username,
	}
	userInfo := url.User(c.username)
	switch {
	case c.password != "":
		values[secretKeyPassword] = c.password
		userInfo = url.UserPassword(c.username, c.password)
	case c.identity != nil && settings.scheme == sqlServerScheme:
		// Clients log in as the identity. The name in the database is only for its admins.
		values["username"] = c.identity.EntraClientID
		userInfo = url.User(c.identity.EntraClientID)
	case c.identity != nil:
		if c.region != "" {
			values["region"] = c.region
		}
	default:
		values[corev1.TLSCertKey], values[corev1.TLSPrivateKeyKey] = string(c.cert), string(c.key)
		if settings.certificateOnly {
			userInfo = nil
		}
	}
	sslMode := "verify-full"
	if c.server.TLS != nil {
		switch c.server.TLS.Insecure {
		case externaldatabasesv1alpha1.InsecureSkipVerify:
			sslMode = sslModeRequire
		case externaldatabasesv1alpha1.InsecureDisableTLS:
			sslMode = sslModeDisable
		}
	}
	uri := url.URL{
		Scheme: settings.scheme,
		User:   userInfo,
		Host:   addresses[0],
	}
	// MySQL clients have no common name for this setting, and some refuse those they do not know.
	if c.server.Engine == externaldatabasesv1alpha1.EnginePostgreSQL {
		uri.RawQuery = "sslmode=" + sslMode
	}
	if c.database != "" {
		values["database"] = c.database
	}
	if settings.databases {
		uri.Path = "/" + cmp.Or(c.database, c.maintenance)
	}
	if sslMode != sslModeDisable && (settings.scheme == redisScheme || settings.scheme == httpScheme) {
		uri.Scheme += "s"
	}
	if settings.scheme == sqlServerScheme {
		c.sqlServerAddress(&uri, sslMode)
	}
	if native := c.server.ClickHouse; native != nil && native.NativePort != nil {
		values["native-uri"] = clickHouseNativeURI(uri, *native.NativePort, sslMode)
	}
	if settings.scheme == mongoDBScheme {
		c.mongoDBAddress(&uri, values, addresses, sslMode)
	}
	if len(addresses) > 1 {
		values["endpoints"] = strings.Join(addresses, ",")
	}
	values["uri"] = uri.String()
	if c.ca != nil {
		values[keyCACert] = string(c.ca)
	}

	data := make(map[string][]byte, len(values)+len(templates))
	for key, value := range values {
		data[key] = []byte(value)
	}
	for key, text := range templates {
		parsed, err := template.New(key).Option("missingkey=error").Parse(text)
		if err != nil {
			return nil, problemf(reasonInvalidConfiguration, "invalid template: %w", err)
		}
		var out bytes.Buffer
		if err := parsed.Execute(&out, values); err != nil {
			return nil, problemf(reasonInvalidConfiguration, "invalid template: %w", err)
		}
		data[key] = out.Bytes()
	}
	return data, nil
}

// clickHouseNativeURI is the address for clients that do not use the HTTP interface.
func clickHouseNativeURI(uri url.URL, port int32, sslMode string) string {
	uri.Scheme, uri.Host = clickHouseScheme, net.JoinHostPort(uri.Hostname(), strconv.Itoa(int(port)))
	query := url.Values{}
	if sslMode != sslModeDisable {
		query.Set("secure", "true")
	}
	if sslMode == sslModeRequire {
		query.Set("skip_verify", "true")
	}
	uri.RawQuery = query.Encode()
	return uri.String()
}

// sqlServerAddress completes the URI, which has the database among its parameters.
func (c credentials) sqlServerAddress(uri *url.URL, sslMode string) {
	uri.Path = ""
	query := url.Values{"encrypt": {"true"}}
	switch sslMode {
	case sslModeRequire:
		query.Set("trustServerCertificate", "true")
	case sslModeDisable:
		query.Set("encrypt", "disable")
	}
	if c.database != "" {
		query.Set("database", c.database)
	}
	if c.identity != nil {
		query.Set("fedauth", "ActiveDirectoryWorkloadIdentity")
	}
	uri.RawQuery = query.Encode()
}

// mongoDBAddress completes the URI. Its clients take every endpoint, and need to know how to log in.
func (c credentials) mongoDBAddress(uri *url.URL, values map[string]string, addresses []string, sslMode string) {
	query := url.Values{"tls": {strconv.FormatBool(sslMode != sslModeDisable)}}
	if sslMode == sslModeRequire {
		query.Set("tlsInsecure", "true")
	}
	uri.Host = strings.Join(addresses, ",")
	if native := c.server.MongoDB; native != nil {
		if native.SRV {
			uri.Scheme, uri.Host = mongoDBScheme+"+srv", values["host"]
			delete(values, "port") // DNS has it
		}
		if native.ReplicaSet != "" {
			query.Set("replicaSet", native.ReplicaSet)
		}
	}
	if c.password == "" {
		// The server finds the user by the subject of the certificate.
		values["username"] = certificateSubject(c.username, c.server.Engine).String()
		uri.User = nil
		query.Set("authMechanism", "MONGODB-X509")
		query.Set("authSource", "$external")
	} else {
		query.Set("authSource", "admin")
	}
	switch c.server.Engine {
	case externaldatabasesv1alpha1.EngineMongoDB, externaldatabasesv1alpha1.EngineAzureDocumentDB:
		if c.password != "" {
			query.Set("authMechanism", "SCRAM-SHA-256")
		}
	}
	if c.server.Engine != externaldatabasesv1alpha1.EngineMongoDB {
		query.Set("retryWrites", "false")
	}
	uri.RawQuery = query.Encode()
}

func secretName(user *externaldatabasesv1alpha1.DatabaseUser) string {
	if user.Spec.Secret != nil && user.Spec.Secret.Name != "" {
		return user.Spec.Secret.Name
	}
	return user.Name
}

// getSecret returns the Secret of the user, or nil when it does not exist. A Secret that belongs to
// someone else is a problem, since writing to it would destroy its content.
func (r *userManager) getSecret(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser,
) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := r.Get(ctx, client.ObjectKey{Namespace: user.Namespace, Name: secretName(user)}, secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// The Retain policy leaves a Secret behind that a new resource can adopt.
	released := metav1.GetControllerOf(secret) == nil && secret.Labels[labelManagedBy] == managedBy &&
		user.Spec.AdoptionPolicy == externaldatabasesv1alpha1.AdoptionPolicyAdopt
	if !metav1.IsControlledBy(secret, user) && !released {
		return nil, problemf(reasonSecretConflict,
			"Secret %s already exists and does not belong to this resource", secret.Name)
	}
	return secret, nil
}

// passwordChange decides which password to use. The time is that of its last change. rotated is set
// when there is nothing wrong with the previous password.
func passwordChange(
	user *externaldatabasesv1alpha1.DatabaseUser, secret *corev1.Secret, username, suffix string, now time.Time,
) (password string, changedAt time.Time, changed, rotated bool) {
	if secret == nil {
		return newPassword(suffix), now, true, false
	}
	password = string(secret.Data[secretKeyPassword])
	changedAt, err := time.Parse(time.RFC3339, secret.Annotations[annotationPasswordChangedAt])
	request := user.Annotations[externaldatabasesv1alpha1.RotatePasswordAnnotation]

	due := false
	if rotation := user.Spec.PasswordRotation; rotation != nil {
		due = !now.Before(changedAt.Add(rotation.Interval.Duration))
	}
	random, complete := strings.CutSuffix(password, suffix)
	switch {
	case err != nil,
		!complete || !generatedPassword.MatchString(random),
		// A new name is the answer to leaked credentials, so nothing old may be reused.
		string(secret.Data["username"]) != username:
		return newPassword(suffix), now, true, false
	case request != "" && request != secret.Annotations[annotationRotateRequest], due:
		return newPassword(suffix), now, true, true
	}
	return password, changedAt, false, false
}

// writeSecret creates or updates the Secret, and does nothing when it is up to date.
func (r *userManager) writeSecret(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, existing *corev1.Secret,
	data map[string][]byte, passwordChangedAt *time.Time,
) error {
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: user.Namespace, Name: secretName(user)}}
	if existing != nil {
		secret = existing.DeepCopy()
	}
	if secret.Labels == nil {
		secret.Labels = map[string]string{}
	}
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	applyMetadata(secret, user.Spec.Secret)
	secret.Labels[labelManagedBy] = managedBy
	delete(secret.Annotations, annotationPasswordChangedAt)
	delete(secret.Annotations, annotationRotateRequest)
	if passwordChangedAt != nil {
		secret.Annotations[annotationPasswordChangedAt] = passwordChangedAt.UTC().Format(time.RFC3339)
		secret.Annotations[annotationRotateRequest] = user.Annotations[externaldatabasesv1alpha1.RotatePasswordAnnotation]
	}
	secret.Data = data
	if err := controllerutil.SetControllerReference(user, secret, r.Scheme()); err != nil {
		return fmt.Errorf("owning Secret: %w", err)
	}
	var err error
	switch {
	case existing == nil:
		err = r.Create(ctx, secret)
	case !equality.Semantic.DeepEqual(existing, secret):
		err = r.Update(ctx, secret)
	}
	if apierrors.IsInvalid(err) {
		return problemf(reasonInvalidConfiguration, "the Secret was refused: %w", err)
	}
	return err
}

// applyMetadata sets the labels and annotations the user asked for, and removes those they no longer
// ask for.
func applyMetadata(secret *corev1.Secret, spec *externaldatabasesv1alpha1.CredentialsSecret) {
	var labels, annotations map[string]string
	if spec != nil {
		annotations = spec.Annotations
		labels = make(map[string]string, len(spec.Labels))
		for name, value := range spec.Labels {
			labels[name] = string(value)
		}
	}
	apply := func(current, wanted map[string]string, record string) {
		for name := range strings.SplitSeq(secret.Annotations[record], ",") {
			delete(current, name)
		}
		maps.Copy(current, wanted)
		if len(wanted) == 0 {
			delete(secret.Annotations, record)
			return
		}
		secret.Annotations[record] = strings.Join(slices.Sorted(maps.Keys(wanted)), ",")
	}
	apply(secret.Labels, labels, annotationAppliedLabels)
	apply(secret.Annotations, annotations, annotationAppliedAnnotations)
}

// forgetSecret handles a Secret the user no longer needs. It is deleted, or kept without an owner.
func (r *userManager) forgetSecret(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, name string, keep bool,
) error {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: user.Namespace, Name: name}, secret); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(secret, user) {
		return nil
	}
	if keep {
		if err := controllerutil.RemoveControllerReference(user, secret, r.Scheme()); err != nil {
			return err
		}
		return r.Update(ctx, secret)
	}
	return client.IgnoreNotFound(r.Delete(ctx, secret, client.Preconditions{UID: &secret.UID}))
}
