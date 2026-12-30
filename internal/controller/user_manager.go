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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/ca"
	"github.com/uncycler/external-databases-operator/internal/cloud"
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/naming"
)

// userManager holds the logic of DatabaseUser.
type userManager struct {
	ServerAccess
	Recorder events.EventRecorder
	Now      func() time.Time
}

// maxUsername returns the longest name an engine accepts, within the limit of the API.
func maxUsername(kind externaldatabasesv1alpha1.Engine) int {
	if kind == externaldatabasesv1alpha1.EngineMySQL {
		return 32
	}
	return 63
}

func username(user *externaldatabasesv1alpha1.DatabaseUser, kind externaldatabasesv1alpha1.Engine) string {
	if user.Spec.Username != "" {
		return user.Spec.Username
	}
	return naming.Shorten(user.Namespace+"-"+user.Name, maxUsername(kind))
}

func (r *userManager) reconcile(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser,
) (ctrl.Result, error) {
	if !user.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, user)
	}
	if err := addFinalizer(ctx, r.Client, user); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	original := user.DeepCopy()
	var serverSpec *externaldatabasesv1alpha1.DatabaseServerSpec
	server, err := r.usableServer(ctx, user.Spec.ServerRef.Kind, user.Namespace, user.Spec.ServerRef.Name)
	if server != nil {
		serverSpec = server.spec
	}
	var renewAt time.Time
	if err == nil {
		renewAt, err = r.ensure(ctx, user, server)
	}
	if err != nil {
		problem, ok := asProblem(err)
		if !ok {
			return ctrl.Result{}, err
		}
		setUserCondition(user, externaldatabasesv1alpha1.ConditionReady, problem.reason, problem.Error(), false)
	} else {
		setUserCondition(user, externaldatabasesv1alpha1.ConditionReady, reasonAvailable,
			"The user matches the resource", true)
	}
	user.Status.ObservedGeneration = user.Generation

	if !equality.Semantic.DeepEqual(original.Status, user.Status) {
		if err := r.Status().Patch(ctx, user, client.MergeFrom(original)); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	recordReadyChange(r.Recorder, user, "EnsureUser", original.Status.Conditions, user.Status.Conditions)
	result := requeue(serverSpec, user.Status.Conditions)
	if !renewAt.IsZero() {
		result.RequeueAfter = min(result.RequeueAfter, max(renewAt.Sub(r.Now()), time.Second))
	}
	if expiry := user.Status.CertificateExpiresAt; expiry != nil {
		certificateExpiry.WithLabelValues(user.Namespace, user.Name).Set(float64(expiry.Unix()))
	} else {
		certificateExpiry.DeleteLabelValues(user.Namespace, user.Name)
	}
	return result, nil
}

func setUserCondition(
	user *externaldatabasesv1alpha1.DatabaseUser, conditionType, reason, message string, ok bool,
) {
	status := metav1.ConditionFalse
	if ok {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&user.Status.Conditions, metav1.Condition{
		Type: conditionType, Status: status, Reason: reason, Message: message, ObservedGeneration: user.Generation,
	})
}

// ensure makes the user, its permissions and its Secret match the resource, and returns when the
// credentials must be renewed. It updates the status in memory as it goes, so that what was done is
// recorded even if a later step fails.
func (r *userManager) ensure(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, server *server,
) (renewAt time.Time, err error) {
	// Everything that can be checked without the server comes first.
	method, err := r.checkSettings(ctx, user, server)
	if err != nil {
		return renewAt, err
	}
	desired, err := r.desiredUser(ctx, user, server.spec.Engine)
	if err != nil {
		return renewAt, err
	}
	desired.ClientCertificate = method == externaldatabasesv1alpha1.AuthMethodMTLS
	secret, err := r.getSecret(ctx, user)
	if err != nil {
		return renewAt, err
	}
	creds := credentials{server: server.spec, username: desired.Name}
	if len(desired.Access) > 0 {
		creds.database = desired.Access[0].Database
	}
	if creds.ca, err = r.serverCA(ctx, server.spec.TLS, server.refNamespace); err != nil {
		return renewAt, err
	}
	var authority *ca.Authority
	switch method {
	case externaldatabasesv1alpha1.AuthMethodEntraID, externaldatabasesv1alpha1.AuthMethodAWSIAM:
		if desired.Identity, creds.region, err = identity(user, server.spec, method); err != nil {
			return renewAt, err
		}
		creds.identity = &desired.Identity
	case externaldatabasesv1alpha1.AuthMethodMTLS:
		if authority, err = r.authority(ctx, server.spec); err != nil {
			return renewAt, err
		}
	default:
		creds.password = "only used to check the templates"
	}
	var secretSpec externaldatabasesv1alpha1.CredentialsSecret
	if user.Spec.Secret != nil {
		secretSpec = *user.Spec.Secret
	}
	if _, err := creds.data(secretSpec.Templates); err != nil {
		return renewAt, err
	}
	eng, admin, err := r.connection(ctx, server.spec, server.refNamespace)
	if err != nil {
		return renewAt, err
	}

	creds.maintenance = admin.MaintenanceDatabase
	azure := server.spec.Engine == externaldatabasesv1alpha1.EngineAzureSQLDatabase
	var granted []string
	for _, access := range desired.Access {
		granted = append(granted, access.Database)
	}
	slices.Sort(granted)
	if azure {
		if err := r.recordDatabases(ctx, user, granted); err != nil {
			return renewAt, err
		}
		admin.UserDatabases = user.Status.Databases
	}

	engineCtx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	state, err := eng.EnsureUser(engineCtx, admin, desired)
	if err != nil {
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, engineProblem(err))
	}
	user.Status.Username = desired.Name
	user.Status.AuthMethod = method
	user.Status.Ownership = externaldatabasesv1alpha1.OwnershipCreated
	if state.Adopted {
		user.Status.Ownership = externaldatabasesv1alpha1.OwnershipAdopted
	}

	if azure && len(granted) == 0 {
		// Whatever it had access to before is gone now.
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, problemf(reasonInvalidConfiguration,
			"a user of Azure SQL Database can only log in to a database, so it needs access to at least one"))
	}

	login := admin
	login.Username, login.Password, login.Token = desired.Name, "", ""
	if creds.database != "" {
		login.MaintenanceDatabase = creds.database
	}
	if login.TLS != nil {
		login.TLS = login.TLS.Clone()
		login.TLS.Certificates = nil // those of the admin
	}
	switch {
	case creds.identity != nil:
		err = r.ensureIdentity(engineCtx, user, secret, creds, secretSpec, eng, admin)
	case authority != nil:
		renewAt, err = r.ensureCertificate(engineCtx, user, secret, creds, secretSpec, authority, eng, admin, login)
	default:
		renewAt, err = r.ensurePassword(engineCtx, user, secret, creds, secretSpec, eng, admin, login)
	}
	if err != nil {
		return renewAt, err
	}
	if creds.identity == nil {
		setUserCondition(user, externaldatabasesv1alpha1.ConditionAuthenticated, reasonAuthenticated,
			"The user can log in", true)
	}

	// After a change of name, the old user goes as soon as the new one works.
	dropped, err := eng.DropUsers(engineCtx, admin, string(user.UID), desired.Name)
	if len(dropped) > 0 {
		r.Recorder.Eventf(user, nil, corev1.EventTypeNormal, "UserReplaced", "EnsureUser",
			"Dropped previous user %s", strings.Join(dropped, ", "))
	}
	if err != nil {
		return renewAt, engineProblem(err)
	}
	if azure {
		user.Status.Databases = granted
	}

	if len(state.MissingObjects) > 0 {
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, problemf(reasonObjectsMissing,
			"grants refer to objects that do not exist yet: %s", strings.Join(state.MissingObjects, ", ")))
	}
	setUserCondition(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, reasonPermissionsApplied,
		"The permissions match the resource", true)
	return renewAt, nil
}

// authority returns the CA that signs the certificates of users on the server.
func (r *userManager) authority(
	ctx context.Context, server *externaldatabasesv1alpha1.DatabaseServerSpec,
) (*ca.Authority, error) {
	cas, err := r.ClientCA.load(ctx)
	if err != nil {
		return nil, err
	}
	return cas.forServer(server)
}

// checkSettings refuses settings that do not fit the server, and returns how the user logs in.
func (r *userManager) checkSettings(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, server *server,
) (externaldatabasesv1alpha1.AuthMethod, error) {
	method, err := authMethod(user, server.spec)
	if err != nil {
		return "", err
	}
	if err := checkEngineBlocks(server.spec.Engine, postgreSQLBlock(user.Spec.PostgreSQL != nil),
		mySQLBlock(user.Spec.MySQL != nil), redisBlock(user.Spec.Redis != nil),
		openSearchBlock(user.Spec.OpenSearch != nil), mongoDBBlock(user.Spec.MongoDB != nil),
		sqlServerBlock(user.Spec.SQLServer != nil), clickHouseBlock(user.Spec.ClickHouse != nil),
		elasticsearchBlock(user.Spec.Elasticsearch != nil)); err != nil {
		return "", err
	}
	if limit := maxUsername(server.spec.Engine); len(user.Spec.Username) > limit {
		return "", problemf(reasonInvalidConfiguration, "username is longer than the %d characters that %s allows",
			limit, server.spec.Engine)
	}
	if err := r.checkSharedNames(ctx, user, server, method); err != nil {
		return "", err
	}
	if len(user.Spec.Grants) > 0 && !clientSettings[server.spec.Engine].databases {
		return "", problemf(reasonInvalidConfiguration, "grants do not apply to a %s server, which has no databases",
			server.spec.Engine)
	}
	return method, nil
}

// identity returns the cloud identity that the user logs in with, and the region of a server at AWS.
func identity(
	user *externaldatabasesv1alpha1.DatabaseUser, server *externaldatabasesv1alpha1.DatabaseServerSpec,
	method externaldatabasesv1alpha1.AuthMethod,
) (result engine.Identity, region string, err error) {
	if method == externaldatabasesv1alpha1.AuthMethodAWSIAM {
		region, err = awsRegion(server)
		return engine.Identity{AWSIAM: true}, region, err
	}
	var ids externaldatabasesv1alpha1.EntraIdentity
	if user.Spec.EntraID != nil {
		ids = *user.Spec.EntraID
	}
	field := "clientID"
	if server.Engine == externaldatabasesv1alpha1.EnginePostgreSQL {
		field = "objectID"
		result.EntraObjectID = strings.ToLower(ids.ObjectID)
	} else {
		result.EntraClientID = strings.ToLower(ids.ClientID)
	}
	if result == (engine.Identity{}) {
		return result, "", problemf(reasonInvalidConfiguration, "entraID.%s must name the identity of the pod, on %s",
			field, server.Engine)
	}
	return result, "", nil
}

// awsRegion returns the region that a pod needs to know to get a token for the server.
func awsRegion(server *externaldatabasesv1alpha1.DatabaseServerSpec) (string, error) {
	if aws := server.Admin.AWSIAM; aws != nil && aws.Region != "" {
		return aws.Region, nil
	}
	host := server.Endpoints[0].Host
	region := cloud.RDSRegion(host)
	if region == "" {
		return "", problemf(reasonInvalidConfiguration,
			"%s is not the name of an endpoint of Amazon RDS, which AWSIAM needs", host)
	}
	return region, nil
}

// recordDatabases adds databases to those that may hold the user, before it gets access to them. An
// interrupted operator then still knows where to take the access away.
func (r *userManager) recordDatabases(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, databases []string,
) error {
	original := user.DeepCopy()
	all := slices.Concat(user.Status.Databases, databases)
	slices.Sort(all)
	user.Status.Databases = slices.Compact(all)
	if slices.Equal(original.Status.Databases, user.Status.Databases) {
		return nil
	}
	return r.Status().Patch(ctx, user, client.MergeFrom(original))
}

// ensureIdentity lets the user in with the identity of the pod only, and writes its Secret. That holds
// nothing secret, and the operator cannot log in as someone else to check that it works.
func (r *userManager) ensureIdentity(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, secret *corev1.Secret, creds credentials,
	secretSpec externaldatabasesv1alpha1.CredentialsSecret, eng engine.Engine, admin engine.Config,
) error {
	// On Azure SQL Database, the user never had anything else.
	if creds.server.Engine != externaldatabasesv1alpha1.EngineAzureSQLDatabase {
		if err := eng.SetCredentials(ctx, admin, creds.username, engine.Credentials{Identity: creds.identity}); err != nil {
			return userProblem(user, externaldatabasesv1alpha1.ConditionAuthenticated, engineProblem(err))
		}
	}
	data, err := creds.data(secretSpec.Templates)
	if err != nil {
		return err
	}
	if err := r.replaceSecret(ctx, user, secret, data, nil); err != nil {
		return err
	}
	user.Status.PasswordChangedAt, user.Status.CertificateExpiresAt = nil, nil
	meta.SetStatusCondition(&user.Status.Conditions, metav1.Condition{
		Type: externaldatabasesv1alpha1.ConditionAuthenticated, Status: metav1.ConditionUnknown, Reason: reasonNotChecked,
		Message:            "Only a pod with the identity can log in, so the operator cannot check it",
		ObservedGeneration: user.Generation,
	})
	return nil
}

// ensurePassword writes the Secret of a user that has a password, and makes sure that it works. The
// Secret comes first: if the operator stops in between, the next check finds that the password does
// not work, and sets it.
func (r *userManager) ensurePassword(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, secret *corev1.Secret, creds credentials,
	secretSpec externaldatabasesv1alpha1.CredentialsSecret, eng engine.Engine, admin, login engine.Config,
) (renewAt time.Time, err error) {
	password, changedAt, changed, rotated := passwordChange(
		user, secret, creds.username, clientSettings[creds.server.Engine].passwordSuffix, r.Now())
	if user.Spec.PasswordRotation != nil {
		renewAt = changedAt.Add(user.Spec.PasswordRotation.Interval.Duration)
	}
	overlapEnds := changedAt.Add(passwordOverlap)
	overlaps := r.Now().Before(overlapEnds)
	if overlaps && clientSettings[creds.server.Engine].twoPasswords &&
		(renewAt.IsZero() || overlapEnds.Before(renewAt)) {
		renewAt = overlapEnds
	}
	creds.password, login.Password = password, password
	data, err := creds.data(secretSpec.Templates)
	if err != nil {
		return renewAt, err
	}
	if err := r.replaceSecret(ctx, user, secret, data, &changedAt); err != nil {
		return renewAt, err
	}
	user.Status.PasswordChangedAt = &metav1.Time{Time: changedAt.Truncate(time.Second)}
	user.Status.CertificateExpiresAt = nil
	if err := applyPassword(ctx, eng, admin, login, changed, rotated); err != nil {
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionAuthenticated, engineProblem(err))
	}
	if !overlaps {
		if err := eng.ForgetOldPassword(ctx, admin, creds.username, password); err != nil {
			return renewAt, engineProblem(err)
		}
	}
	if changed && secret != nil {
		r.Recorder.Eventf(user, nil, corev1.EventTypeNormal, "PasswordChanged", "EnsureUser", "The password was changed")
	}
	return renewAt, nil
}

// ensureCertificate writes the Secret of a user that has a certificate, and checks that the server
// accepts it.
func (r *userManager) ensureCertificate(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, secret *corev1.Secret, creds credentials,
	secretSpec externaldatabasesv1alpha1.CredentialsSecret, authority *ca.Authority,
	eng engine.Engine, admin, login engine.Config,
) (renewAt time.Time, err error) {
	lifetime := certificateLifetime(user)
	subject := certificateSubject(creds.username, creds.server.Engine)
	pair := currentCertificate(secret)
	if pair != nil && certificateValid(pair.Leaf, subject, authority, lifetime, r.Now()) {
		creds.cert, creds.key = secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]
	} else {
		if creds.cert, creds.key, err = authority.Issue(subject, lifetime, r.Now()); err != nil {
			return renewAt, problemf(reasonClientCAUnavailable, "issuing a certificate: %w", err)
		}
		issued, err := tls.X509KeyPair(creds.cert, creds.key)
		if err != nil {
			return renewAt, err
		}
		pair = &issued
	}
	renewAt = ca.RenewAt(pair.Leaf)
	// Every time, because the user may have had a password before, or someone may have weakened what the
	// account requires. The login below would not show either.
	if err := eng.SetCredentials(ctx, admin, creds.username, engine.Credentials{Certificate: pair.Leaf}); err != nil {
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionAuthenticated, engineProblem(err))
	}

	data, err := creds.data(secretSpec.Templates)
	if err != nil {
		return renewAt, err
	}
	if err := addFormats(data, secretSpec.Formats, pair, secret, creds.server.Engine); err != nil {
		return renewAt, err
	}
	if err := r.replaceSecret(ctx, user, secret, data, nil); err != nil {
		return renewAt, err
	}
	user.Status.PasswordChangedAt = nil
	user.Status.CertificateExpiresAt = &metav1.Time{Time: pair.Leaf.NotAfter}

	login.TLS.Certificates = []tls.Certificate{*pair}
	if err := eng.CheckLogin(ctx, login); err != nil {
		if errors.Is(err, engine.ErrAuthentication) {
			err = fmt.Errorf("the server must trust the client CA %s, and accept certificates for this user: %w",
				authority.Fingerprint(), err)
		}
		return renewAt, userProblem(user, externaldatabasesv1alpha1.ConditionAuthenticated, engineProblem(err))
	}
	return renewAt, nil
}

// replaceSecret writes the Secret, and removes the previous one after a change of name.
func (r *userManager) replaceSecret(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, existing *corev1.Secret,
	data map[string][]byte, passwordChangedAt *time.Time,
) error {
	if err := r.writeSecret(ctx, user, existing, data, passwordChangedAt); err != nil {
		return err
	}
	if old := user.Status.SecretName; old != "" && old != secretName(user) {
		if err := r.forgetSecret(ctx, user, old, false); err != nil {
			return err
		}
	}
	user.Status.SecretName = secretName(user)
	setUserCondition(user, externaldatabasesv1alpha1.ConditionCredentialsReady, reasonCredentialsReady,
		"The Secret holds the current credentials", true)
	return nil
}

// userProblem also reports a problem in the condition it is about.
func userProblem(user *externaldatabasesv1alpha1.DatabaseUser, conditionType string, err error) error {
	if problem, ok := asProblem(err); ok {
		setUserCondition(user, conditionType, problem.reason, problem.Error(), false)
	}
	return err
}

// applyPassword makes sure that the user can log in. A password that already works is left alone.
func applyPassword(
	ctx context.Context, eng engine.Engine, admin, login engine.Config, changed, rotated bool,
) error {
	if !changed {
		err := eng.CheckLogin(ctx, login)
		if !errors.Is(err, engine.ErrAuthentication) {
			return err
		}
	}
	credentials := engine.Credentials{Password: login.Password, KeepOldPassword: rotated}
	if err := eng.SetCredentials(ctx, admin, login.Username, credentials); err != nil {
		return err
	}
	return eng.CheckLogin(ctx, login)
}

// authMethod picks the method of the user among those the server allows. It never picks another one
// than requested.
func authMethod(
	user *externaldatabasesv1alpha1.DatabaseUser, server *externaldatabasesv1alpha1.DatabaseServerSpec,
) (externaldatabasesv1alpha1.AuthMethod, error) {
	method := user.Spec.AuthMethod
	if method == "" {
		method = server.AuthMethods[0]
	}
	if !slices.Contains(server.AuthMethods, method) {
		return "", problemf(reasonAuthMethodNotAllowed, "the server does not allow users to authenticate with %s", method)
	}
	return method, nil
}

var accessLevels = map[externaldatabasesv1alpha1.AccessLevel]engine.AccessLevel{
	externaldatabasesv1alpha1.AccessReadOnly:  engine.AccessReadOnly,
	externaldatabasesv1alpha1.AccessReadWrite: engine.AccessReadWrite,
	externaldatabasesv1alpha1.AccessOwner:     engine.AccessOwner,
}

func toStrings[T ~string](values []T) []string {
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = string(value)
	}
	return result
}

// desiredUser translates the resource for the engine, and finds the databases it refers to.
func (r *userManager) desiredUser(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, kind externaldatabasesv1alpha1.Engine,
) (engine.User, error) {
	desired := engine.User{
		Name:            username(user, kind),
		ResourceID:      string(user.UID),
		Adopt:           user.Spec.AdoptionPolicy == externaldatabasesv1alpha1.AdoptionPolicyAdopt,
		PreviouslyOwned: user.Status.Ownership != "" && user.Status.Username == username(user, kind),
	}
	known := map[externaldatabasesv1alpha1.DatabaseReference]int{}
	access := func(ref externaldatabasesv1alpha1.DatabaseReference) (*engine.DatabaseAccess, error) {
		if i, ok := known[ref]; ok {
			return &desired.Access[i], nil
		}
		found, err := r.database(ctx, user, ref)
		if err != nil {
			return nil, err
		}
		known[ref] = len(desired.Access)
		desired.Access = append(desired.Access, found)
		return &desired.Access[known[ref]], nil
	}

	for _, grant := range user.Spec.Grants {
		found, err := access(grant.DatabaseRef)
		if err != nil {
			return engine.User{}, err
		}
		found.Level = accessLevels[grant.Access]
	}
	if redis := user.Spec.Redis; redis != nil {
		desired.Redis = &engine.RedisAccess{
			Level: accessLevels[redis.Access], Keys: toStrings(redis.Keys),
			Channels: toStrings(redis.Channels), Commands: toStrings(redis.Commands),
		}
	}
	if search := user.Spec.OpenSearch; search != nil {
		desired.OpenSearch = &engine.OpenSearchAccess{ClusterPermissions: toStrings(search.ClusterPermissions)}
		for _, grant := range search.Indices {
			desired.OpenSearch.Indices = append(desired.OpenSearch.Indices, engine.OpenSearchIndexGrant{
				Patterns: toStrings(grant.Patterns), Level: accessLevels[grant.Access], Actions: toStrings(grant.Actions),
			})
		}
	}
	if search := user.Spec.Elasticsearch; search != nil {
		desired.Elasticsearch = &engine.ElasticsearchAccess{ClusterPrivileges: toStrings(search.ClusterPrivileges)}
		for _, grant := range search.Indices {
			desired.Elasticsearch.Indices = append(desired.Elasticsearch.Indices, engine.ElasticsearchIndexGrant{
				Patterns: toStrings(grant.Patterns), Level: accessLevels[grant.Access], Privileges: toStrings(grant.Privileges),
			})
		}
	}
	if native := user.Spec.MongoDB; native != nil {
		desired.MongoDB = &engine.MongoDBAccess{}
		for _, role := range native.Roles {
			desired.MongoDB.Roles = append(desired.MongoDB.Roles, engine.MongoDBRole(role))
		}
		for _, p := range native.Privileges {
			desired.MongoDB.Privileges = append(desired.MongoDB.Privileges, engine.MongoDBPrivilege{
				Database: p.Database, Collection: p.Collection, Actions: toStrings(p.Actions),
			})
		}
	}
	if native := user.Spec.SQLServer; native != nil {
		for _, role := range native.Roles {
			found, err := access(role.DatabaseRef)
			if err != nil {
				return engine.User{}, err
			}
			desired.SQLServerRoles = append(desired.SQLServerRoles, engine.SQLServerRole{Database: found.Database, Role: role.Role})
		}
		for _, grant := range native.Grants {
			found, err := access(grant.DatabaseRef)
			if err != nil {
				return engine.User{}, err
			}
			desired.SQLServerGrants = append(desired.SQLServerGrants, engine.SQLServerGrant{
				Database: found.Database, Schema: grant.Schema, Objects: grant.Objects, Permissions: toStrings(grant.Permissions),
			})
		}
	}
	if user.Spec.MySQL != nil {
		for _, grant := range user.Spec.MySQL.Grants {
			found, err := access(grant.DatabaseRef)
			if err != nil {
				return engine.User{}, err
			}
			native := engine.MySQLGrant{Database: found.Database, Tables: grant.Tables}
			for _, privilege := range grant.Privileges {
				native.Privileges = append(native.Privileges, string(privilege))
			}
			desired.MySQLGrants = append(desired.MySQLGrants, native)
		}
	}
	if user.Spec.ClickHouse != nil {
		for _, grant := range user.Spec.ClickHouse.Grants {
			found, err := access(grant.DatabaseRef)
			if err != nil {
				return engine.User{}, err
			}
			desired.ClickHouseGrants = append(desired.ClickHouseGrants, engine.ClickHouseGrant{
				Database: found.Database, Tables: grant.Tables, Privileges: toStrings(grant.Privileges),
			})
		}
	}
	if user.Spec.PostgreSQL == nil {
		return desired, nil
	}
	desired.PostgreSQLMemberOf = user.Spec.PostgreSQL.MemberOf
	for _, grant := range user.Spec.PostgreSQL.Grants {
		found, err := access(grant.DatabaseRef)
		if err != nil {
			return engine.User{}, err
		}
		native := engine.PostgreSQLGrant{
			Database: found.Database, Schema: grant.Schema, ObjectType: string(grant.ObjectType), Objects: grant.Objects,
		}
		for _, privilege := range grant.Privileges {
			native.Privileges = append(native.Privileges, string(privilege))
		}
		desired.PostgreSQLGrants = append(desired.PostgreSQLGrants, native)
	}
	return desired, nil
}

// database finds a referenced database, which must exist on the server of the user.
func (r *userManager) database(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, ref externaldatabasesv1alpha1.DatabaseReference,
) (engine.DatabaseAccess, error) {
	var status *externaldatabasesv1alpha1.DatabaseStatus
	var serverRef externaldatabasesv1alpha1.ServerReference
	var err error
	if ref.Kind == kindClusterDatabase {
		db := &externaldatabasesv1alpha1.ClusterDatabase{}
		if err = r.Get(ctx, client.ObjectKey{Name: ref.Name}, db); err == nil {
			allowed, err := r.namespaceAllowed(ctx, db.Spec.AllowedNamespaces, user.Namespace)
			if err != nil {
				return engine.DatabaseAccess{}, err
			}
			if !allowed {
				return engine.DatabaseAccess{}, problemf(reasonNamespaceNotAllowed,
					"%s %s does not allow namespace %s", ref.Kind, ref.Name, user.Namespace)
			}
		}
		status = &db.Status
		serverRef = externaldatabasesv1alpha1.ServerReference{
			Kind: kindClusterDatabaseServer, Name: db.Spec.ServerRef.Name,
		}
	} else {
		db := &externaldatabasesv1alpha1.Database{}
		err = r.Get(ctx, client.ObjectKey{Namespace: user.Namespace, Name: ref.Name}, db)
		status, serverRef = &db.Status, db.Spec.ServerRef
	}
	switch {
	case apierrors.IsNotFound(err):
		return engine.DatabaseAccess{}, problemf(reasonDatabaseNotReady, "%s %s does not exist", ref.Kind, ref.Name)
	case err != nil:
		return engine.DatabaseAccess{}, err
	case serverRef != user.Spec.ServerRef:
		return engine.DatabaseAccess{}, problemf(reasonInvalidConfiguration,
			"%s %s is on another server than the user", ref.Kind, ref.Name)
	case status.Ownership == "":
		return engine.DatabaseAccess{}, problemf(reasonDatabaseNotReady, "%s %s is not ready", ref.Kind, ref.Name)
	}
	return engine.DatabaseAccess{Database: status.DatabaseName, OwnerRole: status.OwnerRole}, nil
}

// finalize handles a deleted resource. Unless told otherwise, the user goes with it.
func (r *userManager) finalize(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser,
) (ctrl.Result, error) {
	if forceDelete(user) {
		return ctrl.Result{}, r.release(ctx, user, corev1.EventTypeWarning, "CleanupSkipped",
			"The resource was removed by force, and the user may still exist on the server")
	}
	if user.Spec.DeletionPolicy == externaldatabasesv1alpha1.DeletionPolicyRetain {
		// The credentials of a user that stays are still needed.
		if err := r.forgetSecret(ctx, user, secretName(user), true); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, r.release(ctx, user, corev1.EventTypeNormal, "Retained",
			"The user and its Secret were kept, as requested by the deletion policy")
	}

	if err := r.drop(ctx, user); err != nil {
		problem, ok := asProblem(err)
		if !ok {
			return ctrl.Result{}, err
		}
		err := setNotReady(ctx, r.Client, r.Recorder, user, &user.Status.Conditions,
			"DropUser", problem.reason, problem.Error())
		return ctrl.Result{RequeueAfter: failureRetryInterval}, err
	}
	return ctrl.Result{}, r.release(ctx, user, corev1.EventTypeNormal, "Dropped", "The user no longer exists")
}

func (r *userManager) drop(ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser) error {
	ref := user.Spec.ServerRef
	server, err := r.getServer(ctx, ref.Kind, user.Namespace, ref.Name)
	if err != nil {
		return err
	}
	if server == nil {
		if user.Status.Ownership == "" {
			return nil
		}
		return problemf(reasonServerNotFound, "%s %s does not exist, so the user cannot be dropped", ref.Kind, ref.Name)
	}
	eng, cfg, err := r.connection(ctx, server.spec, server.refNamespace)
	if err != nil {
		return err
	}
	cfg.UserDatabases = user.Status.Databases
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if _, err := eng.DropUsers(ctx, cfg, string(user.UID), ""); err != nil {
		return engineProblem(err)
	}
	return nil
}

func (r *userManager) release(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, eventType, reason, message string,
) error {
	if err := removeFinalizer(ctx, r.Client, user); err != nil {
		return err
	}
	certificateExpiry.DeleteLabelValues(user.Namespace, user.Name)
	r.Recorder.Eventf(user, nil, eventType, reason, "Delete", "%s", message)
	return nil
}
