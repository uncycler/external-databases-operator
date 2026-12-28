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
	"errors"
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
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/naming"
)

// userManager holds the logic of DatabaseUser.
type userManager struct {
	ServerAccess
	Recorder events.EventRecorder
	Now      func() time.Time
}

func username(user *externaldatabasesv1alpha1.DatabaseUser) string {
	if user.Spec.Username != "" {
		return user.Spec.Username
	}
	return naming.Shorten(user.Namespace+"-"+user.Name, maxPostgreSQLName)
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
	if err == nil {
		err = r.ensure(ctx, user, server)
	}
	if err != nil {
		problem, ok := errors.AsType[*problem](err)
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
	result.RequeueAfter = untilRotation(user, r.Now(), result.RequeueAfter)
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

// ensure makes the user, its permissions and its Secret match the resource. It updates the status in
// memory as it goes, so that what was done is recorded even if a later step fails.
func (r *userManager) ensure(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser, server *server,
) error {
	// Everything that can be checked without the server comes first.
	method, err := authMethod(user, server.spec)
	if err != nil {
		return err
	}
	desired, err := r.desiredUser(ctx, user)
	if err != nil {
		return err
	}
	secret, err := r.getSecret(ctx, user)
	if err != nil {
		return err
	}
	creds := credentials{server: server.spec, username: desired.Name}
	if len(desired.Access) > 0 {
		creds.database = desired.Access[0].Database
	}
	if creds.ca, err = r.serverCA(ctx, server.spec.TLS, server.refNamespace); err != nil {
		return err
	}
	var templates map[string]string
	if user.Spec.Secret != nil {
		templates = user.Spec.Secret.Templates
	}
	if _, err := creds.data(templates); err != nil {
		return err
	}
	eng, admin, err := r.connection(ctx, server.spec, server.refNamespace)
	if err != nil {
		return err
	}

	engineCtx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	state, err := eng.EnsureUser(engineCtx, admin, desired)
	if err != nil {
		return userProblem(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, engineProblem(err))
	}
	user.Status.Username = desired.Name
	user.Status.AuthMethod = method
	user.Status.Ownership = externaldatabasesv1alpha1.OwnershipCreated
	if state.Adopted {
		user.Status.Ownership = externaldatabasesv1alpha1.OwnershipAdopted
	}

	// The Secret is written before the password is set. If the operator stops in between, the next
	// check finds that the password does not work, and sets it.
	password, changedAt, changed := passwordChange(user, secret, desired.Name, r.Now())
	creds.password = password
	data, err := creds.data(templates)
	if err != nil {
		return err
	}
	if err := r.writeSecret(ctx, user, secret, data, changedAt); err != nil {
		return err
	}
	if old := user.Status.SecretName; old != "" && old != secretName(user) {
		if err := r.forgetSecret(ctx, user, old, false); err != nil {
			return err
		}
	}
	user.Status.SecretName = secretName(user)
	user.Status.PasswordChangedAt = &metav1.Time{Time: changedAt.Truncate(time.Second)}

	login := admin
	login.Username, login.Password = desired.Name, password
	if creds.database != "" {
		login.MaintenanceDatabase = creds.database
	}
	if login.TLS != nil {
		login.TLS = login.TLS.Clone()
		login.TLS.Certificates = nil // those of the admin
	}
	if err := r.applyPassword(engineCtx, eng, admin, login, changed); err != nil {
		return userProblem(user, externaldatabasesv1alpha1.ConditionAuthenticated, engineProblem(err))
	}
	if changed && secret != nil {
		r.Recorder.Eventf(user, nil, corev1.EventTypeNormal, "PasswordChanged", "EnsureUser", "The password was changed")
	}
	setUserCondition(user, externaldatabasesv1alpha1.ConditionCredentialsReady, reasonCredentialsReady,
		"The Secret holds the current credentials", true)
	setUserCondition(user, externaldatabasesv1alpha1.ConditionAuthenticated, reasonAuthenticated,
		"The user can log in", true)

	// After a change of name, the old user goes as soon as the new one works.
	dropped, err := eng.DropUsers(engineCtx, admin, string(user.UID), desired.Name)
	if len(dropped) > 0 {
		r.Recorder.Eventf(user, nil, corev1.EventTypeNormal, "UserReplaced", "EnsureUser",
			"Dropped previous user %s", strings.Join(dropped, ", "))
	}
	if err != nil {
		return engineProblem(err)
	}

	if len(state.MissingObjects) > 0 {
		return userProblem(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, problemf(reasonObjectsMissing,
			"grants refer to objects that do not exist yet: %s", strings.Join(state.MissingObjects, ", ")))
	}
	setUserCondition(user, externaldatabasesv1alpha1.ConditionPermissionsApplied, reasonPermissionsApplied,
		"The permissions match the resource", true)
	return nil
}

// userProblem also reports a problem in the condition it is about.
func userProblem(user *externaldatabasesv1alpha1.DatabaseUser, conditionType string, err error) error {
	if problem, ok := errors.AsType[*problem](err); ok {
		setUserCondition(user, conditionType, problem.reason, problem.Error(), false)
	}
	return err
}

// applyPassword makes sure that the user can log in. A password that already works is left alone.
func (r *userManager) applyPassword(
	ctx context.Context, eng engine.Engine, admin, login engine.Config, changed bool,
) error {
	if !changed {
		err := eng.CheckLogin(ctx, login)
		if !errors.Is(err, engine.ErrAuthentication) {
			return err
		}
	}
	if err := eng.SetPassword(ctx, admin, login.Username, login.Password); err != nil {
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
	if method != externaldatabasesv1alpha1.AuthMethodPassword {
		return "", problemf(reasonNotSupported,
			"this version of the operator cannot authenticate users with %s yet", method)
	}
	return method, nil
}

// desiredUser translates the resource for the engine, and finds the databases it refers to.
func (r *userManager) desiredUser(
	ctx context.Context, user *externaldatabasesv1alpha1.DatabaseUser,
) (engine.User, error) {
	desired := engine.User{
		Name:            username(user),
		ResourceID:      string(user.UID),
		Adopt:           user.Spec.AdoptionPolicy == externaldatabasesv1alpha1.AdoptionPolicyAdopt,
		PreviouslyOwned: user.Status.Ownership != "" && user.Status.Username == username(user),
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

	levels := map[externaldatabasesv1alpha1.AccessLevel]engine.AccessLevel{
		externaldatabasesv1alpha1.AccessReadOnly:  engine.AccessReadOnly,
		externaldatabasesv1alpha1.AccessReadWrite: engine.AccessReadWrite,
		externaldatabasesv1alpha1.AccessOwner:     engine.AccessOwner,
	}
	for _, grant := range user.Spec.Grants {
		found, err := access(grant.DatabaseRef)
		if err != nil {
			return engine.User{}, err
		}
		found.Level = levels[grant.Access]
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
		problem, ok := errors.AsType[*problem](err)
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
	r.Recorder.Eventf(user, nil, eventType, reason, "Delete", "%s", message)
	return nil
}
