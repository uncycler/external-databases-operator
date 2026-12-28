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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/naming"
)

const maxPostgreSQLName = 63

// databaseManager holds the logic shared by Database and ClusterDatabase.
type databaseManager struct {
	ServerAccess
	Recorder events.EventRecorder
}

// databaseResource is a Database or a ClusterDatabase. The pointers belong to Object.
type databaseResource struct {
	client.Object
	kind       string
	serverKind string
	serverName string
	params     *externaldatabasesv1alpha1.DatabaseParameters
	status     *externaldatabasesv1alpha1.DatabaseStatus
}

// desired translates the resource for the engine. It only depends on immutable fields, on the
// resource's identity and on the status, so a deletion finds the same database as the creation.
func (d databaseResource) desired() engine.Database {
	name := d.params.Name
	if name == "" {
		name = naming.Shorten(d.GetName(), maxPostgreSQLName)
	}
	db := engine.Database{
		Name:            name,
		OwnerRole:       naming.Shorten(name+"_owner", maxPostgreSQLName),
		ResourceID:      string(d.GetUID()),
		Adopt:           d.params.AdoptionPolicy == externaldatabasesv1alpha1.AdoptionPolicyAdopt,
		PreviouslyOwned: d.status.Ownership != "",
	}
	if pg := d.params.PostgreSQL; pg != nil {
		if pg.OwnerRole != "" {
			db.OwnerRole = pg.OwnerRole
		}
		db.Encoding, db.Collate, db.CType = pg.Encoding, pg.Collate, pg.CType
		db.Schemas = pg.Schemas
		for _, e := range pg.Extensions {
			db.Extensions = append(db.Extensions, engine.Extension{Name: e.Name, Version: e.Version, Schema: e.Schema})
		}
	}
	return db
}

func (r *databaseManager) reconcile(ctx context.Context, db databaseResource) (ctrl.Result, error) {
	if !db.GetDeletionTimestamp().IsZero() {
		return r.finalize(ctx, db)
	}
	// The finalizer comes first, so that nothing is ever created without being cleaned up.
	if err := addFinalizer(ctx, r.Client, db.Object); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	server, desired, state, err := r.ensure(ctx, db)
	var serverSpec *externaldatabasesv1alpha1.DatabaseServerSpec
	if server != nil {
		serverSpec = server.spec
	}
	if err != nil {
		problem, ok := errors.AsType[*problem](err)
		if !ok {
			return ctrl.Result{}, err
		}
		err := setNotReady(ctx, r.Client, r.Recorder, db.Object, &db.status.Conditions,
			"EnsureDatabase", problem.reason, problem.Error())
		return requeue(serverSpec, db.status.Conditions), err
	}

	original := db.DeepCopyObject().(client.Object)
	before := db.status.DeepCopy()
	db.status.ObservedGeneration = db.GetGeneration()
	db.status.DatabaseName = desired.Name
	db.status.OwnerRole = desired.OwnerRole
	db.status.Ownership = externaldatabasesv1alpha1.OwnershipCreated
	if state.Adopted {
		db.status.Ownership = externaldatabasesv1alpha1.OwnershipAdopted
	}
	meta.SetStatusCondition(&db.status.Conditions, metav1.Condition{
		Type:               externaldatabasesv1alpha1.ConditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             reasonAvailable,
		Message:            "The database matches the resource",
		ObservedGeneration: db.GetGeneration(),
	})
	if !equality.Semantic.DeepEqual(before, db.status) {
		if err := r.Status().Patch(ctx, db.Object, client.MergeFrom(original)); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	recordReadyChange(r.Recorder, db.Object, "EnsureDatabase", before.Conditions, db.status.Conditions)
	return requeue(serverSpec, db.status.Conditions), nil
}

// ensure creates or updates the database. The server is returned as soon as it is known.
func (r *databaseManager) ensure(
	ctx context.Context, db databaseResource,
) (*server, engine.Database, engine.DatabaseState, error) {
	desired := db.desired()
	fail := func(s *server, err error) (*server, engine.Database, engine.DatabaseState, error) {
		return s, desired, engine.DatabaseState{}, err
	}

	server, err := r.getServer(ctx, db.serverKind, db.GetNamespace(), db.serverName)
	switch {
	case err != nil:
		return fail(nil, err)
	case server == nil:
		return fail(nil, problemf(reasonServerNotFound, "%s %s does not exist", db.serverKind, db.serverName))
	case server.deleting:
		return fail(server, problemf(reasonServerDeleting, "%s %s is being deleted", db.serverKind, db.serverName))
	case server.clusterWide && db.GetNamespace() != "":
		allowed, err := r.namespaceAllowed(ctx, server.allowed, db.GetNamespace())
		if err != nil {
			return fail(server, err)
		}
		if !allowed {
			return fail(server, problemf(reasonNamespaceNotAllowed, "%s %s does not allow namespace %s",
				db.serverKind, db.serverName, db.GetNamespace()))
		}
	}

	eng, cfg, err := r.connection(ctx, server.spec, server.refNamespace)
	if err != nil {
		return fail(server, err)
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	state, err := eng.EnsureDatabase(ctx, cfg, desired)
	if err != nil {
		return fail(server, engineProblem(err))
	}
	return server, desired, state, nil
}

// finalize handles a deleted resource. The database is only dropped with the Delete policy.
func (r *databaseManager) finalize(ctx context.Context, db databaseResource) (ctrl.Result, error) {
	if forceDelete(db.Object) {
		return ctrl.Result{}, r.release(ctx, db, corev1.EventTypeWarning, "CleanupSkipped",
			"The resource was removed by force, and the database was left as it is")
	}
	dependents, err := databaseDependents(ctx, r.Client, db.kind, db.GetNamespace(), db.GetName())
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(dependents) > 0 {
		return reportDependents(ctx, r.Client, r.Recorder, db.Object, &db.status.Conditions, dependents)
	}
	if db.params.DeletionPolicy != externaldatabasesv1alpha1.DeletionPolicyDelete {
		return ctrl.Result{}, r.release(ctx, db, corev1.EventTypeNormal, "Retained",
			"The database was kept, as requested by the deletion policy")
	}

	dropped, err := r.drop(ctx, db)
	if err != nil {
		problem, ok := errors.AsType[*problem](err)
		if !ok {
			return ctrl.Result{}, err
		}
		err := setNotReady(ctx, r.Client, r.Recorder, db.Object, &db.status.Conditions,
			"DropDatabase", problem.reason, problem.Error())
		return ctrl.Result{RequeueAfter: failureRetryInterval}, err
	}
	if !dropped {
		return ctrl.Result{}, r.release(ctx, db, corev1.EventTypeWarning, "NotOwned",
			"The database was kept, because this resource does not own it")
	}
	return ctrl.Result{}, r.release(ctx, db, corev1.EventTypeNormal, "Dropped", "The database was dropped")
}

func (r *databaseManager) drop(ctx context.Context, db databaseResource) (bool, error) {
	// allowedNamespaces is not checked, or withdrawing access would leave databases behind.
	server, err := r.getServer(ctx, db.serverKind, db.GetNamespace(), db.serverName)
	if err != nil {
		return false, err
	}
	if server == nil {
		if db.status.Ownership == "" {
			return false, nil
		}
		return false, problemf(reasonServerNotFound,
			"%s %s does not exist, so the database cannot be dropped", db.serverKind, db.serverName)
	}
	eng, cfg, err := r.connection(ctx, server.spec, server.refNamespace)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	dropped, err := eng.DropDatabase(ctx, cfg, db.desired())
	if err != nil {
		return false, engineProblem(err)
	}
	return dropped, nil
}

func (r *databaseManager) release(ctx context.Context, db databaseResource, eventType, reason, message string) error {
	if err := removeFinalizer(ctx, r.Client, db.Object); err != nil {
		return err
	}
	r.Recorder.Eventf(db.Object, nil, eventType, reason, "Delete", "%s", message)
	return nil
}

// engineProblem picks the condition reason for an error returned by an engine.
func engineProblem(err error) error {
	reason := reasonOperationFailed
	for _, known := range []struct {
		err    error
		reason string
	}{
		{engine.ErrConnection, reasonConnectionFailed},
		{engine.ErrAuthentication, reasonAuthenticationFailed},
		{engine.ErrAlreadyExists, reasonAlreadyExists},
		{engine.ErrOwnershipLost, reasonOwnershipLost},
		{engine.ErrMismatch, reasonSettingsMismatch},
		{engine.ErrNotAllowed, reasonNotAllowed},
	} {
		if errors.Is(err, known.err) {
			reason = known.reason
			break
		}
	}
	return &problem{reason: reason, error: err}
}
