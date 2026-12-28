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
	"time"

	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

// DatabaseUserReconciler manages the users described by DatabaseUser resources, and their Secrets.
type DatabaseUserReconciler struct {
	ServerAccess
	Recorder events.EventRecorder
	// Now is replaced in tests.
	Now func() time.Time
}

// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=databaseusers,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=databaseusers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=databaseusers/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create;update;delete

// Reconcile makes the user on the server, and its Secret, match the resource.
func (r *DatabaseUserReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	user := &externaldatabasesv1alpha1.DatabaseUser{}
	if err := r.Get(ctx, req.NamespacedName, user); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	now := r.Now
	if now == nil {
		now = time.Now
	}
	manager := &userManager{ServerAccess: r.ServerAccess, Recorder: r.Recorder, Now: now}
	return manager.reconcile(ctx, user)
}

// onServer returns the users to look at again when a server appears or changes.
func (r *DatabaseUserReconciler) onServer(kind string) handler.MapFunc {
	return func(ctx context.Context, server client.Object) []reconcile.Request {
		return r.usersWhere(ctx, server.GetNamespace(), func(user *externaldatabasesv1alpha1.DatabaseUser) bool {
			return user.Spec.ServerRef.Kind == kind && user.Spec.ServerRef.Name == server.GetName()
		})
	}
}

// onDatabase returns the users to look at again when a database becomes ready or changes.
func (r *DatabaseUserReconciler) onDatabase(kind string) handler.MapFunc {
	return func(ctx context.Context, database client.Object) []reconcile.Request {
		return r.usersWhere(ctx, database.GetNamespace(), func(user *externaldatabasesv1alpha1.DatabaseUser) bool {
			return usesDatabase(user, kind, database.GetName())
		})
	}
}

func (r *DatabaseUserReconciler) usersWhere(
	ctx context.Context, namespace string, matches func(*externaldatabasesv1alpha1.DatabaseUser) bool,
) []reconcile.Request {
	users := &externaldatabasesv1alpha1.DatabaseUserList{}
	if err := r.List(ctx, users, client.InNamespace(namespace)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list users")
		return nil
	}
	var requests []reconcile.Request
	for i := range users.Items {
		if matches(&users.Items[i]) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&users.Items[i])})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager. Secrets are not watched, because that
// would need permission to read all of them. A deleted Secret comes back at the next check.
func (r *DatabaseUserReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&externaldatabasesv1alpha1.DatabaseUser{}, builder.WithPredicates(changed())).
		Watches(&externaldatabasesv1alpha1.DatabaseServer{},
			handler.EnqueueRequestsFromMapFunc(r.onServer(kindDatabaseServer)), builder.WithPredicates(changed())).
		Watches(&externaldatabasesv1alpha1.ClusterDatabaseServer{},
			handler.EnqueueRequestsFromMapFunc(r.onServer(kindClusterDatabaseServer)), builder.WithPredicates(changed())).
		// Users wait for the status of their databases, so status updates matter here.
		Watches(&externaldatabasesv1alpha1.Database{}, handler.EnqueueRequestsFromMapFunc(r.onDatabase(kindDatabase))).
		Watches(&externaldatabasesv1alpha1.ClusterDatabase{},
			handler.EnqueueRequestsFromMapFunc(r.onDatabase(kindClusterDatabase))).
		Named("databaseuser").
		Complete(r)
}
