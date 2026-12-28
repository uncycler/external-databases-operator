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

	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

// DatabaseReconciler creates, updates and drops the databases described by Database resources.
type DatabaseReconciler struct {
	ServerAccess
	Recorder events.EventRecorder
}

// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=databases,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=databases/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// Reconcile makes the database on the server match the resource.
func (r *DatabaseReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	db := &externaldatabasesv1alpha1.Database{}
	if err := r.Get(ctx, req.NamespacedName, db); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	manager := &databaseManager{ServerAccess: r.ServerAccess, Recorder: r.Recorder}
	return manager.reconcile(ctx, databaseResource{
		Object:     db,
		kind:       kindDatabase,
		serverKind: db.Spec.ServerRef.Kind,
		serverName: db.Spec.ServerRef.Name,
		params:     &db.Spec.DatabaseParameters,
		status:     &db.Status,
	})
}

// onServer returns the databases to look at again when a server appears or changes.
func (r *DatabaseReconciler) onServer(kind string) handler.MapFunc {
	return func(ctx context.Context, server client.Object) []reconcile.Request {
		databases := &externaldatabasesv1alpha1.DatabaseList{}
		if err := r.List(ctx, databases, client.InNamespace(server.GetNamespace())); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list databases")
			return nil
		}
		var requests []reconcile.Request
		for i := range databases.Items {
			ref := databases.Items[i].Spec.ServerRef
			if ref.Kind == kind && ref.Name == server.GetName() {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&databases.Items[i])})
			}
		}
		return requests
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *DatabaseReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&externaldatabasesv1alpha1.Database{}, builder.WithPredicates(changed())).
		Watches(&externaldatabasesv1alpha1.DatabaseServer{},
			handler.EnqueueRequestsFromMapFunc(r.onServer(kindDatabaseServer)), builder.WithPredicates(changed())).
		Watches(&externaldatabasesv1alpha1.ClusterDatabaseServer{},
			handler.EnqueueRequestsFromMapFunc(r.onServer(kindClusterDatabaseServer)), builder.WithPredicates(changed())).
		Named("database").
		Complete(r)
}
