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
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

// ClusterDatabaseServerReconciler reports whether a ClusterDatabaseServer can be managed.
type ClusterDatabaseServerReconciler struct {
	client.Client
	Recorder events.EventRecorder
	Engines  Engines
	// OperatorNamespace holds the Secrets and ConfigMaps referenced by cluster-wide servers.
	OperatorNamespace string
}

// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=clusterdatabaseservers,verbs=get;list;watch
// +kubebuilder:rbac:groups=external-databases.mautadine.com,resources=clusterdatabaseservers/status,verbs=get;update;patch

// Reconcile logs in to the server and records the result in the status.
func (r *ClusterDatabaseServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	server := &externaldatabasesv1alpha1.ClusterDatabaseServer{}
	if err := r.Get(ctx, req.NamespacedName, server); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	checker := &serverChecker{Client: r.Client, Recorder: r.Recorder, Engines: r.Engines}
	return checker.reconcile(ctx, server, &server.Spec.DatabaseServerSpec, &server.Status, r.OperatorNamespace)
}

// SetupWithManager sets up the controller with the Manager.
func (r *ClusterDatabaseServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		// Without the predicate, every status update would trigger another login.
		For(&externaldatabasesv1alpha1.ClusterDatabaseServer{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("clusterdatabaseserver").
		Complete(r)
}
