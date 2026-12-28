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
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

// serverChecker holds the logic shared by DatabaseServer and ClusterDatabaseServer.
type serverChecker struct {
	ServerAccess
	Recorder events.EventRecorder
}

// reconcile checks the server and records the result in status, which must belong to obj.
// Secrets and ConfigMaps are read from refNamespace.
func (r *serverChecker) reconcile(
	ctx context.Context,
	obj client.Object,
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
	refNamespace string,
) (ctrl.Result, error) {
	if !obj.GetDeletionTimestamp().IsZero() {
		return r.finalize(ctx, obj, status)
	}
	if err := addFinalizer(ctx, r.Client, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	original := obj.DeepCopyObject().(client.Object)
	statusBefore := status.DeepCopy()

	status.ObservedGeneration = obj.GetGeneration()
	set := func(conditionType string, value metav1.ConditionStatus, reason, message string) {
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type:               conditionType,
			Status:             value,
			Reason:             reason,
			Message:            message,
			ObservedGeneration: obj.GetGeneration(),
		})
	}
	if err := r.check(ctx, spec, status, refNamespace, set); err != nil {
		return ctrl.Result{}, err
	}
	setInsecureCondition(spec, status, set)

	if !equality.Semantic.DeepEqual(statusBefore, status) {
		if err := r.Status().Patch(ctx, obj, client.MergeFrom(original)); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	recordReadyChange(r.Recorder, obj, "CheckServer", statusBefore.Conditions, status.Conditions)
	return requeue(spec, status.Conditions), nil
}

// finalize lets a deleted server go once nothing references it. The server itself is not changed.
func (r *serverChecker) finalize(
	ctx context.Context, obj client.Object, status *externaldatabasesv1alpha1.DatabaseServerStatus,
) (ctrl.Result, error) {
	if forceDelete(obj) {
		return ctrl.Result{}, removeFinalizer(ctx, r.Client, obj)
	}
	kind := kindDatabaseServer
	if obj.GetNamespace() == "" {
		kind = kindClusterDatabaseServer
	}
	dependents, err := serverDependents(ctx, r.Client, kind, obj.GetNamespace(), obj.GetName())
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(dependents) == 0 {
		return ctrl.Result{}, removeFinalizer(ctx, r.Client, obj)
	}
	return reportDependents(ctx, r.Client, r.Recorder, obj, &status.Conditions, dependents)
}

type setCondition func(conditionType string, value metav1.ConditionStatus, reason, message string)

// check logs in to the server and sets the conditions. It only returns an error when the
// Kubernetes API failed, since that says nothing about the server.
func (r *serverChecker) check(
	ctx context.Context,
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
	refNamespace string,
	set setCondition,
) error {
	const (
		ready         = externaldatabasesv1alpha1.ConditionReady
		connected     = externaldatabasesv1alpha1.ConditionConnected
		authenticated = externaldatabasesv1alpha1.ConditionAuthenticated
	)

	eng, cfg, err := r.connection(ctx, spec, refNamespace)
	if problem, ok := asProblem(err); ok {
		set(connected, metav1.ConditionUnknown, reasonNotChecked, "The configuration must be fixed first")
		set(authenticated, metav1.ConditionUnknown, reasonNotChecked, "The configuration must be fixed first")
		set(ready, metav1.ConditionFalse, problem.reason, problem.Error())
		return nil
	}
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	info, err := eng.Inspect(ctx, cfg)
	switch {
	case errors.Is(err, engine.ErrAuthentication):
		set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
		set(authenticated, metav1.ConditionFalse, reasonAuthenticationFailed, err.Error())
		set(ready, metav1.ConditionFalse, reasonAuthenticationFailed, err.Error())
		return nil
	case errors.Is(err, engine.ErrUnsupportedServer):
		set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
		set(authenticated, metav1.ConditionTrue, reasonAuthenticated, "The admin account can log in")
		set(ready, metav1.ConditionFalse, reasonUnsupportedServer, err.Error())
		return nil
	case err != nil:
		set(connected, metav1.ConditionFalse, reasonConnectionFailed, err.Error())
		set(authenticated, metav1.ConditionUnknown, reasonNotChecked, "The server is not reachable")
		set(ready, metav1.ConditionFalse, reasonConnectionFailed, err.Error())
		return nil
	}

	status.ServerVersion = info.Version
	set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
	set(authenticated, metav1.ConditionTrue, reasonAuthenticated, "The admin account can log in")
	if len(info.MissingPrivileges) > 0 {
		set(ready, metav1.ConditionFalse, reasonInsufficientPrivileges,
			"The admin account lacks: "+strings.Join(info.MissingPrivileges, ", "))
		return nil
	}
	if err := r.reportClientCA(ctx, spec, status); err != nil {
		problem, ok := asProblem(err)
		if !ok {
			return err
		}
		set(ready, metav1.ConditionFalse, problem.reason, problem.Error())
		return nil
	}
	set(ready, metav1.ConditionTrue, reasonAvailable, "The server can be managed")
	return nil
}

// reportClientCA shows which CA the server must trust for client certificates.
func (r *serverChecker) reportClientCA(
	ctx context.Context,
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
) error {
	status.ClientCA, status.NextClientCA = "", ""
	if !allowsMTLS(spec) {
		return nil
	}
	cas, err := r.ClientCA.load(ctx)
	if err != nil {
		return err
	}
	if cas.next != nil {
		status.NextClientCA = cas.next.Fingerprint()
	}
	authority, err := cas.forServer(spec)
	if err != nil {
		return err
	}
	status.ClientCA = authority.Fingerprint()
	if status.ClientCA == status.NextClientCA {
		status.NextClientCA = ""
	}
	return nil
}

func setInsecureCondition(
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
	set setCondition,
) {
	var mode externaldatabasesv1alpha1.InsecureMode
	if spec.TLS != nil {
		mode = spec.TLS.Insecure
	}
	switch mode {
	case externaldatabasesv1alpha1.InsecureDisableTLS:
		set(externaldatabasesv1alpha1.ConditionInsecure, metav1.ConditionTrue, string(mode),
			"Connections are not encrypted, so credentials and data can be read on the network")
	case externaldatabasesv1alpha1.InsecureSkipVerify:
		set(externaldatabasesv1alpha1.ConditionInsecure, metav1.ConditionTrue, string(mode),
			"The server's certificate is not verified, so the server can be impersonated")
	default:
		meta.RemoveStatusCondition(&status.Conditions, externaldatabasesv1alpha1.ConditionInsecure)
	}
}
