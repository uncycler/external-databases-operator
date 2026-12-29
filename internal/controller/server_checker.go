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
	info, err := r.check(ctx, spec, status, refNamespace, set)
	if err != nil {
		return ctrl.Result{}, err
	}
	setWarnings(spec, status, info, set)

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
// Kubernetes API failed, since that says nothing about the server. The result is nil when the server could
// not be checked.
func (r *serverChecker) check(
	ctx context.Context,
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
	refNamespace string,
	set setCondition,
) (*engine.ServerInfo, error) {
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
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	status.AdminUsername = cfg.Username
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	info, err := eng.Inspect(ctx, cfg)
	switch {
	case errors.Is(err, engine.ErrAuthentication):
		set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
		set(authenticated, metav1.ConditionFalse, reasonAuthenticationFailed, err.Error())
		set(ready, metav1.ConditionFalse, reasonAuthenticationFailed, err.Error())
		return nil, nil
	case errors.Is(err, engine.ErrUnsupportedServer):
		set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
		set(authenticated, metav1.ConditionTrue, reasonAuthenticated, "The admin account can log in")
		set(ready, metav1.ConditionFalse, reasonUnsupportedServer, err.Error())
		return nil, nil
	case err != nil:
		set(connected, metav1.ConditionFalse, reasonConnectionFailed, err.Error())
		set(authenticated, metav1.ConditionUnknown, reasonNotChecked, "The server is not reachable")
		set(ready, metav1.ConditionFalse, reasonConnectionFailed, err.Error())
		return nil, nil
	}

	status.ServerVersion = info.Version
	set(connected, metav1.ConditionTrue, reasonConnected, "The server is reachable")
	set(authenticated, metav1.ConditionTrue, reasonAuthenticated, "The admin account can log in")
	if len(info.MissingPrivileges) > 0 {
		set(ready, metav1.ConditionFalse, reasonInsufficientPrivileges,
			"The admin account lacks: "+strings.Join(info.MissingPrivileges, ", "))
		return &info, nil
	}
	if err := r.reportClientCA(ctx, spec, status); err != nil {
		problem, ok := asProblem(err)
		if !ok {
			return nil, err
		}
		set(ready, metav1.ConditionFalse, problem.reason, problem.Error())
		return &info, nil
	}
	set(ready, metav1.ConditionTrue, reasonAvailable, "The server can be managed")
	return &info, nil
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

const (
	reasonOpenDefaultUser = "OpenDefaultUser"
	reasonNoACLFile       = "NoACLFile"
)

// setWarnings shows what makes a server less safe or reliable, even if it can be managed. What is only
// known from a check stays until the next one that works.
func setWarnings(
	spec *externaldatabasesv1alpha1.DatabaseServerSpec,
	status *externaldatabasesv1alpha1.DatabaseServerStatus,
	info *engine.ServerInfo,
	set setCondition,
) {
	const insecure, lost = externaldatabasesv1alpha1.ConditionInsecure, externaldatabasesv1alpha1.ConditionUsersLostOnRestart
	if info != nil {
		if info.UsersLostOnRestart {
			set(lost, metav1.ConditionTrue, reasonNoACLFile,
				"The server has no ACL file, so a restart removes all users until the next check creates them again")
		} else {
			meta.RemoveStatusCondition(&status.Conditions, lost)
		}
	}

	var mode externaldatabasesv1alpha1.InsecureMode
	if spec.TLS != nil {
		mode = spec.TLS.Insecure
	}
	before := meta.FindStatusCondition(status.Conditions, insecure)
	switch {
	case mode == externaldatabasesv1alpha1.InsecureDisableTLS:
		set(insecure, metav1.ConditionTrue, string(mode),
			"Connections are not encrypted, so credentials and data can be read on the network")
	case mode == externaldatabasesv1alpha1.InsecureSkipVerify:
		set(insecure, metav1.ConditionTrue, string(mode),
			"The server's certificate is not verified, so the server can be impersonated")
	case info != nil && info.OpenDefaultUser:
		set(insecure, metav1.ConditionTrue, reasonOpenDefaultUser,
			"The default user is enabled without a password, so anyone who can reach the server can use it")
	case info == nil && before != nil && before.Reason == reasonOpenDefaultUser:
	default:
		meta.RemoveStatusCondition(&status.Conditions, insecure)
	}
}
