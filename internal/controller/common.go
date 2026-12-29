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
	"fmt"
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
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

// Condition reasons.
const (
	reasonAvailable              = "Available"
	reasonConnected              = "Connected"
	reasonAuthenticated          = "Authenticated"
	reasonAccessDenied           = "AccessDenied"
	reasonUnsupportedServer      = "UnsupportedServer"
	reasonEngineDisabled         = "EngineDisabled"
	reasonInvalidConfiguration   = "InvalidConfiguration"
	reasonConnectionFailed       = "ConnectionFailed"
	reasonAuthenticationFailed   = "AuthenticationFailed"
	reasonInsufficientPrivileges = "InsufficientPrivileges"
	reasonNotChecked             = "NotChecked"
	reasonDependentsExist        = "DependentsExist"
	reasonServerNotFound         = "ServerNotFound"
	reasonServerDeleting         = "ServerDeleting"
	reasonNamespaceNotAllowed    = "NamespaceNotAllowed"
	reasonAlreadyExists          = "AlreadyExists"
	reasonOwnershipLost          = "OwnershipLost"
	reasonSettingsMismatch       = "SettingsMismatch"
	reasonNotAllowed             = "NotAllowed"
	reasonOperationFailed        = "OperationFailed"
	reasonAuthMethodNotAllowed   = "AuthMethodNotAllowed"
	reasonClientCAUnavailable    = "ClientCAUnavailable"
	reasonUsernameConflict       = "UsernameConflict"
	reasonDatabaseNotReady       = "DatabaseNotReady"
	reasonObjectsMissing         = "ObjectsMissing"
	reasonSecretConflict         = "SecretConflict"
	reasonPermissionsApplied     = "PermissionsApplied"
	reasonCredentialsReady       = "CredentialsReady"
	reasonIdentityUnavailable    = "IdentityUnavailable"
	reasonExtensionUnavailable   = "ExtensionUnavailable"
)

const (
	kindDatabaseServer        = "DatabaseServer"
	kindClusterDatabaseServer = "ClusterDatabaseServer"
	kindDatabase              = "Database"
	kindClusterDatabase       = "ClusterDatabase"
	kindDatabaseUser          = "DatabaseUser"
)

const (
	connectTimeout        = 15 * time.Second
	operationTimeout      = 2 * time.Minute
	defaultResyncInterval = 10 * time.Minute
	// failureRetryInterval picks up fixes made outside Kubernetes, or in Secrets, reasonably fast.
	failureRetryInterval = time.Minute
	// dependentsRetryInterval is short, because dependents are usually being deleted as well.
	dependentsRetryInterval = 10 * time.Second
)

// problem is an error to show in the status, because the user or a server admin has to act.
// Any other error comes from the Kubernetes API, and is retried by controller-runtime.
type problem struct {
	reason string
	error
}

func problemf(reason, format string, args ...any) error {
	return &problem{reason: reason, error: fmt.Errorf(format, args...)}
}

func (p *problem) Unwrap() error { return p.error }

// asProblem finds the problem in an error. Kubernetes refusing access is one too: the operator may
// be installed with access to the Secrets of some namespaces only.
func asProblem(err error) (*problem, bool) {
	if found, ok := errors.AsType[*problem](err); ok {
		return found, true
	}
	if apierrors.IsForbidden(err) {
		return &problem{reason: reasonAccessDenied, error: fmt.Errorf("the operator lacks a permission: %w", err)}, true
	}
	return nil, false
}

// changed ignores updates that only touch the status, which would trigger another login each time.
// Annotations matter because of ForceDeleteAnnotation.
func changed() predicate.Predicate {
	annotations := predicate.AnnotationChangedPredicate{}
	generation := predicate.GenerationChangedPredicate{}
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		return generation.Update(e) || annotations.Update(e)
	}}
}

// requeue decides when to look at a resource again.
func requeue(
	server *externaldatabasesv1alpha1.DatabaseServerSpec, conditions []metav1.Condition,
) ctrl.Result {
	interval := defaultResyncInterval
	if server != nil && server.ResyncInterval != nil {
		interval = server.ResyncInterval.Duration
	}
	if !meta.IsStatusConditionTrue(conditions, externaldatabasesv1alpha1.ConditionReady) {
		interval = min(interval, failureRetryInterval)
	}
	return ctrl.Result{RequeueAfter: interval}
}

func forceDelete(obj client.Object) bool {
	return obj.GetAnnotations()[externaldatabasesv1alpha1.ForceDeleteAnnotation] == "true"
}

func addFinalizer(ctx context.Context, c client.Client, obj client.Object) error {
	original := obj.DeepCopyObject().(client.Object)
	if !controllerutil.AddFinalizer(obj, externaldatabasesv1alpha1.Finalizer) {
		return nil
	}
	return c.Patch(ctx, obj, client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{}))
}

func removeFinalizer(ctx context.Context, c client.Client, obj client.Object) error {
	original := obj.DeepCopyObject().(client.Object)
	if !controllerutil.RemoveFinalizer(obj, externaldatabasesv1alpha1.Finalizer) {
		return nil
	}
	err := c.Patch(ctx, obj, client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{}))
	return client.IgnoreNotFound(err)
}

// setNotReady records why a resource is not ready, and emits an event if that is new. conditions
// must belong to obj.
func setNotReady(
	ctx context.Context, c client.Client, recorder events.EventRecorder,
	obj client.Object, conditions *[]metav1.Condition, action, reason, message string,
) error {
	original := obj.DeepCopyObject().(client.Object)
	before := append([]metav1.Condition(nil), *conditions...)
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type:               externaldatabasesv1alpha1.ConditionReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: obj.GetGeneration(),
	})
	if equality.Semantic.DeepEqual(before, *conditions) {
		return nil
	}
	if err := c.Status().Patch(ctx, obj, client.MergeFrom(original)); err != nil {
		return client.IgnoreNotFound(err)
	}
	recordReadyChange(recorder, obj, action, before, *conditions)
	return nil
}

// reportDependents explains what blocks a deletion, and checks again soon.
func reportDependents(
	ctx context.Context, c client.Client, recorder events.EventRecorder,
	obj client.Object, conditions *[]metav1.Condition, dependents []string,
) (ctrl.Result, error) {
	const shown = 10
	message := "Deletion waits for: " + strings.Join(dependents[:min(len(dependents), shown)], ", ")
	if len(dependents) > shown {
		message += fmt.Sprintf(" and %d more", len(dependents)-shown)
	}
	err := setNotReady(ctx, c, recorder, obj, conditions, "Delete", reasonDependentsExist, message)
	return ctrl.Result{RequeueAfter: dependentsRetryInterval}, err
}

// recordReadyChange emits an event when a resource becomes ready, or stops being ready for a new reason.
func recordReadyChange(
	recorder events.EventRecorder, obj client.Object, action string, before, after []metav1.Condition,
) {
	was := meta.FindStatusCondition(before, externaldatabasesv1alpha1.ConditionReady)
	is := meta.FindStatusCondition(after, externaldatabasesv1alpha1.ConditionReady)
	if is == nil || (was != nil && was.Status == is.Status && was.Reason == is.Reason) {
		return
	}
	eventType := corev1.EventTypeNormal
	if is.Status != metav1.ConditionTrue {
		eventType = corev1.EventTypeWarning
	}
	recorder.Eventf(obj, nil, eventType, is.Reason, action, "%s", is.Message)
}
