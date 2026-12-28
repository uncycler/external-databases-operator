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
	"crypto/x509"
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

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

// Condition reasons reported on servers.
const (
	reasonAvailable              = "Available"
	reasonConnected              = "Connected"
	reasonAuthenticated          = "Authenticated"
	reasonEngineDisabled         = "EngineDisabled"
	reasonInvalidConfiguration   = "InvalidConfiguration"
	reasonConnectionFailed       = "ConnectionFailed"
	reasonAuthenticationFailed   = "AuthenticationFailed"
	reasonInsufficientPrivileges = "InsufficientPrivileges"
	reasonNotChecked             = "NotChecked"
)

const (
	connectTimeout        = 15 * time.Second
	defaultResyncInterval = 10 * time.Minute
	// failureRetryInterval picks up fixes made outside Kubernetes, or in Secrets, reasonably fast.
	failureRetryInterval = time.Minute

	secretKeyPassword = "password"
)

// Engines maps the enabled engines to their implementation.
type Engines map[externaldatabasesv1alpha1.Engine]engine.Engine

// serverChecker holds the logic shared by DatabaseServer and ClusterDatabaseServer.
type serverChecker struct {
	client.Client
	Recorder events.EventRecorder
	Engines  Engines
}

// configError is a mistake in the resource, or in a Secret or ConfigMap it references.
type configError struct{ error }

func configErrorf(format string, args ...any) error {
	return configError{fmt.Errorf(format, args...)}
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
		return ctrl.Result{}, nil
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
	r.recordReadyChange(obj, statusBefore.Conditions, status.Conditions)

	interval := defaultResyncInterval
	if spec.ResyncInterval != nil {
		interval = spec.ResyncInterval.Duration
	}
	if !meta.IsStatusConditionTrue(status.Conditions, externaldatabasesv1alpha1.ConditionReady) {
		interval = min(interval, failureRetryInterval)
	}
	return ctrl.Result{RequeueAfter: interval}, nil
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

	eng, enabled := r.Engines[spec.Engine]
	var cfg engine.Config
	var err error
	if enabled {
		cfg, err = r.engineConfig(ctx, spec, refNamespace)
	}
	if _, invalid := errors.AsType[configError](err); !enabled || invalid {
		reason, message := reasonInvalidConfiguration, ""
		if enabled {
			message = err.Error()
		} else {
			reason = reasonEngineDisabled
			message = fmt.Sprintf("The %s engine is not enabled in this operator", spec.Engine)
		}
		set(connected, metav1.ConditionUnknown, reasonNotChecked, "The configuration must be fixed first")
		set(authenticated, metav1.ConditionUnknown, reasonNotChecked, "The configuration must be fixed first")
		set(ready, metav1.ConditionFalse, reason, message)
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
	set(ready, metav1.ConditionTrue, reasonAvailable, "The server can be managed")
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

// engineConfig gathers everything needed to log in as the admin. Mistakes are returned as
// configError.
func (r *serverChecker) engineConfig(
	ctx context.Context, spec *externaldatabasesv1alpha1.DatabaseServerSpec, refNamespace string,
) (engine.Config, error) {
	cfg := engine.Config{Username: spec.Admin.Username, MaintenanceDatabase: "postgres"}
	if spec.PostgreSQL != nil && spec.PostgreSQL.MaintenanceDatabase != "" {
		cfg.MaintenanceDatabase = spec.PostgreSQL.MaintenanceDatabase
	}
	for _, e := range spec.Endpoints {
		endpoint := engine.Endpoint{Host: e.Host}
		if e.Port != nil {
			endpoint.Port = *e.Port
		}
		cfg.Endpoints = append(cfg.Endpoints, endpoint)
	}

	var err error
	if cfg.TLS, err = r.tlsConfig(ctx, spec.TLS, refNamespace); err != nil {
		return engine.Config{}, err
	}

	secret := &corev1.Secret{}
	if err := r.getReferenced(ctx, "Secret", refNamespace, spec.Admin.SecretRef.Name, secret); err != nil {
		return engine.Config{}, err
	}
	switch spec.Admin.AuthMethod {
	case externaldatabasesv1alpha1.AuthMethodPassword:
		cfg.Password = string(secret.Data[secretKeyPassword])
		if cfg.Password == "" {
			return engine.Config{}, configErrorf("Secret %s/%s has no key %q",
				refNamespace, secret.Name, secretKeyPassword)
		}
	case externaldatabasesv1alpha1.AuthMethodMTLS:
		if cfg.TLS == nil {
			return engine.Config{}, configErrorf("MTLS cannot be used when TLS is disabled")
		}
		pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
		if err != nil {
			return engine.Config{}, configErrorf("Secret %s/%s has no valid %s and %s: %w",
				refNamespace, secret.Name, corev1.TLSCertKey, corev1.TLSPrivateKeyKey, err)
		}
		cfg.TLS.Certificates = []tls.Certificate{pair}
	default:
		return engine.Config{}, configErrorf("unsupported admin authentication method %q", spec.Admin.AuthMethod)
	}
	return cfg, nil
}

// tlsConfig returns nil only when TLS is explicitly disabled.
func (r *serverChecker) tlsConfig(
	ctx context.Context, spec *externaldatabasesv1alpha1.ServerTLS, refNamespace string,
) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if spec == nil {
		return cfg, nil
	}
	switch spec.Insecure {
	case "":
	case externaldatabasesv1alpha1.InsecureDisableTLS:
		return nil, nil
	case externaldatabasesv1alpha1.InsecureSkipVerify:
		cfg.InsecureSkipVerify = true
		return cfg, nil
	default:
		return nil, configErrorf("unsupported insecure mode %q", spec.Insecure)
	}
	if spec.CARef == nil {
		return cfg, nil
	}

	ref := spec.CARef
	var caPEM []byte
	if ref.Kind == "ConfigMap" {
		configMap := &corev1.ConfigMap{}
		if err := r.getReferenced(ctx, ref.Kind, refNamespace, ref.Name, configMap); err != nil {
			return nil, err
		}
		caPEM = []byte(configMap.Data[ref.Key])
	} else {
		secret := &corev1.Secret{}
		if err := r.getReferenced(ctx, "Secret", refNamespace, ref.Name, secret); err != nil {
			return nil, err
		}
		caPEM = secret.Data[ref.Key]
	}
	cfg.RootCAs = x509.NewCertPool()
	if !cfg.RootCAs.AppendCertsFromPEM(caPEM) {
		return nil, configErrorf("%s %s/%s has no PEM certificate in key %q", ref.Kind, refNamespace, ref.Name, ref.Key)
	}
	return cfg, nil
}

// getReferenced reads an object, and reports a missing one as a configError.
func (r *serverChecker) getReferenced(
	ctx context.Context, kind, namespace, name string, into client.Object,
) error {
	err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, into)
	if apierrors.IsNotFound(err) {
		return configErrorf("%s %s/%s does not exist", kind, namespace, name)
	}
	return err
}

// recordReadyChange emits an event when the server becomes ready, or stops being ready for a new reason.
func (r *serverChecker) recordReadyChange(obj client.Object, before, after []metav1.Condition) {
	was := meta.FindStatusCondition(before, externaldatabasesv1alpha1.ConditionReady)
	is := meta.FindStatusCondition(after, externaldatabasesv1alpha1.ConditionReady)
	if is == nil || (was != nil && was.Status == is.Status && was.Reason == is.Reason) {
		return
	}
	eventType := corev1.EventTypeNormal
	if is.Status != metav1.ConditionTrue {
		eventType = corev1.EventTypeWarning
	}
	r.Recorder.Eventf(obj, nil, eventType, is.Reason, "CheckServer", "%s", is.Message)
}
