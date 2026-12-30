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

package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/cloud"
	"github.com/uncycler/external-databases-operator/internal/controller"
	"github.com/uncycler/external-databases-operator/internal/engine/clickhouse"
	"github.com/uncycler/external-databases-operator/internal/engine/elasticsearch"
	"github.com/uncycler/external-databases-operator/internal/engine/mongodb"
	"github.com/uncycler/external-databases-operator/internal/engine/mysql"
	"github.com/uncycler/external-databases-operator/internal/engine/opensearch"
	"github.com/uncycler/external-databases-operator/internal/engine/postgresql"
	"github.com/uncycler/external-databases-operator/internal/engine/redis"
	"github.com/uncycler/external-databases-operator/internal/engine/sqlserver"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(externaldatabasesv1alpha1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// availableEngines lists every engine compiled into the operator.
var availableEngines = controller.Engines{
	externaldatabasesv1alpha1.EnginePostgreSQL:       postgresql.Engine{},
	externaldatabasesv1alpha1.EngineMySQL:            mysql.Engine{},
	externaldatabasesv1alpha1.EngineMariaDB:          mysql.Engine{MariaDB: true},
	externaldatabasesv1alpha1.EngineRedis:            redis.Engine{},
	externaldatabasesv1alpha1.EngineValkey:           redis.Engine{Valkey: true},
	externaldatabasesv1alpha1.EngineOpenSearch:       opensearch.Engine{},
	externaldatabasesv1alpha1.EngineMongoDB:          mongodb.Engine{Product: mongodb.MongoDB},
	externaldatabasesv1alpha1.EngineAmazonDocumentDB: mongodb.Engine{Product: mongodb.AmazonDocumentDB},
	externaldatabasesv1alpha1.EngineAzureDocumentDB:  mongodb.Engine{Product: mongodb.AzureDocumentDB},
	externaldatabasesv1alpha1.EngineCosmosDB:         mongodb.Engine{Product: mongodb.CosmosDB},
	externaldatabasesv1alpha1.EngineSQLServer:        sqlserver.Engine{},
	externaldatabasesv1alpha1.EngineAzureSQLDatabase: sqlserver.Engine{Azure: true},
	externaldatabasesv1alpha1.EngineClickHouse:       clickhouse.Engine{},
	externaldatabasesv1alpha1.EngineElasticsearch:    elasticsearch.Engine{},
}

// selectEngines returns the engines named in a comma-separated list.
func selectEngines(names string) (controller.Engines, error) {
	selected := controller.Engines{}
	for name := range strings.SplitSeq(names, ",") {
		key := externaldatabasesv1alpha1.Engine(strings.TrimSpace(name))
		eng, ok := availableEngines[key]
		if !ok {
			return nil, fmt.Errorf("unknown engine %q", key)
		}
		selected[key] = eng
	}
	return selected, nil
}

// nolint:gocyclo
func main() {
	var operatorNamespace, engineNames, identityNamespaces string
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var webhookPort int
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port the webhook server listens on. "+
		"Defaults to 9443. Set -1 to disable the webhook server.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&operatorNamespace, "operator-namespace", os.Getenv("POD_NAMESPACE"),
		"The namespace holding the Secrets and ConfigMaps of cluster-wide servers. Defaults to $POD_NAMESPACE.")
	flag.StringVar(&engineNames, "engines", "PostgreSQL,MySQL,MariaDB,Redis,Valkey,OpenSearch,"+
		"MongoDB,AmazonDocumentDB,AzureDocumentDB,CosmosDB,"+
		"SQLServer,AzureSQLDatabase,ClickHouse,Elasticsearch",
		"Comma-separated list of database engines to enable.")
	flag.StringVar(&identityNamespaces, "cloud-identity-namespaces", "",
		"Comma-separated list of namespaces where a DatabaseServer may use the operator's own AWS or Azure identity. "+
			"A ClusterDatabaseServer always may.")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if operatorNamespace == "" {
		setupLog.Error(nil, "Set --operator-namespace or the POD_NAMESPACE environment variable")
		os.Exit(1)
	}
	engines, err := selectEngines(engineNames)
	if err != nil {
		setupLog.Error(err, "Invalid --engines")
		os.Exit(1)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
		Port:    webhookPort,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "1f49ac8d.mautadine.com",
		// Reading these through the cache would keep every Secret of the cluster in memory, and
		// would need permission to list them.
		Client: client.Options{Cache: &client.CacheOptions{
			DisableFor: []client.Object{&corev1.Secret{}, &corev1.ConfigMap{}},
		}},
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	clientCA := &controller.ClientCAStore{Client: mgr.GetClient(), Namespace: operatorNamespace, Now: time.Now}
	if err := mgr.Add(clientCA); err != nil {
		setupLog.Error(err, "Failed to set up the client CA")
		os.Exit(1)
	}
	access := controller.ServerAccess{
		ClientCA:          clientCA,
		Client:            mgr.GetClient(),
		Engines:           engines,
		OperatorNamespace: operatorNamespace,
		Tokens:            &cloud.Tokens{},
	}
	if identityNamespaces != "" {
		access.IdentityNamespaces = strings.Split(identityNamespaces, ",")
	}
	if err := (&controller.DatabaseServerReconciler{
		ServerAccess: access,
		Recorder:     mgr.GetEventRecorder("databaseserver"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "databaseserver")
		os.Exit(1)
	}
	if err := (&controller.DatabaseReconciler{
		ServerAccess: access,
		Recorder:     mgr.GetEventRecorder("database"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "database")
		os.Exit(1)
	}
	if err := (&controller.DatabaseUserReconciler{
		ServerAccess: access,
		Recorder:     mgr.GetEventRecorder("databaseuser"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "databaseuser")
		os.Exit(1)
	}
	if err := (&controller.ClusterDatabaseServerReconciler{
		ServerAccess: access,
		Recorder:     mgr.GetEventRecorder("clusterdatabaseserver"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "clusterdatabaseserver")
		os.Exit(1)
	}
	if err := (&controller.ClusterDatabaseReconciler{
		ServerAccess: access,
		Recorder:     mgr.GetEventRecorder("clusterdatabase"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "clusterdatabase")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
