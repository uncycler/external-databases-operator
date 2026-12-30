//go:build e2e
// +build e2e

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

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/uncycler/external-databases-operator/test/clickhouseserver"
	"github.com/uncycler/external-databases-operator/test/elasticsearchserver"
	"github.com/uncycler/external-databases-operator/test/mongoserver"
	"github.com/uncycler/external-databases-operator/test/mysqlserver"
	"github.com/uncycler/external-databases-operator/test/opensearchserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
	"github.com/uncycler/external-databases-operator/test/redisserver"
	"github.com/uncycler/external-databases-operator/test/sqlserver"
	"github.com/uncycler/external-databases-operator/test/utils"
)

// namespace where the project is deployed in
const namespace = "external-databases-operator-system"

// serviceAccountName created for the project
const serviceAccountName = "external-databases-operator-controller-manager"

// metricsServiceName is the name of the metrics service of the project
const metricsServiceName = "external-databases-operator-controller-manager-metrics-service"

// metricsRoleBindingName is the name of the RBAC that will be created to allow get the metrics data
const metricsRoleBindingName = "external-databases-operator-metrics-binding"

var _ = Describe("Manager", Ordered, func() {
	var controllerPodName string

	// Before running the tests, set up the environment by creating the namespace,
	// enforce the restricted security policy to the namespace, installing CRDs,
	// and deploying the controller.
	BeforeAll(func() {
		By("creating manager namespace")
		cmd := exec.Command("kubectl", "create", "ns", namespace)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to create namespace")

		By("labeling the namespace to enforce the restricted security policy")
		cmd = exec.Command("kubectl", "label", "--overwrite", "ns", namespace,
			"pod-security.kubernetes.io/enforce=restricted")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to label namespace with restricted policy")

		By("installing CRDs")
		cmd = exec.Command("make", "install")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to install CRDs")

		By("deploying the controller-manager")
		cmd = exec.Command("make", "deploy", fmt.Sprintf("IMG=%s", managerImage))
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "Failed to deploy the controller-manager")
	})

	// After all tests have been executed, clean up by undeploying the controller, uninstalling CRDs,
	// and deleting the namespace.
	AfterAll(func() {
		By("cleaning up the curl pod for metrics")
		cmd := exec.Command("kubectl", "delete", "pod", "curl-metrics", "-n", namespace)
		_, _ = utils.Run(cmd)

		// After a failure, resources may be left. Without the operator, their finalizers would block the
		// rest of the cleanup forever.
		By("removing resources that are left")
		kinds := "databaseusers,databases.external-databases.mautadine.com,clusterdatabases," +
			"databaseservers,clusterdatabaseservers"
		_, _ = utils.Run(exec.Command("kubectl", "annotate", kinds, "--all", "-A", "--overwrite",
			"external-databases.mautadine.com/force-delete=true"))
		_, _ = utils.Run(exec.Command("kubectl", "delete", kinds, "--all", "-A", "--timeout=1m"))

		By("undeploying the controller-manager")
		_, _ = utils.Run(exec.Command("timeout", "3m", "make", "undeploy"))

		By("uninstalling CRDs")
		_, _ = utils.Run(exec.Command("timeout", "1m", "make", "uninstall"))

		By("removing manager namespace")
		cmd = exec.Command("kubectl", "delete", "ns", namespace, "--timeout=2m")
		_, _ = utils.Run(cmd)
	})

	// After each test, check for failures and collect logs, events,
	// and pod descriptions for debugging.
	AfterEach(func() {
		specReport := CurrentSpecReport()
		if specReport.Failed() {
			By("Fetching controller manager pod logs")
			cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
			controllerLogs, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Controller logs:\n %s", controllerLogs)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Controller logs: %s", err)
			}

			By("Fetching Kubernetes events")
			cmd = exec.Command("kubectl", "get", "events", "-n", namespace, "--sort-by=.lastTimestamp")
			eventsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Kubernetes events:\n%s", eventsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get Kubernetes events: %s", err)
			}

			By("Fetching curl-metrics logs")
			cmd = exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
			metricsOutput, err := utils.Run(cmd)
			if err == nil {
				_, _ = fmt.Fprintf(GinkgoWriter, "Metrics logs:\n %s", metricsOutput)
			} else {
				_, _ = fmt.Fprintf(GinkgoWriter, "Failed to get curl-metrics logs: %s", err)
			}

			By("Fetching controller manager pod description")
			cmd = exec.Command("kubectl", "describe", "pod", controllerPodName, "-n", namespace)
			podDescription, err := utils.Run(cmd)
			if err == nil {
				fmt.Println("Pod description:\n", podDescription)
			} else {
				fmt.Println("Failed to describe controller pod")
			}
		}
	})

	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)

	Context("Manager", func() {
		It("should run successfully", func() {
			By("validating that the controller-manager pod is running as expected")
			verifyControllerUp := func(g Gomega) {
				By("getting the name of the controller-manager pod")
				cmd := exec.Command("kubectl", "get",
					"pods", "-l", "control-plane=controller-manager",
					"-o", "go-template={{ range .items }}"+
						"{{ if not .metadata.deletionTimestamp }}"+
						"{{ .metadata.name }}"+
						"{{ \"\\n\" }}{{ end }}{{ end }}",
					"-n", namespace,
				)

				podOutput, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve controller-manager pod information")
				podNames := utils.GetNonEmptyLines(podOutput)
				g.Expect(podNames).To(HaveLen(1), "expected 1 controller pod running")
				controllerPodName = podNames[0]
				g.Expect(controllerPodName).To(ContainSubstring("controller-manager"))

				By("validating the pod's status")
				cmd = exec.Command("kubectl", "get",
					"pods", controllerPodName, "-o", "jsonpath={.status.phase}",
					"-n", namespace,
				)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Running"), "Incorrect controller-manager pod status")
			}
			Eventually(verifyControllerUp).Should(Succeed())
		})

		It("should ensure the metrics endpoint is serving metrics", func() {
			By("creating a ClusterRoleBinding for the service account to allow access to metrics")
			cmd := exec.Command("kubectl", "create", "clusterrolebinding", metricsRoleBindingName,
				"--clusterrole=external-databases-operator-metrics-reader",
				fmt.Sprintf("--serviceaccount=%s:%s", namespace, serviceAccountName),
			)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create ClusterRoleBinding")

			By("validating that the metrics service is available")
			cmd = exec.Command("kubectl", "get", "service", metricsServiceName, "-n", namespace)
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Metrics service should exist")

			By("getting the service account token")
			token, err := serviceAccountToken()
			Expect(err).NotTo(HaveOccurred())
			Expect(token).NotTo(BeEmpty())

			By("ensuring the controller pod is ready")
			verifyControllerPodReady := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "pod", controllerPodName, "-n", namespace,
					"-o", "jsonpath={.status.conditions[?(@.type=='Ready')].status}")
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("True"), "Controller pod not ready")
			}
			Eventually(verifyControllerPodReady, 3*time.Minute, time.Second).Should(Succeed())

			By("verifying that the controller manager is serving the metrics server")
			verifyMetricsServerStarted := func(g Gomega) {
				cmd := exec.Command("kubectl", "logs", controllerPodName, "-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(ContainSubstring("Serving metrics server"),
					"Metrics server not yet started")
			}
			Eventually(verifyMetricsServerStarted, 3*time.Minute, time.Second).Should(Succeed())

			// +kubebuilder:scaffold:e2e-metrics-webhooks-readiness

			By("creating the curl-metrics pod to access the metrics endpoint")
			cmd = exec.Command("kubectl", "run", "curl-metrics", "--restart=Never",
				"--namespace", namespace,
				"--image=curlimages/curl:latest",
				"--overrides",
				fmt.Sprintf(`{
					"spec": {
						"containers": [{
							"name": "curl",
							"image": "curlimages/curl:latest",
							"command": ["/bin/sh", "-c"],
							"args": [
								"for i in $(seq 1 30); do curl -v -k -H 'Authorization: Bearer %s' https://%s.%s.svc.cluster.local:8443/metrics && exit 0 || sleep 2; done; exit 1"
							],
							"securityContext": {
								"readOnlyRootFilesystem": true,
								"allowPrivilegeEscalation": false,
								"capabilities": {
									"drop": ["ALL"]
								},
								"runAsNonRoot": true,
								"runAsUser": 1000,
								"seccompProfile": {
									"type": "RuntimeDefault"
								}
							}
						}],
						"serviceAccountName": "%s"
					}
				}`, token, metricsServiceName, namespace, serviceAccountName))
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred(), "Failed to create curl-metrics pod")

			By("waiting for the curl-metrics pod to complete.")
			verifyCurlUp := func(g Gomega) {
				cmd := exec.Command("kubectl", "get", "pods", "curl-metrics",
					"-o", "jsonpath={.status.phase}",
					"-n", namespace)
				output, err := utils.Run(cmd)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(output).To(Equal("Succeeded"), "curl pod in wrong status")
			}
			Eventually(verifyCurlUp, 5*time.Minute).Should(Succeed())

			By("getting the metrics by checking curl-metrics logs")
			verifyMetricsAvailable := func(g Gomega) {
				metricsOutput, err := getMetricsOutput()
				g.Expect(err).NotTo(HaveOccurred(), "Failed to retrieve logs from curl pod")
				g.Expect(metricsOutput).NotTo(BeEmpty())
				g.Expect(metricsOutput).To(ContainSubstring("< HTTP/1.1 200 OK"))
			}
			Eventually(verifyMetricsAvailable, 2*time.Minute).Should(Succeed())
		})

		// +kubebuilder:scaffold:e2e-webhooks-checks

		It("should check database servers with its deployed permissions", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}

			// Best effort: AfterAll may already have removed the CRDs and the namespace.
			cleanUp := func(args ...string) {
				_, _ = utils.Run(exec.Command("kubectl", append([]string{"delete", "--ignore-not-found"}, args...)...))
			}

			By("running a PostgreSQL server")
			run("run", "postgres", "-n", "default", "--image=postgres:18-alpine", "--port=5432", "--expose",
				"--env=POSTGRES_PASSWORD=e2e-password")
			DeferCleanup(cleanUp, "pod,service", "postgres", "-n", "default")
			waitForPostgres("default")

			// The credentials exist only where each kind must read them from.
			for _, server := range []struct{ kind, name, secretNamespace, extra string }{
				{"DatabaseServer", "e2e-namespaced", "default", ""},
				{"ClusterDatabaseServer", "e2e-cluster", namespace,
					"  allowedNamespaces:\n    selector:\n      matchLabels:\n        e2e: allowed\n"},
			} {
				By("creating a " + server.kind)
				run("create", "secret", "generic", server.name, "-n", server.secretNamespace,
					"--from-literal=password=e2e-password")
				DeferCleanup(cleanUp, "secret", server.name, "-n", server.secretNamespace)
				manifest := exec.Command("kubectl", "apply", "-n", "default", "-f", "-")
				manifest.Stdin = strings.NewReader(fmt.Sprintf(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: %s
metadata:
  name: %s
spec:
  engine: PostgreSQL
  endpoints:
    - host: postgres.default.svc
  tls:
    insecure: DisableTLS
  admin:
    username: postgres
    authMethod: Password
    secretRef:
      name: %s
  authMethods:
    - Password
%s`, server.kind, server.name, server.name, server.extra))
				_, err := utils.Run(manifest)
				Expect(err).NotTo(HaveOccurred())
				DeferCleanup(cleanUp, server.kind, server.name, "-n", "default")
			}

			for _, resource := range []string{"databaseserver/e2e-namespaced", "clusterdatabaseserver/e2e-cluster"} {
				By("waiting for " + resource)
				run("wait", resource, "-n", "default", "--for=condition=Ready", "--timeout=3m")
				Expect(run("get", resource, "-n", "default", "-o",
					`jsonpath={.status.conditions[?(@.type=="Insecure")].reason}`)).To(Equal("DisableTLS"))
			}

			By("creating a database on the cluster-wide server, which allows namespaces by label")
			run("label", "namespace", "default", "e2e=allowed")
			database := exec.Command("kubectl", "apply", "-n", "default", "-f", "-")
			database.Stdin = strings.NewReader(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata:
  name: e2e-shop
spec:
  serverRef:
    kind: ClusterDatabaseServer
    name: e2e-cluster
  deletionPolicy: Delete
`)
			_, err := utils.Run(database)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(cleanUp, "database.external-databases.mautadine.com", "e2e-shop", "-n", "default")
			run("wait", "database.external-databases.mautadine.com/e2e-shop", "-n", "default",
				"--for=condition=Ready", "--timeout=3m")
			listDatabases := func() string {
				return run("exec", "postgres", "-n", "default", "--",
					"psql", "-U", "postgres", "-Atc", "SELECT datname FROM pg_database")
			}
			Expect(listDatabases()).To(ContainSubstring("e2e-shop"))

			By("creating a user, and logging in with nothing but its Secret")
			user := exec.Command("kubectl", "apply", "-n", "default", "-f", "-")
			user.Stdin = strings.NewReader(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata:
  name: e2e-app
spec:
  serverRef:
    kind: ClusterDatabaseServer
    name: e2e-cluster
  grants:
    - databaseRef:
        name: e2e-shop
      access: Owner
`)
			_, err = utils.Run(user)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(cleanUp, "databaseuser", "e2e-app", "-n", "default")
			run("wait", "databaseuser/e2e-app", "-n", "default", "--for=condition=Ready", "--timeout=3m")
			run("run", "e2e-client", "-n", "default", "--image=postgres:18-alpine", "--restart=Never", "--overrides", `{
				"spec": {
					"containers": [{
						"name": "e2e-client",
						"image": "postgres:18-alpine",
						"command": ["sh", "-c", "psql \"$(cat /credentials/uri)\" -Atc 'CREATE TABLE t (id int)' -c 'SELECT session_user'"],
						"volumeMounts": [{"name": "credentials", "mountPath": "/credentials"}]
					}],
					"volumes": [{"name": "credentials", "secret": {"secretName": "e2e-app"}}]
				}
			}`)
			DeferCleanup(cleanUp, "pod", "e2e-client", "-n", "default")
			run("wait", "pod/e2e-client", "-n", "default", "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "e2e-client", "-n", "default")).To(ContainSubstring("default-e2e-app"))

			By("deleting the user, with its Secret")
			run("delete", "databaseuser", "e2e-app", "-n", "default", "--timeout=1m")
			run("wait", "secret/e2e-app", "-n", "default", "--for=delete", "--timeout=1m")
			Expect(run("exec", "postgres", "-n", "default", "--", "psql", "-U", "postgres", "-Atc",
				"SELECT rolname FROM pg_roles")).NotTo(ContainSubstring("default-e2e-app"))

			By("deleting the server first, which waits for the database")
			run("delete", "clusterdatabaseserver", "e2e-cluster", "--wait=false")
			Eventually(func() string {
				return run("get", "clusterdatabaseserver", "e2e-cluster", "-o",
					`jsonpath={.status.conditions[?(@.type=="Ready")].reason}`)
			}).Should(Equal("DependentsExist"))
			run("delete", "database.external-databases.mautadine.com", "e2e-shop", "-n", "default", "--timeout=1m")
			Expect(listDatabases()).NotTo(ContainSubstring("e2e-shop"))
			run("wait", "clusterdatabaseserver/e2e-cluster", "--for=delete", "--timeout=1m")

			By("finding the event")
			Eventually(func() string {
				return run("get", "events", "-n", "default", "--field-selector=reason=Available")
			}).Should(ContainSubstring("e2e-namespaced"))
		})

		It("should let a pod log in with a client certificate", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-mtls"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a PostgreSQL server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("postgres." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "setup", "-n", ns,
				"--from-literal=ca.crt="+clientCA, "--from-literal=server.crt="+string(cert),
				"--from-literal=server.key="+string(key), "--from-literal=pg_hba.conf="+`
local   all all      trust
hostssl all postgres all scram-sha-256
hostssl all all      all cert
`)
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password=e2e-password")
			start, err := json.Marshal([]string{"sh", "-ec", pgserver.Entrypoint})
			Expect(err).NotTo(HaveOccurred())
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: postgres, namespace: ` + ns + `, labels: {app: postgres}}
spec:
  containers:
    - name: postgres
      image: postgres:18-alpine
      command: ` + string(start) + `
      env: [{name: POSTGRES_PASSWORD, value: e2e-password}]
      volumeMounts: [{name: setup, mountPath: /setup}]
  volumes: [{name: setup, secret: {secretName: setup}}]
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: ` + ns + `}
spec: {selector: {app: postgres}, ports: [{port: 5432}]}
`)
			waitForPostgres(ns)
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: postgres, namespace: ` + ns + `}
spec:
  engine: PostgreSQL
  endpoints: [{host: postgres.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: postgres, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata: {name: shop, namespace: ` + ns + `}
spec: {serverRef: {name: postgres}}
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: postgres}
  grants: [{databaseRef: {name: shop}, access: ReadWrite}]
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod that does not run as root")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: postgres:18-alpine
      command: [sh, -c, 'psql "$(cat /credentials/uri)" -Atc "SELECT session_user"']
      env:
        - {name: PGSSLCERT, value: /credentials/tls.crt}
        - {name: PGSSLKEY, value: /credentials/tls.key}
        - {name: PGSSLROOTCERT, value: /credentials/ca.crt}
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(ContainSubstring(ns + "-app"))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "database.external-databases.mautadine.com", "shop", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "postgres", "-n", ns, "--timeout=1m")
		})

		DescribeTable("should let a pod log in with a client certificate, as in the MySQL guide", func(
			engine, image, client, verify string,
		) {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			ns := "e2e-" + client
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("db." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "setup", "-n", ns,
				"--from-literal=ca.crt="+clientCA, "--from-literal=server.crt="+string(cert),
				"--from-literal=server.key="+string(key))
			run("create", "secret", "generic", "init", "-n", ns,
				"--from-literal=init.sql="+mysqlserver.InitSQL(engine == "MariaDB"))
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+mysqlserver.Password)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: db, namespace: ` + ns + `, labels: {app: db}}
spec:
  containers:
    - name: db
      image: ` + image + `
      args: [--ssl-ca=/setup/ca.crt, --ssl-cert=/setup/server.crt, --ssl-key=/setup/server.key]
      env:
        - {name: MYSQL_ROOT_PASSWORD, value: e2e-password}
      volumeMounts:
        - {name: setup, mountPath: /setup}
        - {name: init, mountPath: /docker-entrypoint-initdb.d}
  volumes:
    - {name: setup, secret: {secretName: setup}}
    - {name: init, secret: {secretName: init}}
---
apiVersion: v1
kind: Service
metadata: {name: db, namespace: ` + ns + `}
spec: {selector: {app: db}, ports: [{port: 3306}]}
`)
			run("wait", "pod/db", "-n", ns, "--for=condition=Ready", "--timeout=4m")
			// The temporary server that initialises the data does not listen on TCP.
			Eventually(func() error {
				_, err := utils.Run(exec.Command("kubectl", "exec", "db", "-n", ns, "--",
					"bash", "-c", "</dev/tcp/127.0.0.1/3306"))
				return err
			}).Should(Succeed())
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: db, namespace: ` + ns + `}
spec:
  engine: ` + engine + `
  endpoints: [{host: db.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: ` + mysqlserver.AdminUser + `, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata: {name: shop, namespace: ` + ns + `}
spec: {serverRef: {name: db}}
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: db}
  grants: [{databaseRef: {name: shop}, access: Owner}]
  secret:
    templates:
      my.cnf: |
        [client]
        host = {{ .host }}
        port = {{ .port }}
        user = {{ .username }}
        ` + verify + `
        ssl-ca = /credentials/ca.crt
        ssl-cert = /credentials/tls.crt
        ssl-key = /credentials/tls.key
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod that does not run as root")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: ` + image + `
      command: [` + client + `, --defaults-file=/credentials/my.cnf, shop, -e, "CREATE TABLE t (i INT); SELECT CURRENT_USER()"]
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(ContainSubstring(ns + "-app@%"))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "database.external-databases.mautadine.com", "shop", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "db", "-n", ns, "--timeout=1m")
		},
			Entry("on MySQL", "MySQL", "mysql:8.4", "mysql", "ssl-mode = VERIFY_IDENTITY"),
			Entry("on MariaDB", "MariaDB", "mariadb:11.4", "mariadb", "ssl-verify-server-cert"),
		)

		It("should let a pod log in to Redis with a client certificate, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-redis"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("redis." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "setup", "-n", ns,
				"--from-literal=ca.crt="+clientCA, "--from-literal=server.crt="+string(cert),
				"--from-literal=server.key="+string(key), "--from-literal=users.acl="+redisserver.ACL)
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+redisserver.Password)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: redis, namespace: ` + ns + `, labels: {app: redis}}
spec:
  containers:
    - name: redis
      image: redis:8.12
      command:
        - sh
        - -ec
        - |
          cp /setup/users.acl /data/users.acl
          exec redis-server --port 0 --tls-port 6379 --tls-cert-file /setup/server.crt \
            --tls-key-file /setup/server.key --tls-ca-cert-file /setup/ca.crt \
            --tls-auth-clients optional --tls-auth-clients-user CN --aclfile /data/users.acl
      volumeMounts: [{name: setup, mountPath: /setup}]
      readinessProbe: {tcpSocket: {port: 6379}, periodSeconds: 1}
  volumes: [{name: setup, secret: {secretName: setup}}]
---
apiVersion: v1
kind: Service
metadata: {name: redis, namespace: ` + ns + `}
spec: {selector: {app: redis}, ports: [{port: 6379}]}
`)
			run("wait", "pod/redis", "-n", ns, "--for=condition=Ready", "--timeout=3m")
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: redis, namespace: ` + ns + `}
spec:
  engine: Redis
  endpoints: [{host: redis.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: ` + redisserver.AdminUser + `, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: redis}
  redis: {access: ReadWrite, keys: ["shop:*"]}
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod that does not run as root")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: redis:8.12
      command:
        - sh
        - -ec
        - |
          cli() {
            redis-cli -e -u "$(cat /credentials/uri)" --cacert /credentials/ca.crt \
              --cert /credentials/tls.crt --key /credentials/tls.key "$@"
          }
          cli SET shop:key 1
          cli ACL WHOAMI
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(ContainSubstring(ns + "-app"))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "redis", "-n", ns, "--timeout=1m")
		})

		It("should let a pod use MongoDB with a client certificate, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-mongodb"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("mongodb." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "setup", "-n", ns,
				"--from-literal=ca.crt="+clientCA, "--from-literal=server.pem="+string(cert)+string(key),
				"--from-literal=setup.js="+mongoserver.Setup)
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+mongoserver.Password)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: mongodb, namespace: ` + ns + `, labels: {app: mongodb}}
spec:
  containers:
    - name: mongodb
      image: mongo:7.0
      args: [--tlsMode, requireTLS, --tlsCertificateKeyFile, /setup/server.pem, --tlsCAFile, /setup/ca.crt,
        --tlsAllowConnectionsWithoutCertificates, --wiredTigerCacheSizeGB, "0.25"]
      env:
        - {name: MONGO_INITDB_ROOT_USERNAME, value: root}
        - {name: MONGO_INITDB_ROOT_PASSWORD, value: ` + mongoserver.Password + `}
      volumeMounts:
        - {name: setup, mountPath: /setup}
        - {name: setup, mountPath: /docker-entrypoint-initdb.d/setup.js, subPath: setup.js}
      readinessProbe: {tcpSocket: {port: 27017}, periodSeconds: 1}
  volumes: [{name: setup, secret: {secretName: setup}}]
---
apiVersion: v1
kind: Service
metadata: {name: mongodb, namespace: ` + ns + `}
spec: {selector: {app: mongodb}, ports: [{port: 27017}]}
`)
			run("wait", "pod/mongodb", "-n", ns, "--for=condition=Ready", "--timeout=3m")
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: mongodb, namespace: ` + ns + `}
spec:
  engine: MongoDB
  endpoints: [{host: mongodb.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: ` + mongoserver.AdminUser + `, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata: {name: shop, namespace: ` + ns + `}
spec:
  serverRef: {name: mongodb}
  deletionPolicy: Delete
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: mongodb}
  grants: [{databaseRef: {name: shop}, access: ReadWrite}]
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod that does not run as root")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: mongo:7.0
      command:
        - sh
        - -ec
        - |
          export HOME=/tmp
          mongosh "$(cat /credentials/uri)" --quiet --tlsCAFile /credentials/ca.crt \
            --tlsCertificateKeyFile /credentials/tls.pem --eval '
              db.orders.insertOne({ total: 42 });
              print("total:", db.orders.findOne().total);
              print(db.runCommand({ connectionStatus: 1 }).authInfo.authenticatedUsers[0].user);'
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(And(
				ContainSubstring("total: 42"), ContainSubstring("CN="+ns+"-app,O=external-databases-operator")))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "database", "shop", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "mongodb", "-n", ns, "--timeout=1m")
		})

		It("should let a pod use SQL Server with a password, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-sqlserver"
			const image = "mcr.microsoft.com/mssql/server:2022-latest"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that only accepts connections with TLS")
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("sqlserver." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "setup", "-n", ns,
				"--from-literal=server.crt="+string(cert), "--from-literal=server.key="+string(key),
				"--from-literal=mssql.conf=[network]\ntlscert = /setup/server.crt\ntlskey = /setup/server.key\n"+
					"tlsprotocols = 1.2\nforceencryption = 1\n")
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+sqlserver.Password)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: sqlserver, namespace: ` + ns + `, labels: {app: sqlserver}}
spec:
  containers:
    - name: sqlserver
      image: ` + image + `
      env:
        - {name: ACCEPT_EULA, value: "Y"}
        - {name: MSSQL_PID, value: Developer}
        - {name: MSSQL_SA_PASSWORD, value: ` + sqlserver.Password + `}
        - {name: MSSQL_MEMORY_LIMIT_MB, value: "1536"}
      volumeMounts:
        - {name: setup, mountPath: /setup}
        - {name: setup, mountPath: /var/opt/mssql/mssql.conf, subPath: mssql.conf}
      readinessProbe:
        exec: {command: [/opt/mssql-tools18/bin/sqlcmd, -C, -U, sa, -P, ` + sqlserver.Password + `, -Q, SELECT 1]}
        periodSeconds: 3
        timeoutSeconds: 5
  volumes: [{name: setup, secret: {secretName: setup}}]
---
apiVersion: v1
kind: Service
metadata: {name: sqlserver, namespace: ` + ns + `}
spec: {selector: {app: sqlserver}, ports: [{port: 1433}]}
`)
			run("wait", "pod/sqlserver", "-n", ns, "--for=condition=Ready", "--timeout=5m")
			run("exec", "sqlserver", "-n", ns, "--", "/opt/mssql-tools18/bin/sqlcmd", "-b", "-C", "-U", "sa", "-P", sqlserver.Password,
				"-Q", sqlserver.Setup)
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: sqlserver, namespace: ` + ns + `}
spec:
  engine: SQLServer
  endpoints: [{host: sqlserver.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: ` + sqlserver.AdminUser + `, authMethod: Password, secretRef: {name: admin}}
  authMethods: [Password]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata: {name: shop, namespace: ` + ns + `}
spec:
  serverRef: {name: sqlserver}
  deletionPolicy: Delete
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: sqlserver}
  grants: [{databaseRef: {name: shop}, access: Owner}]
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod that verifies the server")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: ` + image + `
      command:
        - bash
        - -ec
        - |
          export HOME=/tmp PATH="$PATH:/opt/mssql-tools18/bin"
          export SSL_CERT_FILE=/credentials/ca.crt SQLCMDPASSWORD="$(cat /credentials/password)"
          sqlcmd -b -S "tcp:$(cat /credentials/host),$(cat /credentials/port)" \
            -d "$(cat /credentials/database)" -U "$(cat /credentials/username)" -Q "
              CREATE TABLE orders (total int); INSERT orders VALUES (42);
              SELECT CONCAT('total: ', total, ' for ', SUSER_SNAME()) FROM orders"
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(ContainSubstring("total: 42 for " + ns + "-app"))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "database", "shop", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "sqlserver", "-n", ns, "--timeout=1m")
		})

		It("should let a pod log in to ClickHouse with a client certificate, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-clickhouse"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("clickhouse." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "certs", "-n", ns, "--from-literal=ca.crt="+clientCA,
				"--from-literal=server.crt="+string(cert), "--from-literal=server.key="+string(key))
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+clickhouseserver.Password)
			run("create", "configmap", "settings", "-n", ns, "--from-literal=tls.xml="+clickhouseserver.Settings)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: clickhouse, namespace: ` + ns + `, labels: {app: clickhouse}}
spec:
  containers:
    - name: clickhouse
      image: clickhouse/clickhouse-server:26.8
      env:
        - {name: CLICKHOUSE_USER, value: ` + clickhouseserver.RootUser + `}
        - {name: CLICKHOUSE_PASSWORD, value: ` + clickhouseserver.Password + `}
        - {name: CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT, value: "1"}
      volumeMounts:
        - {name: certs, mountPath: /etc/clickhouse-server/certs}
        - {name: settings, mountPath: /etc/clickhouse-server/config.d/tls.xml, subPath: tls.xml}
      readinessProbe:
        tcpSocket: {port: 8443}
        periodSeconds: 2
  volumes:
    - {name: certs, secret: {secretName: certs}}
    - {name: settings, configMap: {name: settings}}
---
apiVersion: v1
kind: Service
metadata: {name: clickhouse, namespace: ` + ns + `}
spec: {selector: {app: clickhouse}, ports: [{name: https, port: 8443}, {name: native, port: 9440}]}
`)
			run("wait", "pod/clickhouse", "-n", ns, "--for=condition=Ready", "--timeout=4m")
			for _, statement := range clickhouseserver.AdminStatements("external_databases_operator",
				"sha256_password BY '"+clickhouseserver.Password+"'", "") {
				run("exec", "clickhouse", "-n", ns, "--", "clickhouse-client", "--user", clickhouseserver.RootUser,
					"--password", clickhouseserver.Password, "--query", statement)
			}
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: analytics, namespace: ` + ns + `}
spec:
  engine: ClickHouse
  endpoints: [{host: clickhouse.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: external_databases_operator, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
  clickhouse: {nativePort: 9440}
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: Database
metadata: {name: events, namespace: ` + ns + `}
spec: {serverRef: {name: analytics}, deletionPolicy: Delete}
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: analytics}
  grants: [{databaseRef: {name: events}, access: Owner}]
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: clickhouse/clickhouse-server:26.8
      command:
        - bash
        - -ec
        - |
          cat > /tmp/client.xml <<END
          <config><openSSL><client>
            <caConfig>/credentials/ca.crt</caConfig>
            <certificateFile>/credentials/tls.crt</certificateFile>
            <privateKeyFile>/credentials/tls.key</privateKeyFile>
          </client></openSSL></config>
          END
          export HOME=/tmp
          query() {
            clickhouse-client --config-file /tmp/client.xml --secure --port 9440 \
              --host "$(cat /credentials/host)" --user "$(cat /credentials/username)" \
              --database "$(cat /credentials/database)" --query "$1"
          }
          query "CREATE TABLE clicks (n Int32) ENGINE = MergeTree ORDER BY n"
          query "INSERT INTO clicks VALUES (42)"
          query "SELECT 'total', sum(n), currentUser() FROM clicks"
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(ContainSubstring("total\t42\t" + ns + "-app"))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "database", "events", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "analytics", "-n", ns, "--timeout=1m")
		})

		It("should let a pod log in to Elasticsearch with a client certificate, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-elasticsearch"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("search." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "certs", "-n", ns, "--from-literal=ca.crt="+clientCA,
				"--from-literal=server.crt="+string(cert), "--from-literal=server.key="+string(key))
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+elasticsearchserver.Password)
			run("create", "configmap", "settings", "-n", ns, "--from-literal=elasticsearch.yml="+elasticsearchserver.Settings)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: search, namespace: ` + ns + `, labels: {app: search}}
spec:
  containers:
    - name: search
      image: docker.elastic.co/elasticsearch/elasticsearch:9.6.0
      env:
        - {name: ELASTIC_PASSWORD, value: ` + elasticsearchserver.Password + `}
        - {name: xpack.license.self_generated.type, value: trial}
        - {name: ES_JAVA_OPTS, value: "-Xms700m -Xmx700m"}
      volumeMounts:
        - {name: certs, mountPath: /usr/share/elasticsearch/config/certs}
        - {name: settings, mountPath: /usr/share/elasticsearch/config/elasticsearch.yml, subPath: elasticsearch.yml}
      readinessProbe:
        exec:
          command: [sh, -c, "curl -skf -u ` + elasticsearchserver.RootUser + `:` + elasticsearchserver.Password + ` https://localhost:9200/_license"]
        timeoutSeconds: 5
        periodSeconds: 3
  volumes:
    - {name: certs, secret: {secretName: certs}}
    - {name: settings, configMap: {name: settings}}
---
apiVersion: v1
kind: Service
metadata: {name: search, namespace: ` + ns + `}
spec: {selector: {app: search}, ports: [{port: 9200}]}
`)
			run("wait", "pod/search", "-n", ns, "--for=condition=Ready", "--timeout=6m")
			for path, body := range map[string]string{
				"role/external_databases_operator": elasticsearchserver.AdminRole,
				"user/external_databases_operator": `{"password": "` + elasticsearchserver.Password +
					`", "roles": ["external_databases_operator"]}`,
			} {
				run("exec", "search", "-n", ns, "--", "curl", "-skf", "-X", "PUT", "https://localhost:9200/_security/"+path,
					"-u", elasticsearchserver.RootUser+":"+elasticsearchserver.Password,
					"-H", "Content-Type: application/json", "-d", body)
			}
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: search, namespace: ` + ns + `}
spec:
  engine: Elasticsearch
  endpoints: [{host: search.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: external_databases_operator, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: search}
  elasticsearch: {indices: [{patterns: ["shop-*"], access: Owner}]}
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: docker.elastic.co/elasticsearch/elasticsearch:9.6.0
      command:
        - sh
        - -ec
        - |
          request() {
            path=$1; shift
            curl -sS --fail-with-body "$(cat /credentials/uri)$path" --cacert /credentials/ca.crt \
              --cert /credentials/tls.crt --key /credentials/tls.key "$@"
          }
          request /shop-orders/_doc/1?refresh=true -X PUT -H 'Content-Type: application/json' -d '{"total": 42}'
          request /shop-orders/_search
          request /_security/_authenticate
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(And(
				ContainSubstring(`"total": 42`), ContainSubstring(`"username":"`+ns+`-app"`)))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "search", "-n", ns, "--timeout=1m")
		})

		It("should let a pod log in to OpenSearch with a client certificate, as in the guide", func() {
			run := func(args ...string) string {
				GinkgoHelper()
				output, err := utils.Run(exec.Command("kubectl", args...))
				Expect(err).NotTo(HaveOccurred())
				return output
			}
			apply := func(manifest string) {
				GinkgoHelper()
				cmd := exec.Command("kubectl", "apply", "-f", "-")
				cmd.Stdin = strings.NewReader(manifest)
				_, err := utils.Run(cmd)
				Expect(err).NotTo(HaveOccurred())
			}
			const ns = "e2e-opensearch"
			run("create", "namespace", ns)
			DeferCleanup(func() {
				_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found", "--wait=false"))
			})

			By("running a server that trusts the CA published by the operator")
			clientCA := run("get", "configmap", "external-databases-operator-client-ca", "-n", namespace,
				"-o", `jsonpath={.data.ca\.crt}`)
			serverCA, err := pgserver.NewCA()
			Expect(err).NotTo(HaveOccurred())
			cert, key, err := serverCA.Issue("search." + ns + ".svc")
			Expect(err).NotTo(HaveOccurred())
			key, err = opensearchserver.PKCS8(key)
			Expect(err).NotTo(HaveOccurred())
			run("create", "secret", "generic", "certs", "-n", ns, "--from-literal=ca.crt="+clientCA,
				"--from-literal=server.crt="+string(cert), "--from-literal=server.key="+string(key))
			run("create", "configmap", "server-ca", "-n", ns, "--from-literal=ca.crt="+string(serverCA.PEM))
			run("create", "secret", "generic", "admin", "-n", ns, "--from-literal=password="+opensearchserver.Password)
			files, err := opensearchserver.SecurityFiles()
			Expect(err).NotTo(HaveOccurred())
			files["opensearch.yml"] = opensearchserver.Settings
			settings := []string{"create", "secret", "generic", "settings", "-n", ns}
			mounts := ""
			for name, content := range files {
				settings = append(settings, "--from-literal="+name+"="+content)
				path := "/usr/share/opensearch/config/"
				if name != "opensearch.yml" {
					path += "opensearch-security/"
				}
				mounts += "\n        - {name: settings, mountPath: " + path + name + ", subPath: " + name + "}"
			}
			run(settings...)
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: search, namespace: ` + ns + `, labels: {app: search}}
spec:
  containers:
    - name: search
      image: opensearchproject/opensearch:3
      env:
        - {name: DISABLE_INSTALL_DEMO_CONFIG, value: "true"}
        - {name: OPENSEARCH_JAVA_OPTS, value: "-Xms512m -Xmx512m"}
      volumeMounts:
        - {name: certs, mountPath: /usr/share/opensearch/config/certs}` + mounts + `
      readinessProbe:
        exec:
          command: [sh, -c, "curl -skf -u ` + opensearchserver.AdminUser + `:` + opensearchserver.Password + ` https://localhost:9200/"]
        timeoutSeconds: 5
        periodSeconds: 3
  volumes:
    - {name: certs, secret: {secretName: certs}}
    - {name: settings, secret: {secretName: settings}}
---
apiVersion: v1
kind: Service
metadata: {name: search, namespace: ` + ns + `}
spec: {selector: {app: search}, ports: [{port: 9200}]}
`)
			run("wait", "pod/search", "-n", ns, "--for=condition=Ready", "--timeout=6m")
			apply(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata: {name: search, namespace: ` + ns + `}
spec:
  engine: OpenSearch
  endpoints: [{host: search.` + ns + `.svc}]
  tls: {caRef: {kind: ConfigMap, name: server-ca}}
  admin: {username: ` + opensearchserver.AdminUser + `, authMethod: Password, secretRef: {name: admin}}
  authMethods: [MTLS]
---
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseUser
metadata: {name: app, namespace: ` + ns + `}
spec:
  serverRef: {name: search}
  opensearch: {indices: [{patterns: ["shop-*"], access: Owner}]}
`)
			run("wait", "databaseuser/app", "-n", ns, "--for=condition=Ready", "--timeout=4m")

			By("logging in from a pod")
			apply(`
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: ` + ns + `}
spec:
  restartPolicy: Never
  securityContext: {runAsUser: 1000, runAsNonRoot: true, fsGroup: 1000}
  containers:
    - name: client
      image: opensearchproject/opensearch:3
      command:
        - sh
        - -ec
        - |
          request() {
            path=$1; shift
            curl -sS --fail-with-body "$(cat /credentials/uri)$path" --cacert /credentials/ca.crt \
              --cert /credentials/tls.crt --key /credentials/tls.key "$@"
          }
          request /shop-orders/_doc/1?refresh=true -X PUT -H 'Content-Type: application/json' -d '{"total": 42}'
          request /shop-orders/_search
          request /_plugins/_security/authinfo
      volumeMounts: [{name: credentials, mountPath: /credentials, readOnly: true}]
  volumes: [{name: credentials, secret: {secretName: app, defaultMode: 0440}}]
`)
			run("wait", "pod/client", "-n", ns, "--for=jsonpath={.status.phase}=Succeeded", "--timeout=2m")
			Expect(run("logs", "client", "-n", ns)).To(And(
				ContainSubstring(`"total": 42`), ContainSubstring(`"user_name":"`+ns+`-app"`)))
			run("delete", "databaseuser", "app", "-n", ns, "--timeout=1m")
			run("delete", "databaseserver", "search", "-n", ns, "--timeout=1m")
		})
	})
})

// waitForPostgres waits for the server in the pod "postgres". The operator would otherwise find it
// unreachable, and only try again a minute later. The temporary server that initialises the data does
// not listen on TCP.
func waitForPostgres(ns string) {
	GinkgoHelper()
	Eventually(func() error {
		_, err := utils.Run(exec.Command("kubectl", "exec", "postgres", "-n", ns, "--", "pg_isready", "-h", "127.0.0.1"))
		return err
	}).Should(Succeed())
}

// serviceAccountToken returns a token for the specified service account in the given namespace.
// It uses the Kubernetes TokenRequest API to generate a token by directly sending a request
// and parsing the resulting token from the API response.
func serviceAccountToken() (string, error) {
	const tokenRequestRawString = `{
		"apiVersion": "authentication.k8s.io/v1",
		"kind": "TokenRequest"
	}`

	By("creating temporary file to store the token request")
	secretName := fmt.Sprintf("%s-token-request", serviceAccountName)
	tokenRequestFile := filepath.Join("/tmp", secretName)
	err := os.WriteFile(tokenRequestFile, []byte(tokenRequestRawString), os.FileMode(0o644))
	if err != nil {
		return "", err
	}

	var out string
	verifyTokenCreation := func(g Gomega) {
		By("executing kubectl command to create the token")
		cmd := exec.Command("kubectl", "create", "--raw", fmt.Sprintf(
			"/api/v1/namespaces/%s/serviceaccounts/%s/token",
			namespace,
			serviceAccountName,
		), "-f", tokenRequestFile)

		output, err := cmd.CombinedOutput()
		g.Expect(err).NotTo(HaveOccurred())

		By("parsing the JSON output to extract the token")
		var token tokenRequest
		err = json.Unmarshal(output, &token)
		g.Expect(err).NotTo(HaveOccurred())

		out = token.Status.Token
	}
	Eventually(verifyTokenCreation).Should(Succeed())

	return out, err
}

// getMetricsOutput retrieves and returns the logs from the curl pod used to access the metrics endpoint.
func getMetricsOutput() (string, error) {
	By("getting the curl-metrics logs")
	cmd := exec.Command("kubectl", "logs", "curl-metrics", "-n", namespace)
	return utils.Run(cmd)
}

// tokenRequest is a simplified representation of the Kubernetes TokenRequest API response,
// containing only the token field that we need to extract.
type tokenRequest struct {
	Status struct {
		Token string `json:"token"`
	} `json:"status"`
}
