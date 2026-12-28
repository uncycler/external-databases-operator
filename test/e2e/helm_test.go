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
	"fmt"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/uncycler/external-databases-operator/test/utils"
)

var _ = Describe("Helm chart", Ordered, func() {
	const (
		release    = "external-databases-operator"
		releaseNS  = "helm-operator"
		listedNS   = "helm-listed"
		unlistedNS = "helm-unlisted"
	)
	run := func(name string, args ...string) (string, error) {
		return utils.Run(exec.Command(name, args...))
	}

	BeforeAll(func() {
		for _, ns := range []string{releaseNS, listedNS, unlistedNS} {
			_, err := run("kubectl", "create", "ns", ns)
			Expect(err).NotTo(HaveOccurred())
		}
		_, err := run("kubectl", "label", "ns", releaseNS, "pod-security.kubernetes.io/enforce=restricted")
		Expect(err).NotTo(HaveOccurred())

		By("installing the chart with access to the Secrets of one namespace")
		repository, tag, _ := strings.Cut(managerImage, ":")
		_, err = run("helm", "install", release, "charts/external-databases-operator", "-n", releaseNS,
			"--set", "image.repository="+repository, "--set", "image.tag="+tag, "--set", "crds.keep=false",
			"--set", "secretAccess.clusterWide=false", "--set", "secretAccess.namespaces={"+listedNS+"}",
			"--wait", "--timeout", "2m")
		Expect(err).NotTo(HaveOccurred())
	})

	AfterAll(func() {
		_, _ = run("kubectl", "delete", "databaseservers", "--all", "-A", "--timeout=1m")
		_, _ = run("helm", "uninstall", release, "-n", releaseNS, "--wait")
		_, _ = run("kubectl", "delete", "ns", releaseNS, listedNS, unlistedNS)
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := run("kubectl", "logs", "-n", releaseNS, "deploy/"+release, "--all-pods")
			_, _ = fmt.Fprintf(GinkgoWriter, "Operator logs:\n%s", logs)
		}
	})

	It("runs two replicas, and publishes the client CA", func() {
		ready, err := run("kubectl", "get", "deploy", release, "-n", releaseNS, "-o", "jsonpath={.status.readyReplicas}")
		Expect(err).NotTo(HaveOccurred())
		Expect(ready).To(Equal("2"))
		Eventually(func(g Gomega) {
			certificate, err := run("kubectl", "get", "configmap", "external-databases-operator-client-ca", "-n", releaseNS,
				"-o", `jsonpath={.data.ca\.crt}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(certificate).To(ContainSubstring("BEGIN CERTIFICATE"))
		}).Should(Succeed())
	})

	It("uses Secrets in the listed namespaces only", func() {
		reason := func(ns string) string {
			output, _ := run("kubectl", "get", "databaseserver", "pg", "-n", ns,
				"-o", `jsonpath={.status.conditions[?(@.type=="Ready")].reason}`)
			return output
		}
		for _, ns := range []string{listedNS, unlistedNS} {
			cmd := exec.Command("kubectl", "apply", "-n", ns, "-f", "-")
			cmd.Stdin = strings.NewReader(`
apiVersion: external-databases.mautadine.com/v1alpha1
kind: DatabaseServer
metadata:
  name: pg
spec:
  engine: PostgreSQL
  endpoints: [{host: pg.example.com}]
  admin:
    username: admin
    authMethod: Password
    secretRef: {name: does-not-exist}
  authMethods: [Password]
`)
			_, err := utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred())
		}
		Eventually(reason).WithArguments(listedNS).Should(Equal("InvalidConfiguration"), "the Secret is missing")
		Eventually(reason).WithArguments(unlistedNS).Should(Equal("AccessDenied"))
	})

	It("has every other permission it needs", func() {
		// Leader election and the client CA run at startup, and the controllers have started by now.
		logs, err := run("kubectl", "logs", "-n", releaseNS, "deploy/"+release, "--all-pods")
		Expect(err).NotTo(HaveOccurred())
		for line := range strings.SplitSeq(logs, "\n") {
			if !strings.Contains(line, unlistedNS) {
				Expect(line).NotTo(ContainSubstring("forbidden"))
			}
		}
	})

	It("hands over when the working replica stops", func() {
		holder := func() string {
			output, _ := run("kubectl", "get", "lease", "1f49ac8d.mautadine.com", "-n", releaseNS,
				"-o", "jsonpath={.spec.holderIdentity}")
			pod, _, _ := strings.Cut(output, "_")
			return pod
		}
		leader := holder()
		Expect(leader).NotTo(BeEmpty())
		_, err := run("kubectl", "delete", "pod", leader, "-n", releaseNS)
		Expect(err).NotTo(HaveOccurred())
		Eventually(holder, time.Minute).ShouldNot(Or(BeEmpty(), Equal(leader)))
	})
})
