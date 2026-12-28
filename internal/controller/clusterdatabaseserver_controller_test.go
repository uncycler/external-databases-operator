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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

var _ = Describe("ClusterDatabaseServer controller", func() {
	DescribeTable("reads credentials from the operator's namespace only", func(hasSecrets bool, reason string) {
		operatorNamespace := "default"
		if hasSecrets {
			operatorNamespace = newNamespace()
		}
		server := &externaldatabasesv1alpha1.ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pg-"},
			Spec:       externaldatabasesv1alpha1.ClusterDatabaseServerSpec{DatabaseServerSpec: validServerSpec()},
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())

		reconciler := &ClusterDatabaseServerReconciler{
			Client:            k8sClient,
			Recorder:          events.NewFakeRecorder(10),
			Engines:           testEngines,
			OperatorNamespace: operatorNamespace,
		}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		Expect(readyReason(server.Status.Conditions)).To(Equal(reason), "%+v", server.Status.Conditions)
	},
		Entry("with credentials there", true, reasonAvailable),
		Entry("without credentials there", false, reasonInvalidConfiguration),
	)
})
