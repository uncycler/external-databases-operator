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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

var _ = Describe("ClusterDatabase controller", func() {
	It("creates and drops a database, and keeps its server until then", func() {
		operatorNamespace := newNamespace()
		name := "cluster-" + operatorNamespace
		access, recorder := testAccess(operatorNamespace), events.NewFakeRecorder(20)
		databases := &ClusterDatabaseReconciler{ServerAccess: access, Recorder: recorder}
		servers := &ClusterDatabaseServerReconciler{ServerAccess: access, Recorder: recorder}
		request := reconcile.Request{NamespacedName: client.ObjectKey{Name: name}}

		// Cluster-wide databases do not need allowedNamespaces, which is about namespaced resources.
		server := &externaldatabasesv1alpha1.ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec:       externaldatabasesv1alpha1.ClusterDatabaseServerSpec{DatabaseServerSpec: validServerSpec()},
		}
		db := &externaldatabasesv1alpha1.ClusterDatabase{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: externaldatabasesv1alpha1.ClusterDatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ClusterServerReference{Name: name},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{
					DeletionPolicy: externaldatabasesv1alpha1.DeletionPolicyDelete,
				},
			},
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		for _, reconciler := range []reconcile.Reconciler{servers, databases} {
			_, err := reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(k8sClient.Get(ctx, request.NamespacedName, db)).To(Succeed())
		Expect(readyReason(db.Status.Conditions)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
		Expect(databaseExists(name)).To(BeTrue())

		Expect(k8sClient.Delete(ctx, server)).To(Succeed())
		_, err := servers.Reconcile(ctx, request)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, request.NamespacedName, server)).To(Succeed())
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonDependentsExist))

		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		for _, reconciler := range []reconcile.Reconciler{databases, servers} {
			_, err := reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(databaseExists(name)).To(BeFalse())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, request.NamespacedName, server))).To(BeTrue())
	})
})
