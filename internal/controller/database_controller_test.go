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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
)

// databaseExists looks on the server itself.
func databaseExists(name string) bool {
	GinkgoHelper()
	exists, err := pg.QueryBool(ctx, "postgres", "EXISTS (SELECT FROM pg_database WHERE datname = $1)", name)
	Expect(err).NotTo(HaveOccurred())
	return exists
}

var _ = Describe("Database controller", func() {
	var (
		namespace  string
		name       string // unique on the PostgreSQL server
		recorder   *events.FakeRecorder
		reconciler *DatabaseReconciler
		server     *externaldatabasesv1alpha1.DatabaseServer
	)

	BeforeEach(func() {
		namespace = newNamespace()
		name = "db-" + namespace
		recorder = events.NewFakeRecorder(20)
		reconciler = &DatabaseReconciler{ServerAccess: testAccess(namespace), Recorder: recorder}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "pg"},
			Spec:       validServerSpec(),
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
	})

	create := func(mutate func(*externaldatabasesv1alpha1.DatabaseSpec)) *externaldatabasesv1alpha1.Database {
		GinkgoHelper()
		db := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "pg"},
			},
		}
		mutate(&db.Spec)
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		return db
	}
	unchanged := func(*externaldatabasesv1alpha1.DatabaseSpec) {}
	dropWhenDeleted := func(s *externaldatabasesv1alpha1.DatabaseSpec) {
		s.DeletionPolicy = externaldatabasesv1alpha1.DeletionPolicyDelete
	}
	// reconcileDB returns the reason of the Ready condition, or "gone" when the resource was removed.
	reconcileDB := func(db *externaldatabasesv1alpha1.Database) string {
		GinkgoHelper()
		key := client.ObjectKeyFromObject(db)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		if err := k8sClient.Get(ctx, key, db); apierrors.IsNotFound(err) {
			return "gone"
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		return readyReason(db.Status.Conditions)
	}
	deleteDB := func(db *externaldatabasesv1alpha1.Database) string {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		return reconcileDB(db)
	}

	It("creates a database and keeps it when the resource is deleted", func() {
		db := create(unchanged)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
		Expect(db.Status.DatabaseName).To(Equal(name))
		Expect(db.Status.OwnerRole).To(Equal(name + "_owner"))
		Expect(db.Status.Ownership).To(Equal(externaldatabasesv1alpha1.OwnershipCreated))
		Expect(databaseExists(name)).To(BeTrue())

		Expect(deleteDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeTrue())

		By("not taking it over with a new resource, unless asked to")
		db = create(dropWhenDeleted)
		Expect(reconcileDB(db)).To(Equal(reasonAlreadyExists))
		Expect(deleteDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeTrue(), "a database that was never owned must not be dropped")

		db = create(func(s *externaldatabasesv1alpha1.DatabaseSpec) {
			s.AdoptionPolicy = externaldatabasesv1alpha1.AdoptionPolicyAdopt
		})
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
	})

	It("drops the database only with the Delete policy, even if it was chosen later", func() {
		db := create(unchanged)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
		dropWhenDeleted(&db.Spec)
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		Expect(deleteDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeFalse())
	})

	It("still drops the right database when its status was lost", func() {
		db := create(dropWhenDeleted)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
		db.Status = externaldatabasesv1alpha1.DatabaseStatus{}
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
		Expect(db.Status.Ownership).To(Equal(externaldatabasesv1alpha1.OwnershipCreated))
		Expect(deleteDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeFalse())
	})

	It("waits for users before it is deleted", func() {
		db := create(dropWhenDeleted)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: externaldatabasesv1alpha1.DatabaseUserSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "pg"},
				Grants: []externaldatabasesv1alpha1.DatabaseGrant{{
					DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: name},
					Access:      externaldatabasesv1alpha1.AccessReadOnly,
				}},
			},
		}
		Expect(k8sClient.Create(ctx, user)).To(Succeed())

		Expect(deleteDB(db)).To(Equal(reasonDependentsExist))
		Expect(meta.FindStatusCondition(db.Status.Conditions, "Ready").Message).To(
			ContainSubstring("DatabaseUser " + namespace + "/app"))
		Expect(databaseExists(name)).To(BeTrue())

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeFalse())
	})

	It("waits for an unreachable server, unless forced", func() {
		db := create(dropWhenDeleted)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable))
		closedPort := int32(1)
		server.Spec.Endpoints[0].Port = &closedPort
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(deleteDB(db)).To(Equal(reasonConnectionFailed))

		db.Annotations = map[string]string{externaldatabasesv1alpha1.ForceDeleteAnnotation: "true"}
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		Expect(reconcileDB(db)).To(Equal("gone"))
		Expect(databaseExists(name)).To(BeTrue())
	})

	It("reports a server that is missing or being deleted", func() {
		db := create(func(s *externaldatabasesv1alpha1.DatabaseSpec) { s.ServerRef.Name = "missing" })
		Expect(reconcileDB(db)).To(Equal(reasonServerNotFound))
		Expect(deleteDB(db)).To(Equal("gone"))

		server.Finalizers = []string{externaldatabasesv1alpha1.Finalizer}
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(k8sClient.Delete(ctx, server)).To(Succeed())
		db = create(unchanged)
		Expect(reconcileDB(db)).To(Equal(reasonServerDeleting))
		Expect(databaseExists(name)).To(BeFalse())
	})

	It("shortens a resource name that is too long", func() {
		name += "." + strings.Repeat("x", 60)
		db := create(unchanged)
		Expect(reconcileDB(db)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
		Expect(db.Status.DatabaseName).To(HaveLen(63))
		Expect(db.Status.OwnerRole).To(HaveLen(63))
		Expect(databaseExists(db.Status.DatabaseName)).To(BeTrue())
	})

	It("checks again at the server's interval, and emits one event", func() {
		db := create(unchanged)
		for range 2 {
			result, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(Equal(10 * time.Minute))
		}
		Expect(recorder.Events).To(HaveLen(1))
	})

	DescribeTable("on a cluster-wide server", func(
		allowed func() *externaldatabasesv1alpha1.AllowedNamespaces, reason string,
	) {
		clusterServer := &externaldatabasesv1alpha1.ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Name: namespace},
			Spec: externaldatabasesv1alpha1.ClusterDatabaseServerSpec{
				DatabaseServerSpec: validServerSpec(), AllowedNamespaces: allowed(),
			},
		}
		Expect(k8sClient.Create(ctx, clusterServer)).To(Succeed())
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: namespace}, ns)).To(Succeed())
		ns.Labels["team"] = "a"
		Expect(k8sClient.Update(ctx, ns)).To(Succeed())

		db := create(func(s *externaldatabasesv1alpha1.DatabaseSpec) {
			s.ServerRef = externaldatabasesv1alpha1.ServerReference{Kind: "ClusterDatabaseServer", Name: namespace}
		})
		Expect(reconcileDB(db)).To(Equal(reason))
		Expect(databaseExists(name)).To(Equal(reason == reasonAvailable))
	},
		Entry("that allows nobody", func() *externaldatabasesv1alpha1.AllowedNamespaces {
			return nil
		}, reasonNamespaceNotAllowed),
		Entry("that allows another namespace", func() *externaldatabasesv1alpha1.AllowedNamespaces {
			return &externaldatabasesv1alpha1.AllowedNamespaces{Names: []string{"other"}}
		}, reasonNamespaceNotAllowed),
		Entry("that allows the namespace by name", func() *externaldatabasesv1alpha1.AllowedNamespaces {
			return &externaldatabasesv1alpha1.AllowedNamespaces{Names: []string{namespace}}
		}, reasonAvailable),
		Entry("that allows the namespace by label", func() *externaldatabasesv1alpha1.AllowedNamespaces {
			return &externaldatabasesv1alpha1.AllowedNamespaces{
				Names:    []string{"other"},
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
			}
		}, reasonAvailable),
		Entry("that wants another label", func() *externaldatabasesv1alpha1.AllowedNamespaces {
			return &externaldatabasesv1alpha1.AllowedNamespaces{
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "b"}},
			}
		}, reasonNamespaceNotAllowed),
	)
})
