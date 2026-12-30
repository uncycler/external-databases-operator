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
	"github.com/uncycler/external-databases-operator/internal/engine/clickhouse"
	"github.com/uncycler/external-databases-operator/internal/engine/elasticsearch"
	"github.com/uncycler/external-databases-operator/internal/engine/mongodb"
	"github.com/uncycler/external-databases-operator/internal/engine/mysql"
	"github.com/uncycler/external-databases-operator/internal/engine/opensearch"
	"github.com/uncycler/external-databases-operator/internal/engine/postgresql"
	"github.com/uncycler/external-databases-operator/internal/engine/redis"
	"github.com/uncycler/external-databases-operator/internal/engine/sqlserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// testAccess returns the access of an operator that runs in operatorNamespace.
func testAccess(operatorNamespace string) ServerAccess {
	return ServerAccess{
		Client:   k8sClient,
		ClientCA: &ClientCAStore{Client: k8sClient, Namespace: operatorNamespace, Now: time.Now},
		Engines: Engines{
			externaldatabasesv1alpha1.EnginePostgreSQL:    postgresql.Engine{},
			externaldatabasesv1alpha1.EngineMySQL:         mysql.Engine{},
			externaldatabasesv1alpha1.EngineMariaDB:       mysql.Engine{MariaDB: true},
			externaldatabasesv1alpha1.EngineRedis:         redis.Engine{},
			externaldatabasesv1alpha1.EngineValkey:        redis.Engine{Valkey: true},
			externaldatabasesv1alpha1.EngineOpenSearch:    opensearch.Engine{},
			externaldatabasesv1alpha1.EngineMongoDB:       mongodb.Engine{Product: mongodb.MongoDB},
			externaldatabasesv1alpha1.EngineCosmosDB:      mongodb.Engine{Product: mongodb.CosmosDB},
			externaldatabasesv1alpha1.EngineSQLServer:     sqlserver.Engine{},
			externaldatabasesv1alpha1.EngineClickHouse:    clickhouse.Engine{},
			externaldatabasesv1alpha1.EngineElasticsearch: elasticsearch.Engine{},
		},
		OperatorNamespace: operatorNamespace,
	}
}

// newNamespace creates a namespace holding valid admin credentials and the CA of the test server.
func newNamespace() string {
	GinkgoHelper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "test-"}}
	Expect(k8sClient.Create(ctx, ns)).To(Succeed())

	cert, key, err := pg.CA.Issue(pgserver.CertAdminUser)
	Expect(err).NotTo(HaveOccurred())
	inNamespace := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: ns.Name, Name: name}
	}
	for _, obj := range []client.Object{
		&corev1.Secret{ObjectMeta: inNamespace("admin"), Data: map[string][]byte{
			"password": []byte(pgserver.Password), "tls.crt": cert, "tls.key": key,
		}},
		&corev1.ConfigMap{ObjectMeta: inNamespace("ca"), Data: map[string]string{"ca.crt": string(pg.CA.PEM)}},
	} {
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	}
	return ns.Name
}

// validServerSpec describes the test server.
func validServerSpec() externaldatabasesv1alpha1.DatabaseServerSpec {
	return externaldatabasesv1alpha1.DatabaseServerSpec{
		Engine:    externaldatabasesv1alpha1.EnginePostgreSQL,
		Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: pg.Host, Port: &pg.Port}},
		TLS: &externaldatabasesv1alpha1.ServerTLS{
			CARef: &externaldatabasesv1alpha1.CAReference{Kind: "ConfigMap", Name: "ca"},
		},
		Admin: externaldatabasesv1alpha1.AdminAccess{
			Username:   pgserver.AdminUser,
			AuthMethod: externaldatabasesv1alpha1.AuthMethodPassword,
			SecretRef:  &externaldatabasesv1alpha1.AdminSecretReference{Name: "admin"},
		},
		AuthMethods: []externaldatabasesv1alpha1.AuthMethod{externaldatabasesv1alpha1.AuthMethodPassword},
	}
}

func readyReason(conditions []metav1.Condition) string {
	if c := meta.FindStatusCondition(conditions, externaldatabasesv1alpha1.ConditionReady); c != nil {
		return c.Reason
	}
	return ""
}

func conditionStatus(conditions []metav1.Condition, conditionType string) metav1.ConditionStatus {
	if c := meta.FindStatusCondition(conditions, conditionType); c != nil {
		return c.Status
	}
	return ""
}

var _ = Describe("DatabaseServer controller", func() {
	var (
		namespace  string
		recorder   *events.FakeRecorder
		reconciler *DatabaseServerReconciler
	)

	BeforeEach(func() {
		namespace = newNamespace()
		recorder = events.NewFakeRecorder(10)
		reconciler = &DatabaseServerReconciler{ServerAccess: testAccess(namespace), Recorder: recorder}
	})

	create := func(mutate func(*externaldatabasesv1alpha1.DatabaseServerSpec)) *externaldatabasesv1alpha1.DatabaseServer {
		GinkgoHelper()
		server := &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "pg"},
			Spec:       validServerSpec(),
		}
		mutate(&server.Spec)
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		return server
	}
	reconcileServer := func(server *externaldatabasesv1alpha1.DatabaseServer) time.Duration {
		GinkgoHelper()
		key := client.ObjectKeyFromObject(server)
		result, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		return result.RequeueAfter
	}

	DescribeTable("reports", func(
		mutate func(*externaldatabasesv1alpha1.DatabaseServerSpec),
		reason string, connected, authenticated metav1.ConditionStatus,
	) {
		server := create(mutate)
		requeue := reconcileServer(server)
		Expect(readyReason(server.Status.Conditions)).To(Equal(reason), "%+v", server.Status.Conditions)
		Expect(conditionStatus(server.Status.Conditions, "Connected")).To(Equal(connected))
		Expect(conditionStatus(server.Status.Conditions, "Authenticated")).To(Equal(authenticated))
		Expect(server.Status.ObservedGeneration).To(Equal(server.Generation))

		event := <-recorder.Events
		if reason == reasonAvailable {
			Expect(server.Status.ServerVersion).NotTo(BeEmpty())
			Expect(requeue).To(Equal(10 * time.Minute))
			Expect(event).To(HavePrefix("Normal"))
		} else {
			Expect(requeue).To(Equal(time.Minute))
			Expect(event).To(HavePrefix("Warning"))
		}
	},
		Entry("a usable server", func(*externaldatabasesv1alpha1.DatabaseServerSpec) {},
			reasonAvailable, metav1.ConditionTrue, metav1.ConditionTrue),
		Entry("a usable server with an admin certificate", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin.Username = pgserver.CertAdminUser
			s.Admin.AuthMethod = externaldatabasesv1alpha1.AuthMethodMTLS
		}, reasonAvailable, metav1.ConditionTrue, metav1.ConditionTrue),
		Entry("refused credentials", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin.Username = "nobody"
		}, reasonAuthenticationFailed, metav1.ConditionTrue, metav1.ConditionFalse),
		Entry("missing privileges", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin.Username = pgserver.LimitedUser
		}, reasonInsufficientPrivileges, metav1.ConditionTrue, metav1.ConditionTrue),
		Entry("a certificate that the system does not trust", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.TLS = nil
		}, reasonConnectionFailed, metav1.ConditionFalse, metav1.ConditionUnknown),
		Entry("a missing Secret", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin.SecretRef.Name = "missing"
		}, reasonInvalidConfiguration, metav1.ConditionUnknown, metav1.ConditionUnknown),
		Entry("a missing CA key", func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.TLS.CARef.Key = "missing"
		}, reasonInvalidConfiguration, metav1.ConditionUnknown, metav1.ConditionUnknown),
	)

	It("reports a disabled engine", func() {
		reconciler.Engines = Engines{}
		server := create(func(*externaldatabasesv1alpha1.DatabaseServerSpec) {})
		reconcileServer(server)
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonEngineDisabled))
	})

	It("warns for as long as verification is off", func() {
		server := create(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.TLS = &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureSkipVerify}
		})
		reconcileServer(server)
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonAvailable))
		Expect(conditionStatus(server.Status.Conditions, "Insecure")).To(Equal(metav1.ConditionTrue))

		server.Spec.TLS = validServerSpec().TLS
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		reconcileServer(server)
		Expect(conditionStatus(server.Status.Conditions, "Insecure")).To(BeEmpty())
	})

	It("recovers when the Secret is fixed, without repeating events or leaking the password", func() {
		const wrongPassword = "wrong-but-still-secret"
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "admin"}, secret)).To(Succeed())
		secret.Data["password"] = []byte(wrongPassword)
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())

		server := create(func(*externaldatabasesv1alpha1.DatabaseServerSpec) {})
		reconcileServer(server)
		reconcileServer(server)
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonAuthenticationFailed))
		Expect(recorder.Events).To(HaveLen(1))
		Expect(<-recorder.Events).NotTo(ContainSubstring(wrongPassword))
		for _, c := range server.Status.Conditions {
			Expect(strings.Contains(c.Message, wrongPassword)).To(BeFalse(), c.Type)
		}

		secret.Data["password"] = []byte(pgserver.Password)
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		reconcileServer(server)
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonAvailable))
	})

	It("cannot be deleted while a database uses it, unless forced", func() {
		server := create(func(*externaldatabasesv1alpha1.DatabaseServerSpec) {})
		reconcileServer(server)
		database := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shop"},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: server.Name},
			},
		}
		Expect(k8sClient.Create(ctx, database)).To(Succeed())

		Expect(k8sClient.Delete(ctx, server)).To(Succeed())
		Expect(reconcileServer(server)).To(Equal(dependentsRetryInterval))
		ready := meta.FindStatusCondition(server.Status.Conditions, externaldatabasesv1alpha1.ConditionReady)
		Expect(ready.Reason).To(Equal(reasonDependentsExist))
		Expect(ready.Message).To(ContainSubstring("Database " + namespace + "/shop"))

		server.Annotations = map[string]string{externaldatabasesv1alpha1.ForceDeleteAnnotation: "true"}
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, server))).To(BeTrue())
	})

	It("ignores a deleted server", func() {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{
			NamespacedName: client.ObjectKey{Namespace: namespace, Name: "gone"},
		})
		Expect(err).NotTo(HaveOccurred())
	})
})
