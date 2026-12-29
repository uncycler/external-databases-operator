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
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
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
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/engine/mysql"
	"github.com/uncycler/external-databases-operator/test/mysqlserver"
)

var _ = Describe("MySQL and MariaDB", func() {
	for _, kind := range []externaldatabasesv1alpha1.Engine{
		externaldatabasesv1alpha1.EngineMySQL, externaldatabasesv1alpha1.EngineMariaDB,
	} {
		Context(string(kind), func() { describeMySQL(kind) })
	}
})

func describeMySQL(kind externaldatabasesv1alpha1.Engine) {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	mariaDB := kind == externaldatabasesv1alpha1.EngineMariaDB
	var (
		running   *mysqlserver.Server
		namespace string
		dbName    string
		now       time.Time
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
		db        *externaldatabasesv1alpha1.Database
	)

	reconcileServer := func() string {
		GinkgoHelper()
		reconciler := &DatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		return readyReason(server.Status.Conditions)
	}
	reconcileDatabase := func() string {
		GinkgoHelper()
		reconciler := &DatabaseReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50)}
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
	var requeue time.Duration
	reconcileUser := func(user *externaldatabasesv1alpha1.DatabaseUser) string {
		GinkgoHelper()
		reconciler := &DatabaseUserReconciler{
			ServerAccess: access, Recorder: events.NewFakeRecorder(50), Now: func() time.Time { return now },
		}
		key := client.ObjectKeyFromObject(user)
		result, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		requeue = result.RequeueAfter
		if err := k8sClient.Get(ctx, key, user); apierrors.IsNotFound(err) {
			return "gone"
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		return readyReason(user.Status.Conditions)
	}
	createUser := func(method externaldatabasesv1alpha1.AuthMethod) *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: externaldatabasesv1alpha1.DatabaseUserSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"}, AuthMethod: method,
				Grants: []externaldatabasesv1alpha1.DatabaseGrant{{
					DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"},
					Access:      externaldatabasesv1alpha1.AccessReadWrite,
				}},
			},
		}
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		return user
	}
	getSecret := func() *corev1.Secret {
		GinkgoHelper()
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "app"}, secret)).To(Succeed())
		return secret
	}
	// login uses only what is in a Secret, like an application.
	login := func(secret *corev1.Secret) error {
		GinkgoHelper()
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM(secret.Data["ca.crt"])).To(BeTrue())
		cfg := engine.Config{
			Endpoints: []engine.Endpoint{{Host: string(secret.Data["host"]), Port: running.Port}},
			TLS:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			Username:  string(secret.Data["username"]), Password: string(secret.Data["password"]),
		}
		if key := secret.Data["tls.key"]; key != nil {
			pair, err := tls.X509KeyPair(secret.Data["tls.crt"], key)
			Expect(err).NotTo(HaveOccurred())
			cfg.TLS.Certificates = []tls.Certificate{pair}
		}
		return mysql.Engine{MariaDB: mariaDB}.CheckLogin(ctx, cfg)
	}

	BeforeEach(func() {
		running = my
		if mariaDB {
			running = maria
		}
		namespace = newNamespace()
		dbName = "db_" + strings.ReplaceAll(namespace, "-", "_")
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
		current := authorityOf(running.CA)
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(running.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(mysqlserver.Password)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ClientCAName},
				Data: map[string][]byte{"tls.crt": current.CertPEM, "tls.key": current.KeyPEM}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db"},
			Spec: externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    kind,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: running.Host, Port: &running.Port}},
				TLS: &externaldatabasesv1alpha1.ServerTLS{
					CARef: &externaldatabasesv1alpha1.CAReference{Kind: "ConfigMap", Name: "db-ca"},
				},
				Admin: externaldatabasesv1alpha1.AdminAccess{
					Username: mysqlserver.AdminUser, AuthMethod: password,
					SecretRef: &externaldatabasesv1alpha1.AdminSecretReference{Name: "db-admin"},
				},
				AuthMethods: []externaldatabasesv1alpha1.AuthMethod{mtls, password},
			},
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		db = &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shop"},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{
					Name: dbName, MySQL: &externaldatabasesv1alpha1.MySQLDatabase{CharacterSet: "utf8mb4"},
				},
			},
		}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		Expect(reconcileServer()).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)
		Expect(reconcileDatabase()).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
	})

	It("reports the other product", func() {
		other := server.DeepCopy()
		other.ObjectMeta = metav1.ObjectMeta{Namespace: namespace, Name: "other"}
		other.Spec.Engine = externaldatabasesv1alpha1.EngineMySQL
		if !mariaDB {
			other.Spec.Engine = externaldatabasesv1alpha1.EngineMariaDB
		}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		server = other
		Expect(reconcileServer()).To(Equal(reasonUnsupportedServer))
	})

	It("creates a user with a password, and changes it", func() {
		user := createUser(password)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		first := getSecret()
		Expect(login(first)).To(Succeed())
		uri, err := url.Parse(string(first.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(uri.Scheme).To(Equal("mysql"))
		Expect(uri.Host).To(Equal(net.JoinHostPort(running.Host, string(first.Data["port"]))))
		Expect(uri.Path).To(Equal("/" + dbName))
		Expect(string(first.Data["type"])).To(Equal(strings.ToLower(string(kind))))

		By("changing nothing at the next check")
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret().ResourceVersion).To(Equal(first.ResourceVersion))

		By("rotating on request")
		now = now.Add(2 * time.Hour)
		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(second.Data["password"]).NotTo(Equal(first.Data["password"]))
		Expect(login(second)).To(Succeed())
		if mariaDB {
			Expect(login(first)).NotTo(Succeed())
			return
		}
		Expect(login(first)).To(Succeed(), "MySQL keeps the previous password for an hour")
		now = now.Add(55 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(first)).To(Succeed())
		Expect(requeue).To(Equal(5*time.Minute), "it must wake up in time to end the overlap")
		now = now.Add(5 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(first)).NotTo(Succeed())
		Expect(login(second)).To(Succeed())

		By("ending the previous password at once when the Secret is deleted")
		Expect(k8sClient.Delete(ctx, second)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(second)).NotTo(Succeed())
		Expect(login(getSecret())).To(Succeed())
	})

	It("moves between a password and a certificate, and to the next CA", func() {
		user := createUser(password)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		withPassword := getSecret()

		user.Spec.AuthMethod = mtls
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		withCertificate := getSecret()
		Expect(withCertificate.Data).NotTo(HaveKey("password"))
		Expect(login(withCertificate)).To(Succeed())
		Expect(login(withPassword)).NotTo(Succeed())

		By("repairing an account that lets anyone in")
		without := withCertificate.DeepCopy()
		delete(without.Data, "tls.key")
		Expect(login(without)).NotTo(Succeed())
		Expect(running.Exec(ctx, "ALTER USER `"+user.Status.Username+"` REQUIRE NONE")).To(Succeed())
		Expect(login(without)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(without)).NotTo(Succeed())

		By("confirming the next CA")
		next := authorityOf(running.NextCA)
		caSecret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ClientCAName}, caSecret)).To(Succeed())
		caSecret.Data["next.crt"], caSecret.Data["next.key"] = next.CertPEM, next.KeyPEM
		Expect(k8sClient.Update(ctx, caSecret)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(withCertificate)).To(Succeed())
		server.Spec.ConfirmedClientCA = next.Fingerprint()
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		Expect(login(getSecret())).To(Succeed())
		Expect(login(withCertificate)).NotTo(Succeed(), "only the confirmed CA is accepted")
	})

	It("applies native grants, and reports missing tables", func() {
		user := createUser(password)
		user.Spec.Grants = nil
		user.Spec.MySQL = &externaldatabasesv1alpha1.MySQLUser{Grants: []externaldatabasesv1alpha1.MySQLGrant{{
			DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"},
			Tables:      []string{"orders"}, Privileges: []externaldatabasesv1alpha1.MySQLPrivilege{"SELECT"},
		}}}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonObjectsMissing))
		Expect(login(getSecret())).To(Succeed())
		Expect(running.Exec(ctx, "CREATE TABLE "+dbName+".orders (i INT)")).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))

		By("keeping the database while a native grant refers to it")
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		Expect(reconcileDatabase()).To(Equal(reasonDependentsExist))
	})

	It("reports settings of another engine and names that are too long", func() {
		user := createUser(password)
		user.Spec.PostgreSQL = &externaldatabasesv1alpha1.PostgreSQLUser{MemberOf: []string{"x"}}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))

		user.Spec.PostgreSQL, user.Spec.Username = nil, strings.Repeat("a", 33)
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		if mariaDB {
			Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		} else {
			Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
			Expect(meta.FindStatusCondition(user.Status.Conditions, "Ready").Message).To(ContainSubstring("32"))
		}
		// The names in this test are the same every time.
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
	})

	It("drops the user, then the database", func() {
		db.Spec.DeletionPolicy = externaldatabasesv1alpha1.DeletionPolicyDelete
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		user := createUser(password)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		secret := getSecret()
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		Expect(reconcileDatabase()).To(Equal(reasonDependentsExist))
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(login(secret)).NotTo(Succeed())
		Expect(reconcileDatabase()).To(Equal("gone"))
		Expect(running.QueryBool(ctx,
			"COUNT(*) = 0 FROM information_schema.schemata WHERE schema_name = ?", dbName)).To(BeTrue())
	})
}
