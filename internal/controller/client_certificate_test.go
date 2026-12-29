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
	"time"

	"github.com/jackc/pgx/v5"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"software.sslmate.com/src/go-pkcs12"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/ca"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// authorityOf turns a CA that the test server trusts into one the operator can use.
func authorityOf(testCA *pgserver.CA) *ca.Authority {
	GinkgoHelper()
	key, err := testCA.KeyPEM()
	Expect(err).NotTo(HaveOccurred())
	authority, err := ca.Parse(testCA.PEM, key)
	Expect(err).NotTo(HaveOccurred())
	return authority
}

// certificateLogin connects with what is in a Secret, and returns what the server answered.
func certificateLogin(secret *corev1.Secret) error {
	GinkgoHelper()
	pair, err := tls.X509KeyPair(secret.Data["tls.crt"], secret.Data["tls.key"])
	Expect(err).NotTo(HaveOccurred())
	cfg, err := pgx.ParseConfig(string(secret.Data["uri"]))
	Expect(err).NotTo(HaveOccurred())
	cfg.TLSConfig.InsecureSkipVerify = true
	cfg.TLSConfig.Certificates = []tls.Certificate{pair}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		_ = conn.Close(ctx)
	}
	return err
}

// deleteServers removes the servers of earlier tests, which would count in a CA rotation.
func deleteServers() {
	GinkgoHelper()
	servers := &externaldatabasesv1alpha1.DatabaseServerList{}
	Expect(k8sClient.List(ctx, servers)).To(Succeed())
	for i := range servers.Items {
		servers.Items[i].Finalizers = nil
		Expect(k8sClient.Update(ctx, &servers.Items[i])).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &servers.Items[i]))).To(Succeed())
	}
	clusterServers := &externaldatabasesv1alpha1.ClusterDatabaseServerList{}
	Expect(k8sClient.List(ctx, clusterServers)).To(Succeed())
	for i := range clusterServers.Items {
		clusterServers.Items[i].Finalizers = nil
		Expect(k8sClient.Update(ctx, &clusterServers.Items[i])).To(Succeed())
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &clusterServers.Items[i]))).To(Succeed())
	}
}

var _ = Describe("Client certificates", func() {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	type (
		serverSpec = externaldatabasesv1alpha1.DatabaseServerSpec
		userSpec   = externaldatabasesv1alpha1.DatabaseUserSpec
	)
	var (
		namespace string
		now       time.Time
		access    ServerAccess
		current   *ca.Authority
		next      *ca.Authority
		requeue   time.Duration
	)

	BeforeEach(func() {
		namespace = newNamespace()
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
		current, next = authorityOf(pg.CA), authorityOf(pg.NextCA)
	})

	caKey := func() client.ObjectKey { return client.ObjectKey{Namespace: namespace, Name: ClientCAName} }
	supplyCA := func(labels map[string]string) *corev1.Secret {
		GinkgoHelper()
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ClientCAName, Labels: labels},
			Data:       map[string][]byte{"tls.crt": current.CertPEM, "tls.key": current.KeyPEM},
		}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		return secret
	}
	createServer := func(name string, mutate ...func(*serverSpec)) *externaldatabasesv1alpha1.DatabaseServer {
		GinkgoHelper()
		server := &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Spec: validServerSpec(),
		}
		server.Spec.AuthMethods = []externaldatabasesv1alpha1.AuthMethod{mtls, password}
		for _, m := range mutate {
			m(&server.Spec)
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		return server
	}
	reconcileServer := func(server *externaldatabasesv1alpha1.DatabaseServer) string {
		GinkgoHelper()
		reconciler := &DatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(10)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		return readyReason(server.Status.Conditions)
	}
	// Users of the server's certificate group must log in with a certificate.
	createUser := func(name string, mutate ...func(*userSpec)) *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: userSpec{
				ServerRef:  externaldatabasesv1alpha1.ServerReference{Name: "pg"},
				PostgreSQL: &externaldatabasesv1alpha1.PostgreSQLUser{MemberOf: []string{pgserver.CertGroup}},
			},
		}
		for _, m := range mutate {
			m(&user.Spec)
		}
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		return user
	}
	reconcileUser := func(user *externaldatabasesv1alpha1.DatabaseUser) string {
		GinkgoHelper()
		reconciler := &DatabaseUserReconciler{
			ServerAccess: access, Recorder: events.NewFakeRecorder(50), Now: func() time.Time { return now },
		}
		key := client.ObjectKeyFromObject(user)
		result, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		requeue = result.RequeueAfter
		Expect(k8sClient.Get(ctx, key, user)).To(Succeed())
		return readyReason(user.Status.Conditions)
	}
	readyMessage := func(conditions []metav1.Condition) string {
		return meta.FindStatusCondition(conditions, "Ready").Message
	}
	getSecret := func(name string) *corev1.Secret {
		GinkgoHelper()
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret)).To(Succeed())
		return secret
	}

	It("logs in with a certificate, and renews it in time", func() {
		// The server has the real time, and must find the renewed certificate valid too.
		now = now.Add(-2 * time.Hour)
		supplyCA(nil)
		createServer("pg")
		user := createUser("app", func(s *userSpec) {
			s.Certificate = &externaldatabasesv1alpha1.UserCertificate{Lifetime: &metav1.Duration{Duration: 3 * time.Hour}}
			s.Secret = &externaldatabasesv1alpha1.CredentialsSecret{
				Formats: []externaldatabasesv1alpha1.SecretFormat{"CombinedPEM", "PKCS12"},
			}
		})
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		Expect(user.Status.AuthMethod).To(Equal(mtls))
		Expect(user.Status.CertificateExpiresAt.Time).To(BeTemporally("==", now.Add(3*time.Hour)))
		Expect(user.Status.PasswordChangedAt).To(BeNil())

		secret := getSecret("app")
		Expect(secret.Data).NotTo(HaveKey("password"))
		Expect(string(secret.Data["uri"])).To(ContainSubstring("//" + namespace + "-app@"))
		Expect(certificateLogin(secret)).To(Succeed())
		_, err := tls.X509KeyPair(secret.Data["tls.pem"], secret.Data["tls.pem"])
		Expect(err).NotTo(HaveOccurred())
		_, cert, err := pkcs12.Decode(secret.Data["keystore.p12"], string(secret.Data["keystore.password"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(cert.Subject.CommonName).To(Equal(namespace + "-app"))

		By("changing nothing before two thirds of the lifetime")
		now = now.Add(115 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret("app").ResourceVersion).To(Equal(secret.ResourceVersion))
		Expect(requeue).To(Equal(5*time.Minute), "it must wake up in time for the renewal")

		By("renewing after that")
		now = now.Add(5 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		renewed := getSecret("app")
		Expect(renewed.Data["tls.crt"]).NotTo(Equal(secret.Data["tls.crt"]))
		Expect(renewed.Data["keystore.p12"]).NotTo(Equal(secret.Data["keystore.p12"]))
	})

	It("reports a server that does not accept the certificate, and never uses a password instead", func() {
		supplyCA(nil)
		createServer("pg")
		// Outside of the group, this server asks for a password.
		user := createUser("app", func(s *userSpec) { s.PostgreSQL = nil })
		Expect(reconcileUser(user)).To(Equal(reasonAuthenticationFailed))
		Expect(readyMessage(user.Status.Conditions)).To(ContainSubstring(current.Fingerprint()))
		Expect(conditionStatus(user.Status.Conditions, "Authenticated")).To(Equal(metav1.ConditionFalse))
		Expect(getSecret("app").Data).NotTo(HaveKey("password"))
	})

	It("removes the password of a user that moves to a certificate, and the other way round", func() {
		supplyCA(nil)
		createServer("pg")
		user := createUser("app", func(s *userSpec) { s.AuthMethod, s.PostgreSQL = password, nil })
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		name, oldPassword := user.Status.Username, string(getSecret("app").Data["password"])
		Expect(loginError(name, oldPassword, "postgres")).To(Succeed())

		user.Spec.AuthMethod = mtls
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		// This server still asks this user for a password, so the old one would work if it was left.
		Expect(reconcileUser(user)).To(Equal(reasonAuthenticationFailed))
		Expect(loginError(name, oldPassword, "postgres")).NotTo(Succeed())

		user.Spec.AuthMethod = password
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		secret := getSecret("app")
		Expect(secret.Data).NotTo(HaveKey("tls.key"))
		Expect(string(secret.Data["password"])).NotTo(Equal(oldPassword))
		Expect(user.Status.CertificateExpiresAt).To(BeNil())
	})

	It("keeps names apart between servers that trust the same CA", func() {
		supplyCA(nil)
		createServer("pg")
		createServer("pg2")
		createServer("no-certificates", func(s *serverSpec) {
			s.AuthMethods = []externaldatabasesv1alpha1.AuthMethod{password}
		})
		shared := "shared-" + namespace
		named := func(server string, method externaldatabasesv1alpha1.AuthMethod) func(*userSpec) {
			return func(s *userSpec) {
				s.Username, s.AuthMethod, s.ServerRef.Name = shared, method, server
				// In this test the servers are the same one, where the first user owns the name.
				s.AdoptionPolicy = externaldatabasesv1alpha1.AdoptionPolicyAdopt
				if method == password {
					s.PostgreSQL = nil
				}
			}
		}
		first := createUser("first", named("pg", mtls))
		Expect(reconcileUser(first)).To(Equal(reasonAvailable))

		second := createUser("second", named("pg2", mtls))
		Expect(reconcileUser(second)).To(Equal(reasonUsernameConflict))
		Expect(readyMessage(second.Status.Conditions)).To(ContainSubstring(namespace + "/first"))
		// The certificate of the first user would open this account too.
		third := createUser("third", named("pg2", password))
		Expect(reconcileUser(third)).To(Equal(reasonUsernameConflict))
		Expect(reconcileUser(first)).To(Equal(reasonAvailable), "the first user keeps the name")

		fourth := createUser("fourth", named("no-certificates", password))
		Expect(reconcileUser(fourth)).To(Equal(reasonAvailable), "this server accepts no certificates")
		second.Spec.AllowSharedUsername = true
		Expect(k8sClient.Update(ctx, second)).To(Succeed())
		Expect(reconcileUser(second)).To(Equal(reasonAvailable))
	})

	It("never issues a certificate in the name of an admin account", func() {
		supplyCA(nil)
		createServer("pg")
		createServer("pg2", func(s *serverSpec) { s.Admin.Username = "admin-" + namespace })
		user := createUser("app", func(s *userSpec) { s.Username, s.AllowSharedUsername = "admin-"+namespace, true })
		Expect(reconcileUser(user)).To(Equal(reasonUsernameConflict))
		Expect(readyMessage(user.Status.Conditions)).To(ContainSubstring("admin account of DatabaseServer " + namespace + "/pg2"))

		// The same when the name came from a Secret.
		other := createServer("pg3", func(s *serverSpec) {
			s.Admin.Username, s.Admin.SecretRef.UsernameKey = "", "user"
		})
		other.Status.AdminUsername = "secret-" + namespace
		Expect(k8sClient.Status().Update(ctx, other)).To(Succeed())
		user = createUser("app2", func(s *userSpec) { s.Username, s.AllowSharedUsername = "secret-"+namespace, true })
		Expect(reconcileUser(user)).To(Equal(reasonUsernameConflict))
		Expect(readyMessage(user.Status.Conditions)).To(ContainSubstring("/pg3"))
	})

	It("creates and publishes a CA, and never replaces one that got lost", func() {
		store := access.ClientCA
		server := createServer("pg")
		Expect(reconcileServer(server)).To(Equal(reasonAvailable))
		Expect(store.Sync(ctx)).To(Succeed())
		secret, configMap := &corev1.Secret{}, &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, caKey(), secret)).To(Succeed())
		Expect(k8sClient.Get(ctx, caKey(), configMap)).To(Succeed())
		authority, err := ca.Parse(secret.Data["tls.crt"], secret.Data["tls.key"])
		Expect(err).NotTo(HaveOccurred())
		Expect(configMap.Data).To(Equal(map[string]string{"ca.crt": string(authority.CertPEM)}))
		Expect(server.Status.ClientCA).To(Equal(authority.Fingerprint()))
		Expect(store.Sync(ctx)).To(Succeed())

		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(store.Sync(ctx)).To(MatchError(ContainSubstring("restore it")))
		Expect(reconcileServer(server)).To(Equal(reasonClientCAUnavailable))
		Expect(reconcileUser(createUser("app"))).To(Equal(reasonClientCAUnavailable))
		Expect(client.IgnoreNotFound(k8sClient.Get(ctx, caKey(), secret))).To(Succeed())
		Expect(k8sClient.Get(ctx, caKey(), secret)).NotTo(Succeed(), "no new CA was created")
	})

	It("rotates the CA server by server", func() {
		deleteServers()
		// The operator generated this one, as far as it can tell.
		secret := supplyCA(map[string]string{labelManagedBy: managedBy})
		server, slow := createServer("pg"), createServer("slow")
		user := createUser("app")
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		issuedBy := func(authority *ca.Authority) bool {
			GinkgoHelper()
			pair := currentCertificate(getSecret("app"))
			return pair.Leaf.CheckSignatureFrom(authority.Certificate) == nil
		}
		sync := func() {
			GinkgoHelper()
			Expect(access.ClientCA.Sync(ctx)).To(Succeed())
			Expect(k8sClient.Get(ctx, caKey(), secret)).To(Succeed())
		}

		By("generating the next CA once per request")
		secret.Annotations = map[string]string{annotationRotateCA: "1"}
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		sync()
		Expect(secret.Data).To(HaveKey("next.key"))
		// The test server only trusts CAs it was started with.
		secret.Data["next.crt"], secret.Data["next.key"] = next.CertPEM, next.KeyPEM
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		sync()
		Expect(secret.Data["next.crt"]).To(Equal(next.CertPEM))
		configMap := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, caKey(), configMap)).To(Succeed())
		Expect(configMap.Data["ca.crt"]).To(And(
			ContainSubstring(string(current.CertPEM)), ContainSubstring(string(next.CertPEM))))

		By("keeping the current CA until the server is confirmed")
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(issuedBy(current)).To(BeTrue())
		Expect(reconcileServer(server)).To(Equal(reasonAvailable))
		Expect(server.Status.ClientCA).To(Equal(current.Fingerprint()))
		Expect(server.Status.NextClientCA).To(Equal(next.Fingerprint()))

		By("using the next CA for the confirmed server only")
		server.Spec.ConfirmedClientCA = server.Status.NextClientCA
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(issuedBy(next)).To(BeTrue())
		Expect(certificateLogin(getSecret("app"))).To(Succeed())
		sync()
		Expect(secret.Data["tls.crt"]).To(Equal(current.CertPEM), "the other server still needs it")

		By("retiring the old CA when all servers are confirmed")
		slow.Spec.ConfirmedClientCA = next.Fingerprint()
		Expect(k8sClient.Update(ctx, slow)).To(Succeed())
		sync()
		Expect(secret.Data["tls.crt"]).To(Equal(next.CertPEM))
		Expect(secret.Data).NotTo(HaveKey("next.crt"))
		before := getSecret("app").ResourceVersion
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret("app").ResourceVersion).To(Equal(before), "certificates of the next CA stay valid")
		sync()
		Expect(secret.Data).NotTo(HaveKey("next.crt"), "the same request must not start another rotation")

		By("refusing a fingerprint that is not one of ours")
		server.Spec.ConfirmedClientCA = current.Fingerprint()
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
	})

	It("leaves a supplied CA alone", func() {
		deleteServers()
		secret := supplyCA(nil)
		secret.Annotations = map[string]string{annotationRotateCA: "1"}
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		version := secret.ResourceVersion
		Expect(access.ClientCA.Sync(ctx)).To(Succeed())
		Expect(k8sClient.Get(ctx, caKey(), secret)).To(Succeed())
		Expect(secret.ResourceVersion).To(Equal(version))
		Expect(k8sClient.Get(ctx, caKey(), &corev1.ConfigMap{})).To(Succeed())
	})
})
