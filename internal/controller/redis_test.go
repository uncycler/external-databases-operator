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
	"github.com/uncycler/external-databases-operator/internal/engine/redis"
	"github.com/uncycler/external-databases-operator/test/redisserver"
)

var _ = Describe("Redis and Valkey", func() {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	var (
		namespace string
		now       time.Time
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
	)

	createServer := func(kind externaldatabasesv1alpha1.Engine, methods ...externaldatabasesv1alpha1.AuthMethod) {
		GinkgoHelper()
		running := redisServer
		if kind == externaldatabasesv1alpha1.EngineValkey {
			running = valkeyServer
		}
		authority := authorityOf(running.CA)
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(running.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(redisserver.Password)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ClientCAName},
				Data: map[string][]byte{"tls.crt": authority.CertPEM, "tls.key": authority.KeyPEM}},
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
					Username: redisserver.AdminUser, AuthMethod: password,
					SecretRef: &externaldatabasesv1alpha1.AdminSecretReference{Name: "db-admin"},
				},
				AuthMethods: methods,
			},
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
	}
	reconcileServer := func() string {
		GinkgoHelper()
		reconciler := &DatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		return readyReason(server.Status.Conditions)
	}
	createUser := func() *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: externaldatabasesv1alpha1.DatabaseUserSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				Redis: &externaldatabasesv1alpha1.RedisUser{
					Access: externaldatabasesv1alpha1.AccessReadWrite, Keys: []externaldatabasesv1alpha1.RedisPattern{"shop:*"},
				},
			},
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
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		if err := k8sClient.Get(ctx, key, user); apierrors.IsNotFound(err) {
			return "gone"
		} else {
			Expect(err).NotTo(HaveOccurred())
		}
		return readyReason(user.Status.Conditions)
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
			Endpoints: []engine.Endpoint{{Host: string(secret.Data["host"]), Port: *server.Spec.Endpoints[0].Port}},
			TLS:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			Username:  string(secret.Data["username"]), Password: string(secret.Data["password"]),
		}
		if key := secret.Data["tls.key"]; key != nil {
			pair, err := tls.X509KeyPair(secret.Data["tls.crt"], key)
			Expect(err).NotTo(HaveOccurred())
			cfg.TLS.Certificates = []tls.Certificate{pair}
		}
		return redis.Engine{}.CheckLogin(ctx, cfg)
	}

	BeforeEach(func() {
		namespace = newNamespace()
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
	})

	DescribeTable("manages a user with a certificate, then with a password", func(kind externaldatabasesv1alpha1.Engine) {
		createServer(kind, mtls, password)
		Expect(reconcileServer()).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)
		Expect(server.Status.Conditions).To(HaveLen(3))

		user := createUser()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		withCertificate := getSecret()
		Expect(withCertificate.Data).NotTo(HaveKey("password"))
		Expect(string(withCertificate.Data["type"])).To(Equal(strings.ToLower(string(kind))))
		Expect(login(withCertificate)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret().ResourceVersion).To(Equal(withCertificate.ResourceVersion))

		user.Spec.AuthMethod = password
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		first := getSecret()
		Expect(login(first)).To(Succeed())
		uri, err := url.Parse(string(first.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(uri.Scheme).To(Equal("rediss"))
		Expect(uri.Path).To(BeEmpty())
		Expect(uri.User.Username()).To(Equal(user.Status.Username))

		By("accepting two passwords for an hour")
		now = now.Add(2 * time.Hour)
		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(second.Data["password"]).NotTo(Equal(first.Data["password"]))
		Expect(login(first)).To(Succeed())
		Expect(login(second)).To(Succeed())
		now = now.Add(time.Hour)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(first)).NotTo(Succeed())
		Expect(login(second)).To(Succeed())

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(login(second)).NotTo(Succeed())
	},
		Entry("on Redis", externaldatabasesv1alpha1.EngineRedis),
		Entry("on Valkey", externaldatabasesv1alpha1.EngineValkey),
	)

	It("refuses databases and grants on them", func() {
		createServer(externaldatabasesv1alpha1.EngineRedis, password)
		db := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shop"},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef:          externaldatabasesv1alpha1.ServerReference{Name: "db"},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{DeletionPolicy: externaldatabasesv1alpha1.DeletionPolicyDelete},
			},
		}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		databases := &DatabaseReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50)}
		request := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)}
		_, err := databases.Reconcile(ctx, request)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, request.NamespacedName, db)).To(Succeed())
		Expect(readyReason(db.Status.Conditions)).To(Equal(reasonNotAllowed))
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		_, err = databases.Reconcile(ctx, request)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, request.NamespacedName, db)).NotTo(Succeed())

		user := createUser()
		user.Spec.Grants = []externaldatabasesv1alpha1.DatabaseGrant{{
			DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"}, Access: externaldatabasesv1alpha1.AccessOwner,
		}}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
	})

	It("reports a server that anyone can use, and refuses certificates there", Serial, func() {
		createServer(externaldatabasesv1alpha1.EngineRedis, password)
		_, err := redisServer.Do(ctx, "ACL", "SETUSER", "default", "on", "nopass", "+@all")
		Expect(err).NotTo(HaveOccurred())
		closeDefault := func() {
			GinkgoHelper()
			_, err := redisServer.Do(ctx, "ACL", "SETUSER", "default", "off", "resetpass", "-@all")
			Expect(err).NotTo(HaveOccurred())
		}
		DeferCleanup(closeDefault)

		Expect(reconcileServer()).To(Equal(reasonAvailable))
		Expect(meta.FindStatusCondition(server.Status.Conditions, "Insecure").Reason).To(Equal(reasonOpenDefaultUser))

		server.Spec.AuthMethods = append(server.Spec.AuthMethods, mtls)
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileServer()).To(Equal(reasonUnsupportedServer))
		Expect(meta.FindStatusCondition(server.Status.Conditions, "Insecure")).NotTo(BeNil(), "it is still open")
		Expect(reconcileUser(createUser())).To(Equal(reasonUnsupportedServer))

		closeDefault()
		Expect(reconcileServer()).To(Equal(reasonAvailable))
		Expect(meta.FindStatusCondition(server.Status.Conditions, "Insecure")).To(BeNil())
	})
})

var _ = Describe("The Secret of a user on several nodes", func() {
	It("lists every endpoint", func() {
		port := int32(7000)
		data, err := credentials{
			server: &externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    externaldatabasesv1alpha1.EngineRedis,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: "a", Port: &port}, {Host: "b"}, {Host: "::1"}},
				TLS:       &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureDisableTLS},
			},
			username: "app", password: "secret",
		}.data(nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data["endpoints"])).To(Equal("a:7000,b:6379,[::1]:6379"))
		Expect(string(data["uri"])).To(Equal("redis://app:secret@a:7000"))
	})
})
