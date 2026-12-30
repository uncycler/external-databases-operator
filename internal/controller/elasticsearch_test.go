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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/engine/elasticsearch"
	"github.com/uncycler/external-databases-operator/test/elasticsearchserver"
)

var _ = Describe("Elasticsearch", func() {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	var (
		namespace string
		now       time.Time
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
	)

	createServer := func(methods ...externaldatabasesv1alpha1.AuthMethod) {
		GinkgoHelper()
		running := elasticServer
		authority := authorityOf(running.CA)
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(running.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(elasticsearchserver.Password)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ClientCAName},
				Data: map[string][]byte{"tls.crt": authority.CertPEM, "tls.key": authority.KeyPEM}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db"},
			Spec: externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    externaldatabasesv1alpha1.EngineElasticsearch,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: running.Host, Port: &running.Port}},
				TLS: &externaldatabasesv1alpha1.ServerTLS{
					CARef: &externaldatabasesv1alpha1.CAReference{Kind: "ConfigMap", Name: "db-ca"},
				},
				Admin: externaldatabasesv1alpha1.AdminAccess{
					Username: elasticsearchserver.AdminUser, AuthMethod: password,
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
				Elasticsearch: &externaldatabasesv1alpha1.ElasticsearchUser{
					Indices: []externaldatabasesv1alpha1.ElasticsearchIndexGrant{{
						Patterns: []externaldatabasesv1alpha1.ElasticsearchPattern{"shop-*"},
						Access:   externaldatabasesv1alpha1.AccessReadWrite,
					}},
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
		return elasticsearch.Engine{}.CheckLogin(ctx, cfg)
	}

	BeforeEach(func() {
		namespace = newNamespace()
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
	})

	It("manages a user with a certificate, then with a password", func() {
		createServer(mtls, password)
		Expect(reconcileServer()).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)

		user := createUser()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		withCertificate := getSecret()
		Expect(withCertificate.Data).NotTo(HaveKey("password"))
		Expect(string(withCertificate.Data["type"])).To(Equal("elasticsearch"))
		Expect(string(withCertificate.Data["uri"])).To(Equal("https://" +
			string(withCertificate.Data["host"]) + ":" + string(withCertificate.Data["port"])))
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
		Expect(uri.Scheme).To(Equal("https"))
		Expect(uri.Path).To(BeEmpty())

		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(login(first)).NotTo(Succeed())
		Expect(login(second)).To(Succeed())

		By("moving back to a certificate, which must end the password")
		user.Spec.AuthMethod = mtls
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(second)).NotTo(Succeed())
		Expect(login(getSecret())).To(Succeed())

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		code, _, err := elasticServer.Do(ctx, "GET", "/_security/role/"+user.Status.Username, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(code).To(Equal(404))
	})

	It("refuses the settings of another engine", func() {
		createServer(password)
		user := createUser()
		user.Spec.Elasticsearch, user.Spec.MySQL = nil, &externaldatabasesv1alpha1.MySQLUser{}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
	})
})
