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
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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
	"github.com/uncycler/external-databases-operator/test/clickhouseserver"
)

var _ = Describe("ClickHouse", func() {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	var (
		namespace string
		now       time.Time
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
	)

	createServer := func(methods ...externaldatabasesv1alpha1.AuthMethod) {
		GinkgoHelper()
		running := clickHouse
		authority := authorityOf(running.CA)
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(running.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(clickhouseserver.Password)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: ClientCAName},
				Data: map[string][]byte{"tls.crt": authority.CertPEM, "tls.key": authority.KeyPEM}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db"},
			Spec: externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    externaldatabasesv1alpha1.EngineClickHouse,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: running.Host, Port: &running.Port}},
				TLS: &externaldatabasesv1alpha1.ServerTLS{
					CARef: &externaldatabasesv1alpha1.CAReference{Kind: "ConfigMap", Name: "db-ca"},
				},
				Admin: externaldatabasesv1alpha1.AdminAccess{
					Username: clickhouseserver.AdminUser, AuthMethod: password,
					SecretRef: &externaldatabasesv1alpha1.AdminSecretReference{Name: "db-admin"},
				},
				AuthMethods: methods,
				ClickHouse:  &externaldatabasesv1alpha1.ClickHouseServer{NativePort: &running.NativePort},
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
	// The databases of all tests are on the same server, so they are named after the namespace.
	createDatabase := func() *externaldatabasesv1alpha1.Database {
		GinkgoHelper()
		db := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shop"},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{
					Name: namespace, DeletionPolicy: externaldatabasesv1alpha1.DeletionPolicyDelete,
				},
			},
		}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		return db
	}
	reconcileDatabase := func(db *externaldatabasesv1alpha1.Database) string {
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
	createUser := func() *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		shop := externaldatabasesv1alpha1.DatabaseReference{Name: "shop"}
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: externaldatabasesv1alpha1.DatabaseUserSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				Grants: []externaldatabasesv1alpha1.DatabaseGrant{{
					DatabaseRef: shop, Access: externaldatabasesv1alpha1.AccessReadWrite,
				}},
				ClickHouse: &externaldatabasesv1alpha1.ClickHouseUser{
					Grants: []externaldatabasesv1alpha1.ClickHouseGrant{{
						DatabaseRef: shop, Tables: []string{"events"},
						Privileges: []externaldatabasesv1alpha1.ClickHousePrivilege{"CREATE TABLE", "TRUNCATE"},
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
	// do uses the URI and the files of a Secret, like an application.
	do := func(secret *corev1.Secret, statement string) (int, string) {
		GinkgoHelper()
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM(secret.Data["ca.crt"])).To(BeTrue())
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
		defer transport.CloseIdleConnections()
		address, err := url.Parse(string(secret.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(address.Scheme).To(Equal("https"))
		request, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://"+address.Host+"/?database="+strings.TrimPrefix(address.Path, "/"), strings.NewReader(statement))
		Expect(err).NotTo(HaveOccurred())
		request.Header.Set("X-ClickHouse-User", address.User.Username())
		if key := secret.Data["tls.key"]; key != nil {
			pair, err := tls.X509KeyPair(secret.Data["tls.crt"], key)
			Expect(err).NotTo(HaveOccurred())
			transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
			request.Header.Set("X-ClickHouse-SSL-Certificate-Auth", "on")
		} else {
			secretPassword, _ := address.User.Password()
			request.Header.Set("X-ClickHouse-Key", secretPassword)
		}
		response, err := (&http.Client{Transport: transport}).Do(request)
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = response.Body.Close() }()
		answer, err := io.ReadAll(response.Body)
		Expect(err).NotTo(HaveOccurred())
		return response.StatusCode, strings.TrimSpace(string(answer))
	}

	BeforeEach(func() {
		namespace = newNamespace()
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
	})

	It("manages a database, and a user with a certificate, then with a password", func() {
		createServer(mtls, password)
		Expect(reconcileServer()).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)
		db := createDatabase()
		Expect(reconcileDatabase(db)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)

		user := createUser()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		withCertificate := getSecret()
		Expect(withCertificate.Data).NotTo(HaveKey("password"))
		Expect(string(withCertificate.Data["type"])).To(Equal("clickhouse"))
		Expect(string(withCertificate.Data["native-uri"])).To(Equal("clickhouse://" + namespace + "-app@" + clickHouse.Host + ":" +
			strconv.Itoa(int(clickHouse.NativePort)) + "/" + namespace + "?secure=true"))
		code, answer := do(withCertificate, "CREATE TABLE events (a Int32) ENGINE = MergeTree ORDER BY a")
		Expect(code).To(Equal(http.StatusOK), answer)
		code, answer = do(withCertificate, "CREATE TABLE others (a Int32) ENGINE = MergeTree ORDER BY a")
		Expect(code).NotTo(Equal(http.StatusOK), answer)
		code, answer = do(withCertificate, "SELECT currentUser(), currentDatabase()")
		Expect(code).To(Equal(http.StatusOK))
		Expect(answer).To(Equal(namespace + "-app\t" + namespace))
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret().ResourceVersion).To(Equal(withCertificate.ResourceVersion))

		user.Spec.AuthMethod = password
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		first := getSecret()
		code, _ = do(first, "SELECT 1")
		Expect(code).To(Equal(http.StatusOK))
		code, _ = do(withCertificate, "SELECT 1")
		Expect(code).To(Equal(http.StatusForbidden))

		By("changing the password, which leaves pods an hour to read the new one")
		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(second.Data["password"]).NotTo(Equal(first.Data["password"]))
		for _, secret := range []*corev1.Secret{first, second} {
			code, _ = do(secret, "SELECT 1")
			Expect(code).To(Equal(http.StatusOK))
		}
		now = now.Add(passwordOverlap + time.Second)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		code, _ = do(first, "SELECT 1")
		Expect(code).To(Equal(http.StatusForbidden))
		code, _ = do(second, "SELECT 1")
		Expect(code).To(Equal(http.StatusOK))

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		Expect(reconcileDatabase(db)).To(Equal("gone"))
		left, err := clickHouse.Do(ctx, "SELECT (SELECT count() FROM system.users WHERE startsWith(name, '"+namespace+
			"')) + (SELECT count() FROM system.databases WHERE name = '"+namespace+"')")
		Expect(err).NotTo(HaveOccurred())
		Expect(left).To(Equal("0"))
	})

	It("reports a cluster that the server does not know", func() {
		createServer(password)
		server.Spec.ClickHouse.Cluster = "nope"
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileServer()).To(Equal(reasonUnsupportedServer), "%+v", server.Status.Conditions)
	})

	It("refuses the settings of another engine", func() {
		createServer(password)
		db := createDatabase()
		Expect(reconcileDatabase(db)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
		user := createUser()
		user.Spec.ClickHouse, user.Spec.MySQL = nil, &externaldatabasesv1alpha1.MySQLUser{}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
	})

	DescribeTable("the addresses in a Secret", func(
		insecure externaldatabasesv1alpha1.InsecureMode, uri, native string,
	) {
		native9440 := int32(9440)
		c := credentials{username: "app", password: "pw", database: "shop", server: &externaldatabasesv1alpha1.DatabaseServerSpec{
			Engine: externaldatabasesv1alpha1.EngineClickHouse, Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: "ch"}},
			TLS:        &externaldatabasesv1alpha1.ServerTLS{Insecure: insecure},
			ClickHouse: &externaldatabasesv1alpha1.ClickHouseServer{NativePort: &native9440},
		}}
		data, err := c.data(nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data["uri"])).To(Equal(uri))
		Expect(string(data["native-uri"])).To(Equal(native))
	},
		Entry("verified", externaldatabasesv1alpha1.InsecureMode(""),
			"https://app:pw@ch:8443/shop", "clickhouse://app:pw@ch:9440/shop?secure=true"),
		Entry("not verified", externaldatabasesv1alpha1.InsecureSkipVerify,
			"https://app:pw@ch:8443/shop", "clickhouse://app:pw@ch:9440/shop?secure=true&skip_verify=true"),
		Entry("without TLS", externaldatabasesv1alpha1.InsecureDisableTLS,
			"http://app:pw@ch:8123/shop", "clickhouse://app:pw@ch:9440/shop"),
	)
})
