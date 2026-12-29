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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/mongoserver"
)

var _ = Describe("MongoDB", func() {
	const mtls, password = externaldatabasesv1alpha1.AuthMethodMTLS, externaldatabasesv1alpha1.AuthMethodPassword
	var (
		namespace string
		now       time.Time
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
	)

	createServer := func(kind externaldatabasesv1alpha1.Engine, methods ...externaldatabasesv1alpha1.AuthMethod) {
		GinkgoHelper()
		running := mongoServer
		authority := authorityOf(running.CA)
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(running.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(mongoserver.Password)}},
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
					Username: mongoserver.AdminUser, AuthMethod: password,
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
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: externaldatabasesv1alpha1.DatabaseUserSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				Grants: []externaldatabasesv1alpha1.DatabaseGrant{{
					DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"},
					Access:      externaldatabasesv1alpha1.AccessReadWrite,
				}},
				MongoDB: &externaldatabasesv1alpha1.MongoDBUser{
					Roles: []externaldatabasesv1alpha1.MongoDBRole{{Role: "read", Database: "catalog"}},
					Privileges: []externaldatabasesv1alpha1.MongoDBPrivilege{{
						Database: "stock", Collection: "items", Actions: []externaldatabasesv1alpha1.MongoDBAction{"find"},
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
	// login uses the URI and the files of a Secret, like an application. It writes to a database.
	login := func(secret *corev1.Secret, database string) error {
		GinkgoHelper()
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM(secret.Data["ca.crt"])).To(BeTrue())
		cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		if combined := secret.Data["tls.pem"]; combined != nil {
			pair, err := tls.X509KeyPair(combined, combined)
			Expect(err).NotTo(HaveOccurred())
			cfg.Certificates = []tls.Certificate{pair}
		}
		opts := options.Client().ApplyURI(string(secret.Data["uri"])).SetTLSConfig(cfg)
		connection, err := mongo.Connect(opts)
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = connection.Disconnect(ctx) }()
		_, err = connection.Database(database).Collection("orders").InsertOne(ctx, bson.D{{Key: "a", Value: 1}})
		return err
	}

	BeforeEach(func() {
		namespace = newNamespace()
		now = time.Now().Truncate(time.Second)
		access = testAccess(namespace)
		access.ClientCA.Now = func() time.Time { return now }
	})

	It("manages a database, and a user with a certificate, then with a password", func() {
		createServer(externaldatabasesv1alpha1.EngineMongoDB, mtls, password)
		Expect(reconcileServer()).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)

		db := createDatabase()
		Expect(reconcileDatabase(db)).To(Equal(reasonAvailable), "%+v", db.Status.Conditions)
		message := func() string {
			return meta.FindStatusCondition(db.Status.Conditions, externaldatabasesv1alpha1.ConditionReady).Message
		}
		Expect(message()).To(ContainSubstring("when data is first written"))

		user := createUser()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		withCertificate := getSecret()
		Expect(withCertificate.Data).NotTo(HaveKey("password"))
		Expect(string(withCertificate.Data["type"])).To(Equal("mongodb"))
		Expect(string(withCertificate.Data["database"])).To(Equal(namespace))
		Expect(string(withCertificate.Data["username"])).To(Equal(engine.MongoDBSubject(user.Status.Username).String()))
		Expect(login(withCertificate, namespace)).To(Succeed())
		Expect(login(withCertificate, "catalog")).NotTo(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret().ResourceVersion).To(Equal(withCertificate.ResourceVersion))
		Expect(reconcileDatabase(db)).To(Equal(reasonAvailable))
		Expect(message()).To(Equal("The database matches the resource"))

		user.Spec.AuthMethod = password
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		first := getSecret()
		Expect(first.Data).NotTo(HaveKey("tls.pem"))
		Expect(string(first.Data["username"])).To(Equal(user.Status.Username))
		Expect(login(first, namespace)).To(Succeed())
		Expect(login(withCertificate, namespace)).NotTo(Succeed())

		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(login(first, namespace)).NotTo(Succeed())
		Expect(login(second, namespace)).To(Succeed())

		By("moving back to a certificate, which must end the password")
		user.Spec.AuthMethod = mtls
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(login(second, namespace)).NotTo(Succeed())
		third := getSecret()
		Expect(login(third, namespace)).To(Succeed())

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(login(third, namespace)).NotTo(Succeed())
		Expect(k8sClient.Delete(ctx, db)).To(Succeed())
		Expect(reconcileDatabase(db)).To(Equal("gone"))
		answer, err := mongoServer.Run(ctx, namespace, bson.D{{Key: "count", Value: "orders"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(answer["n"]).To(BeEquivalentTo(0))
	})

	It("refuses a certificate that would open the admin account of a MongoDB server", func() {
		createServer(externaldatabasesv1alpha1.EngineMongoDB, mtls)
		user := createUser()
		user.Spec.Grants = nil
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		server.Spec.Admin.Username = engine.MongoDBSubject(username(user, externaldatabasesv1alpha1.EngineMongoDB)).String()
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonUsernameConflict), "%+v", user.Status.Conditions)
	})

	It("refuses users on Cosmos DB, and the settings of another engine", func() {
		createServer(externaldatabasesv1alpha1.EngineCosmosDB, password)
		user := createUser()
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
		user.Spec.MongoDB, user.Spec.Grants = nil, nil
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonNotAllowed), "%+v", user.Status.Conditions)
	})

	DescribeTable("the URI", func(change func(*credentials), want string) {
		creds := credentials{
			server: &externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    externaldatabasesv1alpha1.EngineMongoDB,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: "a.example.com"}},
			},
			username: "ns-app", password: "secret", database: "shop",
		}
		change(&creds)
		data, err := creds.data(nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data["uri"])).To(Equal(want))
		_, hasPort := data["port"]
		Expect(hasPort).To(Equal(!strings.Contains(want, "+srv")))
		if hasPort {
			Expect(options.Client().ApplyURI(want).Validate()).To(Succeed()) // the driver looks up the others
		}
	},
		Entry("with a password", func(*credentials) {},
			"mongodb://ns-app:secret@a.example.com:27017/shop?authMechanism=SCRAM-SHA-256&authSource=admin&tls=true"),
		Entry("with a certificate, without a database", func(c *credentials) { c.password, c.database = "", "" },
			"mongodb://a.example.com:27017/?authMechanism=MONGODB-X509&authSource=%24external&tls=true"),
		Entry("with a replica set", func(c *credentials) {
			c.server.Endpoints = append(c.server.Endpoints, externaldatabasesv1alpha1.Endpoint{Host: "b.example.com", Port: new(int32(1))})
			c.server.MongoDB = &externaldatabasesv1alpha1.MongoDBServer{ReplicaSet: "rs0"}
		}, "mongodb://ns-app:secret@a.example.com:27017,b.example.com:1/shop"+
			"?authMechanism=SCRAM-SHA-256&authSource=admin&replicaSet=rs0&tls=true"),
		Entry("without verification", func(c *credentials) {
			c.server.TLS = &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureSkipVerify}
		}, "mongodb://ns-app:secret@a.example.com:27017/shop"+
			"?authMechanism=SCRAM-SHA-256&authSource=admin&tls=true&tlsInsecure=true"),
		Entry("without TLS", func(c *credentials) {
			c.server.TLS = &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureDisableTLS}
		}, "mongodb://ns-app:secret@a.example.com:27017/shop?authMechanism=SCRAM-SHA-256&authSource=admin&tls=false"),
		Entry("on Amazon DocumentDB", func(c *credentials) { c.server.Engine = externaldatabasesv1alpha1.EngineAmazonDocumentDB },
			"mongodb://ns-app:secret@a.example.com:27017/shop?authSource=admin&retryWrites=false&tls=true"),
		Entry("on Azure DocumentDB", func(c *credentials) {
			c.server.Engine = externaldatabasesv1alpha1.EngineAzureDocumentDB
			c.server.MongoDB = &externaldatabasesv1alpha1.MongoDBServer{SRV: true}
		}, "mongodb+srv://ns-app:secret@a.example.com/shop"+
			"?authMechanism=SCRAM-SHA-256&authSource=admin&retryWrites=false&tls=true"),
	)
})
