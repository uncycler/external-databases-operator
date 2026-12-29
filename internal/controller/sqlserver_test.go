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
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"net/url"
	"slices"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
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
	"github.com/uncycler/external-databases-operator/test/sqlserver"
)

// azureStub stands in for Azure SQL Database, which has its own tests, and takes note of what it is asked.
type azureStub struct {
	engine.Engine
	users     []engine.User
	databases []engine.Database
	// searched has the databases in which users were looked for: when they were created, then dropped.
	searched [][]string
	// before runs before a user is created.
	before func()
}

func (s *azureStub) EnsureDatabase(_ context.Context, _ engine.Config, db engine.Database) (engine.DatabaseState, error) {
	s.databases = append(s.databases, db)
	return engine.DatabaseState{}, nil
}

func (s *azureStub) EnsureUser(_ context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	if s.before != nil {
		s.before()
	}
	s.users = append(s.users, user)
	s.searched = append(s.searched, cfg.UserDatabases)
	return engine.UserState{}, nil
}

func (s *azureStub) DropUsers(_ context.Context, cfg engine.Config, _, _ string) ([]string, error) {
	s.searched = append(s.searched, cfg.UserDatabases)
	return nil, nil
}

var _ = Describe("SQL Server", func() {
	const password, entra = externaldatabasesv1alpha1.AuthMethodPassword, externaldatabasesv1alpha1.AuthMethodEntraID
	const clientID = "00112233-4455-6677-8899-AABBCCDDEEFF"
	var (
		namespace string
		access    ServerAccess
		server    *externaldatabasesv1alpha1.DatabaseServer
	)

	createServer := func(kind externaldatabasesv1alpha1.Engine, methods ...externaldatabasesv1alpha1.AuthMethod) {
		GinkgoHelper()
		for _, obj := range []client.Object{
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-ca"},
				Data: map[string]string{"ca.crt": string(sqlServer.CA.PEM)}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db-admin"},
				Data: map[string][]byte{"password": []byte(sqlserver.Password)}},
		} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "db"},
			Spec: externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    kind,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: sqlServer.Host, Port: &sqlServer.Port}},
				TLS: &externaldatabasesv1alpha1.ServerTLS{
					CARef: &externaldatabasesv1alpha1.CAReference{Kind: "ConfigMap", Name: "db-ca"},
				},
				Admin: externaldatabasesv1alpha1.AdminAccess{
					Username: sqlserver.AdminUser, AuthMethod: password,
					SecretRef: &externaldatabasesv1alpha1.AdminSecretReference{Name: "db-admin"},
				},
				AuthMethods: methods,
			},
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
	}
	// The databases of all tests are on the same server, so they are named after the namespace.
	createDatabase := func(name string, native *externaldatabasesv1alpha1.SQLServerDatabase) *externaldatabasesv1alpha1.Database {
		GinkgoHelper()
		db := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{
					Name: namespace + "-" + name, DeletionPolicy: externaldatabasesv1alpha1.DeletionPolicyDelete, SQLServer: native,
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
	createUser := func(change func(*externaldatabasesv1alpha1.DatabaseUserSpec)) *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec:       externaldatabasesv1alpha1.DatabaseUserSpec{ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "db"}},
		}
		change(&user.Spec)
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		return user
	}
	reconcileUser := func(user *externaldatabasesv1alpha1.DatabaseUser) string {
		GinkgoHelper()
		reconciler := &DatabaseUserReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50), Now: time.Now}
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
	grant := func(name string, level externaldatabasesv1alpha1.AccessLevel) externaldatabasesv1alpha1.DatabaseGrant {
		return externaldatabasesv1alpha1.DatabaseGrant{
			DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: name}, Access: level,
		}
	}
	// run uses the URI and the CA of a Secret, like an application.
	run := func(secret *corev1.Secret, statements ...string) error {
		GinkgoHelper()
		params, err := msdsn.Parse(string(secret.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(params.Encryption).To(Equal(msdsn.Encryption(msdsn.EncryptionRequired)))
		Expect(params.TrustServerCertificate).To(BeFalse())
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM(secret.Data["ca.crt"])).To(BeTrue())
		params.TLSConfig = &tls.Config{RootCAs: roots, ServerName: params.Host, MinVersion: tls.VersionTLS12, DynamicRecordSizingDisabled: true}
		db := sql.OpenDB(mssql.NewConnectorConfig(params))
		defer func() { _ = db.Close() }()
		for _, statement := range statements {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return nil
	}

	BeforeEach(func() {
		namespace = newNamespace()
		access = testAccess(namespace)
	})

	It("manages databases, and a user with a password", func() {
		createServer(externaldatabasesv1alpha1.EngineSQLServer, password)
		reconciler := &DatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)

		shop := createDatabase("shop", &externaldatabasesv1alpha1.SQLServerDatabase{Collation: "Latin1_General_100_CI_AS"})
		Expect(reconcileDatabase(shop)).To(Equal(reasonAvailable), "%+v", shop.Status.Conditions)
		stock := createDatabase("stock", nil)
		Expect(reconcileDatabase(stock)).To(Equal(reasonAvailable), "%+v", stock.Status.Conditions)
		inStock := externaldatabasesv1alpha1.DatabaseReference{Name: "stock"}
		Expect(sqlServer.Exec(ctx, stock.Status.DatabaseName, "CREATE TABLE items (i int)", "CREATE TABLE prices (i int)",
			"CREATE ROLE pricing", "GRANT SELECT ON prices TO pricing")).To(Succeed())

		user := createUser(func(spec *externaldatabasesv1alpha1.DatabaseUserSpec) {
			spec.Grants = []externaldatabasesv1alpha1.DatabaseGrant{grant("shop", externaldatabasesv1alpha1.AccessOwner)}
			spec.SQLServer = &externaldatabasesv1alpha1.SQLServerUser{
				Roles: []externaldatabasesv1alpha1.SQLServerRole{{DatabaseRef: inStock, Role: "pricing"}},
				Grants: []externaldatabasesv1alpha1.SQLServerGrant{{
					DatabaseRef: inStock, Schema: "dbo", Objects: []string{"items"},
					Permissions: []externaldatabasesv1alpha1.SQLServerPermission{"INSERT"},
				}},
			}
		})
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		Expect(user.Status.Databases).To(BeEmpty())
		first := getSecret()
		Expect(string(first.Data["type"])).To(Equal("sqlserver"))
		Expect(string(first.Data["database"])).To(Equal(shop.Status.DatabaseName))
		Expect(string(first.Data["username"])).To(Equal(user.Status.Username))
		Expect(string(first.Data["password"])).To(MatchRegexp(`^[A-Z2-7]{26}-a1$`))
		stockTable := func(name string) string { return "[" + stock.Status.DatabaseName + "].dbo." + name }
		Expect(run(first, "CREATE TABLE orders (i int)", "INSERT orders VALUES (1)",
			"INSERT "+stockTable("items")+" VALUES (1)", "SELECT i FROM "+stockTable("prices"))).To(Succeed())
		Expect(run(first, "SELECT i FROM "+stockTable("items"))).NotTo(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret().ResourceVersion).To(Equal(first.ResourceVersion))

		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := getSecret()
		Expect(run(first, "SELECT 1")).NotTo(Succeed())
		Expect(run(second, "SELECT 1")).To(Succeed())

		By("changing the name, which replaces the user")
		user.Spec.Username = namespace + "-renamed"
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		Expect(run(second, "SELECT 1")).NotTo(Succeed())
		third := getSecret()
		Expect(run(third, "SELECT i FROM orders")).To(Succeed())

		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(run(third, "SELECT 1")).NotTo(Succeed())
		for _, db := range []*externaldatabasesv1alpha1.Database{shop, stock} {
			name := db.Status.DatabaseName
			Expect(k8sClient.Delete(ctx, db)).To(Succeed())
			Expect(reconcileDatabase(db)).To(Equal("gone"))
			Expect(sqlServer.Exec(ctx, name, "SELECT 1")).NotTo(Succeed())
		}
	})

	It("refuses the settings of Azure, and of other engines", func() {
		createServer(externaldatabasesv1alpha1.EngineSQLServer, password)
		db := createDatabase("shop", &externaldatabasesv1alpha1.SQLServerDatabase{ServiceObjective: "S0"})
		Expect(reconcileDatabase(db)).To(Equal(reasonInvalidConfiguration), "%+v", db.Status.Conditions)
		user := createUser(func(spec *externaldatabasesv1alpha1.DatabaseUserSpec) {
			spec.MySQL = &externaldatabasesv1alpha1.MySQLUser{}
		})
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
	})

	It("gives an identity access to Azure SQL Database", func() {
		stub := &azureStub{}
		access.Engines[externaldatabasesv1alpha1.EngineAzureSQLDatabase] = stub
		createServer(externaldatabasesv1alpha1.EngineAzureSQLDatabase, entra)
		size := externaldatabasesv1alpha1.SQLServerDatabase{ServiceObjective: "S0", MaxSize: "250GB"}
		shop := createDatabase("shop", &size)
		Expect(reconcileDatabase(shop)).To(Equal(reasonAvailable), "%+v", shop.Status.Conditions)
		Expect(stub.databases[0].AzureSQL).To(Equal(engine.AzureSQLResources{ServiceObjective: "S0", MaxSize: "250GB"}))
		stock := createDatabase("stock", &externaldatabasesv1alpha1.SQLServerDatabase{ElasticPool: "pool"})
		Expect(reconcileDatabase(stock)).To(Equal(reasonAvailable), "%+v", stock.Status.Conditions)
		Expect(stub.databases[1].AzureSQL).To(Equal(engine.AzureSQLResources{ElasticPool: "pool"}))
		inShop, inStock := []string{shop.Status.DatabaseName}, []string{stock.Status.DatabaseName}

		user := createUser(func(spec *externaldatabasesv1alpha1.DatabaseUserSpec) {
			spec.Grants = []externaldatabasesv1alpha1.DatabaseGrant{grant("shop", externaldatabasesv1alpha1.AccessReadOnly)}
		})
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
		Expect(stub.users).To(BeEmpty())

		user.Spec.EntraID = &externaldatabasesv1alpha1.EntraIdentity{ClientID: clientID}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		var recorded []string
		stub.before = func() {
			current := &externaldatabasesv1alpha1.DatabaseUser{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(user), current)).To(Succeed())
			recorded = current.Status.Databases
		}
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		const lowerID = "00112233-4455-6677-8899-aabbccddeeff"
		Expect(stub.users[0].EntraClientID).To(Equal(lowerID))
		Expect(recorded).To(Equal(inShop), "the databases are recorded before the access is given")
		Expect(user.Status.Databases).To(Equal(inShop))
		Expect(user.Status.AuthMethod).To(Equal(entra))
		condition := meta.FindStatusCondition(user.Status.Conditions, externaldatabasesv1alpha1.ConditionAuthenticated)
		Expect(condition.Status).To(Equal(metav1.ConditionUnknown))
		secret := getSecret()
		Expect(secret.Data).NotTo(Or(HaveKey("password"), HaveKey("tls.crt"), HaveKey("tls.key")))
		Expect(string(secret.Data["username"])).To(Equal(lowerID))
		uri, err := url.Parse(string(secret.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(uri.User.String()).To(Equal(lowerID))
		Expect(uri.Query()).To(Equal(url.Values{
			"database": inShop, "encrypt": {"true"}, "fedauth": {"ActiveDirectoryWorkloadIdentity"},
		}))

		By("moving to another database, which needs a look in both")
		user.Spec.Grants[0].DatabaseRef.Name = "stock"
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		stub.searched = nil
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		both := slices.Concat(inShop, inStock)
		Expect(recorded).To(Equal(both))
		Expect(stub.searched).To(Equal([][]string{both, both}))
		Expect(user.Status.Databases).To(Equal(inStock))

		By("removing the last database")
		user.Spec.Grants = nil
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
		Expect(stub.users[len(stub.users)-1].Access).To(BeEmpty())
		Expect(user.Status.Databases).To(Equal(inStock))

		stub.searched = nil
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(stub.searched).To(Equal([][]string{inStock}))
	})

	DescribeTable("the URI", func(change func(*credentials), want string) {
		creds := credentials{
			server: &externaldatabasesv1alpha1.DatabaseServerSpec{
				Engine:    externaldatabasesv1alpha1.EngineSQLServer,
				Endpoints: []externaldatabasesv1alpha1.Endpoint{{Host: "sql.example.com"}},
			},
			username: "ns-app", password: "secret", database: "shop", maintenance: "master",
		}
		change(&creds)
		data, err := creds.data(nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(data["uri"])).To(Equal(want))
		_, err = msdsn.Parse(want)
		Expect(err).NotTo(HaveOccurred())
	},
		Entry("with a password", func(*credentials) {}, "sqlserver://ns-app:secret@sql.example.com:1433?database=shop&encrypt=true"),
		Entry("without a database", func(c *credentials) { c.database = "" }, "sqlserver://ns-app:secret@sql.example.com:1433?encrypt=true"),
		Entry("without verification", func(c *credentials) {
			c.server.TLS = &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureSkipVerify}
		}, "sqlserver://ns-app:secret@sql.example.com:1433?database=shop&encrypt=true&trustServerCertificate=true"),
		Entry("without TLS", func(c *credentials) {
			c.server.TLS = &externaldatabasesv1alpha1.ServerTLS{Insecure: externaldatabasesv1alpha1.InsecureDisableTLS}
		}, "sqlserver://ns-app:secret@sql.example.com:1433?database=shop&encrypt=disable"),
	)
})
