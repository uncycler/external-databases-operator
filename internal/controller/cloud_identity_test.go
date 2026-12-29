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
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	externaldatabasesv1alpha1 "github.com/uncycler/external-databases-operator/api/v1alpha1"
	"github.com/uncycler/external-databases-operator/internal/cloud"
	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/engine/postgresql"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// tokenStub gives the password of the test server as a token, which PostgreSQL cannot tell apart.
type tokenStub struct {
	rds   []cloud.RDSRequest
	entra []cloud.EntraRequest
	err   error
}

func (s *tokenStub) RDS(_ context.Context, request cloud.RDSRequest) (string, error) {
	s.rds = append(s.rds, request)
	return pgserver.Password, s.err
}

func (s *tokenStub) Entra(_ context.Context, request cloud.EntraRequest) (string, error) {
	s.entra = append(s.entra, request)
	return pgserver.Password, s.err
}

// identityStub stands for a server at Azure, and records what it is asked.
type identityStub struct {
	engine.Engine
	users       []engine.User
	credentials []engine.Credentials
	err         error
}

func (s *identityStub) EnsureUser(_ context.Context, _ engine.Config, user engine.User) (engine.UserState, error) {
	s.users = append(s.users, user)
	return engine.UserState{}, nil
}

func (s *identityStub) SetCredentials(_ context.Context, _ engine.Config, _ string, credentials engine.Credentials) error {
	s.credentials = append(s.credentials, credentials)
	return s.err
}

func (s *identityStub) DropUsers(context.Context, engine.Config, string, string) ([]string, error) {
	return nil, nil
}

var _ = Describe("Cloud identities", func() {
	const clientID = "00112233-4455-6677-8899-aabbccddeeff"
	var (
		namespace string
		access    ServerAccess
		tokens    *tokenStub
	)
	BeforeEach(func() {
		namespace = newNamespace()
		tokens = &tokenStub{}
		access = testAccess(newNamespace())
		access.Tokens = tokens
	})
	withAWS := func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
		s.Admin = externaldatabasesv1alpha1.AdminAccess{
			Username: pgserver.AdminUser, AuthMethod: externaldatabasesv1alpha1.AuthMethodAWSIAM,
			AWSIAM: &externaldatabasesv1alpha1.AWSAdminIdentity{Region: "eu-west-3", RoleARN: "arn:aws:iam::123456789012:role/operator"},
		}
	}
	createServer := func(change func(*externaldatabasesv1alpha1.DatabaseServerSpec)) *externaldatabasesv1alpha1.DatabaseServer {
		GinkgoHelper()
		server := &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "pg"}, Spec: validServerSpec(),
		}
		change(&server.Spec)
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		return server
	}
	check := func(server *externaldatabasesv1alpha1.DatabaseServer) string {
		GinkgoHelper()
		reconciler := &DatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(10)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		return readyReason(server.Status.Conditions)
	}
	createUser := func(change func(*externaldatabasesv1alpha1.DatabaseUserSpec)) *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec:       externaldatabasesv1alpha1.DatabaseUserSpec{ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "pg"}},
		}
		change(&user.Spec)
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		return user
	}
	checkUser := func(user *externaldatabasesv1alpha1.DatabaseUser) string {
		GinkgoHelper()
		reconciler := &DatabaseUserReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(50), Now: time.Now}
		key := client.ObjectKeyFromObject(user)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, user)).To(Succeed())
		return readyReason(user.Status.Conditions)
	}

	It("is refused to a DatabaseServer, unless its namespace is listed", func() {
		server := createServer(withAWS)
		Expect(check(server)).To(Equal(reasonNotAllowed))
		Expect(tokens.rds).To(BeEmpty())
		access.IdentityNamespaces = []string{"other", namespace}
		Expect(check(server)).To(Equal(reasonAvailable))
	})

	It("logs in to a cluster-wide server at AWS", func() {
		server := &externaldatabasesv1alpha1.ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "pg-"},
			Spec:       externaldatabasesv1alpha1.ClusterDatabaseServerSpec{DatabaseServerSpec: validServerSpec()},
		}
		withAWS(&server.Spec.DatabaseServerSpec)
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		reconciler := &ClusterDatabaseServerReconciler{ServerAccess: access, Recorder: events.NewFakeRecorder(10)}
		key := client.ObjectKeyFromObject(server)
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, server)).To(Succeed())
		Expect(readyReason(server.Status.Conditions)).To(Equal(reasonAvailable), "%+v", server.Status.Conditions)
		Expect(tokens.rds).To(Equal([]cloud.RDSRequest{{
			Host: pg.Host, Port: pg.Port, Username: pgserver.AdminUser, Region: "eu-west-3", RoleARN: "arn:aws:iam::123456789012:role/operator",
		}}))
	})

	It("manages a user, who never gets the token", func() {
		access.IdentityNamespaces = []string{namespace}
		createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin = externaldatabasesv1alpha1.AdminAccess{
				Username: pgserver.AdminUser, AuthMethod: externaldatabasesv1alpha1.AuthMethodEntraID,
				EntraID: &externaldatabasesv1alpha1.EntraAdminIdentity{ClientID: clientID},
			}
		})
		Expect(checkUser(createUser(func(*externaldatabasesv1alpha1.DatabaseUserSpec) {}))).To(Equal(reasonAvailable))
		Expect(tokens.entra).To(ContainElement(cloud.EntraRequest{Service: cloud.AzureOpenSource, Host: pg.Host, ClientID: clientID}))
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "app"}, secret)).To(Succeed())
		for key, value := range secret.Data {
			Expect(string(value)).NotTo(ContainSubstring(pgserver.Password), key)
		}
	})

	credentialsOf := func(user *externaldatabasesv1alpha1.DatabaseUser) map[string]string {
		GinkgoHelper()
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: user.Status.SecretName}, secret)).To(Succeed())
		result := map[string]string{}
		for key, value := range secret.Data {
			result[key] = string(value)
		}
		return result
	}

	It("moves a user between a password and an identity of AWS", func() {
		access.IdentityNamespaces = []string{namespace}
		const password, iam = externaldatabasesv1alpha1.AuthMethodPassword, externaldatabasesv1alpha1.AuthMethodAWSIAM
		createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			withAWS(s)
			s.AuthMethods = []externaldatabasesv1alpha1.AuthMethod{password, iam}
		})
		user := createUser(func(*externaldatabasesv1alpha1.DatabaseUserSpec) {})
		login := func(password string) error {
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(pg.CA.PEM)
			return postgresql.Engine{}.CheckLogin(ctx, engine.Config{
				Endpoints: []engine.Endpoint{{Host: pg.Host, Port: pg.Port}}, TLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
				Username: user.Status.Username, Password: password, MaintenanceDatabase: "postgres",
			})
		}
		Expect(checkUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		old := credentialsOf(user)["password"]
		Expect(login(old)).To(Succeed())

		user.Spec.AuthMethod = iam
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(checkUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		Expect(login(old)).NotTo(Succeed())
		Expect(user.Status.AuthMethod).To(Equal(iam))
		Expect(user.Status.PasswordChangedAt).To(BeNil())
		Expect(conditionStatus(user.Status.Conditions, externaldatabasesv1alpha1.ConditionAuthenticated)).To(Equal(metav1.ConditionUnknown))
		name := user.Status.Username
		data := credentialsOf(user)
		Expect(data).To(HaveKey("ca.crt"))
		delete(data, "ca.crt")
		address := net.JoinHostPort(pg.Host, strconv.Itoa(int(pg.Port)))
		Expect(data).To(Equal(map[string]string{
			"type": "postgresql", "host": pg.Host, "port": strconv.Itoa(int(pg.Port)), "username": name, "region": "eu-west-3",
			"uri": "postgresql://" + name + "@" + address + "/postgres?sslmode=verify-full",
		}))

		user.Spec.AuthMethod = password
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(checkUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		data = credentialsOf(user)
		Expect(data).NotTo(HaveKey("region"))
		Expect(data["password"]).NotTo(Equal(old))
		Expect(login(data["password"])).To(Succeed())
	})

	It("refuses an identity of AWS on a server that is not on Amazon RDS", func() {
		createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.AuthMethods = []externaldatabasesv1alpha1.AuthMethod{externaldatabasesv1alpha1.AuthMethodAWSIAM}
		})
		user := createUser(func(*externaldatabasesv1alpha1.DatabaseUserSpec) {})
		Expect(checkUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
		Expect(user.Status.Username).To(BeEmpty())
	})

	It("finds the region of a server on Amazon RDS", func() {
		spec := validServerSpec()
		spec.Endpoints[0].Host = "shop.abc123.eu-west-3.rds.amazonaws.com"
		Expect(awsRegion(&spec)).To(Equal("eu-west-3"))
	})

	DescribeTable("names the identity of Entra ID that a user is for",
		func(kind externaldatabasesv1alpha1.Engine, right, wrong externaldatabasesv1alpha1.EntraIdentity, want engine.Identity) {
			stub := &identityStub{}
			access.Engines = map[externaldatabasesv1alpha1.Engine]engine.Engine{kind: stub}
			access.IdentityNamespaces = []string{namespace}
			createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
				s.Engine = kind
				s.Admin = externaldatabasesv1alpha1.AdminAccess{Username: "operators", AuthMethod: externaldatabasesv1alpha1.AuthMethodEntraID}
				s.AuthMethods = []externaldatabasesv1alpha1.AuthMethod{externaldatabasesv1alpha1.AuthMethodEntraID}
			})
			user := createUser(func(s *externaldatabasesv1alpha1.DatabaseUserSpec) { s.EntraID = &wrong })
			Expect(checkUser(user)).To(Equal(reasonInvalidConfiguration), "%+v", user.Status.Conditions)
			Expect(stub.users).To(BeEmpty())

			user.Spec.EntraID = &right
			Expect(k8sClient.Update(ctx, user)).To(Succeed())
			Expect(checkUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
			Expect(stub.users[0].Identity).To(Equal(want))
			Expect(stub.credentials).To(Equal([]engine.Credentials{{Identity: &want}}))
			data := credentialsOf(user)
			Expect(data["username"]).To(Equal(user.Status.Username))
			Expect(data["uri"]).To(ContainSubstring("//" + user.Status.Username + "@"))
			Expect(data).NotTo(Or(HaveKey("password"), HaveKey("region"), HaveKey("tls.crt"), HaveKey("tls.key")))

			stub.err = errors.New("refused")
			Expect(checkUser(user)).To(Equal(reasonOperationFailed), "%+v", user.Status.Conditions)
			Expect(conditionStatus(user.Status.Conditions, externaldatabasesv1alpha1.ConditionAuthenticated)).To(Equal(metav1.ConditionFalse))
		},
		Entry("PostgreSQL", externaldatabasesv1alpha1.EnginePostgreSQL,
			externaldatabasesv1alpha1.EntraIdentity{ObjectID: strings.ToUpper(clientID)}, externaldatabasesv1alpha1.EntraIdentity{ClientID: clientID},
			engine.Identity{EntraObjectID: clientID}),
		Entry("MySQL", externaldatabasesv1alpha1.EngineMySQL,
			externaldatabasesv1alpha1.EntraIdentity{ClientID: strings.ToUpper(clientID)}, externaldatabasesv1alpha1.EntraIdentity{ObjectID: clientID},
			engine.Identity{EntraClientID: clientID}),
	)

	It("asks for the right kind of token for SQL Server", func() {
		access.IdentityNamespaces = []string{namespace}
		tokens.err = errors.New("no identity")
		server := createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Engine = externaldatabasesv1alpha1.EngineSQLServer
			s.Admin = externaldatabasesv1alpha1.AdminAccess{Username: "operator", AuthMethod: externaldatabasesv1alpha1.AuthMethodEntraID}
		})
		Expect(check(server)).To(Equal(reasonIdentityUnavailable))
		Expect(tokens.entra).To(Equal([]cloud.EntraRequest{{Service: cloud.AzureSQL, Host: pg.Host}}))
	})

	It("uses the standard port of the engine", func() {
		access.IdentityNamespaces = []string{namespace}
		tokens.err = errors.New("no identity")
		server := createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			withAWS(s)
			s.Engine, s.Endpoints[0].Port = externaldatabasesv1alpha1.EngineMySQL, nil
		})
		Expect(check(server)).To(Equal(reasonIdentityUnavailable))
		Expect(tokens.rds[0].Port).To(BeEquivalentTo(3306))
	})

	It("reads the username and the password under any key", func() {
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "existing"},
			Data:       map[string][]byte{"user": []byte(pgserver.AdminUser), "pass": []byte(pgserver.Password)},
		})).To(Succeed())
		server := createServer(func(s *externaldatabasesv1alpha1.DatabaseServerSpec) {
			s.Admin.Username = ""
			s.Admin.SecretRef = &externaldatabasesv1alpha1.AdminSecretReference{Name: "existing", UsernameKey: "user", PasswordKey: "pass"}
		})
		Expect(check(server)).To(Equal(reasonAvailable))
		Expect(server.Status.AdminUsername).To(Equal(pgserver.AdminUser))
		server.Spec.Admin.SecretRef.UsernameKey = "missing"
		Expect(k8sClient.Update(ctx, server)).To(Succeed())
		Expect(check(server)).To(Equal(reasonInvalidConfiguration))
	})
})
