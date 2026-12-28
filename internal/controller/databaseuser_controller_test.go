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

	"github.com/jackc/pgx/v5"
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

func roleExists(name string) bool {
	GinkgoHelper()
	exists, err := pg.QueryBool(ctx, "postgres", "EXISTS (SELECT FROM pg_roles WHERE rolname = $1)", name)
	Expect(err).NotTo(HaveOccurred())
	return exists
}

// loginError connects with a user and password, and returns what the server answered.
func loginError(username, password, database string) error {
	conn, err := pg.ConnectWith(ctx, username, password, database)
	if err == nil {
		_ = conn.Close(ctx)
	}
	return err
}

var _ = Describe("DatabaseUser controller", func() {
	var (
		namespace  string
		dbName     string
		now        time.Time
		recorder   *events.FakeRecorder
		reconciler *DatabaseUserReconciler
		server     *externaldatabasesv1alpha1.DatabaseServer
	)

	BeforeEach(func() {
		namespace = newNamespace()
		dbName = "db-" + namespace
		now = time.Now().Truncate(time.Second)
		recorder = events.NewFakeRecorder(50)
		reconciler = &DatabaseUserReconciler{
			ServerAccess: testAccess(namespace), Recorder: recorder, Now: func() time.Time { return now },
		}
		server = &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "pg"},
			Spec:       validServerSpec(),
		}
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		db := &externaldatabasesv1alpha1.Database{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "shop"},
			Spec: externaldatabasesv1alpha1.DatabaseSpec{
				ServerRef:          externaldatabasesv1alpha1.ServerReference{Name: "pg"},
				DatabaseParameters: externaldatabasesv1alpha1.DatabaseParameters{Name: dbName},
			},
		}
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		databases := &DatabaseReconciler{ServerAccess: testAccess(namespace), Recorder: recorder}
		_, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())
		Expect(<-recorder.Events).To(ContainSubstring(reasonAvailable))
	})

	type spec = externaldatabasesv1alpha1.DatabaseUserSpec
	create := func(mutate ...func(*spec)) *externaldatabasesv1alpha1.DatabaseUser {
		GinkgoHelper()
		user := &externaldatabasesv1alpha1.DatabaseUser{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Spec: spec{
				ServerRef: externaldatabasesv1alpha1.ServerReference{Name: "pg"},
				Grants: []externaldatabasesv1alpha1.DatabaseGrant{{
					DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"},
					Access:      externaldatabasesv1alpha1.AccessReadWrite,
				}},
			},
		}
		for _, m := range mutate {
			m(&user.Spec)
		}
		Expect(k8sClient.Create(ctx, user)).To(Succeed())
		return user
	}
	var requeue time.Duration
	reconcileUser := func(user *externaldatabasesv1alpha1.DatabaseUser) string {
		GinkgoHelper()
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
	getSecret := func(name string) *corev1.Secret {
		GinkgoHelper()
		secret := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, secret)).To(Succeed())
		return secret
	}
	password := func(secret *corev1.Secret) string { return string(secret.Data["password"]) }

	It("creates a user, and a Secret that is enough to log in", func() {
		user := create(func(s *spec) {
			s.Secret = &externaldatabasesv1alpha1.CredentialsSecret{
				Name: "credentials", Templates: map[string]string{"dsn": `{{ .username }}@{{ .host }}/{{ .database }}`},
			}
		})
		Expect(reconcileUser(user)).To(Equal(reasonAvailable), "%+v", user.Status.Conditions)
		name := namespace + "-app"
		Expect(user.Status.Username).To(Equal(name))
		Expect(user.Status.SecretName).To(Equal("credentials"))
		Expect(user.Status.Ownership).To(Equal(externaldatabasesv1alpha1.OwnershipCreated))
		for _, condition := range []string{"Authenticated", "PermissionsApplied", "CredentialsReady"} {
			Expect(conditionStatus(user.Status.Conditions, condition)).To(Equal(metav1.ConditionTrue), condition)
		}
		Expect(requeue).To(Equal(10 * time.Minute))

		secret := getSecret("credentials")
		Expect(metav1.IsControlledBy(secret, user)).To(BeTrue())
		Expect(secret.Data).To(HaveLen(9))
		Expect(string(secret.Data["type"])).To(Equal("postgresql"))
		Expect(string(secret.Data["dsn"])).To(Equal(name + "@" + pg.Host + "/" + dbName))
		Expect(secret.Data["ca.crt"]).To(Equal(pg.CA.PEM))
		Expect(string(secret.Data["uri"])).To(HaveSuffix("/" + dbName + "?sslmode=verify-full"))
		uri, err := pgx.ParseConfig(string(secret.Data["uri"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(uri.User).To(Equal(name))
		Expect(loginError(uri.User, uri.Password, uri.Database)).To(Succeed())

		By("changing nothing at the next check")
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret("credentials").ResourceVersion).To(Equal(secret.ResourceVersion))
		Expect(recorder.Events).To(HaveLen(1))

		By("never showing the password")
		for _, c := range user.Status.Conditions {
			Expect(strings.Contains(c.Message, password(secret))).To(BeFalse())
		}

		By("moving the Secret when its name changes")
		user.Spec.Secret.Name = "moved"
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		err = k8sClient.Get(ctx, client.ObjectKeyFromObject(secret), secret)
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
		Expect(loginError(name, password(getSecret("moved")), dbName)).To(Succeed())
	})

	It("manages the labels and annotations of the Secret, and leaves those of others alone", func() {
		user := create(func(s *spec) {
			s.Secret = &externaldatabasesv1alpha1.CredentialsSecret{
				Labels:      map[string]externaldatabasesv1alpha1.LabelValue{"team": "shop", "tier": "db"},
				Annotations: map[string]string{"example.com/copy": "yes", "example.com/note": "a, b"},
			}
		})
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		secret := getSecret("app")
		Expect(secret.Labels).To(Equal(map[string]string{"team": "shop", "tier": "db", labelManagedBy: managedBy}))
		Expect(secret.Annotations).To(And(
			HaveKeyWithValue("example.com/copy", "yes"), HaveKeyWithValue("example.com/note", "a, b")))
		oldPassword := password(secret)

		By("reverting changes, but keeping what others added")
		secret.Labels["team"], secret.Labels["other"] = "changed", "label"
		secret.Annotations["other"] = "annotation"
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret("app").Labels).To(And(HaveKeyWithValue("team", "shop"), HaveKeyWithValue("other", "label")))

		By("removing those that are no longer in the resource")
		user.Spec.Secret.Labels = map[string]externaldatabasesv1alpha1.LabelValue{"team": "shop"}
		user.Spec.Secret.Annotations = nil
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		secret = getSecret("app")
		Expect(secret.Labels).To(Equal(map[string]string{"team": "shop", "other": "label", labelManagedBy: managedBy}))
		Expect(secret.Annotations).To(HaveKeyWithValue("other", "annotation"))
		Expect(secret.Annotations).NotTo(Or(HaveKey("example.com/copy"), HaveKey("example.com/note"),
			HaveKey(annotationAppliedAnnotations)))
		Expect(password(secret)).To(Equal(oldPassword), "metadata must not replace the password")
		version := secret.ResourceVersion
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(getSecret("app").ResourceVersion).To(Equal(version))
	})

	It("repairs a deleted Secret, and a password changed on either side", func() {
		user := create()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		name, secret := user.Status.Username, getSecret("app")

		By("changing the password on the server")
		Expect(pg.Exec(ctx, "postgres", `ALTER ROLE "`+name+`" PASSWORD 'manual'`)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(password(getSecret("app"))).To(Equal(password(secret)))
		Expect(loginError(name, password(secret), dbName)).To(Succeed())

		By("putting a weak password in the Secret")
		secret.Data["password"] = []byte("weak")
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(loginError(name, "weak", dbName)).NotTo(Succeed())

		By("deleting the Secret")
		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(loginError(name, password(getSecret("app")), dbName)).To(Succeed())
	})

	It("rotates the password on request and on schedule, exactly once", func() {
		user := create(func(s *spec) {
			s.PasswordRotation = &externaldatabasesv1alpha1.PasswordRotation{
				Interval: metav1.Duration{Duration: time.Hour},
			}
		})
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		first := password(getSecret("app"))

		user.Annotations = map[string]string{externaldatabasesv1alpha1.RotatePasswordAnnotation: "1"}
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		now = now.Add(55 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		second := password(getSecret("app"))
		Expect(second).NotTo(Equal(first))
		Expect(loginError(user.Status.Username, first, dbName)).NotTo(Succeed())
		Expect(loginError(user.Status.Username, second, dbName)).To(Succeed())
		Expect(user.Status.PasswordChangedAt.Time).To(BeTemporally("==", now))

		now = now.Add(55 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(password(getSecret("app"))).To(Equal(second))
		Expect(requeue).To(Equal(5*time.Minute), "it must wake up in time for the next rotation")

		now = now.Add(5 * time.Minute)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(password(getSecret("app"))).NotTo(Equal(second))
	})

	It("replaces the user when its name changes", func() {
		user := create()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		oldName, oldPassword := user.Status.Username, password(getSecret("app"))
		user.Spec.Username = "renamed-" + namespace
		Expect(k8sClient.Update(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(roleExists(oldName)).To(BeFalse())
		secret := getSecret("app")
		Expect(password(secret)).NotTo(Equal(oldPassword))
		Expect(loginError(user.Spec.Username, password(secret), dbName)).To(Succeed())
	})

	It("drops the user with the resource", func() {
		user := create()
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		name := user.Status.Username
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(roleExists(name)).To(BeFalse())
	})

	It("keeps the user and its Secret with the Retain policy, for a new resource to adopt", func() {
		retain := func(s *spec) { s.DeletionPolicy = externaldatabasesv1alpha1.DeletionPolicyRetain }
		user := create(retain)
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		name, secret := user.Status.Username, getSecret("app")
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		kept := getSecret("app")
		Expect(kept.OwnerReferences).To(BeEmpty(), "Kubernetes would delete it")
		Expect(loginError(name, password(kept), dbName)).To(Succeed())

		user = create(func(s *spec) { s.AdoptionPolicy = externaldatabasesv1alpha1.AdoptionPolicyAdopt })
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
		Expect(password(getSecret("app"))).To(Equal(password(secret)), "running applications keep working")
	})

	It("never touches a Secret or a user that belongs to something else", func() {
		foreign := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "app"},
			Data:       map[string][]byte{"precious": []byte("data")},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		user := create(func(s *spec) { s.AdoptionPolicy = externaldatabasesv1alpha1.AdoptionPolicyAdopt })
		Expect(reconcileUser(user)).To(Equal(reasonSecretConflict))
		Expect(roleExists(namespace + "-app")).To(BeFalse())
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(getSecret("app").Data).To(Equal(foreign.Data))
		Expect(k8sClient.Delete(ctx, foreign)).To(Succeed())

		name := namespace + "-app"
		Expect(pg.Exec(ctx, "postgres", `CREATE ROLE "`+name+`" LOGIN`)).To(Succeed())
		user = create()
		Expect(reconcileUser(user)).To(Equal(reasonAlreadyExists))
		Expect(conditionStatus(user.Status.Conditions, "PermissionsApplied")).To(Equal(metav1.ConditionFalse))
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
		Expect(roleExists(name)).To(BeTrue())
	})

	It("hands out credentials even if a granted table does not exist yet", func() {
		user := create(func(s *spec) {
			s.Grants = nil
			s.PostgreSQL = &externaldatabasesv1alpha1.PostgreSQLUser{Grants: []externaldatabasesv1alpha1.PostgreSQLGrant{{
				DatabaseRef: externaldatabasesv1alpha1.DatabaseReference{Name: "shop"}, Schema: "public",
				ObjectType: externaldatabasesv1alpha1.PostgreSQLObjectTable, Objects: []string{"later"},
				Privileges: []externaldatabasesv1alpha1.PostgreSQLPrivilege{"SELECT"},
			}}}
		})
		Expect(reconcileUser(user)).To(Equal(reasonObjectsMissing))
		Expect(meta.FindStatusCondition(user.Status.Conditions, "Ready").Message).To(ContainSubstring("public.later"))
		Expect(loginError(user.Status.Username, password(getSecret("app")), dbName)).To(Succeed())
		Expect(pg.Exec(ctx, dbName, `SET ROLE "`+dbName+`_owner"`, `CREATE TABLE public.later (id int)`)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal(reasonAvailable))
	})

	DescribeTable("refuses", func(mutate func(*spec), reason, message string) {
		user := create(mutate)
		Expect(reconcileUser(user)).To(Equal(reason))
		Expect(meta.FindStatusCondition(user.Status.Conditions, "Ready").Message).To(ContainSubstring(message))
		Expect(roleExists(namespace + "-app")).To(BeFalse())
		Expect(requeue).To(Equal(time.Minute))
		Expect(k8sClient.Delete(ctx, user)).To(Succeed())
		Expect(reconcileUser(user)).To(Equal("gone"))
	},
		Entry("a method that the server does not allow", func(s *spec) {
			s.AuthMethod = externaldatabasesv1alpha1.AuthMethodMTLS
		}, reasonAuthMethodNotAllowed, "MTLS"),
		Entry("a missing database", func(s *spec) { s.Grants[0].DatabaseRef.Name = "nope" },
			reasonDatabaseNotReady, "Database nope does not exist"),
		Entry("a missing server", func(s *spec) { s.ServerRef.Name = "nope" }, reasonServerNotFound, "nope"),
		Entry("an invalid template", func(s *spec) {
			s.Secret = &externaldatabasesv1alpha1.CredentialsSecret{Templates: map[string]string{"x": "{{ .nope }}"}}
		}, reasonInvalidConfiguration, "nope"),
	)

	It("refuses a database on another server", func() {
		other := &externaldatabasesv1alpha1.DatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "other"}, Spec: validServerSpec(),
		}
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		user := create(func(s *spec) { s.ServerRef.Name = "other" })
		Expect(reconcileUser(user)).To(Equal(reasonInvalidConfiguration))
	})

	DescribeTable("on a cluster-wide database", func(allowed bool, reason string) {
		var namespaces *externaldatabasesv1alpha1.AllowedNamespaces
		all := &externaldatabasesv1alpha1.AllowedNamespaces{Selector: &metav1.LabelSelector{}}
		if allowed {
			namespaces = all
		}
		clusterServer := &externaldatabasesv1alpha1.ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{Name: namespace},
			Spec: externaldatabasesv1alpha1.ClusterDatabaseServerSpec{
				DatabaseServerSpec: validServerSpec(), AllowedNamespaces: all,
			},
		}
		db := &externaldatabasesv1alpha1.ClusterDatabase{
			ObjectMeta: metav1.ObjectMeta{Name: "shared-" + namespace},
			Spec: externaldatabasesv1alpha1.ClusterDatabaseSpec{
				ServerRef: externaldatabasesv1alpha1.ClusterServerReference{Name: namespace}, AllowedNamespaces: namespaces,
			},
		}
		Expect(k8sClient.Create(ctx, clusterServer)).To(Succeed())
		Expect(k8sClient.Create(ctx, db)).To(Succeed())
		databases := &ClusterDatabaseReconciler{ServerAccess: testAccess(namespace), Recorder: recorder}
		_, err := databases.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(db)})
		Expect(err).NotTo(HaveOccurred())

		user := create(func(s *spec) {
			s.ServerRef = externaldatabasesv1alpha1.ServerReference{Kind: "ClusterDatabaseServer", Name: namespace}
			s.Grants[0].DatabaseRef = externaldatabasesv1alpha1.DatabaseReference{Kind: "ClusterDatabase", Name: db.Name}
		})
		Expect(reconcileUser(user)).To(Equal(reason), "%+v", user.Status.Conditions)
	},
		Entry("that allows the namespace", true, reasonAvailable),
		Entry("that does not", false, reasonNamespaceNotAllowed),
	)
})
