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

package v1alpha1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

const (
	namePrefix = "test-"
	shopName   = "shop"
	otherName  = "other"
)

var (
	ctx       = context.Background()
	testEnv   *envtest.Environment
	k8sClient client.Client
)

func TestAPIValidation(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "API Validation Suite")
}

var _ = BeforeSuite(func() {
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	// Lets the suite run from an IDE, without the variable set by the Makefile.
	if dirs, _ := filepath.Glob(filepath.Join("..", "..", "bin", "k8s", "*")); len(dirs) > 0 {
		testEnv.BinaryAssetsDirectory = dirs[0]
	}
	cfg, err := testEnv.Start()
	Expect(err).NotTo(HaveOccurred())

	scheme := runtime.NewScheme()
	Expect(AddToScheme(scheme)).To(Succeed())
	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
})

var _ = AfterSuite(func() {
	Expect(testEnv.Stop()).To(Succeed())
})

func meta() metav1.ObjectMeta {
	return metav1.ObjectMeta{GenerateName: namePrefix, Namespace: "default"}
}

func newServer(mutate func(*DatabaseServerSpec)) *DatabaseServer {
	s := &DatabaseServer{ObjectMeta: meta(), Spec: DatabaseServerSpec{
		Engine:    EnginePostgreSQL,
		Endpoints: []Endpoint{{Host: "pg.example.com"}},
		Admin: AdminAccess{
			Username:   "operator",
			AuthMethod: AuthMethodPassword,
			SecretRef:  &AdminSecretReference{Name: "admin"},
		},
		AuthMethods: []AuthMethod{AuthMethodMTLS, AuthMethodPassword},
	}}
	mutate(&s.Spec)
	return s
}

func newDatabase(mutate func(*Database)) *Database {
	d := &Database{ObjectMeta: meta(), Spec: DatabaseSpec{ServerRef: ServerReference{Name: "pg"}}}
	mutate(d)
	return d
}

func throughput(manual, autoscaleMax *int64) *CosmosDBDatabase {
	return &CosmosDBDatabase{Throughput: &CosmosDBThroughput{Manual: manual, AutoscaleMax: autoscaleMax}}
}

func newUser(mutate func(*DatabaseUserSpec)) *DatabaseUser {
	u := &DatabaseUser{ObjectMeta: meta(), Spec: DatabaseUserSpec{ServerRef: ServerReference{Name: "pg"}}}
	mutate(&u.Spec)
	return u
}

func clickHouseGrant(tables []string, privileges ...ClickHousePrivilege) *ClickHouseUser {
	return &ClickHouseUser{Grants: []ClickHouseGrant{{
		DatabaseRef: DatabaseReference{Name: shopName}, Tables: tables, Privileges: privileges,
	}}}
}

func sqlServerGrant(schema string, objects []string, permissions ...SQLServerPermission) *SQLServerUser {
	return &SQLServerUser{Grants: []SQLServerGrant{{
		DatabaseRef: DatabaseReference{Name: shopName}, Schema: schema, Objects: objects, Permissions: permissions,
	}}}
}

func grantOn(objectType PostgreSQLObjectType, objects []string, privileges ...PostgreSQLPrivilege) *PostgreSQLUser {
	return &PostgreSQLUser{Grants: []PostgreSQLGrant{{
		DatabaseRef: DatabaseReference{Name: shopName},
		Schema:      "public",
		ObjectType:  objectType,
		Objects:     objects,
		Privileges:  privileges,
	}}}
}

// expectCreate checks that obj is accepted, or rejected with a message containing wantErr.
func expectCreate(obj client.Object, wantErr string) {
	GinkgoHelper()
	err := k8sClient.Create(ctx, obj)
	if wantErr == "" {
		Expect(err).NotTo(HaveOccurred())
		return
	}
	Expect(err).To(MatchError(ContainSubstring(wantErr)))
}

var _ = Describe("Samples", func() {
	It("are accepted by the API server", func() {
		files, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "external-databases_*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).To(HaveLen(5))
		for _, file := range files {
			raw, err := os.ReadFile(file)
			Expect(err).NotTo(HaveOccurred())
			obj := &unstructured.Unstructured{}
			Expect(yaml.Unmarshal(raw, &obj.Object)).To(Succeed())
			if !strings.HasPrefix(obj.GetKind(), "Cluster") {
				obj.SetNamespace("default")
			}
			// Strict validation also catches misspelled fields.
			Expect(k8sClient.Create(ctx, obj, client.FieldValidation("Strict"))).To(Succeed(), file)
		}
	})
})

var _ = Describe("DatabaseServer", func() {
	It("applies secure defaults", func() {
		s := newServer(func(s *DatabaseServerSpec) { s.PostgreSQL = &PostgreSQLServer{} })
		expectCreate(s, "")
		Expect(s.Spec.ResyncInterval.Duration).To(Equal(10 * time.Minute))
		Expect(s.Spec.PostgreSQL.MaintenanceDatabase).To(Equal("postgres"))
		Expect(s.Spec.TLS).To(BeNil())
	})

	DescribeTable("validation", func(mutate func(*DatabaseServerSpec), wantErr string) {
		expectCreate(newServer(mutate), wantErr)
	},
		Entry("unknown engine", func(s *DatabaseServerSpec) { s.Engine = "Oracle" }, "Unsupported value"),
		Entry("no endpoint", func(s *DatabaseServerSpec) { s.Endpoints = []Endpoint{} }, "at least 1"),
		Entry("two PostgreSQL endpoints", func(s *DatabaseServerSpec) {
			s.Endpoints = []Endpoint{{Host: "a"}, {Host: "b"}}
		}, "exactly one endpoint"),
		Entry("MariaDB with its settings", func(s *DatabaseServerSpec) {
			s.Engine, s.MySQL = EngineMariaDB, &MySQLServer{PasswordPlugin: MariaDBNative}
		}, ""),
		Entry("two MySQL endpoints", func(s *DatabaseServerSpec) {
			s.Engine, s.Endpoints = EngineMySQL, []Endpoint{{Host: "a"}, {Host: "b"}}
		}, "exactly one endpoint"),
		Entry("several Redis nodes", func(s *DatabaseServerSpec) {
			s.Engine, s.Endpoints = EngineRedis, []Endpoint{{Host: "a"}, {Host: "b"}}
		}, ""),
		Entry("several MongoDB members with a replica set", func(s *DatabaseServerSpec) {
			s.Engine, s.Endpoints = EngineMongoDB, []Endpoint{{Host: "a"}, {Host: "b"}}
			s.MongoDB = &MongoDBServer{ReplicaSet: "rs0"}
			s.Admin.Username = "CN=operator,OU=databases,O=A company with a rather long name,L=Paris,C=FR"
		}, ""),
		Entry("MongoDB with a DNS record", func(s *DatabaseServerSpec) {
			s.Engine, s.MongoDB = EngineMongoDB, &MongoDBServer{SRV: true}
		}, ""),
		Entry("MongoDB with a DNS record and a port", func(s *DatabaseServerSpec) {
			s.Engine, s.MongoDB = EngineMongoDB, &MongoDBServer{SRV: true}
			s.Endpoints[0].Port = new(int32(27017))
		}, "without a port"),
		Entry("MongoDB settings on PostgreSQL", func(s *DatabaseServerSpec) { s.MongoDB = &MongoDBServer{} },
			"mongodb settings only apply"),
		Entry("MongoDB settings on Cosmos DB", func(s *DatabaseServerSpec) {
			s.Engine, s.MongoDB, s.AuthMethods = EngineCosmosDB, &MongoDBServer{}, []AuthMethod{AuthMethodPassword}
		}, "mongodb settings only apply"),
		Entry("certificates on Amazon DocumentDB", func(s *DatabaseServerSpec) { s.Engine = EngineAmazonDocumentDB },
			"does not support MTLS"),
		Entry("an admin certificate on Azure DocumentDB", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods, s.Admin.AuthMethod = EngineAzureDocumentDB, []AuthMethod{AuthMethodPassword}, AuthMethodMTLS
		}, "does not support MTLS"),
		Entry("passwords on Cosmos DB", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineCosmosDB, []AuthMethod{AuthMethodPassword}
		}, ""),
		Entry("ClickHouse cluster", func(s *DatabaseServerSpec) {
			s.Engine, s.ClickHouse = EngineClickHouse, &ClickHouseServer{Cluster: "prod"}
		}, ""),
		Entry("certificates on SQL Server", func(s *DatabaseServerSpec) { s.Engine = EngineSQLServer }, "does not support MTLS"),
		Entry("passwords on SQL Server", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineSQLServer, []AuthMethod{AuthMethodPassword}
		}, ""),
		Entry("Entra ID on SQL Server", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineSQLServer, []AuthMethod{AuthMethodEntraID}
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID}
		}, "users can only use EntraID on PostgreSQL, MySQL and AzureSQLDatabase"),
		Entry("Entra ID on PostgreSQL", func(s *DatabaseServerSpec) {
			s.AuthMethods = []AuthMethod{AuthMethodEntraID, AuthMethodPassword}
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID}
		}, ""),
		Entry("Entra ID on MySQL", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineMySQL, []AuthMethod{AuthMethodEntraID}
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID}
		}, ""),
		Entry("Entra ID on MariaDB", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineMariaDB, []AuthMethod{AuthMethodEntraID}
		}, "users can only use EntraID on PostgreSQL, MySQL and AzureSQLDatabase"),
		Entry("Entra ID for users only", func(s *DatabaseServerSpec) { s.AuthMethods = []AuthMethod{AuthMethodEntraID} },
			"when the admin does too"),
		Entry("Entra ID on Azure SQL Database", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineAzureSQLDatabase, []AuthMethod{AuthMethodEntraID, AuthMethodPassword}
		}, ""),
		Entry("Entra ID for the admin", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineAzureSQLDatabase, []AuthMethod{AuthMethodPassword}
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID}
		}, ""),
		Entry("another client ID for the admin", func(s *DatabaseServerSpec) {
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID,
				EntraID: &EntraAdminIdentity{ClientID: "00112233-4455-6677-8899-AAbbccddeeff"}}
		}, ""),
		Entry("Entra ID for the admin of MariaDB", func(s *DatabaseServerSpec) {
			s.Engine, s.Admin = EngineMariaDB, AdminAccess{Username: "operator", AuthMethod: AuthMethodEntraID}
		}, "the admin can only use EntraID on"),
		Entry("AWS IAM for the admin", func(s *DatabaseServerSpec) {
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodAWSIAM,
				AWSIAM: &AWSAdminIdentity{Region: "eu-west-3", RoleARN: "arn:aws:iam::123456789012:role/databases/operator"}}
		}, ""),
		Entry("a malformed role", func(s *DatabaseServerSpec) {
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodAWSIAM, AWSIAM: &AWSAdminIdentity{RoleARN: "operator"}}
		}, "should match"),
		Entry("AWS IAM for the admin of MongoDB", func(s *DatabaseServerSpec) {
			s.Engine, s.Admin = EngineMongoDB, AdminAccess{Username: "operator", AuthMethod: AuthMethodAWSIAM}
		}, "the admin can only use AWSIAM on"),
		Entry("AWS IAM for users", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineMariaDB, []AuthMethod{AuthMethodAWSIAM, AuthMethodPassword}
		}, ""),
		Entry("AWS IAM for users of Redis", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineRedis, []AuthMethod{AuthMethodAWSIAM}
		}, "users can only use AWSIAM on PostgreSQL, MySQL and MariaDB"),
		Entry("AWS IAM for users without verification", func(s *DatabaseServerSpec) {
			s.AuthMethods, s.TLS = []AuthMethod{AuthMethodAWSIAM}, &ServerTLS{Insecure: InsecureSkipVerify}
		}, "EntraID and AWSIAM need TLS"),
		Entry("AWS IAM without verification", func(s *DatabaseServerSpec) {
			s.AuthMethods, s.TLS = []AuthMethod{AuthMethodPassword}, &ServerTLS{Insecure: InsecureSkipVerify}
			s.Admin = AdminAccess{Username: "operator", AuthMethod: AuthMethodAWSIAM}
		}, "EntraID and AWSIAM need TLS"),
		Entry("AWS IAM with a Secret", func(s *DatabaseServerSpec) { s.Admin.AuthMethod = AuthMethodAWSIAM }, "cannot have it"),
		Entry("a password without a Secret", func(s *DatabaseServerSpec) { s.Admin.SecretRef = nil }, "need secretRef"),
		Entry("AWS settings with a password", func(s *DatabaseServerSpec) { s.Admin.AWSIAM = &AWSAdminIdentity{} },
			"awsIAM only applies to AWSIAM"),
		Entry("Entra ID settings with a password", func(s *DatabaseServerSpec) {
			s.Admin.EntraID = &EntraAdminIdentity{ClientID: "00112233-4455-6677-8899-AAbbccddeeff"}
		}, "entraID only applies to EntraID"),
		Entry("both from a Secret", func(s *DatabaseServerSpec) {
			s.Admin.Username, s.Admin.SecretRef = "", &AdminSecretReference{Name: "admin", UsernameKey: "user", PasswordKey: "pass"}
		}, ""),
		Entry("two usernames", func(s *DatabaseServerSpec) { s.Admin.SecretRef.UsernameKey = "user" }, "set either username or"),
		Entry("no username", func(s *DatabaseServerSpec) { s.Admin.Username = "" }, "set either username or"),
		Entry("a password key with a certificate", func(s *DatabaseServerSpec) {
			s.Admin.AuthMethod, s.Admin.SecretRef.PasswordKey = AuthMethodMTLS, "pass"
		}, "passwordKey only applies to Password"),
		Entry("Entra ID without verification", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineAzureSQLDatabase, []AuthMethod{AuthMethodEntraID}
			s.TLS = &ServerTLS{Insecure: InsecureSkipVerify}
		}, "EntraID and AWSIAM need TLS"),
		Entry("password plugin on MySQL", func(s *DatabaseServerSpec) {
			s.Engine, s.MySQL = EngineMySQL, &MySQLServer{PasswordPlugin: MariaDBNative}
		}, "only applies to MariaDB"),
		Entry("ClickHouse settings on PostgreSQL", func(s *DatabaseServerSpec) { s.ClickHouse = &ClickHouseServer{Cluster: "a"} },
			"clickhouse settings only apply to ClickHouse"),
		Entry("malformed ClickHouse cluster", func(s *DatabaseServerSpec) {
			s.Engine, s.ClickHouse = EngineClickHouse, &ClickHouseServer{Cluster: "a` b"}
		}, "should match"),
		Entry("identity on ClickHouse", func(s *DatabaseServerSpec) {
			s.Engine, s.AuthMethods = EngineClickHouse, []AuthMethod{AuthMethodAWSIAM}
		}, "only use AWSIAM on"),
		Entry("MySQL settings on PostgreSQL", func(s *DatabaseServerSpec) { s.MySQL = &MySQLServer{} },
			"only apply to MySQL and MariaDB"),
		Entry("PostgreSQL settings on MySQL", func(s *DatabaseServerSpec) {
			s.Engine, s.PostgreSQL = EngineMySQL, &PostgreSQLServer{}
		}, "only apply to PostgreSQL"),
		Entry("URL as host", func(s *DatabaseServerSpec) { s.Endpoints[0].Host = "postgres://pg" }, "should match"),
		Entry("no auth method", func(s *DatabaseServerSpec) { s.AuthMethods = []AuthMethod{} }, "at least 1"),
		Entry("duplicate auth methods", func(s *DatabaseServerSpec) {
			s.AuthMethods = []AuthMethod{AuthMethodPassword, AuthMethodPassword}
		}, "duplicates"),
		Entry("fingerprint as printed by openssl", func(s *DatabaseServerSpec) {
			s.ConfirmedClientCA = strings.Repeat("AB:", 31) + "AB"
		}, ""),
		Entry("invalid fingerprint", func(s *DatabaseServerSpec) { s.ConfirmedClientCA = "abcd" }, "should match"),
		Entry("resync too frequent", func(s *DatabaseServerSpec) {
			s.ResyncInterval = &metav1.Duration{Duration: time.Second}
		}, "at least 1m"),
		Entry("unverified certificate with MTLS users", func(s *DatabaseServerSpec) {
			s.TLS = &ServerTLS{Insecure: InsecureSkipVerify}
		}, ""),
		Entry("CA with insecure", func(s *DatabaseServerSpec) {
			s.TLS = &ServerTLS{Insecure: InsecureSkipVerify, CARef: &CAReference{Name: "ca"}}
		}, "caRef has no effect"),
		Entry("no TLS with MTLS users", func(s *DatabaseServerSpec) {
			s.TLS = &ServerTLS{Insecure: InsecureDisableTLS}
		}, "MTLS cannot be used"),
		Entry("no TLS with MTLS admin", func(s *DatabaseServerSpec) {
			s.TLS = &ServerTLS{Insecure: InsecureDisableTLS}
			s.AuthMethods = []AuthMethod{AuthMethodPassword}
			s.Admin.AuthMethod = AuthMethodMTLS
		}, "MTLS cannot be used"),
		Entry("no TLS with passwords only", func(s *DatabaseServerSpec) {
			s.TLS = &ServerTLS{Insecure: InsecureDisableTLS}
			s.AuthMethods = []AuthMethod{AuthMethodPassword}
		}, ""),
	)
})

var _ = Describe("ClusterDatabaseServer", func() {
	newClusterServer := func(allowed *AllowedNamespaces) *ClusterDatabaseServer {
		return &ClusterDatabaseServer{
			ObjectMeta: metav1.ObjectMeta{GenerateName: namePrefix},
			Spec: ClusterDatabaseServerSpec{
				DatabaseServerSpec: newServer(func(*DatabaseServerSpec) {}).Spec,
				AllowedNamespaces:  allowed,
			},
		}
	}

	It("inherits the server validation", func() {
		s := newClusterServer(nil)
		s.Spec.TLS = &ServerTLS{Insecure: InsecureDisableTLS}
		expectCreate(s, "MTLS cannot be used")
	})

	It("keeps an empty selector, which allows every namespace", func() {
		s := newClusterServer(&AllowedNamespaces{Selector: &metav1.LabelSelector{}})
		expectCreate(s, "")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
		Expect(s.Spec.AllowedNamespaces.Selector).NotTo(BeNil())
	})

	It("rejects an empty allowedNamespaces", func() {
		expectCreate(newClusterServer(&AllowedNamespaces{}), "set names, selector or both")
	})
})

var _ = Describe("Database", func() {
	It("retains data and refuses existing databases by default", func() {
		d := newDatabase(func(*Database) {})
		expectCreate(d, "")
		Expect(d.Spec.DeletionPolicy).To(Equal(DeletionPolicyRetain))
		Expect(d.Spec.AdoptionPolicy).To(Equal(AdoptionPolicyRefuse))
		Expect(d.Spec.ServerRef.Kind).To(Equal("DatabaseServer"))
	})

	DescribeTable("validation", func(mutate func(*Database), wantErr string) {
		expectCreate(newDatabase(mutate), wantErr)
	},
		Entry("system database in spec.name", func(d *Database) { d.Spec.Name = "postgres" }, "system databases"),
		Entry("system database as resource name", func(d *Database) { d.Name = "template1" }, "system databases"),
		Entry("system resource name with a safe spec.name", func(d *Database) {
			d.Name = "postgres"
			d.Spec.Name = shopName
		}, ""),
		Entry("quote in name", func(d *Database) { d.Spec.Name = `a"b` }, "should match"),
		Entry("MySQL settings", func(d *Database) {
			d.Spec.MySQL = &MySQLDatabase{CharacterSet: "utf8mb4", Collation: "utf8mb4_bin"}
		}, ""),
		Entry("quote in a collation", func(d *Database) { d.Spec.MySQL = &MySQLDatabase{Collation: "a'"} }, "should match"),
		Entry("settings of two engines", func(d *Database) {
			d.Spec.MySQL, d.Spec.PostgreSQL = &MySQLDatabase{}, &PostgreSQLDatabase{}
		}, "only one engine block"),
		Entry("autoscale", func(d *Database) { d.Spec.CosmosDB = throughput(nil, new(int64(4000))) }, ""),
		Entry("manual throughput", func(d *Database) { d.Spec.CosmosDB = throughput(new(int64(400)), nil) }, ""),
		Entry("both kinds of throughput", func(d *Database) {
			d.Spec.CosmosDB = throughput(new(int64(400)), new(int64(4000)))
		}, "either manual or autoscaleMax"),
		Entry("no throughput value", func(d *Database) { d.Spec.CosmosDB = throughput(nil, nil) }, "either manual or autoscaleMax"),
		Entry("too little throughput", func(d *Database) { d.Spec.CosmosDB = throughput(new(int64(300)), nil) }, "greater than or equal to 400"),
		Entry("autoscale between two steps", func(d *Database) {
			d.Spec.CosmosDB = throughput(nil, new(int64(1500)))
		}, "multiple of 1000"),
		Entry("settings of MySQL and Cosmos DB", func(d *Database) {
			d.Spec.MySQL, d.Spec.CosmosDB = &MySQLDatabase{}, &CosmosDBDatabase{}
		}, "only one engine block"),
		Entry("collation of SQL Server", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{Collation: "Latin1_General_100_CI_AS_SC_UTF8"}
		}, ""),
		Entry("statement as a collation", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{Collation: "a; DROP DATABASE b"}
		}, "should match"),
		Entry("size on Azure", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{ServiceObjective: "GP_S_Gen5_1", MaxSize: "250GB"}
		}, ""),
		Entry("quote in a service objective", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{ServiceObjective: "S0'"}
		}, "should match"),
		Entry("pool as a service objective", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{ServiceObjective: "ElasticPool"}
		}, "use elasticPool"),
		Entry("service objective and pool", func(d *Database) {
			d.Spec.SQLServer = &SQLServerDatabase{ServiceObjective: "S0", ElasticPool: "pool"}
		}, "either serviceObjective or elasticPool"),
		Entry("size without a unit", func(d *Database) { d.Spec.SQLServer = &SQLServerDatabase{MaxSize: "250"} }, "should match"),
		Entry("settings of MySQL and SQL Server", func(d *Database) {
			d.Spec.MySQL, d.Spec.SQLServer = &MySQLDatabase{}, &SQLServerDatabase{}
		}, "only one engine block"),
		Entry("reserved schema", func(d *Database) {
			d.Spec.PostgreSQL = &PostgreSQLDatabase{Schemas: []string{"pg_app"}}
		}, "reserved by PostgreSQL"),
		Entry("reserved owner role", func(d *Database) {
			d.Spec.PostgreSQL = &PostgreSQLDatabase{OwnerRole: "public"}
		}, "reserved by PostgreSQL"),
	)

	DescribeTable("updates", func(mutate func(*Database), wantErr string) {
		d := newDatabase(func(d *Database) {
			d.Spec.PostgreSQL = &PostgreSQLDatabase{Encoding: "UTF8"}
		})
		expectCreate(d, "")
		mutate(d)
		err := k8sClient.Update(ctx, d)
		if wantErr == "" {
			Expect(err).NotTo(HaveOccurred())
			return
		}
		Expect(err).To(MatchError(ContainSubstring(wantErr)))
	},
		Entry("server", func(d *Database) { d.Spec.ServerRef.Name = otherName }, "serverRef is immutable"),
		Entry("adding a name", func(d *Database) { d.Spec.Name = otherName }, "name is immutable"),
		Entry("encoding", func(d *Database) { d.Spec.PostgreSQL.Encoding = "LATIN1" }, "encoding is immutable"),
		Entry("adding an owner role", func(d *Database) { d.Spec.PostgreSQL.OwnerRole = "app" }, "ownerRole is immutable"),
		Entry("removing the encoding", func(d *Database) { d.Spec.PostgreSQL = nil }, "encoding is immutable"),
		Entry("adding a schema", func(d *Database) { d.Spec.PostgreSQL.Schemas = []string{"app"} }, ""),
		Entry("deletion policy", func(d *Database) { d.Spec.DeletionPolicy = DeletionPolicyDelete }, ""),
	)
})

var _ = Describe("ClusterDatabase", func() {
	It("inherits the database validation", func() {
		d := &ClusterDatabase{
			ObjectMeta: metav1.ObjectMeta{GenerateName: namePrefix},
			Spec:       ClusterDatabaseSpec{ServerRef: ClusterServerReference{Name: "pg"}},
		}
		expectCreate(d, "")
		d.Spec.Name = otherName
		Expect(k8sClient.Update(ctx, d)).To(MatchError(ContainSubstring("name is immutable")))
	})
})

var _ = Describe("DatabaseUser", func() {
	It("is deleted from the server and never adopted by default", func() {
		u := newUser(func(u *DatabaseUserSpec) { u.Certificate = &UserCertificate{} })
		expectCreate(u, "")
		Expect(u.Spec.DeletionPolicy).To(Equal(DeletionPolicyDelete))
		Expect(u.Spec.AdoptionPolicy).To(Equal(AdoptionPolicyRefuse))
		Expect(u.Spec.Certificate.Lifetime.Duration).To(Equal(90 * 24 * time.Hour))
	})

	It("can change its username but not its server", func() {
		u := newUser(func(u *DatabaseUserSpec) { u.Username = "app" })
		expectCreate(u, "")
		u.Spec.Username = "app2"
		Expect(k8sClient.Update(ctx, u)).To(Succeed())
		u.Spec.ServerRef.Kind = "ClusterDatabaseServer"
		Expect(k8sClient.Update(ctx, u)).To(MatchError(ContainSubstring("serverRef is immutable")))
	})

	DescribeTable("validation", func(mutate func(*DatabaseUserSpec), wantErr string) {
		expectCreate(newUser(mutate), wantErr)
	},
		Entry("reserved username", func(u *DatabaseUserSpec) { u.Username = "pg_app" }, "reserved by PostgreSQL"),
		Entry("username too long", func(u *DatabaseUserSpec) { u.Username = strings.Repeat("a", 64) }, "may not be more than 63"),
		Entry("certificate lifetime over 90 days", func(u *DatabaseUserSpec) {
			u.Certificate = &UserCertificate{Lifetime: &metav1.Duration{Duration: 2161 * time.Hour}}
		}, "between 1h and 2160h"),
		Entry("password rotation too frequent", func(u *DatabaseUserSpec) {
			u.PasswordRotation = &PasswordRotation{Interval: metav1.Duration{Duration: time.Minute}}
		}, "at least 1h"),
		Entry("same database granted twice", func(u *DatabaseUserSpec) {
			ref := DatabaseReference{Name: shopName}
			u.Grants = []DatabaseGrant{{ref, AccessReadOnly}, {ref, AccessOwner}}
		}, "only be granted once"),
		Entry("same name with different kinds", func(u *DatabaseUserSpec) {
			u.Grants = []DatabaseGrant{
				{DatabaseReference{Name: shopName}, AccessReadOnly},
				{DatabaseReference{Kind: "ClusterDatabase", Name: shopName}, AccessOwner},
			}
		}, ""),
		Entry("valid table grant", func(u *DatabaseUserSpec) {
			u.PostgreSQL = grantOn(PostgreSQLObjectTable, []string{"orders"}, "SELECT", "INSERT")
		}, ""),
		Entry("privilege for another object type", func(u *DatabaseUserSpec) {
			u.PostgreSQL = grantOn(PostgreSQLObjectTable, nil, "EXECUTE")
		}, "does not apply to this objectType"),
		Entry("objects on a schema grant", func(u *DatabaseUserSpec) {
			u.PostgreSQL = grantOn(PostgreSQLObjectSchema, []string{"orders"}, "USAGE")
		}, "objects cannot be set"),
		Entry("valid template", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Templates: map[string]string{"JDBC_URL": "jdbc:{{ .host }}"}}
		}, ""),
		Entry("Secret metadata", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{
				Labels:      map[string]LabelValue{"team": "shop", "example.com/tier": ""},
				Annotations: map[string]string{"reflector.v1.k8s.emberstack.com/reflection-allowed": "true, always"},
			}
		}, ""),
		Entry("invalid label name", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Labels: map[string]LabelValue{"a b": "x"}}
		}, "valid Kubernetes label names"),
		Entry("invalid label value", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Labels: map[string]LabelValue{"a": "x y"}}
		}, "should match"),
		Entry("label of the operator", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Labels: map[string]LabelValue{"app.kubernetes.io/managed-by": "x"}}
		}, "reserved for the operator"),
		Entry("invalid annotation name", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Annotations: map[string]string{"a/b/c": "x"}}
		}, "valid Kubernetes annotation names"),
		Entry("annotation of the operator", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Annotations: map[string]string{
				"external-databases.mautadine.com/password-changed-at": "x"}}
		}, "reserved for the operator"),
		Entry("template replacing a standard key", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Templates: map[string]string{"password": "x"}}
		}, "cannot replace standard keys"),
		Entry("invalid template name", func(u *DatabaseUserSpec) {
			u.Secret = &CredentialsSecret{Templates: map[string]string{"a/b": "x"}}
		}, "valid Secret keys"),
		Entry("valid MySQL grants", func(u *DatabaseUserSpec) {
			ref := DatabaseReference{Name: shopName}
			u.MySQL = &MySQLUser{Grants: []MySQLGrant{
				{DatabaseRef: ref, Tables: []string{"orders"}, Privileges: []MySQLPrivilege{"SELECT", "SHOW VIEW"}},
				{DatabaseRef: ref, Privileges: []MySQLPrivilege{"EXECUTE"}},
			}}
		}, ""),
		Entry("database privilege on a MySQL table", func(u *DatabaseUserSpec) {
			u.MySQL = &MySQLUser{Grants: []MySQLGrant{{
				DatabaseRef: DatabaseReference{Name: shopName}, Tables: []string{"orders"},
				Privileges: []MySQLPrivilege{"SELECT", "EXECUTE"},
			}}}
		}, "only applies to whole databases"),
		Entry("Redis permissions", func(u *DatabaseUserSpec) {
			u.Redis = &RedisUser{
				Access: AccessReadWrite, Keys: []RedisPattern{"shop:*", "{a}:?[bc]"}, Channels: []RedisPattern{"*"},
				Commands: []RedisCommandRule{"-@scripting", "+info", "-script|flush", "+ft.search", "+client|no-evict"},
			}
		}, ""),
		Entry("no Redis key", func(u *DatabaseUserSpec) {
			u.Redis = &RedisUser{Access: AccessOwner, Keys: []RedisPattern{}}
		}, "at least 1"),
		Entry("several ACL rules in a Redis key", func(u *DatabaseUserSpec) {
			u.Redis = &RedisUser{Access: AccessOwner, Keys: []RedisPattern{"a +@all"}}
		}, "should match"),
		Entry("something else than a Redis command", func(u *DatabaseUserSpec) {
			u.Redis = &RedisUser{Access: AccessOwner, Keys: []RedisPattern{"a"}, Commands: []RedisCommandRule{"nopass"}}
		}, "should match"),
		Entry("every Redis command", func(u *DatabaseUserSpec) {
			u.Redis = &RedisUser{Access: AccessOwner, Keys: []RedisPattern{"a"}, Commands: []RedisCommandRule{"+@all"}}
		}, "name the commands instead"),
		Entry("OpenSearch permissions", func(u *DatabaseUserSpec) {
			u.OpenSearch = &OpenSearchUser{
				Indices: []OpenSearchIndexGrant{
					{Patterns: []OpenSearchPattern{"shop-*", ".hidden"}, Access: AccessReadWrite},
					{Patterns: []OpenSearchPattern{"*"}, Actions: []OpenSearchAction{"indices:data/read/search*", "crud"}},
				},
				ClusterPermissions: []OpenSearchAction{"cluster:monitor/state"},
			}
		}, ""),
		Entry("OpenSearch grant of nothing", func(u *DatabaseUserSpec) {
			u.OpenSearch = &OpenSearchUser{Indices: []OpenSearchIndexGrant{{Patterns: []OpenSearchPattern{"a"}}}}
		}, "set access, actions or both"),
		Entry("OpenSearch user administration", func(u *DatabaseUserSpec) {
			u.OpenSearch = &OpenSearchUser{ClusterPermissions: []OpenSearchAction{"restapi:admin/roles"}}
		}, "not allowed"),
		Entry("every OpenSearch cluster permission", func(u *DatabaseUserSpec) {
			u.OpenSearch = &OpenSearchUser{ClusterPermissions: []OpenSearchAction{"*"}}
		}, "should match"),
		Entry("Elasticsearch permissions", func(u *DatabaseUserSpec) {
			u.Elasticsearch = &ElasticsearchUser{
				Indices: []ElasticsearchIndexGrant{
					{Patterns: []ElasticsearchPattern{"shop-*"}, Access: AccessReadWrite},
					{Patterns: []ElasticsearchPattern{"*"}, Privileges: []ElasticsearchIndexPrivilege{"indices:data/read/search*", "create_doc"}},
				},
				ClusterPrivileges: []ElasticsearchClusterPrivilege{"monitor", "manage_ilm"},
			}
		}, ""),
		Entry("Elasticsearch grant of nothing", func(u *DatabaseUserSpec) {
			u.Elasticsearch = &ElasticsearchUser{Indices: []ElasticsearchIndexGrant{{Patterns: []ElasticsearchPattern{"a"}}}}
		}, "set access, privileges or both"),
		Entry("cluster action as a privilege on Elasticsearch indices", func(u *DatabaseUserSpec) {
			u.Elasticsearch = &ElasticsearchUser{Indices: []ElasticsearchIndexGrant{{
				Patterns: []ElasticsearchPattern{"a"}, Privileges: []ElasticsearchIndexPrivilege{"cluster:admin/xpack/security/*"},
			}}}
		}, "should match"),
		Entry("Elasticsearch user administration", func(u *DatabaseUserSpec) {
			u.Elasticsearch = &ElasticsearchUser{ClusterPrivileges: []ElasticsearchClusterPrivilege{"manage_security"}}
		}, "Unsupported value"),
		Entry("Elasticsearch API keys", func(u *DatabaseUserSpec) {
			u.Elasticsearch = &ElasticsearchUser{ClusterPrivileges: []ElasticsearchClusterPrivilege{"manage_own_api_key"}}
		}, "Unsupported value"),
		Entry("MongoDB permissions", func(u *DatabaseUserSpec) {
			u.MongoDB = &MongoDBUser{
				Roles:      []MongoDBRole{{Role: "read", Database: "catalog"}},
				Privileges: []MongoDBPrivilege{{Database: shopName, Collection: "orders", Actions: []MongoDBAction{"find"}}},
			}
		}, ""),
		Entry("MongoDB user administration", func(u *DatabaseUserSpec) {
			u.MongoDB = &MongoDBUser{Privileges: []MongoDBPrivilege{{Database: shopName, Actions: []MongoDBAction{"createUser"}}}}
		}, "Unsupported value"),
		Entry("MongoDB privilege on every database", func(u *DatabaseUserSpec) {
			u.MongoDB = &MongoDBUser{Privileges: []MongoDBPrivilege{{Actions: []MongoDBAction{"find"}}}}
		}, "at least 1 char"),
		Entry("permission on an SQL Server database", func(u *DatabaseUserSpec) {
			u.SQLServer = sqlServerGrant("", nil, "SELECT", "CREATE TABLE")
		}, ""),
		Entry("permission on SQL Server objects", func(u *DatabaseUserSpec) {
			u.SQLServer = sqlServerGrant("dbo", []string{"orders"}, "SELECT", "ALTER")
		}, ""),
		Entry("objects without a schema", func(u *DatabaseUserSpec) {
			u.SQLServer = sqlServerGrant("", []string{"orders"}, "SELECT")
		}, "objects need a schema"),
		Entry("ALTER on a whole database", func(u *DatabaseUserSpec) { u.SQLServer = sqlServerGrant("", nil, "ALTER") },
			"needs a schema"),
		Entry("CREATE TABLE on a schema", func(u *DatabaseUserSpec) { u.SQLServer = sqlServerGrant("dbo", nil, "CREATE TABLE") },
			"only applies to whole databases"),
		Entry("CONTROL", func(u *DatabaseUserSpec) { u.SQLServer = sqlServerGrant("dbo", nil, "CONTROL") }, "Unsupported value"),
		Entry("administrative SQL Server role", func(u *DatabaseUserSpec) {
			u.SQLServer = &SQLServerUser{Roles: []SQLServerRole{{DatabaseRef: DatabaseReference{Name: shopName}, Role: "DB_Owner"}}}
		}, "roles that administer"),
		Entry("privileges on ClickHouse", func(u *DatabaseUserSpec) {
			u.ClickHouse = clickHouseGrant([]string{"events"}, "SELECT", "ALTER TABLE", "dictGet")
		}, ""),
		Entry("pattern of ClickHouse tables", func(u *DatabaseUserSpec) {
			u.ClickHouse = clickHouseGrant([]string{"events*"}, "SELECT")
		}, "should match"),
		Entry("privilege on the ClickHouse server", func(u *DatabaseUserSpec) { u.ClickHouse = clickHouseGrant(nil, "URL") },
			"Unsupported value"),
		Entry("identity", func(u *DatabaseUserSpec) {
			u.AuthMethod, u.EntraID = AuthMethodEntraID, &EntraIdentity{ClientID: "00112233-4455-6677-8899-AAbbccddeeff"}
		}, ""),
		Entry("no identity", func(u *DatabaseUserSpec) { u.AuthMethod = AuthMethodEntraID }, "needs entraID"),
		Entry("identity by its object ID", func(u *DatabaseUserSpec) {
			u.AuthMethod, u.EntraID = AuthMethodEntraID, &EntraIdentity{ObjectID: "00112233-4455-6677-8899-AAbbccddeeff"}
		}, ""),
		Entry("identity without an ID", func(u *DatabaseUserSpec) { u.EntraID = &EntraIdentity{} }, "set clientID or objectID"),
		Entry("malformed object ID", func(u *DatabaseUserSpec) { u.EntraID = &EntraIdentity{ObjectID: "a',admin"} }, "should match"),
		Entry("malformed client ID", func(u *DatabaseUserSpec) { u.EntraID = &EntraIdentity{ClientID: "0x00"} }, "should match"),
		Entry("settings of MySQL and MongoDB", func(u *DatabaseUserSpec) {
			u.MySQL, u.MongoDB = &MySQLUser{}, &MongoDBUser{}
		}, "only one engine block"),
		Entry("server privilege", func(u *DatabaseUserSpec) {
			u.MySQL = &MySQLUser{Grants: []MySQLGrant{{
				DatabaseRef: DatabaseReference{Name: shopName}, Privileges: []MySQLPrivilege{"SUPER"},
			}}}
		}, "Unsupported value"),
		Entry("settings of two engines", func(u *DatabaseUserSpec) {
			u.MySQL, u.PostgreSQL = &MySQLUser{}, &PostgreSQLUser{}
		}, "only one engine block"),
	)
})
