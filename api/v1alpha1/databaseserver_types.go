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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Endpoint is a network address of a server.
type Endpoint struct {
	// host is a DNS name or IP address. The server's certificate must be valid for it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._:-]+$`
	// +required
	Host string `json:"host"`

	// port defaults to the engine's standard port.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	Port *int32 `json:"port,omitempty"`
}

// InsecureMode names a transport protection that is turned off.
// +kubebuilder:validation:Enum=SkipVerify;DisableTLS
type InsecureMode string

const (
	// InsecureSkipVerify uses TLS without verifying the server's certificate.
	InsecureSkipVerify InsecureMode = "SkipVerify"
	// InsecureDisableTLS sends everything, including passwords, in clear text.
	InsecureDisableTLS InsecureMode = "DisableTLS"
)

// CAReference points to a CA certificate in PEM format. It is read from the resource's own
// namespace, or from the operator's namespace when the resource is cluster-wide.
type CAReference struct {
	// kind of the object holding the certificate.
	// +kubebuilder:validation:Enum=Secret;ConfigMap
	// +kubebuilder:default=Secret
	// +optional
	Kind string `json:"kind,omitempty"`

	// name of the object.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`

	// key holding the certificate.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:default=ca.crt
	// +optional
	Key string `json:"key,omitempty"`
}

// ServerTLS configures how the server is verified.
// +kubebuilder:validation:XValidation:rule="!(has(self.caRef) && has(self.insecure))",message="caRef has no effect when insecure is set"
type ServerTLS struct {
	// caRef is the CA that signed the server's certificate. Defaults to the system's trusted CAs.
	// +optional
	CARef *CAReference `json:"caRef,omitempty"`

	// insecure turns off transport protection. Leave it unset to require TLS and verify the
	// server's certificate and hostname.
	// +optional
	Insecure InsecureMode `json:"insecure,omitempty"`
}

// AdminSecretReference names a Secret with the credentials of the admin. It is read from the resource's own
// namespace, or from the operator's namespace when the resource is cluster-wide.
type AdminSecretReference struct {
	// name of the Secret.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`

	// usernameKey is the key that holds the username. Set it instead of username.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	UsernameKey string `json:"usernameKey,omitempty"`

	// passwordKey is the key that holds the password. Defaults to password.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	PasswordKey string `json:"passwordKey,omitempty"`
}

// AWSAdminIdentity selects the AWS identity of the operator.
type AWSAdminIdentity struct {
	// region of the server. Only needed when the host name does not tell, as those of Amazon RDS do.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+$`
	// +optional
	Region string `json:"region,omitempty"`

	// roleARN is a role that the operator assumes first. Defaults to the role of its own pod.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`
	// +optional
	RoleARN string `json:"roleARN,omitempty"`
}

// EntraAdminIdentity selects the identity of the operator in Microsoft Entra ID.
type EntraAdminIdentity struct {
	// clientID of a managed identity or app registration that trusts the ServiceAccount of the operator.
	// +kubebuilder:validation:Pattern=`^[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$`
	// +required
	ClientID string `json:"clientID"`
}

// AdminAccess is how the operator itself logs in to the server.
// +kubebuilder:validation:XValidation:rule="(self.authMethod in ['Password', 'MTLS']) == has(self.secretRef)",message="Password and MTLS need secretRef, and the other methods cannot have it"
// +kubebuilder:validation:XValidation:rule="has(self.username) != (has(self.secretRef) && has(self.secretRef.usernameKey))",message="set either username or secretRef.usernameKey"
// +kubebuilder:validation:XValidation:rule="!has(self.secretRef) || !has(self.secretRef.passwordKey) || self.authMethod == 'Password'",message="passwordKey only applies to Password"
// +kubebuilder:validation:XValidation:rule="!has(self.awsIAM) || self.authMethod == 'AWSIAM'",message="awsIAM only applies to AWSIAM"
// +kubebuilder:validation:XValidation:rule="!has(self.entraID) || self.authMethod == 'EntraID'",message="entraID only applies to EntraID"
type AdminAccess struct {
	// username of the admin account. No DatabaseUser may use this name with MTLS. On MongoDB with MTLS,
	// it is the whole subject of the certificate, such as CN=operator,O=example.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +optional
	Username string `json:"username,omitempty"`

	// authMethod used by the admin account. AWSIAM and EntraID use the cloud identity of the operator, and
	// are experimental. A DatabaseServer may only use them in the namespaces that the operator is
	// configured for.
	// +required
	AuthMethod AuthMethod `json:"authMethod"`

	// secretRef holds the credentials: a password for Password, or tls.crt and tls.key for MTLS.
	// +optional
	SecretRef *AdminSecretReference `json:"secretRef,omitempty"`

	// awsIAM holds settings that only apply to AWSIAM.
	// +optional
	AWSIAM *AWSAdminIdentity `json:"awsIAM,omitempty"`

	// entraID holds settings that only apply to EntraID. Without them, the operator uses the client ID that
	// its ServiceAccount is annotated with.
	// +optional
	EntraID *EntraAdminIdentity `json:"entraID,omitempty"`
}

// PostgreSQLServer holds settings that only apply to PostgreSQL.
type PostgreSQLServer struct {
	// maintenanceDatabase is the database the operator connects to for server-wide operations.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:default=postgres
	// +optional
	MaintenanceDatabase string `json:"maintenanceDatabase,omitempty"`
}

// MariaDBPasswordPlugin is how a MariaDB server checks passwords.
// +kubebuilder:validation:Enum=ed25519;mysql_native_password
type MariaDBPasswordPlugin string

const (
	MariaDBEd25519 MariaDBPasswordPlugin = "ed25519"
	MariaDBNative  MariaDBPasswordPlugin = "mysql_native_password"
)

// MySQLServer holds settings that only apply to MySQL and MariaDB.
type MySQLServer struct {
	// passwordPlugin is how a MariaDB server checks the passwords of users. Defaults to ed25519, which
	// the database admin has to install. mysql_native_password works everywhere, but is weaker. MySQL
	// always uses caching_sha2_password.
	// +optional
	PasswordPlugin MariaDBPasswordPlugin `json:"passwordPlugin,omitempty"`
}

// MongoDBServer holds settings that only apply to MongoDB, Amazon DocumentDB and Azure DocumentDB.
type MongoDBServer struct {
	// replicaSet is the name of the replica set. Clients then find all of its members.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_.-]+$`
	// +optional
	ReplicaSet string `json:"replicaSet,omitempty"`

	// srv is set when the endpoint is a name to look up in DNS, as in addresses that start with
	// mongodb+srv.
	// +optional
	SRV bool `json:"srv,omitempty"`
}

// ClickHouseServer holds settings that only apply to ClickHouse.
type ClickHouseServer struct {
	// cluster is the name of the cluster in the configuration of the server. Databases and users are then
	// managed on all of its nodes. Without it, the operator manages one node. ClickHouse Cloud does not need
	// it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`
	// +optional
	Cluster string `json:"cluster,omitempty"`

	// nativePort is the port of the native protocol, usually 9440 with TLS. It adds the key native-uri to
	// the Secrets of users. The operator itself uses the HTTP interface.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	NativePort *int32 `json:"nativePort,omitempty"`
}

// DatabaseServerSpec defines a database server that the operator connects to but does not run.
// +kubebuilder:validation:XValidation:rule="size(self.endpoints) == 1 || self.engine in ['Redis', 'Valkey', 'MongoDB', 'AmazonDocumentDB']",message="this engine accepts exactly one endpoint"
// +kubebuilder:validation:XValidation:rule="!has(self.postgresql) || self.engine == 'PostgreSQL'",message="postgresql settings only apply to PostgreSQL"
// +kubebuilder:validation:XValidation:rule="!has(self.mysql) || self.engine in ['MySQL', 'MariaDB']",message="mysql settings only apply to MySQL and MariaDB"
// +kubebuilder:validation:XValidation:rule="!has(self.mysql) || !has(self.mysql.passwordPlugin) || self.engine == 'MariaDB'",message="passwordPlugin only applies to MariaDB"
// +kubebuilder:validation:XValidation:rule="!has(self.mongodb) || self.engine in ['MongoDB', 'AmazonDocumentDB', 'AzureDocumentDB']",message="mongodb settings only apply to MongoDB, AmazonDocumentDB and AzureDocumentDB"
// +kubebuilder:validation:XValidation:rule="!has(self.clickhouse) || self.engine == 'ClickHouse'",message="clickhouse settings only apply to ClickHouse"
// +kubebuilder:validation:XValidation:rule="!has(self.mongodb) || !has(self.mongodb.srv) || !self.mongodb.srv || (size(self.endpoints) == 1 && !has(self.endpoints[0].port))",message="srv needs exactly one endpoint without a port"
// +kubebuilder:validation:XValidation:rule="!(self.engine in ['AmazonDocumentDB', 'AzureDocumentDB', 'CosmosDB', 'SQLServer', 'AzureSQLDatabase']) || (self.admin.authMethod != 'MTLS' && !self.authMethods.exists(m, m == 'MTLS'))",message="this engine does not support MTLS"
// +kubebuilder:validation:XValidation:rule="!has(self.tls) || !has(self.tls.insecure) || self.tls.insecure != 'DisableTLS' || (self.admin.authMethod != 'MTLS' && !self.authMethods.exists(m, m == 'MTLS'))",message="MTLS cannot be used when TLS is disabled"
// +kubebuilder:validation:XValidation:rule="self.engine in ['PostgreSQL', 'MySQL', 'AzureSQLDatabase'] || !self.authMethods.exists(m, m == 'EntraID')",message="users can only use EntraID on PostgreSQL, MySQL and AzureSQLDatabase"
// +kubebuilder:validation:XValidation:rule="self.engine == 'AzureSQLDatabase' || self.admin.authMethod == 'EntraID' || !self.authMethods.exists(m, m == 'EntraID')",message="users can only use EntraID on this engine when the admin does too"
// +kubebuilder:validation:XValidation:rule="self.engine in ['PostgreSQL', 'MySQL', 'MariaDB'] || !self.authMethods.exists(m, m == 'AWSIAM')",message="users can only use AWSIAM on PostgreSQL, MySQL and MariaDB"
// +kubebuilder:validation:XValidation:rule="self.admin.authMethod != 'AWSIAM' || self.engine in ['PostgreSQL', 'MySQL', 'MariaDB']",message="the admin can only use AWSIAM on PostgreSQL, MySQL and MariaDB"
// +kubebuilder:validation:XValidation:rule="self.admin.authMethod != 'EntraID' || self.engine in ['PostgreSQL', 'MySQL', 'SQLServer', 'AzureSQLDatabase']",message="the admin can only use EntraID on PostgreSQL, MySQL, SQLServer and AzureSQLDatabase"
// +kubebuilder:validation:XValidation:rule="!has(self.tls) || !has(self.tls.insecure) || !(self.admin.authMethod in ['EntraID', 'AWSIAM'] || self.authMethods.exists(m, m in ['EntraID', 'AWSIAM']))",message="EntraID and AWSIAM need TLS with a verified certificate"
type DatabaseServerSpec struct {
	// engine run by the server. AmazonDocumentDB, AzureDocumentDB, CosmosDB and AzureSQLDatabase are
	// experimental.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="engine is immutable"
	// +required
	Engine Engine `json:"engine"`

	// endpoints of the server. On Redis and Valkey, list every node, including replicas, because each
	// node has its own users. On MongoDB and Amazon DocumentDB, list some members of the replica set.
	// The other engines accept one endpoint.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +required
	Endpoints []Endpoint `json:"endpoints"`

	// tls configures how the server is verified. By default TLS is required and the certificate
	// and hostname are checked against the system's trusted CAs.
	// +optional
	TLS *ServerTLS `json:"tls,omitempty"`

	// admin is how the operator logs in to the server.
	// +required
	Admin AdminAccess `json:"admin"`

	// authMethods lists the methods users may authenticate with, in order of preference.
	// Users get the first one unless they select another. The operator never falls back to a
	// later method by itself.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:XValidation:rule="self.all(m, self.exists_one(n, n == m))",message="authMethods must not contain duplicates"
	// +listType=atomic
	// +required
	AuthMethods []AuthMethod `json:"authMethods"`

	// confirmedClientCA is the SHA-256 fingerprint of the operator's client CA that this server is
	// known to trust. It is only needed while that CA is rotated: users of this server get
	// certificates from the new CA once its fingerprint, shown in the status, is set here.
	// +kubebuilder:validation:MaxLength=95
	// +kubebuilder:validation:Pattern=`^([0-9A-Fa-f]{2}:?){31}[0-9A-Fa-f]{2}$`
	// +optional
	ConfirmedClientCA string `json:"confirmedClientCA,omitempty"`

	// resyncInterval is how often the server is checked for manual changes.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:validation:XValidation:rule="self >= duration('1m')",message="resyncInterval must be at least 1m"
	// +kubebuilder:default="10m"
	// +optional
	ResyncInterval *metav1.Duration `json:"resyncInterval,omitempty"`

	// postgresql holds settings that only apply to PostgreSQL.
	// +optional
	PostgreSQL *PostgreSQLServer `json:"postgresql,omitempty"`

	// mysql holds settings that only apply to MySQL and MariaDB.
	// +optional
	MySQL *MySQLServer `json:"mysql,omitempty"`

	// mongodb holds settings that only apply to MongoDB, Amazon DocumentDB and Azure DocumentDB.
	// +optional
	MongoDB *MongoDBServer `json:"mongodb,omitempty"`

	// clickhouse holds settings that only apply to ClickHouse.
	// +optional
	ClickHouse *ClickHouseServer `json:"clickhouse,omitempty"`
}

// DatabaseServerStatus defines the observed state of a server.
type DatabaseServerStatus struct {
	// observedGeneration is the generation last handled by the operator.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// serverVersion reported by the server.
	// +optional
	ServerVersion string `json:"serverVersion,omitempty"`

	// adminUsername is the account that the operator last used on the server.
	// +optional
	AdminUsername string `json:"adminUsername,omitempty"`

	// clientCA is the fingerprint of the CA that signs the certificates of this server's users.
	// +optional
	ClientCA string `json:"clientCA,omitempty"`

	// nextClientCA is the fingerprint of a new CA. Once the server trusts it, copy it to
	// spec.confirmedClientCA.
	// +optional
	NextClientCA string `json:"nextClientCA,omitempty"`

	// conditions of the server.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Engine",type=string,JSONPath=`.spec.engine`
// +kubebuilder:printcolumn:name="Host",type=string,JSONPath=`.spec.endpoints[0].host`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.serverVersion`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// DatabaseServer is a database server usable from its own namespace.
type DatabaseServer struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of DatabaseServer
	// +required
	Spec DatabaseServerSpec `json:"spec"`

	// status defines the observed state of DatabaseServer
	// +optional
	Status DatabaseServerStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// DatabaseServerList contains a list of DatabaseServer
type DatabaseServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []DatabaseServer `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &DatabaseServer{}, &DatabaseServerList{})
		return nil
	})
}
