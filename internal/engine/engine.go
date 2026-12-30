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

// Package engine defines what the operator needs from a database engine. Each engine lives in its
// own subpackage and knows nothing about Kubernetes.
package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
)

var (
	// ErrConnection marks errors where the server could not be reached or trusted.
	ErrConnection = errors.New("connection failed")
	// ErrAuthentication marks errors where the server was reached but refused the credentials.
	ErrAuthentication = errors.New("authentication failed")
	// ErrAlreadyExists means an object exists and adoption was not requested.
	ErrAlreadyExists = errors.New("already exists")
	// ErrOwnershipLost means another resource took over an object this one used to own.
	ErrOwnershipLost = errors.New("owned by another resource")
	// ErrMismatch means an existing object has settings that cannot be changed to the requested ones.
	ErrMismatch = errors.New("settings differ")
	// ErrUnsupportedServer means the server is another product or version than the engine can manage, or
	// lacks something it needs.
	ErrUnsupportedServer = errors.New("unsupported server")
	// ErrExtension means that the server refused to install an extension.
	ErrExtension = errors.New("extension not installed")
	// ErrNotAllowed means the operator refuses to manage the object, whatever the request.
	ErrNotAllowed = errors.New("refusing to manage")
)

// Endpoint is a network address of a server.
type Endpoint struct {
	Host string
	// Port is the engine's standard port when zero.
	Port int32
}

// Config is everything needed to log in to a server as its admin.
type Config struct {
	Endpoints []Endpoint
	// TLS is nil only when TLS was explicitly disabled. Engines must never retry without TLS.
	// They set ServerName themselves, because it differs per endpoint.
	TLS      *tls.Config
	Username string
	// Password is empty when the admin logs in with a client certificate or a token.
	Password string
	// Token is a short-lived token of a cloud provider, sent instead of a password. The server sees it in
	// clear text, so it is only sent over TLS.
	Token string
	// MaintenanceDatabase is the database to connect to, on engines that need one.
	MaintenanceDatabase string
	// PasswordPlugin is how a MariaDB server checks the passwords of users. It is empty when no user has
	// a password.
	PasswordPlugin string
	// ReplicaSet is the name of the replica set of a MongoDB server. The driver finds it when it is empty.
	ReplicaSet string
	// Cluster is the name of the ClickHouse cluster to manage. When it is empty, only one node is.
	Cluster string
	// SRV is set when the endpoint is a name to look up in DNS, which lists the servers of MongoDB.
	SRV bool
	// ClientCertificates is set when users may log in with a certificate.
	ClientCertificates bool
	// UserDatabases lists the databases that may hold the user in question. It is only set for Azure SQL
	// Database, where looking in every database would wake up those that are paused.
	UserDatabases []string
}

// CheckToken refuses to send a token without TLS.
func (c Config) CheckToken() error {
	if c.Token != "" && (c.TLS == nil || c.TLS.InsecureSkipVerify) {
		return fmt.Errorf("%w: a token may only be sent to a server with a verified certificate", ErrConnection)
	}
	return nil
}

// ServerInfo describes a server the operator logged in to.
type ServerInfo struct {
	Version string
	// MissingPrivileges lists what the admin account lacks to manage databases and users.
	MissingPrivileges []string
	// OpenDefaultUser is set when anyone can use the server without credentials.
	OpenDefaultUser bool
	// UsersLostOnRestart is set when the server does not store its users.
	UsersLostOnRestart bool
}

// Extension is an extension to install in a database.
type Extension struct {
	Name    string
	Version string
	Schema  string
}

// Database is the desired state of a logical database.
type Database struct {
	Name string
	// OwnerRole owns the database, on engines that have owners.
	OwnerRole string
	// ResourceID identifies the resource that asks. It is recorded on the server, and is the only
	// proof of ownership that allows an existing database to be changed or dropped.
	ResourceID string
	// Adopt allows taking over an existing database.
	Adopt bool
	// PreviouslyOwned is set when the resource owned the database before. If another resource owns
	// it now, it is not taken back, or two resources would keep taking it from each other.
	PreviouslyOwned bool

	Encoding   string
	Collate    string
	CType      string
	Schemas    []string
	Extensions []Extension

	// Throughput is nil when the operator leaves it alone. It only exists on Cosmos DB.
	Throughput *Throughput

	// AzureSQL is what Azure SQL Database provides and bills. Empty fields are left alone.
	AzureSQL AzureSQLResources
}

// AzureSQLResources is the size of a database on Azure SQL Database.
type AzureSQLResources struct {
	// ServiceObjective, such as S0, or ElasticPool is set, but not both.
	ServiceObjective string
	ElasticPool      string
	// MaxSize is a number and a unit, such as 250GB.
	MaxSize string
}

// Throughput is what a database provides, in request units per second. One of the two is set.
type Throughput struct {
	Manual       int64
	AutoscaleMax int64
}

// DatabaseState describes a database after EnsureDatabase.
type DatabaseState struct {
	// Adopted is true when the database existed before the operator managed it.
	Adopted bool
	// CreatedOnWrite is set when the server only creates the database once it has data.
	CreatedOnWrite bool
}

// AccessLevel is a permission preset on a database.
type AccessLevel int

// Access levels, from the weakest to the strongest.
const (
	// AccessConnect only allows logging in to the database.
	AccessConnect AccessLevel = iota
	AccessReadOnly
	AccessReadWrite
	AccessOwner
)

// DatabaseAccess gives a user a preset on a database that the operator manages.
type DatabaseAccess struct {
	Database  string
	OwnerRole string
	Level     AccessLevel
}

// PostgreSQLGrant is a native grant on objects of one schema.
type PostgreSQLGrant struct {
	Database string
	Schema   string
	// ObjectType is Schema, Table, Sequence or Function.
	ObjectType string
	// Objects is empty for all objects of the schema, including future ones.
	Objects    []string
	Privileges []string
}

// MySQLGrant is a native grant on a MySQL or MariaDB database.
type MySQLGrant struct {
	Database string
	// Tables is empty for the whole database.
	Tables     []string
	Privileges []string
}

// ClickHouseGrant is a native grant on a ClickHouse database.
type ClickHouseGrant struct {
	Database string
	// Tables is empty for the whole database.
	Tables     []string
	Privileges []string
}

// RedisAccess is what a user may do on a Redis or Valkey server.
type RedisAccess struct {
	Level AccessLevel
	// Keys and Channels are patterns.
	Keys     []string
	Channels []string
	// Commands are ACL rules that refine the level, such as +info or -@scripting.
	Commands []string
}

// OpenSearchAccess is what a user may do on an OpenSearch cluster.
type OpenSearchAccess struct {
	Indices            []OpenSearchIndexGrant
	ClusterPermissions []string
}

// OpenSearchIndexGrant gives access to the indices that match one of the patterns.
type OpenSearchIndexGrant struct {
	Patterns []string
	// Level is AccessConnect when only the actions count.
	Level   AccessLevel
	Actions []string
}

// ElasticsearchAccess is what a user may do on an Elasticsearch cluster.
type ElasticsearchAccess struct {
	Indices           []ElasticsearchIndexGrant
	ClusterPrivileges []string
}

// ElasticsearchIndexGrant gives access to the indices that match one of the patterns.
type ElasticsearchIndexGrant struct {
	Patterns []string
	// Level is AccessConnect when only the privileges count.
	Level      AccessLevel
	Privileges []string
}

// MongoDBAccess holds native MongoDB permissions.
type MongoDBAccess struct {
	Roles      []MongoDBRole
	Privileges []MongoDBPrivilege
}

// MongoDBRole is an existing role, and the database it is defined in or applies to.
type MongoDBRole struct{ Role, Database string }

// MongoDBPrivilege allows actions on a collection, or on the whole database when it is empty.
type MongoDBPrivilege struct {
	Database   string
	Collection string
	Actions    []string
}

// CertificateOrganization is in the client certificates for MongoDB. It takes a client for one of its own
// servers when the organisation fields of their certificates are the same, including when both are empty.
const CertificateOrganization = "external-databases-operator"

// MongoDBSubject is in the certificate of a MongoDB user. As text, it is the name of the user.
func MongoDBSubject(username string) pkix.Name {
	return pkix.Name{CommonName: username, Organization: []string{CertificateOrganization}}
}

// SQLServerRole is an existing role in a database.
type SQLServerRole struct{ Database, Role string }

// SQLServerGrant is a native grant on a database, a schema or some of its objects.
type SQLServerGrant struct {
	Database string
	// Schema is empty for the whole database.
	Schema string
	// Objects is empty for the whole schema.
	Objects     []string
	Permissions []string
}

// Credentials is what a user logs in with: a password or a certificate.
type Credentials struct {
	Password string
	// KeepOldPassword also accepts the previous password until ForgetOldPassword, on servers that can.
	KeepOldPassword bool
	// Certificate is set for users that log in with a certificate, and never with a password.
	Certificate *x509.Certificate
	// Identity is set for users that log in with a cloud identity, and never with a password.
	Identity *Identity
}

// Identity is the cloud identity that a user logs in with. The operator has no credentials for it. At most
// one field is set.
type Identity struct {
	// AWSIAM is set for a token of AWS. IAM policies then decide who gets one for this user.
	AWSIAM bool
	// EntraClientID and EntraObjectID name an identity of Microsoft Entra ID. Each engine needs one of them.
	EntraClientID, EntraObjectID string
}

// User is the desired state of a user, without its credentials.
type User struct {
	Name string
	// ResourceID, Adopt and PreviouslyOwned work as for Database.
	ResourceID      string
	Adopt           bool
	PreviouslyOwned bool

	// ClientCertificate is set when the user logs in with a certificate.
	ClientCertificate bool
	// Identity is empty when the user logs in another way.
	Identity

	// Access has one entry per database, including those that only appear in native grants.
	Access []DatabaseAccess

	PostgreSQLGrants   []PostgreSQLGrant
	PostgreSQLMemberOf []string
	MySQLGrants        []MySQLGrant
	Redis              *RedisAccess
	OpenSearch         *OpenSearchAccess
	Elasticsearch      *ElasticsearchAccess
	MongoDB            *MongoDBAccess
	SQLServerRoles     []SQLServerRole
	SQLServerGrants    []SQLServerGrant
	ClickHouseGrants   []ClickHouseGrant
}

// UserState describes a user after EnsureUser.
type UserState struct {
	// Adopted is true when the user existed before the operator managed it.
	Adopted bool
	// MissingObjects lists what native grants refer to but does not exist yet. Everything else was
	// applied.
	MissingObjects []string
}

// Engine manages one kind of database server. Every error wraps ErrConnection or ErrAuthentication
// when the server could not be used.
type Engine interface {
	// Inspect logs in to the server and describes it.
	Inspect(ctx context.Context, cfg Config) (ServerInfo, error)

	// EnsureDatabase creates or updates a database. It never drops anything. It can be called again
	// after any failure.
	EnsureDatabase(ctx context.Context, cfg Config, db Database) (DatabaseState, error)

	// DropDatabase drops a database and its data, but only if the resource owns it. It returns false
	// when it left an existing database alone.
	DropDatabase(ctx context.Context, cfg Config, db Database) (bool, error)

	// EnsureUser creates or updates a user, and makes its permissions exactly the requested ones. A
	// new user cannot log in before it gets credentials.
	EnsureUser(ctx context.Context, cfg Config, user User) (UserState, error)

	// SetCredentials replaces the credentials of a user that EnsureUser accepted. Doing it again with
	// the same certificate changes nothing.
	SetCredentials(ctx context.Context, cfg Config, username string, credentials Credentials) error

	// ForgetOldPassword ends the use of a password that SetCredentials kept. Only the given one stays.
	ForgetOldPassword(ctx context.Context, cfg Config, username, password string) error

	// CheckLogin logs in with the credentials in cfg, which are those of a user.
	CheckLogin(ctx context.Context, cfg Config) error

	// DropUsers drops the users that belong to the resource, except one, and returns their names. It
	// blocks them first, and keeps the objects they own.
	DropUsers(ctx context.Context, cfg Config, resourceID, except string) ([]string, error)
}
