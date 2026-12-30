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

// AccessLevel is a permission preset that works the same way on every engine with databases.
// +kubebuilder:validation:Enum=ReadOnly;ReadWrite;Owner
type AccessLevel string

const (
	// AccessReadOnly reads all data.
	AccessReadOnly AccessLevel = "ReadOnly"
	// AccessReadWrite reads and changes all data, but not the schema.
	AccessReadWrite AccessLevel = "ReadWrite"
	// AccessOwner has full control, including the schema.
	AccessOwner AccessLevel = "Owner"
)

// DatabaseGrant gives a user a permission preset on one database.
type DatabaseGrant struct {
	// databaseRef is the database to grant access to. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// access is the permission preset.
	// +required
	Access AccessLevel `json:"access"`
}

// PostgreSQLObjectType is a kind of object that privileges apply to.
// +kubebuilder:validation:Enum=Schema;Table;Sequence;Function
type PostgreSQLObjectType string

const (
	PostgreSQLObjectSchema   PostgreSQLObjectType = "Schema"
	PostgreSQLObjectTable    PostgreSQLObjectType = "Table"
	PostgreSQLObjectSequence PostgreSQLObjectType = "Sequence"
	PostgreSQLObjectFunction PostgreSQLObjectType = "Function"
)

// PostgreSQLPrivilege is a native PostgreSQL privilege.
// +kubebuilder:validation:Enum=SELECT;INSERT;UPDATE;DELETE;TRUNCATE;REFERENCES;TRIGGER;USAGE;CREATE;EXECUTE
type PostgreSQLPrivilege string

// PostgreSQLGrant gives native privileges on objects of one schema.
// +kubebuilder:validation:XValidation:rule="self.objectType != 'Schema' || !has(self.objects)",message="objects cannot be set when objectType is Schema"
// +kubebuilder:validation:XValidation:rule="self.privileges.all(p, p in {'Schema': ['USAGE', 'CREATE'], 'Table': ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'], 'Sequence': ['USAGE', 'SELECT', 'UPDATE'], 'Function': ['EXECUTE']}[self.objectType])",message="a privilege does not apply to this objectType"
type PostgreSQLGrant struct {
	// databaseRef is the database that holds the schema. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// schema that the privileges apply to, or that holds the objects.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +required
	Schema string `json:"schema"`

	// objectType that the privileges apply to.
	// +required
	ObjectType PostgreSQLObjectType `json:"objectType"`

	// objects to grant privileges on. When unset, the grant covers every object of this type in
	// the schema, including future ones.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=256
	// +listType=set
	// +optional
	Objects []string `json:"objects,omitempty"`

	// privileges to grant.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=10
	// +listType=set
	// +required
	Privileges []PostgreSQLPrivilege `json:"privileges"`
}

// PostgreSQLUser holds native PostgreSQL permissions.
type PostgreSQLUser struct {
	// grants of native privileges, added to the presets in spec.grants.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Grants []PostgreSQLGrant `json:"grants,omitempty"`

	// memberOf lists existing roles the user becomes a member of.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +listType=set
	// +optional
	MemberOf []string `json:"memberOf,omitempty"`
}

// MySQLPrivilege is a native MySQL privilege.
// +kubebuilder:validation:Enum=SELECT;INSERT;UPDATE;DELETE;CREATE;DROP;ALTER;INDEX;REFERENCES;TRIGGER;CREATE VIEW;SHOW VIEW;EXECUTE;CREATE ROUTINE;ALTER ROUTINE;EVENT;LOCK TABLES;CREATE TEMPORARY TABLES
type MySQLPrivilege string

// MySQLGrant gives native privileges on a database, or on some of its tables.
// +kubebuilder:validation:XValidation:rule="!has(self.tables) || !self.privileges.exists(p, p in ['EXECUTE', 'CREATE ROUTINE', 'ALTER ROUTINE', 'EVENT', 'LOCK TABLES', 'CREATE TEMPORARY TABLES'])",message="a privilege only applies to whole databases"
type MySQLGrant struct {
	// databaseRef is the database to grant privileges on. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// tables or views to grant privileges on. When unset, the grant covers the whole database.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=64
	// +listType=set
	// +optional
	Tables []string `json:"tables,omitempty"`

	// privileges to grant.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=18
	// +listType=set
	// +required
	Privileges []MySQLPrivilege `json:"privileges"`
}

// MySQLUser holds native MySQL and MariaDB permissions.
type MySQLUser struct {
	// grants of native privileges, added to the presets in spec.grants.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Grants []MySQLGrant `json:"grants,omitempty"`
}

// SQLServerRole is an existing role in a database.
type SQLServerRole struct {
	// databaseRef is the database that has the role. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// role is the name of a custom role, or one of db_datareader, db_datawriter, db_ddladmin,
	// db_denydatareader and db_denydatawriter. Roles that administer the database or its users are refused.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:XValidation:rule="!(self.lowerAscii() in ['db_owner', 'db_securityadmin', 'db_accessadmin', 'db_backupoperator', 'public'])",message="roles that administer the database are not allowed"
	// +required
	Role string `json:"role"`
}

// SQLServerPermission is a native SQL Server permission.
// +kubebuilder:validation:Enum=SELECT;INSERT;UPDATE;DELETE;EXECUTE;REFERENCES;VIEW DEFINITION;ALTER;VIEW CHANGE TRACKING;CREATE TABLE;CREATE VIEW;CREATE PROCEDURE;CREATE FUNCTION;CREATE TYPE;CREATE SCHEMA;UNMASK
type SQLServerPermission string

// SQLServerGrant gives native permissions on a database, a schema or some of its objects.
// +kubebuilder:validation:XValidation:rule="!has(self.objects) || has(self.schema)",message="objects need a schema"
// +kubebuilder:validation:XValidation:rule="has(self.schema) || !self.permissions.exists(p, p in ['ALTER', 'VIEW CHANGE TRACKING'])",message="this permission needs a schema"
// +kubebuilder:validation:XValidation:rule="!has(self.schema) || !self.permissions.exists(p, p.startsWith('CREATE ') || p == 'UNMASK')",message="this permission only applies to whole databases"
type SQLServerGrant struct {
	// databaseRef is the database to grant permissions on. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// schema to grant permissions on, or that holds the objects. When unset, the grant covers the whole
	// database.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Schema string `json:"schema,omitempty"`

	// objects are tables, views, procedures or functions. When unset, the grant covers everything in the
	// schema, including future objects.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=128
	// +listType=set
	// +optional
	Objects []string `json:"objects,omitempty"`

	// permissions to grant.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +listType=set
	// +required
	Permissions []SQLServerPermission `json:"permissions"`
}

// SQLServerUser holds native permissions on SQL Server and Azure SQL Database.
type SQLServerUser struct {
	// roles that the user becomes a member of.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Roles []SQLServerRole `json:"roles,omitempty"`

	// grants of native permissions, added to the presets in spec.grants.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Grants []SQLServerGrant `json:"grants,omitempty"`
}

// ClickHousePrivilege is a native ClickHouse privilege.
// +kubebuilder:validation:Enum=SHOW;SHOW TABLES;SHOW COLUMNS;SHOW DICTIONARIES;SELECT;INSERT;ALTER;ALTER TABLE;ALTER VIEW;ALTER UPDATE;ALTER DELETE;ALTER COLUMN;ALTER INDEX;ALTER TTL;ALTER SETTINGS;ALTER MOVE PARTITION;ALTER FETCH PARTITION;ALTER FREEZE PARTITION;CREATE TABLE;CREATE VIEW;CREATE DICTIONARY;DROP TABLE;DROP VIEW;DROP DICTIONARY;TRUNCATE;OPTIMIZE;dictGet
type ClickHousePrivilege string

// ClickHouseGrant gives native privileges on a database, or on some of its tables.
type ClickHouseGrant struct {
	// databaseRef is the database to grant privileges on. It must be on the user's server.
	// +required
	DatabaseRef DatabaseReference `json:"databaseRef"`

	// tables, views or dictionaries to grant privileges on. They do not have to exist yet. When unset, the
	// grant covers the whole database.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=128
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=206
	// +kubebuilder:validation:items:Pattern=`^[^*]+$`
	// +listType=set
	// +optional
	Tables []string `json:"tables,omitempty"`

	// privileges to grant.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	// +required
	Privileges []ClickHousePrivilege `json:"privileges"`
}

// ClickHouseUser holds native ClickHouse permissions.
type ClickHouseUser struct {
	// grants of native privileges, added to the presets in spec.grants.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Grants []ClickHouseGrant `json:"grants,omitempty"`
}

// EntraIdentity is the managed identity or app registration that the pod gets through workload identity.
// +kubebuilder:validation:XValidation:rule="has(self.clientID) || has(self.objectID)",message="set clientID or objectID"
type EntraIdentity struct {
	// clientID of the identity, also called application ID. Needed on Azure SQL Database and MySQL.
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`
	// +optional
	ClientID string `json:"clientID,omitempty"`

	// objectID of the identity, also called principal ID. Needed on PostgreSQL. For an app registration, it
	// is the object ID of its service principal, which Azure lists under enterprise applications.
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`
	// +optional
	ObjectID string `json:"objectID,omitempty"`
}

// UserCertificate configures client certificates for MTLS.
type UserCertificate struct {
	// lifetime of each certificate. It is renewed after two thirds of it.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:validation:XValidation:rule="self >= duration('1h') && self <= duration('2160h')",message="lifetime must be between 1h and 2160h (90 days)"
	// +kubebuilder:default="2160h"
	// +optional
	Lifetime *metav1.Duration `json:"lifetime,omitempty"`
}

// PasswordRotation configures scheduled password changes.
type PasswordRotation struct {
	// interval between password changes.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Format=duration
	// +kubebuilder:validation:XValidation:rule="self >= duration('1h')",message="interval must be at least 1h"
	// +required
	Interval metav1.Duration `json:"interval"`
}

// SecretFormat is an additional encoding of the client certificate and key.
// +kubebuilder:validation:Enum=CombinedPEM;PKCS12
type SecretFormat string

const (
	// SecretFormatCombinedPEM adds the certificate and key in a single PEM file, tls.pem.
	SecretFormatCombinedPEM SecretFormat = "CombinedPEM"
	// SecretFormatPKCS12 adds a PKCS#12 keystore, keystore.p12, and its keystore.password.
	SecretFormatPKCS12 SecretFormat = "PKCS12"
)

// LabelValue is the value of a Kubernetes label.
// +kubebuilder:validation:MaxLength=63
// +kubebuilder:validation:Pattern=`^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$`
type LabelValue string

// CredentialsSecret configures the generated Secret.
type CredentialsSecret struct {
	// name of the Secret. Defaults to the name of the DatabaseUser.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	Name string `json:"name,omitempty"`

	// labels to add to the Secret. Labels added by others are left alone.
	// +kubebuilder:validation:MaxProperties=32
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 317 && k.matches('^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$'))",message="label names must be valid Kubernetes label names"
	// +kubebuilder:validation:XValidation:rule="self.all(k, !k.startsWith('external-databases.mautadine.com/') && k != 'app.kubernetes.io/managed-by')",message="this label is reserved for the operator"
	// +optional
	Labels map[string]LabelValue `json:"labels,omitempty"`

	// annotations to add to the Secret. Annotations added by others are left alone.
	// +kubebuilder:validation:MaxProperties=32
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 317 && k.matches('^([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$'))",message="annotation names must be valid Kubernetes annotation names"
	// +kubebuilder:validation:XValidation:rule="self.all(k, !k.startsWith('external-databases.mautadine.com/'))",message="this annotation is reserved for the operator"
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// formats to add for clients that cannot read tls.crt and tls.key. Only used with MTLS.
	// +kubebuilder:validation:MaxItems=2
	// +listType=set
	// +optional
	Formats []SecretFormat `json:"formats,omitempty"`

	// templates adds keys to the Secret. Each value is a Go template that can use the standard keys.
	// +kubebuilder:validation:MaxProperties=32
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 253 && k.matches('^[-._a-zA-Z0-9]+$'))",message="template names must be valid Secret keys"
	// +kubebuilder:validation:XValidation:rule="self.all(k, !(k in ['type', 'host', 'port', 'username', 'password', 'database', 'uri', 'endpoints', 'ca.crt', 'tls.crt', 'tls.key', 'tls.pem', 'keystore.p12', 'keystore.password']))",message="templates cannot replace standard keys"
	// +optional
	Templates map[string]string `json:"templates,omitempty"`
}

// RedisCommandRule allows or refuses a command, a subcommand or a category, such as +info, -config|get
// or -@scripting.
// +kubebuilder:validation:MaxLength=128
// +kubebuilder:validation:Pattern=`^[+-](@[a-z]+|[a-z][a-z0-9._-]*(\|[a-z0-9-]+)?)$`
type RedisCommandRule string

// RedisPattern is a pattern of key or channel names, such as shop:*.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=256
// +kubebuilder:validation:Pattern=`^[^\s]+$`
type RedisPattern string

// RedisUser holds Redis and Valkey permissions.
type RedisUser struct {
	// access is the permission preset. ReadOnly reads, ReadWrite also changes keys, and Owner can run every
	// command that does not affect the server or the keys of others.
	// +required
	Access AccessLevel `json:"access"`

	// keys are patterns of the keys the user can use. Every key matches *.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +required
	Keys []RedisPattern `json:"keys"`

	// channels are patterns of the pub/sub channels the user can use. None by default.
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +optional
	Channels []RedisPattern `json:"channels,omitempty"`

	// commands refine the preset, in this order. Commands that administer the server are never allowed.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:XValidation:rule="self.all(c, !(c in ['+@all', '+@admin', '+@dangerous']))",message="+@all, +@admin and +@dangerous are not allowed, name the commands instead"
	// +listType=atomic
	// +optional
	Commands []RedisCommandRule `json:"commands,omitempty"`
}

// OpenSearchPattern is a pattern of index names, such as shop-*.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=255
// +kubebuilder:validation:Pattern=`^[a-z0-9_.*?][a-z0-9_.*?+-]*$`
type OpenSearchPattern string

// OpenSearchAction is a permission or an action group, such as indices:data/read/search or crud.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=255
// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9_:/*\[\]-]*$`
type OpenSearchAction string

// OpenSearchIndexGrant gives access to some indices.
// +kubebuilder:validation:XValidation:rule="has(self.access) || has(self.actions)",message="set access, actions or both"
type OpenSearchIndexGrant struct {
	// patterns of the index names. Every index matches *.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +required
	Patterns []OpenSearchPattern `json:"patterns"`

	// access is the permission preset. ReadOnly reads documents, ReadWrite also changes them, and Owner can
	// also create, configure and delete the indices.
	// +optional
	Access AccessLevel `json:"access,omitempty"`

	// actions are native permissions or action groups, added to the preset.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +optional
	Actions []OpenSearchAction `json:"actions,omitempty"`
}

// OpenSearchUser holds OpenSearch permissions.
type OpenSearchUser struct {
	// indices the user has access to.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Indices []OpenSearchIndexGrant `json:"indices,omitempty"`

	// clusterPermissions are native permissions or action groups on the whole cluster.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:XValidation:rule="self.all(p, !p.startsWith('restapi:') && !(p in ['unlimited', 'UNLIMITED']))",message="permissions to administer the cluster's users are not allowed"
	// +listType=set
	// +optional
	ClusterPermissions []OpenSearchAction `json:"clusterPermissions,omitempty"`
}

// ElasticsearchPattern is a pattern of index names, such as shop-*.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=255
// +kubebuilder:validation:Pattern=`^[a-z0-9_.*?][a-z0-9_.*?+-]*$`
type ElasticsearchPattern string

// ElasticsearchIndexPrivilege is a privilege on indices, such as read, or an action, such as
// indices:data/read/search.
// +kubebuilder:validation:MinLength=1
// +kubebuilder:validation:MaxLength=255
// +kubebuilder:validation:Pattern=`^([a-z][a-z_]*|indices:[a-z][A-Za-z0-9_:/*\[\]-]*)$`
type ElasticsearchIndexPrivilege string

// ElasticsearchClusterPrivilege is a privilege on the cluster. Those that manage users, keys and other secrets
// are not available.
// +kubebuilder:validation:Enum=cancel_task;create_snapshot;manage;manage_autoscaling;manage_behavioral_analytics;manage_ccr;manage_connector;manage_data_frame_transforms;manage_data_stream_global_retention;manage_enrich;manage_ilm;manage_index_templates;manage_inference;manage_ingest_pipelines;manage_logstash_pipelines;manage_ml;manage_pipeline;manage_reindex;manage_rollup;manage_search_application;manage_search_query_rules;manage_search_synonyms;manage_slm;manage_transform;manage_watcher;monitor;monitor_connector;monitor_data_frame_transforms;monitor_data_stream_global_retention;monitor_enrich;monitor_esql;monitor_inference;monitor_ml;monitor_reindex;monitor_rollup;monitor_snapshot;monitor_stats;monitor_text_structure;monitor_transform;monitor_watcher;post_behavioral_analytics_event;read_ccr;read_ilm;read_pipeline;read_slm
type ElasticsearchClusterPrivilege string

// ElasticsearchIndexGrant gives access to some indices, data streams or aliases.
// +kubebuilder:validation:XValidation:rule="has(self.access) || has(self.privileges)",message="set access, privileges or both"
type ElasticsearchIndexGrant struct {
	// patterns of the names. Everything except the indices of the system matches *.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +required
	Patterns []ElasticsearchPattern `json:"patterns"`

	// access is the permission preset. ReadOnly reads documents, ReadWrite also changes them, and Owner can
	// also create, configure and delete the indices.
	// +optional
	Access AccessLevel `json:"access,omitempty"`

	// privileges are native privileges, added to the preset.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +optional
	Privileges []ElasticsearchIndexPrivilege `json:"privileges,omitempty"`
}

// ElasticsearchUser holds Elasticsearch permissions.
type ElasticsearchUser struct {
	// indices the user has access to.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Indices []ElasticsearchIndexGrant `json:"indices,omitempty"`

	// clusterPrivileges are native privileges on the whole cluster.
	// +kubebuilder:validation:MaxItems=64
	// +listType=set
	// +optional
	ClusterPrivileges []ElasticsearchClusterPrivilege `json:"clusterPrivileges,omitempty"`
}

// MongoDBRole is an existing role.
type MongoDBRole struct {
	// role is the name of a custom role, or one of read, readWrite, dbAdmin, readAnyDatabase and
	// clusterMonitor. Roles that administer users or the server are refused.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +required
	Role string `json:"role"`

	// database that the role belongs to. It is admin for readAnyDatabase and clusterMonitor.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_-]*$`
	// +required
	Database string `json:"database"`
}

// MongoDBAction is an action on the documents, indexes or collections of a database.
// +kubebuilder:validation:Enum=find;insert;update;remove;bypassDocumentValidation;changeStream;collMod;collStats;convertToCapped;createCollection;createIndex;createSearchIndexes;dbStats;dropCollection;dropIndex;dropSearchIndex;indexStats;listCollections;listIndexes;listSearchIndexes;planCacheRead;planCacheWrite;renameCollectionSameDB;updateSearchIndex;validate
type MongoDBAction string

// MongoDBPrivilege allows actions on a collection, or on a whole database.
type MongoDBPrivilege struct {
	// database is the name on the server.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_-]*$`
	// +required
	Database string `json:"database"`

	// collection the actions apply to. Defaults to all collections of the database.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +optional
	Collection string `json:"collection,omitempty"`

	// actions to allow. Azure DocumentDB only has find, insert, update and remove.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +listType=set
	// +required
	Actions []MongoDBAction `json:"actions"`
}

// MongoDBUser holds native permissions on MongoDB, Amazon DocumentDB and Azure DocumentDB.
type MongoDBUser struct {
	// roles that the user gets.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Roles []MongoDBRole `json:"roles,omitempty"`

	// privileges that no existing role gives. The operator puts them in a role that only this user has.
	// +kubebuilder:validation:MaxItems=64
	// +listType=atomic
	// +optional
	Privileges []MongoDBPrivilege `json:"privileges,omitempty"`
}

// DatabaseUserSpec defines a user, its permissions and its credentials.
// +kubebuilder:validation:XValidation:rule="[has(self.postgresql), has(self.mysql), has(self.redis), has(self.opensearch), has(self.mongodb), has(self.sqlserver), has(self.clickhouse), has(self.elasticsearch)].filter(b, b).size() <= 1",message="only one engine block is allowed"
// +kubebuilder:validation:XValidation:rule="!has(self.authMethod) || self.authMethod != 'EntraID' || has(self.entraID)",message="EntraID needs entraID"
type DatabaseUserSpec struct {
	// serverRef is the server that holds the user.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="serverRef is immutable"
	// +required
	ServerRef ServerReference `json:"serverRef"`

	// username on the server. Defaults to <namespace>-<name>, shortened with a hash when it is too
	// long. MySQL allows 32 characters, and the other engines 63. Changing it replaces the user on the
	// server, which invalidates earlier certificates.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_-]*$`
	// +kubebuilder:validation:XValidation:rule="!self.startsWith('pg_') && !(self in ['public', 'none'])",message="username is reserved by PostgreSQL"
	// +optional
	Username string `json:"username,omitempty"`

	// allowSharedUsername accepts a username that a DatabaseUser on another server already uses
	// with MTLS. Each certificate is then valid on both servers.
	// +optional
	AllowSharedUsername bool `json:"allowSharedUsername,omitempty"`

	// authMethod must be one of the server's authMethods. Defaults to the first one.
	// +optional
	AuthMethod AuthMethod `json:"authMethod,omitempty"`

	// certificate configures client certificates. Only used with MTLS.
	// +optional
	Certificate *UserCertificate `json:"certificate,omitempty"`

	// entraID names the identity of the pod. Only used with EntraID.
	// +optional
	EntraID *EntraIdentity `json:"entraID,omitempty"`

	// passwordRotation changes the password on a schedule. Only used with Password.
	// +optional
	PasswordRotation *PasswordRotation `json:"passwordRotation,omitempty"`

	// grants of permission presets. The first one sets the database in the credentials Secret.
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:XValidation:rule="self.all(a, self.exists_one(b, b.databaseRef.name == a.databaseRef.name && b.databaseRef.kind == a.databaseRef.kind))",message="each database can only be granted once"
	// +listType=atomic
	// +optional
	Grants []DatabaseGrant `json:"grants,omitempty"`

	// postgresql holds native PostgreSQL permissions.
	// +optional
	PostgreSQL *PostgreSQLUser `json:"postgresql,omitempty"`

	// mysql holds native MySQL and MariaDB permissions.
	// +optional
	MySQL *MySQLUser `json:"mysql,omitempty"`

	// redis holds Redis and Valkey permissions.
	// +optional
	Redis *RedisUser `json:"redis,omitempty"`

	// opensearch holds OpenSearch permissions.
	// +optional
	OpenSearch *OpenSearchUser `json:"opensearch,omitempty"`

	// elasticsearch holds Elasticsearch permissions.
	// +optional
	Elasticsearch *ElasticsearchUser `json:"elasticsearch,omitempty"`

	// mongodb holds native permissions on MongoDB, Amazon DocumentDB and Azure DocumentDB.
	// +optional
	MongoDB *MongoDBUser `json:"mongodb,omitempty"`

	// sqlserver holds native permissions on SQL Server and Azure SQL Database.
	// +optional
	SQLServer *SQLServerUser `json:"sqlserver,omitempty"`

	// clickhouse holds native ClickHouse permissions.
	// +optional
	ClickHouse *ClickHouseUser `json:"clickhouse,omitempty"`

	// secret configures the generated Secret.
	// +optional
	Secret *CredentialsSecret `json:"secret,omitempty"`

	// deletionPolicy decides whether the user is removed from the server with the resource.
	// +kubebuilder:default=Delete
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`

	// adoptionPolicy decides what happens when the user already exists. Adopting a user replaces
	// its credentials and permissions.
	// +kubebuilder:default=Refuse
	// +optional
	AdoptionPolicy AdoptionPolicy `json:"adoptionPolicy,omitempty"`
}

// DatabaseUserStatus defines the observed state of DatabaseUser.
type DatabaseUserStatus struct {
	// observedGeneration is the generation last handled by the operator.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// username on the server.
	// +optional
	Username string `json:"username,omitempty"`

	// authMethod in use.
	// +optional
	AuthMethod AuthMethod `json:"authMethod,omitempty"`

	// secretName is the Secret that holds the credentials.
	// +optional
	SecretName string `json:"secretName,omitempty"`

	// databases that may hold the user on the server. Only reported for Azure SQL Database, where the
	// operator does not look in every database, since that would wake up those that are paused.
	// +listType=set
	// +optional
	Databases []string `json:"databases,omitempty"`

	// ownership records whether the operator created or adopted the user.
	// +optional
	Ownership Ownership `json:"ownership,omitempty"`

	// certificateExpiresAt is when the current client certificate expires.
	// +optional
	CertificateExpiresAt *metav1.Time `json:"certificateExpiresAt,omitempty"`

	// passwordChangedAt is when the password was last changed.
	// +optional
	PasswordChangedAt *metav1.Time `json:"passwordChangedAt,omitempty"`

	// conditions of the user.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Server",type=string,JSONPath=`.spec.serverRef.name`
// +kubebuilder:printcolumn:name="Username",type=string,JSONPath=`.status.username`
// +kubebuilder:printcolumn:name="Auth",type=string,JSONPath=`.status.authMethod`
// +kubebuilder:printcolumn:name="Secret",type=string,JSONPath=`.status.secretName`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// DatabaseUser is a user on a server, with a Secret holding its credentials.
type DatabaseUser struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of DatabaseUser
	// +required
	Spec DatabaseUserSpec `json:"spec"`

	// status defines the observed state of DatabaseUser
	// +optional
	Status DatabaseUserStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// DatabaseUserList contains a list of DatabaseUser
type DatabaseUserList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []DatabaseUser `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &DatabaseUser{}, &DatabaseUserList{})
		return nil
	})
}
