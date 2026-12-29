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

// PostgreSQLExtension is an extension installed in a database.
type PostgreSQLExtension struct {
	// name of the extension.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +required
	Name string `json:"name"`

	// version to install. Defaults to the server's default version.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Version string `json:"version,omitempty"`

	// schema to install the extension in.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Schema string `json:"schema,omitempty"`
}

// PostgreSQLDatabase holds settings that only apply to PostgreSQL.
type PostgreSQLDatabase struct {
	// ownerRole is the role without login that owns the database and the objects of removed users.
	// Defaults to <database>_owner, shortened with a hash when it is too long.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_-]*$`
	// +kubebuilder:validation:XValidation:rule="!self.startsWith('pg_') && !(self in ['public', 'none'])",message="ownerRole is reserved by PostgreSQL"
	// +optional
	OwnerRole string `json:"ownerRole,omitempty"`

	// encoding of the database, such as UTF8.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Encoding string `json:"encoding,omitempty"`

	// collate is the collation order (LC_COLLATE).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Collate string `json:"collate,omitempty"`

	// ctype is the character classification (LC_CTYPE).
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	CType string `json:"ctype,omitempty"`

	// schemas to create. Removing one from the list does not drop it.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:XValidation:rule="self.all(s, !s.startsWith('pg_'))",message="schema names starting with pg_ are reserved by PostgreSQL"
	// +listType=set
	// +optional
	Schemas []string `json:"schemas,omitempty"`

	// extensions to install. Removing one from the list does not uninstall it.
	// +kubebuilder:validation:MaxItems=64
	// +listType=map
	// +listMapKey=name
	// +optional
	Extensions []PostgreSQLExtension `json:"extensions,omitempty"`
}

// MySQLDatabase holds settings that only apply to MySQL and MariaDB.
type MySQLDatabase struct {
	// characterSet is the default for new tables, such as utf8mb4. Defaults to that of the server.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9_]+$`
	// +optional
	CharacterSet string `json:"characterSet,omitempty"`

	// collation is the default for new tables, such as utf8mb4_bin.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z0-9_]+$`
	// +optional
	Collation string `json:"collation,omitempty"`
}

// CosmosDBThroughput is what the database provides, in request units per second (RU/s).
// +kubebuilder:validation:XValidation:rule="has(self.manual) != has(self.autoscaleMax)",message="set either manual or autoscaleMax"
type CosmosDBThroughput struct {
	// manual is a fixed throughput. At least 400, in steps of 100.
	// +kubebuilder:validation:Minimum=400
	// +kubebuilder:validation:Maximum=1000000
	// +kubebuilder:validation:MultipleOf=100
	// +optional
	Manual *int64 `json:"manual,omitempty"`

	// autoscaleMax is the most that Cosmos DB scales up to. It never scales below a tenth of it. At least
	// 1000, in steps of 1000.
	// +kubebuilder:validation:Minimum=1000
	// +kubebuilder:validation:Maximum=1000000
	// +kubebuilder:validation:MultipleOf=1000
	// +optional
	AutoscaleMax *int64 `json:"autoscaleMax,omitempty"`
}

// CosmosDBDatabase holds settings that only apply to Azure Cosmos DB.
type CosmosDBDatabase struct {
	// throughput shared by the collections of the database. It can only be added when the database is
	// created. Without it, the operator never changes the throughput.
	// +optional
	Throughput *CosmosDBThroughput `json:"throughput,omitempty"`
}

// SQLServerDatabase holds settings that only apply to SQL Server and Azure SQL Database.
// +kubebuilder:validation:XValidation:rule="!has(self.serviceObjective) || !has(self.elasticPool)",message="set either serviceObjective or elasticPool"
type SQLServerDatabase struct {
	// collation of the database, such as Latin1_General_100_CI_AS_SC_UTF8. Defaults to that of the server.
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9_]*$`
	// +optional
	Collation string `json:"collation,omitempty"`

	// serviceObjective is what Azure SQL Database provides and bills, such as S0 or GP_S_Gen5_1. The operator
	// only creates a database there when this or elasticPool is set.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z][A-Za-z0-9_]*$`
	// +kubebuilder:validation:XValidation:rule="self.upperAscii() != 'ELASTICPOOL' && self.upperAscii() != 'ELASTIC_POOL'",message="use elasticPool to put the database in a pool"
	// +optional
	ServiceObjective string `json:"serviceObjective,omitempty"`

	// elasticPool is an existing pool on Azure SQL Database to put the database in.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +optional
	ElasticPool string `json:"elasticPool,omitempty"`

	// maxSize is how large the database may become on Azure SQL Database, such as 250GB. It must be a size
	// that the service objective offers, which decides the default.
	// +kubebuilder:validation:MaxLength=8
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]*(MB|GB|TB)$`
	// +optional
	MaxSize string `json:"maxSize,omitempty"`
}

// DatabaseParameters holds the settings shared by Database and ClusterDatabase.
// +kubebuilder:validation:XValidation:rule="[has(self.postgresql), has(self.mysql), has(self.cosmosdb), has(self.sqlserver)].filter(b, b).size() <= 1",message="only one engine block is allowed"
// +kubebuilder:validation:XValidation:rule="has(self.name) == has(oldSelf.name) && (!has(self.name) || self.name == oldSelf.name)",message="name is immutable"
// +kubebuilder:validation:XValidation:rule=`(has(self.postgresql) && has(self.postgresql.encoding) ? self.postgresql.encoding : "") == (has(oldSelf.postgresql) && has(oldSelf.postgresql.encoding) ? oldSelf.postgresql.encoding : "")`,message="encoding is immutable"
// +kubebuilder:validation:XValidation:rule=`(has(self.postgresql) && has(self.postgresql.collate) ? self.postgresql.collate : "") == (has(oldSelf.postgresql) && has(oldSelf.postgresql.collate) ? oldSelf.postgresql.collate : "")`,message="collate is immutable"
// +kubebuilder:validation:XValidation:rule=`(has(self.postgresql) && has(self.postgresql.ctype) ? self.postgresql.ctype : "") == (has(oldSelf.postgresql) && has(oldSelf.postgresql.ctype) ? oldSelf.postgresql.ctype : "")`,message="ctype is immutable"
// +kubebuilder:validation:XValidation:rule=`(has(self.postgresql) && has(self.postgresql.ownerRole) ? self.postgresql.ownerRole : "") == (has(oldSelf.postgresql) && has(oldSelf.postgresql.ownerRole) ? oldSelf.postgresql.ownerRole : "")`,message="ownerRole is immutable"
// +kubebuilder:validation:XValidation:rule=`(has(self.sqlserver) && has(self.sqlserver.collation) ? self.sqlserver.collation : "") == (has(oldSelf.sqlserver) && has(oldSelf.sqlserver.collation) ? oldSelf.sqlserver.collation : "")`,message="collation is immutable"
type DatabaseParameters struct {
	// name of the database on the server. Defaults to the name of the resource.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_][A-Za-z0-9_-]*$`
	// +optional
	Name string `json:"name,omitempty"`

	// deletionPolicy decides whether the database and its data are dropped with the resource.
	// +kubebuilder:default=Retain
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`

	// adoptionPolicy decides what happens when the database already exists.
	// +kubebuilder:default=Refuse
	// +optional
	AdoptionPolicy AdoptionPolicy `json:"adoptionPolicy,omitempty"`

	// postgresql holds settings that only apply to PostgreSQL.
	// +optional
	PostgreSQL *PostgreSQLDatabase `json:"postgresql,omitempty"`

	// mysql holds settings that only apply to MySQL and MariaDB.
	// +optional
	MySQL *MySQLDatabase `json:"mysql,omitempty"`

	// cosmosdb holds settings that only apply to Azure Cosmos DB.
	// +optional
	CosmosDB *CosmosDBDatabase `json:"cosmosdb,omitempty"`

	// sqlserver holds settings that only apply to SQL Server and Azure SQL Database.
	// +optional
	SQLServer *SQLServerDatabase `json:"sqlserver,omitempty"`
}

// DatabaseSpec defines a logical database.
type DatabaseSpec struct {
	// serverRef is the server that holds the database.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="serverRef is immutable"
	// +required
	ServerRef ServerReference `json:"serverRef"`

	DatabaseParameters `json:",inline"`
}

// DatabaseStatus defines the observed state of a database.
type DatabaseStatus struct {
	// observedGeneration is the generation last handled by the operator.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// databaseName is the name of the database on the server.
	// +optional
	DatabaseName string `json:"databaseName,omitempty"`

	// ownerRole is the role that owns the database, on engines that have one.
	// +optional
	OwnerRole string `json:"ownerRole,omitempty"`

	// ownership records whether the operator created or adopted the database.
	// +optional
	Ownership Ownership `json:"ownership,omitempty"`

	// conditions of the database.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:validation:XValidation:rule="!((has(self.spec.name) ? self.spec.name : self.metadata.name) in ['postgres', 'template0', 'template1'])",message="system databases cannot be managed"
// +kubebuilder:printcolumn:name="Server",type=string,JSONPath=`.spec.serverRef.name`
// +kubebuilder:printcolumn:name="Database",type=string,JSONPath=`.status.databaseName`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Database is a logical database usable from its own namespace.
type Database struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Database
	// +required
	Spec DatabaseSpec `json:"spec"`

	// status defines the observed state of Database
	// +optional
	Status DatabaseStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// DatabaseList contains a list of Database
type DatabaseList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Database `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Database{}, &DatabaseList{})
		return nil
	})
}
