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
)

// Condition types shared by all kinds. Not every kind reports every condition.
const (
	// ConditionReady summarises the other conditions.
	ConditionReady = "Ready"
	// ConditionConnected reports whether the server is reachable over the configured transport.
	ConditionConnected = "Connected"
	// ConditionAuthenticated reports whether the declared authentication method works.
	ConditionAuthenticated = "Authenticated"
	// ConditionPermissionsApplied reports whether permissions match the spec.
	ConditionPermissionsApplied = "PermissionsApplied"
	// ConditionCredentialsReady reports whether the credentials Secret is up to date.
	ConditionCredentialsReady = "CredentialsReady"
	// ConditionInsecure is true while a server is used without TLS or without verifying its certificate,
	// or lets anyone in.
	ConditionInsecure = "Insecure"
	// ConditionUsersLostOnRestart is true while a server does not store its users.
	ConditionUsersLostOnRestart = "UsersLostOnRestart"
)

const (
	// Finalizer keeps a resource until its dependents are gone and the server is cleaned up.
	Finalizer = "external-databases.mautadine.com/cleanup"
	// ForceDeleteAnnotation, when "true" on a deleted resource, removes it without waiting for
	// dependents or cleaning up the server.
	ForceDeleteAnnotation = "external-databases.mautadine.com/force-delete"
	// RotatePasswordAnnotation on a DatabaseUser changes the password each time its value changes.
	RotatePasswordAnnotation = "external-databases.mautadine.com/rotate-password"
)

// Engine is a supported database engine.
// +kubebuilder:validation:Enum=PostgreSQL;MySQL;MariaDB;Redis;Valkey;OpenSearch;MongoDB;AmazonDocumentDB;AzureDocumentDB;CosmosDB;SQLServer;AzureSQLDatabase;ClickHouse;Elasticsearch
type Engine string

const (
	EnginePostgreSQL Engine = "PostgreSQL"
	EngineMySQL      Engine = "MySQL"
	EngineMariaDB    Engine = "MariaDB"
	EngineRedis      Engine = "Redis"
	EngineValkey     Engine = "Valkey"
	EngineOpenSearch Engine = "OpenSearch"
	EngineMongoDB    Engine = "MongoDB"
	// EngineAmazonDocumentDB is Amazon DocumentDB. It is experimental.
	EngineAmazonDocumentDB Engine = "AmazonDocumentDB"
	// EngineAzureDocumentDB is Azure DocumentDB, once called Cosmos DB for MongoDB vCore. It is experimental.
	EngineAzureDocumentDB Engine = "AzureDocumentDB"
	// EngineCosmosDB is Azure Cosmos DB for MongoDB with request units. It is experimental.
	EngineCosmosDB Engine = "CosmosDB"
	// EngineSQLServer is Microsoft SQL Server, wherever it runs, except for Azure SQL Database.
	EngineSQLServer Engine = "SQLServer"
	// EngineAzureSQLDatabase is Azure SQL Database. It is experimental.
	EngineAzureSQLDatabase Engine = "AzureSQLDatabase"
	// EngineClickHouse is ClickHouse. ClickHouse Cloud is experimental.
	EngineClickHouse Engine = "ClickHouse"
	// EngineElasticsearch only has users. It has no logical databases.
	EngineElasticsearch Engine = "Elasticsearch"
)

// AuthMethod is a way of authenticating to a server.
// +kubebuilder:validation:Enum=MTLS;Password;EntraID;AWSIAM
type AuthMethod string

const (
	// AuthMethodMTLS authenticates with a client certificate.
	AuthMethodMTLS AuthMethod = "MTLS"
	// AuthMethodPassword authenticates with a password.
	AuthMethodPassword AuthMethod = "Password"
	// AuthMethodEntraID authenticates with an identity of Microsoft Entra ID. For users, it is that of the
	// pod, and the operator holds no credentials for it. For the admin, it is that of the operator.
	AuthMethodEntraID AuthMethod = "EntraID"
	// AuthMethodAWSIAM authenticates with an identity of AWS. For users, it is that of the pod, and the
	// operator holds no credentials for it. For the admin, it is that of the operator.
	AuthMethodAWSIAM AuthMethod = "AWSIAM"
)

// DeletionPolicy decides what happens on the server when a resource is deleted.
// +kubebuilder:validation:Enum=Retain;Delete
type DeletionPolicy string

const (
	DeletionPolicyRetain DeletionPolicy = "Retain"
	DeletionPolicyDelete DeletionPolicy = "Delete"
)

// AdoptionPolicy decides what happens when the object already exists on the server.
// +kubebuilder:validation:Enum=Refuse;Adopt
type AdoptionPolicy string

const (
	// AdoptionPolicyRefuse reports an error and leaves the existing object untouched.
	AdoptionPolicyRefuse AdoptionPolicy = "Refuse"
	// AdoptionPolicyAdopt takes over the existing object.
	AdoptionPolicyAdopt AdoptionPolicy = "Adopt"
)

// Ownership records how the operator came to manage an object on the server.
// +kubebuilder:validation:Enum=Created;Adopted
type Ownership string

const (
	OwnershipCreated Ownership = "Created"
	OwnershipAdopted Ownership = "Adopted"
)

// ServerReference points to a DatabaseServer in the same namespace, or to a ClusterDatabaseServer.
type ServerReference struct {
	// kind of the server.
	// +kubebuilder:validation:Enum=DatabaseServer;ClusterDatabaseServer
	// +kubebuilder:default=DatabaseServer
	// +optional
	Kind string `json:"kind,omitempty"`

	// name of the server.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`
}

// ClusterServerReference points to a ClusterDatabaseServer.
type ClusterServerReference struct {
	// name of the ClusterDatabaseServer.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`
}

// DatabaseReference points to a Database in the same namespace, or to a ClusterDatabase.
type DatabaseReference struct {
	// kind of the database.
	// +kubebuilder:validation:Enum=Database;ClusterDatabase
	// +kubebuilder:default=Database
	// +optional
	Kind string `json:"kind,omitempty"`

	// name of the database resource, not of the database on the server.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`
}

// AllowedNamespaces selects the namespaces that may reference a cluster-wide resource.
// A namespace is allowed when it matches either field.
// +kubebuilder:validation:XValidation:rule="has(self.names) || has(self.selector)",message="set names, selector or both"
type AllowedNamespaces struct {
	// names of allowed namespaces.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=256
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +listType=set
	// +optional
	Names []string `json:"names,omitempty"`

	// selector matches namespace labels. An empty selector allows every namespace.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}
