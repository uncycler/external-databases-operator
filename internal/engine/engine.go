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
	"errors"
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
	// Password is empty when the admin logs in with a client certificate.
	Password string
	// MaintenanceDatabase is the database to connect to, on engines that need one.
	MaintenanceDatabase string
}

// ServerInfo describes a server the operator logged in to.
type ServerInfo struct {
	Version string
	// MissingPrivileges lists what the admin account lacks to manage databases and users.
	MissingPrivileges []string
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
}

// DatabaseState describes a database after EnsureDatabase.
type DatabaseState struct {
	// Adopted is true when the database existed before the operator managed it.
	Adopted bool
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
}
