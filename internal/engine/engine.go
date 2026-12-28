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

// ErrAuthentication marks errors where the server was reached but refused the credentials.
var ErrAuthentication = errors.New("authentication failed")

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

// Engine manages one kind of database server.
type Engine interface {
	// Inspect logs in to the server and describes it. The error wraps ErrAuthentication when the
	// server refused the credentials. Any other error means it could not be used at all.
	Inspect(ctx context.Context, cfg Config) (ServerInfo, error)
}
