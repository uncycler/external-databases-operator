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

// Package sqlserver runs a disposable SQL Server for tests, set up the way the documentation asks database
// admins to do it. Running it accepts Microsoft's licence for the Developer edition.
package sqlserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// Logins created on every test server.
const (
	// AdminUser has the documented minimum permissions.
	AdminUser = "operator"
	// LimitedUser can log in but cannot manage anything.
	LimitedUser = "limited"
	RootUser    = "sa"
	Password    = "Test-password-1"
)

// Setup is what the documentation asks admins to run on SQL Server 2022 and later.
const Setup = `
CREATE LOGIN operator WITH PASSWORD = 'Test-password-1';
ALTER SERVER ROLE ##MS_LoginManager## ADD MEMBER operator;
ALTER SERVER ROLE ##MS_DatabaseManager## ADD MEMBER operator;
`

// OldSetup is the same for earlier versions.
const OldSetup = `
CREATE LOGIN operator WITH PASSWORD = 'Test-password-1';
GRANT ALTER ANY LOGIN TO operator;
GRANT CREATE ANY DATABASE TO operator;
`

// SessionSetup also lets the operator end the sessions of the users it removes.
const SessionSetup = `
GRANT VIEW SERVER STATE TO operator;
GRANT ALTER ANY CONNECTION TO operator;
`

const config = `[network]
tlscert = /setup/server.crt
tlskey = /setup/server.key
tlsprotocols = 1.2
[telemetry]
customerfeedback = false
`

// Server is a running server.
type Server struct {
	Host string
	Port int32
	// CA signed the server's certificate.
	CA        *pgserver.CA
	container testcontainers.Container
}

// Start runs a version of SQL Server, such as 2022.
func Start(ctx context.Context, version string) (*Server, error) {
	ca, err := pgserver.NewCA()
	if err != nil {
		return nil, err
	}
	cert, key, err := ca.Issue("localhost")
	if err != nil {
		return nil, err
	}
	file := func(path string, content []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: bytes.NewReader(content), ContainerFilePath: path, FileMode: 0o644}
	}
	s := &Server{CA: ca}
	request := testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "mcr.microsoft.com/mssql/server:" + version + "-latest",
			ExposedPorts: []string{"1433/tcp"},
			Env: map[string]string{
				"ACCEPT_EULA": "Y", "MSSQL_PID": "Developer", "MSSQL_SA_PASSWORD": Password, "MSSQL_MEMORY_LIMIT_MB": "1536",
			},
			WaitingFor: wait.ForLog("Recovery is complete").WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	}
	// SQL Server 2025 sometimes crashes while it starts, and Docker sometimes loses an image that it just
	// pulled. Neither has to do with what is tested.
	for attempt := 1; ; attempt++ {
		// The files can only be read once.
		request.Files = []testcontainers.ContainerFile{
			file("/var/opt/mssql/mssql.conf", []byte(config)),
			file("/setup/server.crt", cert),
			file("/setup/server.key", key),
		}
		s.container, err = testcontainers.GenericContainer(ctx, request)
		if err == nil {
			break
		}
		_ = s.Stop()
		err = fmt.Errorf("starting SQL Server %s, attempt %d: %w", version, attempt, err)
		if attempt == 3 || ctx.Err() != nil {
			return nil, err
		}
		log.Print(err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	port, err := s.container.MappedPort(ctx, "1433/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		if err = s.Exec(ctx, "master", "SELECT 1"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(err, s.Stop())
		}
	}
	setup := Setup
	if version < "2022" {
		setup = OldSetup
	}
	if err := s.Exec(ctx, "master", setup, "CREATE LOGIN limited WITH PASSWORD = '"+Password+"'"); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	return s, nil
}

// Connect opens a session that verifies the server.
func (s *Server) Connect(user, password, database string) *sql.DB {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.CA.PEM)
	db := sql.OpenDB(mssql.NewConnectorConfig(msdsn.Config{
		Host: s.Host, Port: uint64(s.Port), User: user, Password: password, Database: database,
		Protocols: []string{"tcp"}, Encryption: msdsn.EncryptionRequired,
		TLSConfig: &tls.Config{
			RootCAs: roots, ServerName: s.Host, MinVersion: tls.VersionTLS12, DynamicRecordSizingDisabled: true,
		},
	}))
	db.SetMaxOpenConns(1)
	return db
}

// Exec runs statements in a database, as sa. Each one is a batch.
func (s *Server) Exec(ctx context.Context, database string, statements ...string) error {
	return s.ExecAs(ctx, RootUser, Password, database, statements...)
}

// ExecAs runs statements as a user, in one session.
func (s *Server) ExecAs(ctx context.Context, user, password, database string, statements ...string) error {
	db := s.Connect(user, password, database)
	defer func() { _ = db.Close() }()
	session, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()
	for _, statement := range statements {
		if _, err := session.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}
	return nil
}

// Stop removes the server.
func (s *Server) Stop() error {
	if s.container == nil {
		return nil
	}
	return testcontainers.TerminateContainer(s.container)
}
