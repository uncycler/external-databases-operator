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

// Package pgserver runs a disposable PostgreSQL server for tests, set up the way the documentation
// asks database admins to do it: TLS only, with passwords or client certificates.
package pgserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Accounts created on every test server.
const (
	// AdminUser has the documented minimum privileges and logs in with Password.
	AdminUser = "operator"
	// CertAdminUser is the same, but logs in with a client certificate.
	CertAdminUser = "cert_operator"
	// LimitedUser can log in with Password but cannot manage anything.
	LimitedUser = "limited"
	// PlaintextUser may only connect without TLS.
	PlaintextUser = "plaintext"
	SuperUser     = "postgres"
	CertGroup     = "cert_users"
	Password      = "test-password"
)

const initSQL = `
CREATE ROLE operator LOGIN CREATEROLE CREATEDB PASSWORD 'test-password';
CREATE ROLE cert_operator LOGIN CREATEROLE CREATEDB;
CREATE ROLE limited LOGIN PASSWORD 'test-password';
CREATE ROLE plaintext LOGIN CREATEROLE CREATEDB PASSWORD 'test-password';
CREATE ROLE cert_users NOLOGIN;
GRANT cert_users TO operator WITH ADMIN OPTION;
`

// HBA is the access configuration. Members of CertGroup must use a certificate.
const HBA = `
local     all all                         trust
hostssl   all operator      all           scram-sha-256
hostssl   all +cert_users   all           cert
hostssl   all cert_operator all           cert
hostnossl all plaintext     all           scram-sha-256
hostssl   all plaintext     all           reject
hostssl   all all           all           scram-sha-256
`

// Entrypoint starts PostgreSQL with the files in /setup. PostgreSQL refuses a key it does not own, and
// files are copied into the container as root.
const Entrypoint = `
install -d -o postgres -m 700 /tls
install -o postgres -m 600 /setup/* /tls/
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.crt \
  -c ssl_key_file=/tls/server.key -c ssl_ca_file=/tls/ca.crt -c hba_file=/tls/pg_hba.conf
`

// Server is a running PostgreSQL server.
type Server struct {
	Host string
	Port int32
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *CA
	// NextCA is also trusted for client certificates.
	NextCA    *CA
	container testcontainers.Container
}

// Start runs the given major version of PostgreSQL.
func Start(ctx context.Context, version string) (*Server, error) {
	ca, err := NewCA()
	if err != nil {
		return nil, err
	}
	nextCA, err := NewCA()
	if err != nil {
		return nil, err
	}
	cert, key, err := ca.Issue("localhost")
	if err != nil {
		return nil, err
	}
	file := func(path string, content []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{
			Reader: bytes.NewReader(content), ContainerFilePath: path, FileMode: 0o644,
		}
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:" + version + "-alpine",
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": Password},
			Entrypoint:   []string{"sh", "-ec", Entrypoint},
			Files: []testcontainers.ContainerFile{
				file("/setup/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
				file("/setup/server.crt", cert),
				file("/setup/server.key", key),
				file("/setup/pg_hba.conf", []byte(HBA)),
				file("/docker-entrypoint-initdb.d/init.sql", []byte(initSQL)),
			},
			// The first occurrence is the temporary server that runs init.sql.
			WaitingFor: wait.ForAll(
				wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
				wait.ForListeningPort("5432/tcp"),
			).WithDeadline(time.Minute),
		},
		Started: true,
	})
	s := &Server{CA: ca, NextCA: nextCA, container: container}
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting PostgreSQL %s: %w", version, err)
	}
	if s.Host, err = container.Host(ctx); err != nil {
		return nil, err
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		return nil, err
	}
	s.Port = int32(port.Num())
	return s, nil
}

// Connect opens a connection to a database, as a user that logs in with Password.
func (s *Server) Connect(ctx context.Context, user, database string) (*pgx.Conn, error) {
	return s.ConnectWith(ctx, user, Password, database)
}

// ConnectWith opens a connection to a database.
func (s *Server) ConnectWith(ctx context.Context, user, password, database string) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.CA.PEM)
	cfg.Host, cfg.Port = s.Host, uint16(s.Port)
	cfg.User, cfg.Password, cfg.Database = user, password, database
	cfg.TLSConfig = &tls.Config{RootCAs: roots, ServerName: s.Host, MinVersion: tls.VersionTLS12}
	cfg.Fallbacks = nil
	return pgx.ConnectConfig(ctx, cfg)
}

// Exec runs statements as a superuser.
func (s *Server) Exec(ctx context.Context, database string, statements ...string) error {
	conn, err := s.Connect(ctx, SuperUser, database)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, statement := range statements {
		if _, err := conn.Exec(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}
	return nil
}

// QueryBool evaluates an expression as a superuser.
func (s *Server) QueryBool(ctx context.Context, database, expression string, args ...any) (bool, error) {
	conn, err := s.Connect(ctx, SuperUser, database)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close(ctx) }()
	var result bool
	err = conn.QueryRow(ctx, "SELECT "+expression, args...).Scan(&result)
	return result, err
}

// Stop removes the server.
func (s *Server) Stop() error {
	return testcontainers.TerminateContainer(s.container)
}

// CA is a throwaway certificate authority.
type CA struct {
	PEM  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewCA creates a certificate authority with a name of its own.
func NewCA() (*CA, error) {
	return NewNamedCA(pkix.Name{CommonName: "test CA " + rand.Text()[:8]})
}

// NewNamedCA creates a certificate authority.
func NewNamedCA(subject pkix.Name) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{PEM: encodePEM("CERTIFICATE", der), cert: cert, key: key}, nil
}

// KeyPEM returns the private key of the CA.
func (ca *CA) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(ca.key)
	return encodePEM("PRIVATE KEY", der), err
}

// Issue returns a PEM certificate and key, valid for clients and for a server with that host name.
func (ca *CA) Issue(commonName string, organization ...string) (cert, key []byte, err error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName, Organization: organization},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, ca.cert, leafKey.Public(), ca.key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	return encodePEM("CERTIFICATE", der), encodePEM("PRIVATE KEY", keyDER), nil
}

func encodePEM(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}
