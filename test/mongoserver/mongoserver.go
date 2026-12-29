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

// Package mongoserver runs a disposable MongoDB server for tests, set up the way the documentation asks
// admins to do it.
package mongoserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// Users created on every test server.
const (
	// AdminUser has the documented minimum permissions and logs in with Password.
	AdminUser = "operator"
	// CertAdminUser is the same, but logs in with a client certificate for CertAdminName.
	CertAdminUser = "CN=" + CertAdminName
	CertAdminName = "cert_operator"
	// LimitedUser can log in with Password but cannot manage anything.
	LimitedUser = "limited"
	RootUser    = "root"
	Password    = "test-password"
)

// Setup is what the documentation asks admins to run, for a user with a password. The placeholders are
// those of a test.
const Setup = `
const admin = db.getSiblingDB("admin");
admin.createRole({
  role: "externalDatabasesOperator",
  privileges: [
    { resource: { cluster: true }, actions: ["listDatabases"] },
    { resource: { db: "", collection: "" }, actions: [
      "changeCustomData", "changePassword", "createRole", "createUser", "dropDatabase", "dropRole", "dropUser",
      "grantRole", "revokeRole", "viewRole", "viewUser" ] },
    { resource: { db: "external_databases_operator", collection: "" }, actions: [
      "createCollection", "find", "insert", "remove", "update" ] },
  ],
  roles: [],
});
admin.createUser({
  user: "operator",
  pwd: "test-password",
  roles: ["externalDatabasesOperator"],
  mechanisms: ["SCRAM-SHA-256"],
});
`

const testSetup = Setup + `
db.getSiblingDB("$external").createUser({ user: "` + CertAdminUser + `",
  roles: [{ role: "externalDatabasesOperator", db: "admin" }] });
admin.createUser({ user: "` + LimitedUser + `", pwd: "` + Password + `", roles: [] });
`

// Server is a running server.
type Server struct {
	Host string
	Port int32
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *pgserver.CA
	// NextCA is also trusted for client certificates.
	NextCA    *pgserver.CA
	container testcontainers.Container
	root      *mongo.Client
}

// Start runs an image, such as mongo:7.0.
func Start(ctx context.Context, image string) (*Server, error) {
	ca, err := pgserver.NewCA()
	if err != nil {
		return nil, err
	}
	nextCA, err := pgserver.NewNamedCA(pkix.Name{CommonName: "next CA"})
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
	s := &Server{CA: ca, NextCA: nextCA}
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"27017/tcp"},
			Env: map[string]string{
				"MONGO_INITDB_ROOT_USERNAME": RootUser, "MONGO_INITDB_ROOT_PASSWORD": Password,
				// MongoDB 8.0 and later refuse to start on Linux 6.19 to 7.0.13 without this. It turns off
				// what breaks on them. See https://jira.mongodb.org/browse/SERVER-121912.
				"GLIBC_TUNABLES": "glibc.pthread.rseq=1",
			},
			Cmd: []string{"--tlsMode", "requireTLS", "--tlsCertificateKeyFile", "/setup/server.pem",
				"--tlsCAFile", "/setup/ca.crt", "--tlsAllowConnectionsWithoutCertificates",
				"--wiredTigerCacheSizeGB", "0.25"},
			Files: []testcontainers.ContainerFile{
				file("/setup/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
				file("/setup/server.pem", slices.Concat(cert, key)),
				file("/docker-entrypoint-initdb.d/setup.js", []byte(testSetup)),
			},
			// The first one only runs the setup.
			WaitingFor: wait.ForLog("Waiting for connections").WithOccurrence(2).WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting %s: %w", image, err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	port, err := s.container.MappedPort(ctx, "27017/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	s.root, err = mongo.Connect(options.Client().
		SetHosts([]string{net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port)))}).
		SetTLSConfig(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}).
		SetAuth(options.Credential{Username: RootUser, Password: Password}))
	if err == nil {
		_, err = s.Run(ctx, "admin", bson.D{{Key: "ping", Value: 1}})
	}
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	return s, nil
}

// Run runs a command as root.
func (s *Server) Run(ctx context.Context, database string, command bson.D) (bson.M, error) {
	var answer bson.M
	err := s.root.Database(database).RunCommand(ctx, command).Decode(&answer)
	return answer, err
}

// Stop removes the server.
func (s *Server) Stop() error {
	if s.root != nil {
		_ = s.root.Disconnect(context.Background())
	}
	return testcontainers.TerminateContainer(s.container)
}
