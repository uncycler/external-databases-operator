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

// Package mysqlserver runs a disposable MySQL or MariaDB server for tests, set up the way the
// documentation asks database admins to do it.
package mysqlserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// Accounts created on every test server.
const (
	// AdminUser has the documented minimum privileges and logs in with Password.
	AdminUser = "operator"
	// CertAdminUser is the same, but logs in with a client certificate.
	CertAdminUser = "cert_operator"
	// LimitedUser can log in with Password but cannot manage anything.
	LimitedUser = "limited"
	RootUser    = "root"
	Password    = "test-password"
	// Token lets in every account that takes tokens, on servers from StartCloud.
	Token = "cloud-token"
)

const adminPrivileges = `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES, CREATE VIEW,
	SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, EXECUTE, TRIGGER, EVENT, LOCK TABLES, CREATE TEMPORARY TABLES,
	CREATE USER, PROCESS`

// InitSQL creates the accounts.
func InitSQL(mariaDB bool) string {
	kill := "GRANT CONNECTION_ADMIN ON *.* TO %s;\n"
	if mariaDB {
		kill = "GRANT CONNECTION ADMIN ON *.* TO %s;\n"
	}
	var out strings.Builder
	for user, requirement := range map[string]string{
		AdminUser: "REQUIRE SSL", CertAdminUser: "REQUIRE SUBJECT '/CN=" + CertAdminUser + "'",
	} {
		password := Password
		if user == CertAdminUser {
			password = ""
		}
		fmt.Fprintf(&out, "CREATE USER %s IDENTIFIED BY '%s' %s;\n", user, password, requirement)
		fmt.Fprintf(&out, "GRANT %s ON *.* TO %s WITH GRANT OPTION;\n", adminPrivileges, user)
		fmt.Fprintf(&out, kill, user)
	}
	fmt.Fprintf(&out, "CREATE USER %s IDENTIFIED BY '%s';\n", LimitedUser, Password)
	return out.String()
}

// Server is a running server.
type Server struct {
	Host    string
	Port    int32
	MariaDB bool
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *pgserver.CA
	// NextCA is also trusted for client certificates. Its name needs special care.
	NextCA    *pgserver.CA
	container testcontainers.Container
}

//go:embed cloud
var cloudFiles embed.FS

// Start runs an image, such as mysql:8.4 or mariadb:11.4.
func Start(ctx context.Context, image string) (*Server, error) {
	return start(ctx, image, testcontainers.ContainerRequest{Image: image})
}

// StartCloud runs an image with stand-ins for the plugins that Amazon RDS and Azure have for tokens.
func StartCloud(ctx context.Context, image string) (*Server, error) {
	files, err := pgserver.BuildContext(cloudFiles, "cloud")
	if err != nil {
		return nil, err
	}
	flavor, plugins, command := "mysql", "/usr/lib64/mysql/plugin", []string{"--plugin-load-add=cloudauth.so"}
	if strings.HasPrefix(image, "mariadb") {
		flavor, plugins = "mariadb", "/usr/lib/mysql/plugin"
		command = append(command, "--plugin-maturity=unknown")
	}
	return start(ctx, image, testcontainers.ContainerRequest{
		FromDockerfile: testcontainers.FromDockerfile{
			ContextArchive: files, BuildArgs: map[string]*string{"BASE": &image, "FLAVOR": &flavor, "PLUGINS": &plugins},
			// Kept, because deleting an image can break another build that uses the same layers.
			Repo: "external-databases-operator-test-" + flavor, Tag: image[strings.LastIndex(image, ":")+1:], KeepImage: true,
		},
		Cmd: command,
	})
}

func start(ctx context.Context, image string, request testcontainers.ContainerRequest) (*Server, error) {
	ca, err := pgserver.NewCA()
	if err != nil {
		return nil, err
	}
	nextCA, err := pgserver.NewNamedCA(pkix.Name{
		Country: []string{"FR"}, Organization: []string{`Exämple's / "Inc"`}, OrganizationalUnit: []string{"b", "a"},
		CommonName: `next \ CA`,
	})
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
	s := &Server{CA: ca, NextCA: nextCA, MariaDB: strings.HasPrefix(image, "mariadb")}
	command := []string{"--ssl-ca=/setup/ca.crt", "--ssl-cert=/setup/server.crt", "--ssl-key=/setup/server.key"}
	if s.MariaDB {
		command = append(command, "--plugin-load-add=auth_ed25519")
	}
	request.ExposedPorts = []string{"3306/tcp"}
	request.Env = map[string]string{"MYSQL_ROOT_PASSWORD": Password, "MARIADB_ROOT_PASSWORD": Password}
	request.Cmd = append(command, request.Cmd...)
	request.Files = []testcontainers.ContainerFile{
		file("/setup/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
		file("/setup/server.crt", cert),
		file("/setup/server.key", key),
		file("/docker-entrypoint-initdb.d/init.sql", []byte(InitSQL(s.MariaDB))),
	}
	// The temporary server that runs init.sql does not listen on the network.
	request.WaitingFor = wait.ForListeningPort("3306/tcp").WithStartupTimeout(2 * time.Minute)
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: request, Started: true,
	})
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting %s: %w", image, err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	port, err := s.container.MappedPort(ctx, "3306/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		if err = s.Exec(ctx, "DO 1"); err == nil {
			return s, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(err, s.Stop())
		}
	}
}

// Connect opens a session. The certificate is optional, and so is TLS.
func (s *Server) Connect(user, password string, withTLS bool, certificate *tls.Certificate) (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port)))
	cfg.User, cfg.Passwd = user, password
	cfg.Logger = log.New(io.Discard, "", 0)
	if withTLS {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(s.CA.PEM)
		cfg.TLS = &tls.Config{RootCAs: roots, ServerName: s.Host, MinVersion: tls.VersionTLS12}
		if certificate != nil {
			cfg.TLS.Certificates = []tls.Certificate{*certificate}
		}
	}
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	return db, nil
}

// Exec runs statements as root.
func (s *Server) Exec(ctx context.Context, statements ...string) error {
	return s.ExecAs(ctx, RootUser, Password, statements...)
}

// ExecAs runs statements as a user with a password, in one session.
func (s *Server) ExecAs(ctx context.Context, user, password string, statements ...string) error {
	db, err := s.Connect(user, password, true, nil)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}
	return nil
}

// QueryBool evaluates an expression as root.
func (s *Server) QueryBool(ctx context.Context, expression string, args ...any) (bool, error) {
	db, err := s.Connect(RootUser, Password, true, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = db.Close() }()
	var result bool
	err = db.QueryRowContext(ctx, "SELECT "+expression, args...).Scan(&result)
	return result, err
}

// Stop removes the server.
func (s *Server) Stop() error {
	return testcontainers.TerminateContainer(s.container)
}
