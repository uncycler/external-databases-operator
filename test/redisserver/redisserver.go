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

// Package redisserver runs a disposable Redis or Valkey server for tests, set up the way the
// documentation asks admins to do it.
package redisserver

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// Users created on every test server.
const (
	// AdminUser has the documented minimum permissions and logs in with Password.
	AdminUser = "operator"
	// CertAdminUser is the same, but logs in with a client certificate.
	CertAdminUser = "cert_operator"
	// LimitedUser can log in with Password but cannot manage anything.
	LimitedUser = "limited"
	RootUser    = "root"
	Password    = "test-password"
)

// AdminRules are the permissions of the operator.
const AdminRules = "+acl +info +config|get"

// ACL is the content of the ACL file.
const ACL = "user default off\n" +
	"user " + RootUser + " on >" + Password + " ~* &* +@all\n" +
	"user " + AdminUser + " on >" + Password + " " + AdminRules + "\n" +
	"user " + CertAdminUser + " on " + AdminRules + "\n" +
	"user " + LimitedUser + " on >" + Password + " +info +acl|whoami\n"

// Server is a running server.
type Server struct {
	Host   string
	Port   int32
	Valkey bool
	// ClientCertificates is set on versions that take the user from the certificate.
	ClientCertificates bool
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *pgserver.CA
	// NextCA is also trusted for client certificates.
	NextCA    *pgserver.CA
	container testcontainers.Container
}

// Start runs an image, such as redis:8.12 or valkey/valkey:9.2.
func Start(ctx context.Context, image string) (*Server, error) {
	ca, err := pgserver.NewCA()
	if err != nil {
		return nil, err
	}
	nextCA, err := pgserver.NewNamedCA(pkix.Name{CommonName: "next CA"})
	if err != nil {
		return nil, err
	}
	return start(ctx, image, ca, nextCA)
}

// StartPeer runs another server with the same CAs, like the nodes of a cluster.
func (s *Server) StartPeer(ctx context.Context, image string) (*Server, error) {
	return start(ctx, image, s.CA, s.NextCA)
}

func start(ctx context.Context, image string, ca, nextCA *pgserver.CA) (*Server, error) {
	cert, key, err := ca.Issue("localhost")
	if err != nil {
		return nil, err
	}
	file := func(path string, content []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: bytes.NewReader(content), ContainerFilePath: path, FileMode: 0o644}
	}
	s := &Server{CA: ca, NextCA: nextCA, Valkey: strings.HasPrefix(image, "valkey")}
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"6380/tcp"},
			// Only the tests use the port without TLS, from inside the container.
			Cmd: []string{s.binary("server"), "--port", "6379", "--bind", "0.0.0.0", "--tls-port", "6380",
				"--tls-cert-file", "/setup/server.crt", "--tls-key-file", "/setup/server.key",
				"--tls-ca-cert-file", "/setup/ca.crt", "--tls-auth-clients", "optional", "--aclfile", "/data/users.acl"},
			Files: []testcontainers.ContainerFile{
				file("/setup/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
				file("/setup/server.crt", cert),
				file("/setup/server.key", key),
				file("/data/users.acl", []byte(ACL)),
			},
			WaitingFor: wait.ForListeningPort("6380/tcp").WithStartupTimeout(time.Minute),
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
	port, err := s.container.MappedPort(ctx, "6380/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	_, err = s.Do(ctx, "CONFIG", "SET", "tls-auth-clients-user", "CN")
	s.ClientCertificates = err == nil
	if err != nil && !strings.Contains(err.Error(), "Unknown option") {
		return nil, errors.Join(err, s.Stop())
	}
	return s, nil
}

func (s *Server) binary(name string) string {
	if s.Valkey {
		return "valkey-" + name
	}
	return "redis-" + name
}

// Do runs a command as root, and returns the answer as text.
func (s *Server) Do(ctx context.Context, args ...string) (string, error) {
	command := append([]string{s.binary("cli"), "-e", "--no-auth-warning",
		"--user", RootUser, "--pass", Password}, args...)
	code, output, err := s.container.Exec(ctx, command, exec.Multiplexed())
	if err != nil {
		return "", err
	}
	text, err := io.ReadAll(output)
	if err == nil && code != 0 {
		err = errors.New(strings.TrimSpace(string(text)))
	}
	return strings.TrimSpace(string(text)), err
}

// Stop removes the server.
func (s *Server) Stop() error {
	return testcontainers.TerminateContainer(s.container)
}
