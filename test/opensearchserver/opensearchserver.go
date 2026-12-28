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

// Package opensearchserver runs a disposable OpenSearch node for tests, set up the way the
// documentation asks admins to do it.
package opensearchserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"golang.org/x/crypto/bcrypt"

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
	// RootUser can read and write every index, and use the security API.
	RootUser = "root"
	Password = "test-password"
)

const configDir = "/usr/share/opensearch/config/"

// Settings is opensearch.yml. The certificates are in the directory certs.
const Settings = `
cluster.name: test
network.host: 0.0.0.0
discovery.type: single-node
plugins.security.ssl.transport.pemcert_filepath: certs/server.crt
plugins.security.ssl.transport.pemkey_filepath: certs/server.key
plugins.security.ssl.transport.pemtrustedcas_filepath: certs/ca.crt
plugins.security.ssl.transport.enforce_hostname_verification: false
plugins.security.ssl.http.enabled: true
plugins.security.ssl.http.pemcert_filepath: certs/server.crt
plugins.security.ssl.http.pemkey_filepath: certs/server.key
plugins.security.ssl.http.pemtrustedcas_filepath: certs/ca.crt
plugins.security.ssl.http.clientauth_mode: OPTIONAL
plugins.security.allow_default_init_securityindex: true
plugins.security.restapi.roles_enabled: [external_databases_operator]
# Indices would become read-only on a computer with little free disk space.
cluster.routing.allocation.disk.threshold_enabled: false
`

// SecurityFiles returns the initial configuration of the security plugin.
func SecurityFiles() (map[string]string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(Password), bcrypt.MinCost)
	if err != nil {
		return nil, err
	}
	header := func(kind string) string { return "_meta: {type: " + kind + ", config_version: 2}\n" }
	var users strings.Builder
	users.WriteString(header("internalusers"))
	for _, name := range []string{AdminUser, LimitedUser, RootUser} {
		fmt.Fprintf(&users, "%s: {hash: %q, reserved: %t}\n", name, hash, name != LimitedUser)
	}
	return map[string]string{
		"config.yml": header("config") + `
config:
  dynamic:
    authc:
      certificate:
        http_enabled: true
        order: 0
        http_authenticator: {type: clientcert, config: {username_attribute: cn}, challenge: false}
        authentication_backend: {type: noop}
      password:
        http_enabled: true
        order: 1
        http_authenticator: {type: basic, challenge: true}
        authentication_backend: {type: intern}
`,
		"internal_users.yml": users.String(),
		"roles.yml": header("roles") + `
external_databases_operator:
  reserved: true
  cluster_permissions: ["cluster:monitor/main"]
shared:
  cluster_permissions: []
`,
		"roles_mapping.yml": header("rolesmapping") + `
external_databases_operator: {reserved: true, users: [` + AdminUser + `, ` + CertAdminUser + `, ` + RootUser + `]}
all_access: {reserved: true, users: [` + RootUser + `]}
`,
	}, nil
}

// PKCS8 converts a private key to the only format that OpenSearch reads.
func PKCS8(keyPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), err
	}
	_, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	return keyPEM, err
}

// Server is a running server.
type Server struct {
	Host string
	Port int32
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *pgserver.CA
	// NextCA is also trusted for client certificates.
	NextCA    *pgserver.CA
	container testcontainers.Container
}

// Start runs a version, such as 3 or 2.19.9.
func Start(ctx context.Context, version string) (*Server, error) {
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
	if key, err = PKCS8(key); err != nil {
		return nil, err
	}
	security, err := SecurityFiles()
	if err != nil {
		return nil, err
	}
	file := func(path string, content []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{
			Reader: bytes.NewReader(content), ContainerFilePath: configDir + path, FileMode: 0o644,
		}
	}
	files := []testcontainers.ContainerFile{
		file("opensearch.yml", []byte(Settings)),
		file("certs/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
		file("certs/server.crt", cert),
		file("certs/server.key", key),
	}
	for name, content := range security {
		files = append(files, file("opensearch-security/"+name, []byte(content)))
	}
	s := &Server{CA: ca, NextCA: nextCA}
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "opensearchproject/opensearch:" + version,
			ExposedPorts: []string{"9200/tcp"},
			Env: map[string]string{
				"DISABLE_INSTALL_DEMO_CONFIG": "true", "OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m",
			},
			Files: files,
		},
		Started: true,
	})
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting OpenSearch %s: %w", version, err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	port, err := s.container.MappedPort(ctx, "9200/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	// The security plugin is only ready some time after the port is open.
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		code, answer, err := s.Do(ctx, http.MethodGet, "/_cluster/health", "")
		if err == nil && code == http.StatusOK {
			return s, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(fmt.Errorf("OpenSearch is not ready: %d %s: %w", code, answer, err), s.Stop())
		}
	}
}

// Do sends a request as root.
func (s *Server) Do(ctx context.Context, method, path, body string) (int, string, error) {
	return s.DoAs(ctx, RootUser, Password, nil, method, path, body)
}

// DoAs sends a request as a user with a password or a certificate.
func (s *Server) DoAs(
	ctx context.Context, user, password string, certificate *tls.Certificate, method, path, body string,
) (int, string, error) {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.CA.PEM)
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	address := "https://" + net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port))) + path
	request, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("Content-Type", "application/json")
	if password != "" {
		request.SetBasicAuth(user, password)
	}
	response, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	return response.StatusCode, string(answer), err
}

// Stop removes the server.
func (s *Server) Stop() error {
	return testcontainers.TerminateContainer(s.container)
}
