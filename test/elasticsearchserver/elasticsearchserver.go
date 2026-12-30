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

// Package elasticsearchserver runs a disposable Elasticsearch node for tests, set up the way the
// documentation asks admins to do it.
package elasticsearchserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	// RootUser can do everything.
	RootUser = "elastic"
	Password = "test-password"
)

const configDir = "/usr/share/elasticsearch/config/"

// Settings is elasticsearch.yml. The certificates are in the directory certs.
const Settings = `
network.host: 0.0.0.0
discovery.type: single-node
xpack.security.enabled: true
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.certificate: certs/server.crt
xpack.security.http.ssl.key: certs/server.key
xpack.security.http.ssl.certificate_authorities: [certs/ca.crt]
xpack.security.http.ssl.client_authentication: optional
xpack.security.authc.realms.pki.pki1.order: 10
xpack.security.authc.realms.pki.pki1.certificate_authorities: [certs/ca.crt]
# These only save memory and disk space.
xpack.ml.enabled: false
cluster.routing.allocation.disk.threshold_enabled: false
`

// AdminRole is the role of the operator.
const AdminRole = `{"cluster": ["manage_security", "monitor"]}`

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

// Licences for Start.
const (
	Trial = "trial"
	Basic = "basic"
)

// Start runs a version, such as 9.6.0. Only the trial licence allows certificates.
func Start(ctx context.Context, version, licence string) (*Server, error) {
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
		return testcontainers.ContainerFile{
			Reader: bytes.NewReader(content), ContainerFilePath: configDir + path, FileMode: 0o644,
		}
	}
	s := &Server{CA: ca, NextCA: nextCA}
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "docker.elastic.co/elasticsearch/elasticsearch:" + version,
			ExposedPorts: []string{"9200/tcp"},
			Env: map[string]string{
				"ELASTIC_PASSWORD": Password, "ES_JAVA_OPTS": "-Xms700m -Xmx700m",
				"xpack.license.self_generated.type": licence,
			},
			Files: []testcontainers.ContainerFile{
				file("elasticsearch.yml", []byte(Settings)),
				file("certs/ca.crt", slices.Concat(ca.PEM, nextCA.PEM)),
				file("certs/server.crt", cert),
				file("certs/server.key", key),
			},
		},
		Started: true,
	})
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting Elasticsearch %s: %w", version, err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	port, err := s.container.MappedPort(ctx, "9200/tcp")
	if err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	s.Port = int32(port.Num())
	if err := s.prepare(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	return s, nil
}

func (s *Server) prepare(ctx context.Context) error {
	// The licence and the first user only exist some time after the port is open.
	for deadline := time.Now().Add(5 * time.Minute); ; time.Sleep(time.Second) {
		code, answer, err := s.Do(ctx, http.MethodGet, "/_license", "")
		if err == nil && code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			return errors.Join(fmt.Errorf("the server is not ready: %d %s", code, answer), err)
		}
	}
	user := func(role string) string { return `{"password": "` + Password + `", "roles": ["` + role + `"]}` }
	for _, object := range [][2]string{
		{"role/external_databases_operator", AdminRole},
		{"user/" + AdminUser, user("external_databases_operator")},
		{"user/" + LimitedUser, user("nothing")},
		{"role_mapping/operator", `{"enabled": true, "roles": ["external_databases_operator"], "rules": {"all": [
			{"field": {"realm.name": "pki1"}}, {"field": {"username": "` + CertAdminUser + `"}}]}}`},
	} {
		code, answer, err := s.Do(ctx, http.MethodPut, "/_security/"+object[0], object[1])
		if err != nil || code != http.StatusOK {
			return fmt.Errorf("creating %s: %d %s: %w", object[0], code, answer, err)
		}
	}
	return nil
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
