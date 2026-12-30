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

// Package clickhouseserver runs disposable ClickHouse servers for tests, set up the way the documentation
// asks admins to do it.
package clickhouseserver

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
	"github.com/testcontainers/testcontainers-go/network"
	"golang.org/x/sync/errgroup"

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
	// RootUser can do everything. It comes from the configuration files.
	RootUser = "root"
	Password = "test-password"

	// Cluster is the name of the cluster that StartCluster makes.
	Cluster = "prod"
)

// Settings turns TLS on.
const Settings = `<clickhouse>
  <https_port>8443</https_port>
  <tcp_port_secure>9440</tcp_port_secure>
  <openSSL>
    <server>
      <certificateFile>/etc/clickhouse-server/certs/server.crt</certificateFile>
      <privateKeyFile>/etc/clickhouse-server/certs/server.key</privateKeyFile>
      <caConfig>/etc/clickhouse-server/certs/ca.crt</caConfig>
      <verificationMode>relaxed</verificationMode>
      <loadDefaultCAFile>false</loadDefaultCAFile>
    </server>
  </openSSL>
</clickhouse>
`

const clusterSettings = `<clickhouse>
  <zookeeper><node><host>keeper</host><port>9181</port></node></zookeeper>
  <remote_servers replace="1">
    <prod><shard>
      <replica><host>node1</host><port>9000</port></replica>
      <replica><host>node2</host><port>9000</port></replica>
    </shard></prod>
  </remote_servers>
  <distributed_ddl><path>/clickhouse/task_queue/ddl</path></distributed_ddl>
</clickhouse>
`

const keeperSettings = `<clickhouse><keeper_server>
  <tcp_port>9181</tcp_port>
  <server_id>1</server_id>
  <log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path>
  <snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
  <raft_configuration><server><id>1</id><hostname>localhost</hostname><port>9234</port></server></raft_configuration>
</keeper_server></clickhouse>
`

const sharedUserSettings = `<clickhouse><user_directories replace="1">
  <users_xml><path>users.xml</path></users_xml>
  <replicated><zookeeper_path>/clickhouse/access</zookeeper_path></replicated>
</user_directories></clickhouse>
`

// AdminStatements creates the account of the operator.
func AdminStatements(user, identification, onCluster string) []string {
	return []string{
		"CREATE USER " + user + onCluster + " IDENTIFIED WITH " + identification,
		"GRANT" + onCluster + " CREATE USER, ALTER USER, DROP USER, CREATE ROLE, ALTER ROLE, DROP ROLE, ROLE ADMIN, " +
			"SHOW ACCESS, KILL QUERY, CLUSTER, CREATE DATABASE, DROP DATABASE ON *.* TO " + user,
		"GRANT" + onCluster + " SHOW, SELECT, INSERT, ALTER, CREATE TABLE, CREATE VIEW, CREATE DICTIONARY, " +
			"DROP TABLE, DROP VIEW, DROP DICTIONARY, TRUNCATE, OPTIMIZE, dictGet ON *.* TO " + user + " WITH GRANT OPTION",
	}
}

// Server is a running server.
type Server struct {
	Host       string
	Port       int32
	NativePort int32
	// CA signed the server's certificate, and the server trusts it for client certificates.
	CA *pgserver.CA
	// NextCA is also trusted for client certificates.
	NextCA    *pgserver.CA
	container testcontainers.Container
}

type authorities struct{ ca, next *pgserver.CA }

func newAuthorities() (a authorities, err error) {
	if a.ca, err = pgserver.NewCA(); err != nil {
		return a, err
	}
	a.next, err = pgserver.NewNamedCA(pkix.Name{CommonName: "next CA"})
	return a, err
}

// Start runs a version, such as 26.8.
func Start(ctx context.Context, version string) (*Server, error) {
	a, err := newAuthorities()
	if err != nil {
		return nil, err
	}
	s, err := start(ctx, version, a, testcontainers.ContainerRequest{}, nil)
	if err != nil {
		return nil, err
	}
	return s, s.prepare(ctx, "")
}

// Nodes is a cluster of two servers.
type Nodes struct {
	Servers [2]*Server
	// keeper is a server of its own, because nodes with shared users need it to start.
	keeper  *Server
	network *testcontainers.DockerNetwork
}

// StartCluster runs two nodes that share their users, or have their own.
func StartCluster(ctx context.Context, version string, sharedUsers bool) (*Nodes, error) {
	a, err := newAuthorities()
	if err != nil {
		return nil, err
	}
	n := &Nodes{}
	if n.network, err = network.New(ctx); err != nil {
		return nil, err
	}
	request := func(name string) testcontainers.ContainerRequest {
		return testcontainers.ContainerRequest{
			Hostname: name, Networks: []string{n.network.Name},
			NetworkAliases: map[string][]string{n.network.Name: {name}},
		}
	}
	n.keeper, err = start(ctx, version, a, request("keeper"), map[string]string{"keeper.xml": keeperSettings})
	if err != nil {
		return nil, errors.Join(err, n.Stop())
	}
	nodes, nodesCtx := errgroup.WithContext(ctx)
	for i := range n.Servers {
		settings := map[string]string{"cluster.xml": clusterSettings}
		if sharedUsers {
			settings["shared.xml"] = sharedUserSettings
		}
		nodes.Go(func() (err error) {
			n.Servers[i], err = start(nodesCtx, version, a, request("node"+strconv.Itoa(i+1)), settings)
			return err
		})
	}
	if err := nodes.Wait(); err != nil {
		return nil, errors.Join(err, n.Stop())
	}
	onCluster := " ON CLUSTER " + Cluster
	// Each node only takes part some time after it answers.
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(500 * time.Millisecond) {
		answer, err := n.Servers[0].Do(ctx, "CREATE DATABASE IF NOT EXISTS ready"+onCluster+
			" SETTINGS distributed_ddl_task_timeout = 5, distributed_ddl_output_mode = 'throw'")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(fmt.Errorf("the cluster is not ready: %s: %w", answer, err), n.Stop())
		}
	}
	if sharedUsers {
		onCluster = ""
	}
	if err := n.Servers[0].prepare(ctx, onCluster); err != nil {
		return nil, errors.Join(err, n.Stop())
	}
	return n, nil
}

// Stop removes the servers.
func (n *Nodes) Stop() error {
	var errs []error
	for _, s := range append(n.Servers[:], n.keeper) {
		if s != nil {
			errs = append(errs, s.Stop())
		}
	}
	return errors.Join(append(errs, n.network.Remove(context.Background()))...)
}

func start(
	ctx context.Context, version string, a authorities,
	request testcontainers.ContainerRequest, settings map[string]string,
) (*Server, error) {
	cert, key, err := a.ca.Issue("localhost")
	if err != nil {
		return nil, err
	}
	file := func(path string, content []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{
			Reader: bytes.NewReader(content), ContainerFilePath: "/etc/clickhouse-server/" + path, FileMode: 0o644,
		}
	}
	request.Image = "clickhouse/clickhouse-server:" + version
	request.ExposedPorts = []string{"8443/tcp", "9440/tcp"}
	request.Env = map[string]string{
		"CLICKHOUSE_USER": RootUser, "CLICKHOUSE_PASSWORD": Password, "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT": "1",
	}
	request.Files = []testcontainers.ContainerFile{
		file("config.d/tls.xml", []byte(Settings)),
		file("certs/ca.crt", slices.Concat(a.ca.PEM, a.next.PEM)),
		file("certs/server.crt", cert),
		file("certs/server.key", key),
	}
	for name, content := range settings {
		request.Files = append(request.Files, file("config.d/"+name, []byte(content)))
	}
	s := &Server{CA: a.ca, NextCA: a.next}
	s.container, err = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: request, Started: true,
	})
	if err != nil {
		_ = s.Stop()
		return nil, fmt.Errorf("starting ClickHouse %s: %w", version, err)
	}
	if s.Host, err = s.container.Host(ctx); err != nil {
		return nil, errors.Join(err, s.Stop())
	}
	for name, port := range map[string]*int32{"8443/tcp": &s.Port, "9440/tcp": &s.NativePort} {
		mapped, err := s.container.MappedPort(ctx, name)
		if err != nil {
			return nil, errors.Join(err, s.Stop())
		}
		*port = int32(mapped.Num())
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		answer, err := s.Do(ctx, "SELECT 1")
		if err == nil {
			return s, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.Join(fmt.Errorf("ClickHouse is not ready: %s: %w", answer, err), s.Stop())
		}
	}
}

func (s *Server) prepare(ctx context.Context, onCluster string) error {
	for _, statement := range slices.Concat(
		AdminStatements(AdminUser, "sha256_password BY '"+Password+"'", onCluster),
		AdminStatements(CertAdminUser, "ssl_certificate CN '"+CertAdminUser+"'", onCluster),
		[]string{"CREATE USER " + LimitedUser + onCluster + " IDENTIFIED WITH sha256_password BY '" + Password + "'"},
	) {
		if _, err := s.Do(ctx, statement); err != nil {
			return errors.Join(err, s.Stop())
		}
	}
	return nil
}

// Do runs a statement as root.
func (s *Server) Do(ctx context.Context, statement string) (string, error) {
	return s.DoAs(ctx, RootUser, Password, nil, statement)
}

// DoAs runs a statement as a user with a password or a certificate.
func (s *Server) DoAs(
	ctx context.Context, user, password string, certificate *tls.Certificate, statement string,
) (string, error) {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.CA.PEM)
	config := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	address := "https://" + net.JoinHostPort(s.Host, strconv.Itoa(int(s.Port))) + "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(statement))
	if err != nil {
		return "", err
	}
	request.Header.Set("X-ClickHouse-User", user)
	if certificate != nil {
		request.Header.Set("X-ClickHouse-SSL-Certificate-Auth", "on")
	} else {
		request.Header.Set("X-ClickHouse-Key", password)
	}
	response, err := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	if err == nil && response.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %s", statement, answer)
	}
	return strings.TrimSpace(string(answer)), err
}

// Exec runs a command in the container.
func (s *Server) Exec(ctx context.Context, command ...string) (int, error) {
	code, _, err := s.container.Exec(ctx, command)
	return code, err
}

// Stop removes the server.
func (s *Server) Stop() error {
	return testcontainers.TerminateContainer(s.container)
}
