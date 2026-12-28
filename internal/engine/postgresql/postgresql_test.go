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

package postgresql

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// versions to test, from TEST_POSTGRES_VERSIONS (separated by spaces).
func versions() []string {
	if v := strings.Fields(os.Getenv("TEST_POSTGRES_VERSIONS")); len(v) > 0 {
		return v
	}
	return []string{"18"}
}

func TestMain(m *testing.M) {
	// None of these may influence the operator's connections.
	for _, name := range []string{"PGHOST", "PGUSER", "PGPASSWORD", "PGDATABASE"} {
		if err := os.Setenv(name, "from-environment"); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	for _, server := range servers {
		if s, err := server(); err == nil {
			_ = s.Stop()
		}
	}
	os.Exit(code)
}

// servers starts each version once, when a test first needs it.
var servers = func() map[string]func() (*pgserver.Server, error) {
	starters := map[string]func() (*pgserver.Server, error){}
	for _, version := range versions() {
		starters[version] = sync.OnceValues(func() (*pgserver.Server, error) {
			return pgserver.Start(context.Background(), version)
		})
	}
	return starters
}()

// forEachVersion runs a test against every version, in parallel.
func forEachVersion(t *testing.T, test func(t *testing.T, version string, server *pgserver.Server)) {
	t.Helper()
	t.Parallel()
	for _, version := range versions() {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			server, err := servers[version]()
			if err != nil {
				t.Fatal(err)
			}
			test(t, version, server)
		})
	}
}

func TestInspect(t *testing.T) { forEachVersion(t, testInspect) }

func testInspect(t *testing.T, version string, server *pgserver.Server) {
	otherCA, err := pgserver.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	trust := func(ca *pgserver.CA) *tls.Config {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(ca.PEM)
		return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	withCert := func(ca *pgserver.CA, commonName string) *tls.Config {
		cert, key, err := ca.Issue(commonName)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		cfg := trust(server.CA)
		// Sent whatever CA the server asks for, so that the server is the one to refuse it.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &pair, nil
		}
		return cfg
	}

	type want int
	const (
		ok want = iota
		authError
		connectionError
	)
	tests := []struct {
		name     string
		host     string
		user     string
		password string
		tls      *tls.Config
		want     want
		contains string
		missing  []string
	}{
		{name: "password", user: pgserver.AdminUser, password: pgserver.Password, tls: trust(server.CA)},
		{name: "superuser", user: "postgres", password: pgserver.Password, tls: trust(server.CA)},
		{name: "client certificate", user: pgserver.CertAdminUser, tls: withCert(server.CA, pgserver.CertAdminUser)},
		{name: "explicitly without TLS", user: pgserver.PlaintextUser, password: pgserver.Password},
		{name: "missing privileges", user: pgserver.LimitedUser, password: pgserver.Password, tls: trust(server.CA),
			missing: []string{"CREATEROLE", "CREATEDB"}},
		{name: "wrong password", user: pgserver.AdminUser, password: "wrong", tls: trust(server.CA), want: authError},
		{name: "no client certificate", user: pgserver.CertAdminUser, tls: trust(server.CA), want: authError},
		{name: "certificate of another user", user: pgserver.CertAdminUser,
			tls: withCert(server.CA, "someone_else"), want: authError},
		{name: "certificate from an untrusted CA", user: pgserver.CertAdminUser,
			tls: withCert(otherCA, pgserver.CertAdminUser), want: authError},
		{name: "server certificate from an unknown CA", user: pgserver.AdminUser, password: pgserver.Password,
			tls: trust(otherCA), want: connectionError, contains: "unknown authority"},
		{name: "server certificate for another host", host: "127.0.0.1", user: pgserver.AdminUser,
			password: pgserver.Password, tls: trust(server.CA), want: connectionError, contains: "127.0.0.1"},
		// The server only accepts this user in clear text, which must never be tried.
		{name: "no fallback to clear text", user: pgserver.PlaintextUser, password: pgserver.Password,
			tls: trust(server.CA), want: authError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := tt.host
			if host == "" {
				host = server.Host
			}
			info, err := Engine{}.Inspect(t.Context(), engine.Config{
				Endpoints:           []engine.Endpoint{{Host: host, Port: server.Port}},
				TLS:                 tt.tls,
				Username:            tt.user,
				Password:            tt.password,
				MaintenanceDatabase: "postgres",
			})
			if err != nil && !errors.Is(err, engine.ErrAuthentication) && !errors.Is(err, engine.ErrConnection) {
				t.Errorf("error is not classified: %v", err)
			}
			got := ok
			if errors.Is(err, engine.ErrAuthentication) {
				got = authError
			} else if err != nil {
				got = connectionError
			}
			if got != tt.want {
				t.Fatalf("got outcome %d, want %d: %v", got, tt.want, err)
			}
			if err != nil {
				if !strings.Contains(err.Error(), tt.contains) {
					t.Errorf("error %q does not contain %q", err, tt.contains)
				}
				if tt.password != "" && strings.Contains(err.Error(), tt.password+"\"") {
					t.Errorf("error leaks the password: %q", err)
				}
				return
			}
			if !strings.HasPrefix(info.Version, version) {
				t.Errorf("got version %q, want %s", info.Version, version)
			}
			if !slices.Equal(info.MissingPrivileges, tt.missing) {
				t.Errorf("got missing privileges %v, want %v", info.MissingPrivileges, tt.missing)
			}
		})
	}
}
