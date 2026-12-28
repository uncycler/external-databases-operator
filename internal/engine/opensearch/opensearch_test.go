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

package opensearch

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/opensearchserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

const password = opensearchserver.Password

// versions to test, from TEST_OPENSEARCH_VERSIONS (separated by spaces).
func versions() []string {
	if v := strings.Fields(os.Getenv("TEST_OPENSEARCH_VERSIONS")); len(v) > 0 {
		return v
	}
	return []string{"3"}
}

type fixture struct {
	*testing.T
	Engine
	server *opensearchserver.Server
	cfg    engine.Config
}

func TestServers(t *testing.T) {
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Ownership", testOwnership},
		{"Permissions", testPermissions},
		{"Drift", testDrift},
		{"OtherRoles", testOtherRoles},
		{"Credentials", testCredentials},
		{"DropUsers", testDropUsers},
	}
	for _, version := range versions() {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			server, err := opensearchserver.Start(t.Context(), version)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					test.run(fixture{T: t, server: server, cfg: engine.Config{
						Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
						Username: opensearchserver.AdminUser, Password: password,
					}})
				})
			}
		})
	}
}

func trust(ca *pgserver.CA, certificates ...tls.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	return &tls.Config{RootCAs: roots, Certificates: certificates, MinVersion: tls.VersionTLS12}
}

func (f fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f fixture) wantError(err, want error) {
	f.Helper()
	if !errors.Is(err, want) {
		f.Fatalf("got error %v, want %v", err, want)
	}
}

func (f fixture) refused(err error, what string) {
	f.Helper()
	if err == nil {
		f.Fatalf("%s must be refused", what)
	}
}

func (f fixture) root(method, path, body string) string {
	f.Helper()
	code, answer, err := f.server.Do(f.Context(), method, path, body)
	f.must(err)
	if code >= 300 {
		f.Fatalf("%s %s: %d %s", method, path, code, answer)
	}
	return answer
}

func (f fixture) issue(ca *pgserver.CA, name string) *tls.Certificate {
	f.Helper()
	certPEM, keyPEM, err := ca.Issue(name)
	f.must(err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	f.must(err)
	return &pair
}

func (f fixture) login(user, password string, certificate *tls.Certificate) error {
	cfg := f.cfg
	cfg.Username, cfg.Password, cfg.TLS = user, password, trust(f.server.CA)
	if certificate != nil {
		cfg.TLS = trust(f.server.CA, *certificate)
	}
	return f.CheckLogin(f.Context(), cfg)
}

// user creates a user that logs in with the test password.
func (f fixture) user(user engine.User) engine.UserState {
	f.Helper()
	state, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
	f.must(f.SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: password}))
	return state
}

func testInspect(f fixture) {
	otherCA, err := pgserver.NewCA()
	f.must(err)
	for _, test := range []struct {
		name    string
		change  func(*engine.Config)
		want    error
		missing int
	}{
		{name: "password", change: func(*engine.Config) {}},
		{name: "certificate", change: func(c *engine.Config) {
			c.Username, c.Password = opensearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(f.server.CA, opensearchserver.CertAdminUser))
		}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "certificate for another name", change: func(c *engine.Config) {
			c.Username, c.Password = opensearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(f.server.CA, "other"))
		}, want: engine.ErrAuthentication},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			c.Username, c.Password = opensearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(otherCA, opensearchserver.CertAdminUser))
		}, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "limited", change: func(c *engine.Config) { c.Username = opensearchserver.LimitedUser }, missing: 2},
	} {
		f.Run(test.name, func(t *testing.T) {
			cfg := f.cfg
			test.change(&cfg)
			info, err := Engine{}.Inspect(t.Context(), cfg)
			if !errors.Is(err, test.want) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
			if err == nil && (len(info.MissingPrivileges) != test.missing || info.Version == "" && test.missing == 0) {
				t.Errorf("unexpected result: %+v", info)
			}
		})
	}
}

func testOwnership(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "ns-app", ResourceID: "a"}
	state, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if state.Adopted {
		f.Error("a new user must not count as adopted")
	}
	f.refused(f.login("ns-app", "x", nil), "logging in before the user has credentials")
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "first"}))
	f.must(f.login("ns-app", "first", nil))
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.login("ns-app", "first", nil))

	other := engine.User{Name: "ns-app", ResourceID: "b"}
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Adopt = true
	state, err = f.EnsureUser(ctx, f.cfg, other)
	f.must(err)
	if state.Adopted {
		f.Error("the operator created this user")
	}
	user.PreviouslyOwned, user.Adopt = true, true
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrOwnershipLost)

	api := pathSecurity
	f.root("PUT", api+"internalusers/plain", `{"password": "Xk29-fjqLw-83hs"}`)
	f.root("PUT", api+"internalusers/boss", `{"password": "Xk29-fjqLw-83hs", "backend_roles": ["admin"]}`)
	f.root("PUT", api+"rolesmapping/shared", `{"users": ["someone"]}`)
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	for range 2 {
		state, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the user existed before")
		}
	}
	for _, name := range []string{
		opensearchserver.AdminUser, opensearchserver.RootUser, "all_access", "readall", "boss", "shared",
	} {
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

func testPermissions(f fixture) {
	f.root("PUT", "/shop-1/_doc/1?refresh=true", `{"a": 1}`)
	f.root("PUT", "/other/_doc/1?refresh=true", `{"a": 1}`)
	const never = engine.AccessOwner + 1
	bulk := "{\"index\": {\"_index\": \"shop-1\"}}\n{\"a\": 1}\n"
	requests := []struct {
		method, path, body string
		level              engine.AccessLevel // the weakest that allows it
	}{
		{"GET", "/", "", engine.AccessConnect},
		{"GET", "/shop-1/_doc/1", "", engine.AccessReadOnly},
		{"POST", "/shop-*/_search?scroll=1m", `{}`, engine.AccessReadOnly},
		{"POST", "/_msearch", "{\"index\": \"shop-1\"}\n{}\n", engine.AccessReadOnly},
		{"GET", "/shop-1/_mapping", "", engine.AccessReadOnly},
		{"GET", "/shop-1", "", engine.AccessReadOnly},
		{"PUT", "/shop-1/_doc/2", `{"b": 1}`, engine.AccessReadWrite},
		{"POST", "/shop-1/_bulk", bulk, engine.AccessReadWrite},
		{"POST", "/shop-1/_delete_by_query", `{"query": {"term": {"a": 5}}}`, engine.AccessReadWrite},
		{"DELETE", "/shop-1/_doc/2", "", engine.AccessReadWrite},
		{"PUT", "/shop-new", "", engine.AccessOwner},
		{"DELETE", "/shop-new", "", engine.AccessOwner},
		{"GET", "/other/_doc/1", "", never},
		{"PUT", "/other/_doc/2", `{}`, never},
		{"DELETE", "/other", "", never},
		{"GET", "/_cluster/settings", "", never},
		{"GET", pathSecurity + "internalusers", "", never},
		{"PUT", pathSecurity + "rolesmapping/all_access", `{"users": ["owner"]}`, never},
		{"PUT", "/shop-missing/_doc/1", `{}`, engine.AccessOwner},
	}
	allowed := func(user string, i int) bool {
		f.Helper()
		request := requests[i]
		code, answer, err := f.server.DoAs(f.Context(), user, password, nil, request.method, request.path, request.body)
		f.must(err)
		// _bulk and _msearch report refusals inside an answer that is OK.
		if code >= 300 && code != http.StatusForbidden && code != http.StatusNotFound {
			f.Errorf("%s: %s %s: %d %s", user, request.method, request.path, code, answer)
		}
		return code != http.StatusForbidden && !strings.Contains(answer, "security_exception")
	}
	for _, test := range []struct {
		name  string
		level engine.AccessLevel
	}{
		{"nothing", engine.AccessConnect}, {"reader", engine.AccessReadOnly}, {"writer", engine.AccessReadWrite},
		{"owner", engine.AccessOwner},
	} {
		user := engine.User{Name: test.name, ResourceID: test.name}
		if test.level > engine.AccessConnect {
			user.OpenSearch = &engine.OpenSearchAccess{
				Indices: []engine.OpenSearchIndexGrant{{Patterns: []string{"shop-*"}, Level: test.level}},
			}
		}
		f.user(user)
		for i, request := range requests {
			if got := allowed(test.name, i); got != (test.level >= request.level) {
				f.Errorf("%s: %s %s: allowed: %t", test.name, request.method, request.path, got)
			}
		}
	}

	f.user(engine.User{Name: "native", ResourceID: "native", OpenSearch: &engine.OpenSearchAccess{
		Indices:            []engine.OpenSearchIndexGrant{{Patterns: []string{"shop-1"}, Actions: []string{"indices:data/read/get"}}},
		ClusterPermissions: []string{"cluster:monitor/state"},
	}})
	for i, want := range map[int]bool{1: true, 2: false, 6: false, 12: false, 15: true, 16: false} {
		if got := allowed("native", i); got != want {
			f.Errorf("native: %s %s: allowed: %t", requests[i].method, requests[i].path, got)
		}
	}
}

func testDrift(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "drift", ResourceID: "drift", OpenSearch: &engine.OpenSearchAccess{
		Indices: []engine.OpenSearchIndexGrant{{Patterns: []string{"shop-*"}, Level: engine.AccessReadOnly}},
	}}
	f.user(user)
	api := pathSecurity
	describe := func() string {
		return f.root("GET", api+"roles/drift", "") + f.root("GET", api+"rolesmapping/drift", "") +
			f.root("GET", api+"internalusers/drift", "")
	}
	before := describe()
	for _, change := range [][2]string{
		{"roles", `[{"op": "add", "path": "/cluster_permissions/0", "value": "*"}]`},
		{"roles", `[{"op": "add", "path": "/index_permissions/0/index_patterns", "value": ["*"]}]`},
		{"roles", `[{"op": "add", "path": "/index_permissions/0/allowed_actions", "value": ["*"]}]`},
		{"roles", `[{"op": "add", "path": "/index_permissions/0/masked_fields", "value": ["a"]}]`},
		{"rolesmapping", `[{"op": "add", "path": "/users", "value": ["drift", "friend"]}]`},
		{"rolesmapping", `[{"op": "add", "path": "/hosts", "value": ["*"]}]`},
		{"internalusers", `[{"op": "add", "path": "/backend_roles", "value": ["admin"]}]`},
		{"internalusers", `[{"op": "add", "path": "/opendistro_security_roles", "value": ["shared"]}]`},
	} {
		f.root("PATCH", api+change[0]+"/drift", change[1])
		if describe() == before {
			f.Fatalf("%v had no effect", change)
		}
		_, err := f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		if after := describe(); after != before {
			f.Errorf("%v was not reverted: %s", change, after)
		}
		f.must(f.login("drift", password, nil))
	}
	f.root("DELETE", api+"rolesmapping/drift", "")
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if after := describe(); after != before {
		f.Errorf("the mapping was not restored: %s", after)
	}
}

func testOtherRoles(f fixture) {
	user := engine.User{Name: "both", ResourceID: "both"}
	f.user(user)
	f.root("PUT", pathSecurity+"rolesmapping/readall", `{"users": ["both", "someone"]}`)
	defer f.root("DELETE", pathSecurity+"rolesmapping/readall", "")
	_, err := f.EnsureUser(f.Context(), f.cfg, user)
	if err == nil || !strings.Contains(err.Error(), "readall") {
		f.Errorf("got error %v, want one about the role", err)
	}
	// This one is for everybody.
	f.root("PUT", pathSecurity+"rolesmapping/readall", `{"users": ["*"]}`)
	_, err = f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
}

func testCredentials(f fixture) {
	ctx := f.Context()
	f.user(engine.User{Name: "ns-cred", ResourceID: "cred"})
	f.must(f.login("ns-cred", password, nil))
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Password: "SECOND"}))
	f.must(f.login("ns-cred", "SECOND", nil))
	f.wantError(f.login("ns-cred", password, nil), engine.ErrAuthentication)
	f.refused(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{}), "an empty password")

	certificate := f.issue(f.server.CA, "ns-cred")
	for range 2 {
		f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Certificate: certificate.Leaf}))
	}
	f.must(f.login("ns-cred", "", certificate))
	f.must(f.login("ns-cred", "", f.issue(f.server.NextCA, "ns-cred")))
	f.refused(f.login("ns-cred", "SECOND", nil), "the previous password")
	f.refused(f.login("ns-cred", "", nil), "no certificate")
	f.refused(f.login("ns-cred", "", f.issue(f.server.CA, "ns-other")), "the certificate of another user")

	f.root("PUT", pathSecurity+"internalusers/ns-cred", `{"password": "Xk29-fjqLw-83hs"}`)
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Certificate: certificate.Leaf}))
	f.refused(f.login("ns-cred", "Xk29-fjqLw-83hs", nil), "a password that someone added")
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	access := &engine.OpenSearchAccess{Indices: []engine.OpenSearchIndexGrant{
		{Patterns: []string{"stay"}, Level: engine.AccessOwner},
	}}
	for _, name := range []string{"old", "new"} {
		f.user(engine.User{Name: name, ResourceID: "both-ids", OpenSearch: access})
	}
	f.user(engine.User{Name: "bystander", ResourceID: "both-ids-2"})
	f.root("PUT", "/stay/_doc/1", `{}`)
	dropped, err := f.DropUsers(ctx, f.cfg, "both-ids", "new")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.refused(f.login("old", password, nil), "a dropped user")
	for _, want := range [][]string{{"new"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "both-ids", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
	for _, kind := range []string{kindRole, kindMapping, kindUser} {
		if code, answer, err := f.server.Do(ctx, "GET", pathSecurity+kind+"/new", ""); err != nil || code != http.StatusNotFound {
			f.Errorf("%s was left behind: %d %s %v", kind, code, answer, err)
		}
	}
	f.root("GET", "/stay/_doc/1", "")
	f.must(f.login("bystander", password, nil))
}

// Other servers must be recognised, and must not get the credentials passed on by a redirect.
func TestOtherServers(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer target.Close()
	for name, test := range map[string]struct {
		handler http.HandlerFunc
		want    error
	}{
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}, engine.ErrConnection},
		"web page":           {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, engine.ErrUnsupportedServer},
		"no security plugin": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }, engine.ErrUnsupportedServer},
		"starting":           {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, engine.ErrConnection},
		"Elasticsearch": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				_, _ = w.Write([]byte(`{"version": {"number": "8.0.0"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"user_name": "operator"}`))
		}, engine.ErrUnsupportedServer},
	} {
		server := httptest.NewServer(test.handler)
		host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
		number, _ := strconv.Atoi(port)
		_, err := Engine{}.Inspect(t.Context(), engine.Config{
			Endpoints: []engine.Endpoint{{Host: host, Port: int32(number)}}, Username: "operator", Password: "secret",
		})
		if !errors.Is(err, test.want) {
			t.Errorf("%s: got error %v, want %v", name, err, test.want)
		}
		server.Close()
	}
	if redirected {
		t.Error("the client followed a redirect")
	}
}
