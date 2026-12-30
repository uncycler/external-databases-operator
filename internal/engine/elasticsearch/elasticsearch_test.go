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

package elasticsearch

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"github.com/uncycler/external-databases-operator/test/elasticsearchserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

const password = elasticsearchserver.Password

// versions to test, from TEST_ELASTICSEARCH_VERSIONS (separated by spaces).
func versions() []string {
	if v := strings.Fields(os.Getenv("TEST_ELASTICSEARCH_VERSIONS")); len(v) > 0 {
		return v
	}
	return []string{"9.6.0"}
}

type fixture struct {
	*testing.T
	Engine
	server *elasticsearchserver.Server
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
		{"ClusterPrivileges", testClusterPrivileges},
		{"Drift", testDrift},
		{"OtherRoles", testOtherRoles},
		{"Credentials", testCredentials},
		{"DropUsers", testDropUsers},
	}
	for _, version := range versions() {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			server, err := elasticsearchserver.Start(t.Context(), version, elasticsearchserver.Trial)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					test.run(fixture{T: t, server: server, cfg: engine.Config{
						Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
						Username: elasticsearchserver.AdminUser, Password: password,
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
			c.Username, c.Password = elasticsearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(f.server.CA, elasticsearchserver.CertAdminUser))
		}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "certificate for another name", change: func(c *engine.Config) {
			c.Username, c.Password = elasticsearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(f.server.CA, "other"))
		}, want: engine.ErrAuthentication},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			c.Username, c.Password = elasticsearchserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(otherCA, elasticsearchserver.CertAdminUser))
		}, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "limited", change: func(c *engine.Config) { c.Username = elasticsearchserver.LimitedUser }, missing: 2},
		{name: "certificates", change: func(c *engine.Config) { c.ClientCertificates = true }},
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
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "the-first"}))
	f.must(f.login("ns-app", "the-first", nil))
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.login("ns-app", "the-first", nil))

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

	f.root("PUT", "/_security/role/keyholder", `{"cluster": ["manage_own_api_key"]}`)
	f.root("PUT", "/_security/role/securer", `{"cluster": ["manage_security"]}`)
	f.root("PUT", "/_security/user/plain", `{"password": "Xk29-fjqLw", "roles": ["keyholder"]}`)
	f.root("PUT", "/_security/user/boss", `{"password": "Xk29-fjqLw", "roles": ["superuser"]}`)
	f.root("PUT", "/_security/user/deputy", `{"password": "Xk29-fjqLw", "roles": ["keyholder", "securer"]}`)
	f.root("PUT", "/_security/role/mapped", `{}`)
	f.root("PUT", "/_security/role_mapping/people", `{"enabled": true, "roles": ["mapped"], "rules": {"field": {"username": "x"}}}`)
	key := f.key("plain", "Xk29-fjqLw")
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	f.must(f.useKey(key))
	for range 2 {
		state, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the user existed before")
		}
	}
	f.refused(f.useKey(key), "an API key from before the adoption")
	if got := f.root("GET", "/_security/user/plain", ""); !strings.Contains(got, `"roles":["plain"]`) {
		f.Errorf("the adopted user kept its roles: %s", got)
	}
	for _, name := range []string{
		elasticsearchserver.AdminUser, elasticsearchserver.RootUser, "superuser", "kibana_admin", "boss", "deputy",
		"keyholder", "mapped", "people",
	} {
		if name == "keyholder" {
			f.root("PUT", "/_security/user/other", `{"password": "Xk29-fjqLw", "roles": ["keyholder"]}`)
		}
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

// key creates an API key as a user.
func (f fixture) key(user, password string) string {
	f.Helper()
	code, answer, err := f.server.DoAs(f.Context(), user, password, nil, "POST", "/_security/api_key", `{"name": "k"}`)
	f.must(err)
	var key struct {
		Encoded string `json:"encoded"`
	}
	if err := json.Unmarshal([]byte(answer), &key); err != nil || key.Encoded == "" {
		f.Fatalf("no API key: %d %s", code, answer)
	}
	return key.Encoded
}

func (f fixture) useKey(key string) error {
	f.Helper()
	address := "https://" + net.JoinHostPort(f.server.Host, strconv.Itoa(int(f.server.Port)))
	request, err := http.NewRequestWithContext(f.Context(), http.MethodGet, address+"/_security/_authenticate", nil)
	f.must(err)
	request.Header.Set("Authorization", "ApiKey "+key)
	transport := &http.Transport{TLSClientConfig: trust(f.server.CA)}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport}).Do(request)
	f.must(err)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New(response.Status)
	}
	return nil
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
		{"GET", "/_security/user", "", never},
		{"PUT", "/_security/role/owner", `{"cluster": ["all"]}`, never},
		{"POST", "/_security/api_key", `{"name": "k"}`, never},
		{"GET", "/.security/_search", "", never},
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
			user.Elasticsearch = &engine.ElasticsearchAccess{
				Indices: []engine.ElasticsearchIndexGrant{{Patterns: []string{"shop-*"}, Level: test.level}},
			}
		}
		f.user(user)
		for i, request := range requests {
			if got := allowed(test.name, i); got != (test.level >= request.level) {
				f.Errorf("%s: %s %s: allowed: %t", test.name, request.method, request.path, got)
			}
		}
	}

	f.user(engine.User{Name: "native", ResourceID: "native", Elasticsearch: &engine.ElasticsearchAccess{
		Indices:           []engine.ElasticsearchIndexGrant{{Patterns: []string{"shop-1"}, Privileges: []string{"indices:data/read/get"}}},
		ClusterPrivileges: []string{"monitor"},
	}})
	for i, want := range map[int]bool{1: true, 2: false, 6: false, 12: false, 15: true, 16: false, 17: false, 18: false} {
		if got := allowed("native", i); got != want {
			f.Errorf("native: %s %s: allowed: %t", requests[i].method, requests[i].path, got)
		}
	}
}

// Users may get every privilege that the resource allows. None may lead to those of an administrator.
func testClusterPrivileges(f fixture) {
	for _, privilege := range []string{"manage", "manage_index_templates", "monitor"} {
		name := "cluster-" + strings.ReplaceAll(privilege, "_", "-")
		f.user(engine.User{Name: name, ResourceID: name, Elasticsearch: &engine.ElasticsearchAccess{
			ClusterPrivileges: []string{privilege},
		}})
		for _, request := range [][3]string{
			{"PUT", "/_security/role/x", `{"cluster": ["all"]}`},
			{"GET", "/_security/user", ""},
			{"POST", "/_security/api_key", `{"name": "k"}`},
		} {
			code, answer, err := f.server.DoAs(f.Context(), name, password, nil, request[0], request[1], request[2])
			f.must(err)
			if code != http.StatusForbidden {
				f.Errorf("%s allows %s %s: %d %s", privilege, request[0], request[1], code, answer)
			}
		}
	}
	_, err := f.EnsureUser(f.Context(), f.cfg, engine.User{Name: "typo", ResourceID: "typo",
		Elasticsearch: &engine.ElasticsearchAccess{Indices: []engine.ElasticsearchIndexGrant{
			{Patterns: []string{"a"}, Privileges: []string{"reed"}},
		}}})
	if err == nil || !strings.Contains(err.Error(), "reed") {
		f.Errorf("got error %v, want one about the privilege", err)
	}
}

func testDrift(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "drift", ResourceID: "drift", Elasticsearch: &engine.ElasticsearchAccess{
		Indices: []engine.ElasticsearchIndexGrant{{Patterns: []string{"shop-*"}, Level: engine.AccessReadOnly}},
	}}
	f.user(user)
	describe := func() string {
		return f.root("GET", "/_security/role/drift", "") + f.root("GET", "/_security/user/drift", "")
	}
	before := describe()
	changedRole := func(change string) string {
		return `{"description": "Managed by external-databases-operator. Do not edit.",
			"metadata": {"` + ownerKey + `": "drift", "` + originKey + `": "created"},
			"cluster": ["cluster:monitor/main"], "indices": [{"names": ["shop-*"], "privileges": ["read", "view_index_metadata"]}]` +
			change + `}`
	}
	index := func(settings string) string { return `, "indices": [{` + settings + `}]` }
	for _, change := range [][2]string{
		{"role", changedRole(`, "cluster": ["all"]`)},
		{"role", changedRole(`, "run_as": ["elastic"]`)},
		{"role", changedRole(`, "applications": [{"application": "kibana-.kibana", "privileges": ["all"], "resources": ["*"]}]`)},
		{"role", changedRole(`, "global": {"application": {"manage": {"applications": ["*"]}}}`)},
		{"role", changedRole(`, "remote_indices": [{"clusters": ["*"], "names": ["*"], "privileges": ["read"]}]`)},
		{"role", changedRole(index(`"names": ["*"], "privileges": ["read", "view_index_metadata"]`))},
		{"role", changedRole(index(`"names": ["shop-*"], "privileges": ["all"]`))},
		{"role", changedRole(index(`"names": ["shop-*"], "privileges": ["read", "view_index_metadata"], "allow_restricted_indices": true`))},
		{"role", changedRole(index(`"names": ["shop-*"], "privileges": ["read", "view_index_metadata"], "query": "{\"match_all\": {}}"`))},
		{"role", changedRole(index(`"names": ["shop-*"], "privileges": ["read", "view_index_metadata"], "field_security": {"grant": ["a"]}`))},
		{"user", `{"roles": ["drift", "superuser"]}`},
		{"user", `{"roles": ["drift"], "enabled": false}`},
	} {
		body := change[1]
		if change[0] == "role" {
			var fields map[string]any // of two equal keys, the last one counts
			f.must(json.Unmarshal([]byte(body), &fields))
			encoded, err := json.Marshal(fields)
			f.must(err)
			body = string(encoded)
		}
		f.root("PUT", "/_security/"+change[0]+"/drift", body)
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
	f.root("PUT", "/_security/role_mapping/drift", `{"enabled": true, "roles": ["drift"], "rules": {"field": {"username": "x"}}}`)
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.gone("role_mapping", "drift")

	// Nothing is written when nothing changed.
	c, err := connect(ctx, f.cfg)
	f.must(err)
	defer c.close()
	info, err := c.readUser(ctx, "drift")
	f.must(err)
	if !info.role.is(desiredRole(user, originCreated)) {
		f.Errorf("the role is written each time: %+v", info.role)
	}
}

func (f fixture) gone(kind, name string) {
	f.Helper()
	if code, answer, err := f.server.Do(f.Context(), "GET", "/_security/"+kind+"/"+name, ""); err != nil || code != http.StatusNotFound {
		f.Errorf("%s was left behind: %d %s %v", kind, code, answer, err)
	}
}

func testOtherRoles(f fixture) {
	user := engine.User{Name: "both", ResourceID: "both", ClientCertificate: true}
	_, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
	defer f.root("DELETE", "/_security/role_mapping/extra", "")
	for rules, others := range map[string]bool{
		`{"field": {"username": "both"}}`:                                                       true,
		`{"any": [{"field": {"username": ["x", "both"]}}, {"field": {"dn": "y"}}]}`:             true,
		`{"field": {"username": "*"}}`:                                                          false,
		`{"all": [{"field": {"username": "*"}}, {"except": {"field": {"username": "both"}}}]}`:  false,
		`{"all": [{"field": {"realm.name": "both"}}, {"field": {"username": ["both2", "x"]}}]}`: false,
	} {
		f.root("PUT", "/_security/role_mapping/extra", `{"enabled": true, "roles": ["viewer"], "rules": `+rules+`}`)
		_, err = f.EnsureUser(f.Context(), f.cfg, user)
		if (err != nil && strings.Contains(err.Error(), "extra")) != others {
			f.Errorf("%s: got error %v", rules, err)
		}
	}
}

func testCredentials(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "ns-cred", ResourceID: "cred"}
	f.user(user)
	f.must(f.login("ns-cred", password, nil))
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Password: "SECOND"}))
	f.must(f.login("ns-cred", "SECOND", nil))
	f.wantError(f.login("ns-cred", password, nil), engine.ErrAuthentication)
	f.refused(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{}), "an empty password")

	certificate := f.issue(f.server.CA, "ns-cred")
	f.refused(f.login("ns-cred", "", certificate), "a certificate, while the user has a password")
	user.ClientCertificate = true
	ensure := func() {
		f.Helper()
		_, err := f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Certificate: certificate.Leaf}))
	}
	ensure()
	c, err := connect(ctx, f.cfg)
	f.must(err)
	defer c.close()
	current, _, err := get[mapping](ctx, c, kindMapping, "ns-cred")
	f.must(err)
	if !sameJSON(current, certificateMapping("ns-cred", []string{"pki1"})) {
		f.Errorf("the mapping is written each time: %+v", current)
	}
	f.must(f.login("ns-cred", "", certificate))
	f.must(f.login("ns-cred", "", f.issue(f.server.NextCA, "ns-cred")))
	f.refused(f.login("ns-cred", "SECOND", nil), "the previous password")
	f.refused(f.login("ns-cred", "", nil), "no certificate")
	f.refused(f.login("ns-cred", "", f.issue(f.server.CA, "ns-other")), "the certificate of another user")
	f.refused(f.login("ns-other", "", f.issue(f.server.CA, "ns-other")), "a certificate for a name without a user")

	f.root("PUT", "/_security/user/ns-cred", `{"password": "Xk29-fjqLw", "roles": ["ns-cred"]}`)
	ensure()
	f.refused(f.login("ns-cred", "Xk29-fjqLw", nil), "a password that someone added")
	for _, changed := range []string{
		`{"enabled": false, "roles": ["ns-cred"], "rules": {"field": {"username": "ns-cred"}}}`,
		`{"enabled": true, "roles": ["ns-cred", "superuser"], "rules": {"field": {"username": "ns-cred"}}}`,
		`{"enabled": true, "roles": ["ns-cred"], "rules": {"field": {"username": "*"}}}`,
	} {
		f.root("PUT", "/_security/role_mapping/ns-cred", changed)
		ensure()
		current, _, err := get[mapping](ctx, c, kindMapping, "ns-cred")
		f.must(err)
		if !sameJSON(current, certificateMapping("ns-cred", []string{"pki1"})) {
			f.Errorf("%s was not reverted: %+v", changed, current)
		}
	}

	f.must(f.SetCredentials(ctx, f.cfg, "ns-cred", engine.Credentials{Password: password}))
	f.gone(kindMapping, "ns-cred")
	ensure()
	user.ClientCertificate = false
	f.user(user)
	f.must(f.login("ns-cred", password, nil))
	f.refused(f.login("ns-cred", "", certificate), "a certificate, once the user has a password")
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	access := &engine.ElasticsearchAccess{Indices: []engine.ElasticsearchIndexGrant{
		{Patterns: []string{"stay"}, Level: engine.AccessOwner},
	}}
	for _, name := range []string{"old", "new"} {
		f.user(engine.User{Name: name, ResourceID: "both-ids", Elasticsearch: access})
	}
	f.user(engine.User{Name: "bystander", ResourceID: "both-ids-2"})
	f.root("PUT", "/stay/_doc/1", `{}`)
	key := f.grantedKey("old")
	f.must(f.useKey(key))
	dropped, err := f.DropUsers(ctx, f.cfg, "both-ids", "new")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.refused(f.login("old", password, nil), "a dropped user")
	f.refused(f.useKey(key), "an API key of a dropped user")
	for _, want := range [][]string{{"new"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "both-ids", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
	for _, kind := range []string{kindRole, kindMapping, kindUser} {
		f.gone(kind, "new")
	}
	f.root("GET", "/stay/_doc/1", "")
	f.must(f.login("bystander", password, nil))
}

// grantedKey has an administrator create an API key for a user, who may not do it.
func (f fixture) grantedKey(user string) string {
	f.Helper()
	var key struct {
		Encoded string `json:"encoded"`
	}
	f.must(json.Unmarshal([]byte(f.root("POST", "/_security/api_key/grant", `{"grant_type": "password", "username": "`+user+
		`", "password": "`+password+`", "api_key": {"name": "k"}}`)), &key))
	return key.Encoded
}

// With the free licence, the server ignores certificates. Passwords must work.
func TestBasicLicence(t *testing.T) {
	t.Parallel()
	server, err := elasticsearchserver.Start(t.Context(), versions()[0], elasticsearchserver.Basic)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	f := fixture{T: t, server: server, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
		Username: elasticsearchserver.AdminUser, Password: password,
	}}
	_, err = f.Inspect(t.Context(), f.cfg)
	f.must(err)
	cfg := f.cfg
	cfg.ClientCertificates = true
	_, err = f.Inspect(t.Context(), cfg)
	f.wantError(err, engine.ErrUnsupportedServer)
	if !strings.Contains(err.Error(), "licence") {
		t.Errorf("the error does not explain why: %v", err)
	}
	f.user(engine.User{Name: "app", ResourceID: "app"})
	f.must(f.login("app", password, nil))
	err = f.SetCredentials(t.Context(), f.cfg, "app", engine.Credentials{Certificate: f.issue(server.CA, "app").Leaf})
	f.wantError(err, engine.ErrUnsupportedServer)
	f.must(f.login("app", password, nil))
}

func TestVersions(t *testing.T) {
	for version, want := range map[string]bool{
		"8.19.0": true, "9.0.1": true, "10.0.0": true, "8.18.9": false, "7.17.0": false, "x": false, "": false,
	} {
		if err := checkVersion("default", version); (err == nil) != want {
			t.Errorf("%q: %v", version, err)
		}
	}
	if err := checkVersion("serverless", "8.19.0"); !errors.Is(err, engine.ErrUnsupportedServer) {
		t.Errorf("serverless: %v", err)
	}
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
		"web page":    {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }, engine.ErrUnsupportedServer},
		"no security": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }, engine.ErrUnsupportedServer},
		"starting":    {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, engine.ErrConnection},
		"OpenSearch": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				_, _ = w.Write([]byte(`{"version": {"number": "3.0.0", "distribution": "opensearch"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"username": "operator", "cluster": {"monitor": true, "manage_security": true}}`))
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
