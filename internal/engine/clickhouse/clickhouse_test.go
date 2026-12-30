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

package clickhouse

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/clickhouseserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

const password = clickhouseserver.Password

// versions to test, from TEST_CLICKHOUSE_VERSIONS (separated by spaces).
func versions() []string {
	if v := strings.Fields(os.Getenv("TEST_CLICKHOUSE_VERSIONS")); len(v) > 0 {
		return v
	}
	return []string{"26.8"}
}

type fixture struct {
	*testing.T
	Engine
	server *clickhouseserver.Server
	cfg    engine.Config
}

func newFixture(t *testing.T, server *clickhouseserver.Server) fixture {
	return fixture{T: t, server: server, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
		Username: clickhouseserver.AdminUser, Password: password,
	}}
}

func TestServers(t *testing.T) {
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Databases", testDatabases},
		{"Users", testUsers},
		{"Permissions", testPermissions},
		{"Drift", testDrift},
		{"Credentials", testCredentials},
		{"DropUsers", testDropUsers},
	}
	for _, version := range versions() {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			server, err := clickhouseserver.Start(t.Context(), version)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) { test.run(newFixture(t, server)) })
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

// root runs statements as root, and returns the last answer.
func (f fixture) root(statements ...string) (answer string) {
	f.Helper()
	for _, statement := range statements {
		var err error
		answer, err = f.server.Do(f.Context(), statement)
		f.must(err)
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

func (f fixture) as(user, statement string) error {
	_, err := f.server.DoAs(f.Context(), user, password, nil, statement)
	return err
}

func testInspect(f fixture) {
	otherCA, err := pgserver.NewCA()
	f.must(err)
	f.root("CREATE USER nogrant IDENTIFIED WITH sha256_password BY '" + password + "'")
	f.root("GRANT CREATE USER, ALTER USER, DROP USER, CREATE ROLE, ALTER ROLE, DROP ROLE, ROLE ADMIN, SHOW ACCESS, " +
		"KILL QUERY, SELECT, SHOW, INSERT, ALTER, CREATE, DROP, TRUNCATE, OPTIMIZE, dictGet ON *.* TO nogrant")
	f.root("CREATE USER reader IDENTIFIED WITH sha256_password BY '"+password+"'", "GRANT SELECT ON *.* TO reader",
		"CREATE USER auditor IDENTIFIED WITH sha256_password BY '"+password+"'",
		"GRANT SELECT, SHOW ACCESS ON *.* TO auditor WITH GRANT OPTION")
	certificate := func(c *engine.Config, pair *tls.Certificate) {
		c.Username, c.Password, c.TLS = clickhouseserver.CertAdminUser, "", trust(f.server.CA, *pair)
	}
	for _, test := range []struct {
		name    string
		change  func(*engine.Config)
		want    error
		missing []string
	}{
		{name: "password", change: func(*engine.Config) {}},
		{name: "configuration file", change: func(c *engine.Config) { c.Username = clickhouseserver.RootUser }},
		{name: "certificate", change: func(c *engine.Config) {
			certificate(c, f.issue(f.server.CA, clickhouseserver.CertAdminUser))
		}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "certificate for another name", change: func(c *engine.Config) {
			certificate(c, f.issue(f.server.CA, "other"))
		}, want: engine.ErrAuthentication},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			certificate(c, f.issue(otherCA, clickhouseserver.CertAdminUser))
		}, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "native port", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: f.server.Host, Port: f.server.NativePort}}
		}, want: engine.ErrUnsupportedServer},
		{name: "unknown cluster", change: func(c *engine.Config) { c.Cluster = "nope" }, want: engine.ErrUnsupportedServer},
		{name: "limited", change: func(c *engine.Config) { c.Username = clickhouseserver.LimitedUser },
			missing: []string{"SELECT WITH GRANT OPTION"}},
		{name: "reader", change: func(c *engine.Config) { c.Username = "reader" }, missing: []string{"SHOW ACCESS"}},
		{name: "auditor", change: func(c *engine.Config) { c.Username = "auditor" },
			missing: []string{"CREATE USER", "ALTER USER", "DROP USER", "CREATE ROLE", "ALTER ROLE", "DROP ROLE", "ROLE ADMIN",
				"KILL QUERY", "CREATE DATABASE", "DROP DATABASE", "SHOW WITH GRANT OPTION", "ALTER WITH GRANT OPTION"}},
		{name: "without grant option", change: func(c *engine.Config) { c.Username = "nogrant" },
			missing: []string{"SHOW WITH GRANT OPTION", "SELECT WITH GRANT OPTION"}},
	} {
		f.Run(test.name, func(t *testing.T) {
			cfg := f.cfg
			test.change(&cfg)
			info, err := Engine{}.Inspect(t.Context(), cfg)
			if !errors.Is(err, test.want) || test.want == nil && err != nil {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
			if err != nil {
				return
			}
			if test.missing == nil && (info.Version == "" || len(info.MissingPrivileges) > 0) {
				t.Errorf("unexpected result: %+v", info)
			}
			for _, privilege := range test.missing {
				if !slices.Contains(info.MissingPrivileges, privilege) {
					t.Errorf("%s is not in %q", privilege, info.MissingPrivileges)
				}
			}
		})
	}
}

func TestVersions(t *testing.T) {
	for version, ok := range map[string]bool{
		"25.8.1.1": true, "25.12.1.1": true, "26.3.1.1": true, "25.7.9.9": false, "24.12.1.1": false, "": false, "x.y.z": false,
	} {
		if err := checkVersion(version); (err == nil) != ok {
			t.Errorf("%q: got %v", version, err)
		}
	}
}

func testDatabases(f fixture) {
	ctx := f.Context()
	db := engine.Database{Name: "own-1", ResourceID: "a"}
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		if state.Adopted {
			f.Error("a new database must not count as adopted")
		}
	}
	f.root("CREATE TABLE `own-1`.t (a Int32) ENGINE = MergeTree ORDER BY a", "INSERT INTO `own-1`.t VALUES (1)")

	other := engine.Database{Name: "own-1", ResourceID: "b"}
	_, err := f.EnsureDatabase(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	if dropped, err := f.DropDatabase(ctx, f.cfg, other); err != nil || dropped {
		f.Fatalf("only the owner may drop a database: %t, %v", dropped, err)
	}
	other.Adopt = true
	_, err = f.EnsureDatabase(ctx, f.cfg, other)
	f.must(err)
	db.PreviouslyOwned, db.Adopt = true, true
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrOwnershipLost)
	if dropped, err := f.DropDatabase(ctx, f.cfg, db); err != nil || dropped {
		f.Fatalf("a previous owner may not drop a database: %t, %v", dropped, err)
	}

	f.root("CREATE DATABASE legacy")
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "legacy", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "legacy", ResourceID: "c", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the database existed before")
		}
	}
	for _, name := range systemDatabases {
		_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}

	for range 2 {
		if dropped, err := f.DropDatabase(ctx, f.cfg, other); err != nil || !dropped {
			f.Fatalf("the database must be gone: %t, %v", dropped, err)
		}
	}
	if left := f.root("SELECT count() FROM system.databases WHERE name = 'own-1'"); left != "0" {
		f.Error("the database still exists")
	}
	// Nothing is left of the previous owner.
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "own-1", ResourceID: "e"})
	f.must(err)
}

func testUsers(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "ns-app", ResourceID: "a"}
	state, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if state.Adopted {
		f.Error("a new user must not count as adopted")
	}
	f.refused(f.login("ns-app", "x", nil), "logging in before the user has credentials")
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "first"}))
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

	f.root("CREATE USER plain IDENTIFIED WITH sha256_password BY 'old'", "CREATE ROLE reader", "GRANT reader TO plain",
		"GRANT SELECT ON default.* TO plain",
		"CREATE USER boss", "GRANT ALTER USER ON *.* TO boss",
		"CREATE ROLE chief", "GRANT ACCESS MANAGEMENT ON *.* TO chief", "CREATE USER boss2", "GRANT chief TO boss2",
		"CREATE USER fenced HOST IP '10.0.0.0/8'")
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	f.must(f.login("plain", "old", nil))
	for range 2 {
		state, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the user existed before")
		}
	}
	if left := f.root("SHOW GRANTS FOR plain"); left != "" {
		f.Errorf("an adopted user must only keep what the resource lists: %s", left)
	}
	for _, name := range []string{
		"boss", "boss2", "fenced", clickhouseserver.AdminUser, clickhouseserver.CertAdminUser, clickhouseserver.RootUser,
	} {
		_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

func testPermissions(f fixture) {
	f.root("CREATE DATABASE shop", "CREATE DATABASE other")
	for _, table := range []string{"shop.a", "shop.b", "other.a"} {
		f.root("CREATE TABLE "+table+" (x Int32) ENGINE = MergeTree ORDER BY x", "INSERT INTO "+table+" VALUES (1)")
	}
	owner := []string{
		"CREATE TABLE shop.n (x Int32) ENGINE = MergeTree ORDER BY x", "ALTER TABLE shop.n ADD COLUMN y Int32",
		"CREATE VIEW shop.v AS SELECT x FROM shop.a", "OPTIMIZE TABLE shop.n", "TRUNCATE TABLE shop.n",
		"DROP VIEW shop.v", "DROP TABLE shop.n",
	}
	write := []string{
		"INSERT INTO shop.a VALUES (2)", "ALTER TABLE shop.a DELETE WHERE x = 2 SETTINGS mutations_sync = 1",
		"DELETE FROM shop.a WHERE x = 3",
	}
	read := []string{"SELECT * FROM shop.a", "SHOW TABLES FROM shop", "DESCRIBE TABLE shop.a"}
	never := []string{
		"SELECT * FROM other.a", "INSERT INTO other.a VALUES (1)", "DROP DATABASE shop", "CREATE DATABASE more",
		"CREATE USER more", "SELECT * FROM url('http://localhost:1/', 'CSV', 'x Int32')", "KILL QUERY WHERE 1",
		"SELECT * FROM file('x', 'CSV', 'x Int32')",
	}
	for _, test := range []struct {
		name        string
		level       engine.AccessLevel
		can, cannot []string
	}{
		{"connect", engine.AccessConnect, []string{"SELECT 1"}, slices.Concat(read[:1], write, owner[:1], never)},
		{"read", engine.AccessReadOnly, read, slices.Concat(write, owner[:1], never)},
		{"write", engine.AccessReadWrite, slices.Concat(read, write), slices.Concat(owner[:1], never, []string{"TRUNCATE TABLE shop.b"})},
		{"owner", engine.AccessOwner, slices.Concat(read, write, owner), never},
	} {
		f.Run(test.name, func(t *testing.T) {
			f := fixture{T: t, server: f.server, cfg: f.cfg}
			f.user(engine.User{Name: test.name, ResourceID: test.name,
				Access: []engine.DatabaseAccess{{Database: "shop", Level: test.level}}})
			for _, statement := range test.can {
				f.must(f.as(test.name, statement))
			}
			for _, statement := range test.cannot {
				f.refused(f.as(test.name, statement), statement)
			}
		})
	}

	f.user(engine.User{Name: "native", ResourceID: "native", Access: []engine.DatabaseAccess{{Database: "shop"}},
		ClickHouseGrants: []engine.ClickHouseGrant{
			{Database: "shop", Tables: []string{"b", "to come`"}, Privileges: []string{"SELECT", "TRUNCATE"}},
		}})
	f.must(f.as("native", "SELECT * FROM shop.b"))
	f.refused(f.as("native", "SELECT * FROM shop.a"), "reading another table")
	f.root("CREATE TABLE shop.`to come\\`` (x Int32) ENGINE = MergeTree ORDER BY x")
	f.must(f.as("native", "SELECT * FROM shop.`to come\\``"))
	f.must(f.as("native", "TRUNCATE TABLE shop.b"))
}

func testDrift(f fixture) {
	ctx := f.Context()
	f.root("CREATE DATABASE drift", "CREATE TABLE drift.t (x Int32, y Int32) ENGINE = MergeTree ORDER BY x",
		"CREATE ROLE extra")
	user := engine.User{Name: "drifter", ResourceID: "drifter",
		Access: []engine.DatabaseAccess{{Database: "drift", Level: engine.AccessReadWrite}},
		ClickHouseGrants: []engine.ClickHouseGrant{
			{Database: "drift", Tables: []string{"t"}, Privileges: []string{"SELECT", "ALTER COLUMN"}},
		}}
	f.user(user)
	grants := func() string { return f.root("SHOW GRANTS FOR drifter") }
	want := grants()

	for _, change := range []string{
		"GRANT CREATE TABLE ON drift.* TO drifter",
		"GRANT ALTER ON drift.* TO drifter",
		"GRANT ALTER ON drift.t TO drifter",
		"GRANT SELECT ON *.* TO drifter",
		"GRANT SELECT ON other.* TO drifter",
		"GRANT SELECT ON dri*.* TO drifter",
		"GRANT SELECT ON drift*.* TO drifter",
		"GRANT TRUNCATE ON drift.t* TO drifter",
		"GRANT SELECT(x) ON other.t TO drifter",
		"GRANT OPTIMIZE(x) ON drift.t TO drifter",
		"GRANT SELECT ON drift.* TO drifter WITH GRANT OPTION",
		"GRANT extra TO drifter",
		"REVOKE SELECT ON drift.* FROM drifter",
		"REVOKE SELECT ON drift.t FROM drifter",
		"REVOKE SELECT(y) ON drift.t FROM drifter",
		"REVOKE ALTER ADD COLUMN ON drift.t FROM drifter",
	} {
		if strings.Contains(change, "OPTIMIZE(x)") {
			change = "GRANT ALTER ADD COLUMN(x), INSERT(x) ON other.t TO drifter"
		}
		f.root(change)
		if grants() == want {
			f.Errorf("%s changed nothing", change)
		}
		_, err := f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		if got := grants(); got != want {
			f.Errorf("after %s: got\n%s\nwant\n%s", change, got, want)
		}
	}

	// The operator cannot give this, so it cannot take it away either. It must say so.
	f.root("GRANT CREATE FUNCTION ON *.* TO drifter")
	_, err := f.EnsureUser(ctx, f.cfg, user)
	if err == nil || !strings.Contains(err.Error(), "CREATE FUNCTION") {
		f.Errorf("unexpected result: %v", err)
	}
	f.root("REVOKE CREATE FUNCTION ON *.* FROM drifter")

	user.Access, user.ClickHouseGrants = nil, nil
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if left := grants(); left != "" {
		f.Errorf("nothing must be left: %s", left)
	}
}

func testCredentials(f fixture) {
	ctx := f.Context()
	const name = "ns-login"
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: name})
	f.must(err)
	set := func(c engine.Credentials) {
		f.Helper()
		f.must(f.SetCredentials(ctx, f.cfg, name, c))
	}
	methods := func() string {
		return f.root("SELECT toString(auth_type) FROM system.users WHERE name = '" + name + "' FORMAT TSVRaw")
	}

	// The first password never overlaps with the random one that nobody knows.
	set(engine.Credentials{Password: "one", KeepOldPassword: true})
	if got := methods(); got != "['sha256_password']" {
		f.Errorf("unexpected methods: %s", got)
	}
	set(engine.Credentials{Password: "two", KeepOldPassword: true})
	f.must(f.login(name, "one", nil))
	f.must(f.login(name, "two", nil))
	set(engine.Credentials{Password: "three", KeepOldPassword: true})
	f.refused(f.login(name, "one", nil), "the oldest password")
	f.must(f.login(name, "two", nil))
	f.must(f.login(name, "three", nil))
	f.must(f.ForgetOldPassword(ctx, f.cfg, name, "three"))
	f.refused(f.login(name, "two", nil), "a password that must be forgotten")
	f.must(f.login(name, "three", nil))
	set(engine.Credentials{Password: "four"})
	f.refused(f.login(name, "three", nil), "a replaced password")
	f.refused(f.SetCredentials(ctx, f.cfg, name, engine.Credentials{}), "an empty password")

	f.root("ALTER USER `" + name + "` HOST NONE")
	f.refused(f.login(name, "four", nil), "a blocked user")
	set(engine.Credentials{Password: "four", KeepOldPassword: true})
	f.must(f.login(name, "four", nil))

	certificate := f.issue(f.server.CA, name)
	set(engine.Credentials{Certificate: certificate.Leaf})
	f.must(f.login(name, "", certificate))
	f.must(f.login(name, "", f.issue(f.server.NextCA, name)))
	f.refused(f.login(name, "four", nil), "a password, once the user has a certificate")
	f.refused(f.login(name, "", f.issue(f.server.CA, "ns-other")), "a certificate for another name")

	for _, change := range []string{
		"ADD IDENTIFIED WITH sha256_password BY 'back door'",
		"IDENTIFIED WITH ssl_certificate CN '" + name + "', 'someone'",
		"IDENTIFIED WITH ssl_certificate CN 'someone'",
		"HOST LOCAL",
	} {
		f.root("ALTER USER `" + name + "` " + change)
		set(engine.Credentials{Certificate: certificate.Leaf})
		f.refused(f.login(name, "back door", nil), "a password that was added by hand")
		f.must(f.login(name, "", certificate))
		if got := f.root("SELECT toString(auth_params), toString(host_ip) FROM system.users WHERE name = '" + name + "'"); strings.Contains(got, "someone") {
			f.Errorf("another certificate still works: %s", got)
		}
	}
	set(engine.Credentials{Password: "five", KeepOldPassword: true})
	f.refused(f.login(name, "", certificate), "a certificate, once the user has a password")
	f.must(f.login(name, "five", nil))

	if log := f.root("SYSTEM FLUSH LOGS", "SELECT count() FROM system.query_log WHERE query LIKE '%five%' AND query NOT LIKE '%query_log%'"); log != "0" {
		f.Error("the password was logged")
	}
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	f.root("CREATE DATABASE dropping")
	access := []engine.DatabaseAccess{{Database: "dropping", Level: engine.AccessOwner}}
	for _, name := range []string{"old", "older", "current"} {
		f.user(engine.User{Name: name, ResourceID: "renamed", Access: access})
	}
	f.user(engine.User{Name: "stranger", ResourceID: "renamed2"})
	f.root("DROP USER older")
	dropped, err := f.DropUsers(ctx, f.cfg, "renamed", "current")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("unexpected users: %q", dropped)
	}
	f.refused(f.login("old", password, nil), "a dropped user")
	f.must(f.login("current", password, nil))
	f.must(f.login("stranger", password, nil))
	if left := f.root("SELECT name FROM system.roles WHERE name LIKE 'external_databases_operator/user/old%'"); left != "" {
		f.Errorf("records are left: %s", left)
	}

	f.must(f.as("current", "CREATE TABLE dropping.t (x Int32) ENGINE = MergeTree ORDER BY x"))
	f.must(f.as("current", "CREATE VIEW dropping.v DEFINER = CURRENT_USER SQL SECURITY DEFINER AS SELECT x FROM dropping.t"))
	_, err = f.DropUsers(ctx, f.cfg, "renamed", "")
	if err == nil || !strings.Contains(err.Error(), "dropping.v") {
		f.Fatalf("unexpected result: %v", err)
	}
	f.refused(f.login("current", password, nil), "a user that is being dropped")
	f.root("DROP VIEW dropping.v")
	dropped, err = f.DropUsers(ctx, f.cfg, "renamed", "")
	f.must(err)
	if !slices.Equal(dropped, []string{"current"}) {
		f.Errorf("unexpected users: %q", dropped)
	}
	if left := f.root("SELECT count() FROM system.tables WHERE database = 'dropping'"); left != "1" {
		f.Error("the tables of a dropped user must stay")
	}
	dropped, err = f.DropUsers(ctx, f.cfg, "renamed", "")
	f.must(err)
	if len(dropped) > 0 {
		f.Errorf("unexpected users: %q", dropped)
	}
}

func TestCluster(t *testing.T) {
	for _, version := range versions() {
		for name, shared := range map[string]bool{"own users": false, "shared users": true} {
			t.Run(version+" with "+name, func(t *testing.T) {
				t.Parallel()
				nodes, err := clickhouseserver.StartCluster(t.Context(), version, shared)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = nodes.Stop() })
				testCluster(t, nodes, shared)
			})
		}
	}
}

func testCluster(t *testing.T, nodes *clickhouseserver.Nodes, shared bool) {
	first, second := newFixture(t, nodes.Servers[0]), newFixture(t, nodes.Servers[1])
	ctx := t.Context()
	first.cfg.Cluster, second.cfg.Cluster = clickhouseserver.Cluster, clickhouseserver.Cluster
	info, err := first.Inspect(ctx, first.cfg)
	first.must(err)
	if len(info.MissingPrivileges) > 0 {
		t.Fatalf("missing privileges: %q", info.MissingPrivileges)
	}
	first.root("CREATE USER lacking"+map[bool]string{false: " ON CLUSTER prod"}[shared]+" IDENTIFIED WITH sha256_password BY '"+password+"'",
		"GRANT"+map[bool]string{false: " ON CLUSTER prod"}[shared]+" SELECT, SHOW ACCESS ON *.* TO lacking")
	lacking := first.cfg
	lacking.Username = "lacking"
	if info, err = first.Inspect(ctx, lacking); err != nil || !slices.Contains(info.MissingPrivileges, "CLUSTER") {
		t.Errorf("unexpected result: %+v, %v", info, err)
	}

	db := engine.Database{Name: "shop", ResourceID: "db"}
	user := engine.User{Name: "app", ResourceID: "app",
		Access: []engine.DatabaseAccess{{Database: "shop", Level: engine.AccessReadWrite}}}
	ensure := func(f fixture) {
		t.Helper()
		_, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		_, err = f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
	}
	works := func(f fixture) {
		t.Helper()
		f.must(f.as("app", "SELECT count() FROM shop.t"))
	}
	ensure(first)
	first.must(first.SetCredentials(ctx, first.cfg, "app", engine.Credentials{Password: password}))
	first.root("CREATE TABLE shop.t ON CLUSTER prod (x Int32) ENGINE = MergeTree ORDER BY x")
	works(first)
	works(second)
	ensure(second)
	works(first)

	if !shared {
		// As if the node had just been added.
		second.root("DROP USER app", "DROP ROLE `external_databases_operator/user/app`")
		ensure(first)
		second.refused(second.login("app", password, nil), "a user without credentials")
		first.must(first.ForgetOldPassword(ctx, first.cfg, "app", password))
		works(second)
		works(first)

		second.root("DROP USER app")
		ensure(first)
		certificate := first.issue(first.server.CA, "app")
		first.must(first.SetCredentials(ctx, first.cfg, "app", engine.Credentials{Certificate: certificate.Leaf}))
		second.must(second.login("app", "", certificate))
		second.root("DROP USER app")
		ensure(first)
		first.must(first.SetCredentials(ctx, first.cfg, "app", engine.Credentials{Certificate: certificate.Leaf}))
		second.must(second.login("app", "", certificate))
		first.must(first.SetCredentials(ctx, first.cfg, "app", engine.Credentials{Password: password}))

		// Someone else's user is only on the other node.
		second.root("CREATE USER local IDENTIFIED WITH sha256_password BY 'mine'")
		for range 2 {
			_, err = first.EnsureUser(ctx, first.cfg, engine.User{Name: "local", ResourceID: "local"})
			first.wantError(err, engine.ErrAlreadyExists)
			second.must(second.login("local", "mine", nil))
		}
	}
	second.root("CREATE DATABASE elsewhere")
	for range 2 {
		_, err = first.EnsureDatabase(ctx, first.cfg, engine.Database{Name: "elsewhere", ResourceID: "elsewhere"})
		first.wantError(err, engine.ErrAlreadyExists)
	}

	if dropped, err := second.DropUsers(ctx, second.cfg, "app", ""); err != nil || !slices.Equal(dropped, []string{"app"}) {
		t.Errorf("unexpected result: %q, %v", dropped, err)
	}
	if dropped, err := second.DropDatabase(ctx, second.cfg, db); err != nil || !dropped {
		t.Errorf("unexpected result: %t, %v", dropped, err)
	}
	for _, f := range []fixture{first, second} {
		if left := f.root("SELECT count() FROM system.databases WHERE name = 'shop'"); left != "0" {
			t.Error("the database is left on a node")
		}
		if left := f.root("SELECT count() FROM system.users WHERE name = 'app'"); left != "0" {
			t.Error("the user is left on a node")
		}
		if left := f.root("SELECT count() FROM system.roles WHERE name LIKE '%/app' OR name LIKE '%/shop'"); left != "0" {
			t.Error("records are left on a node")
		}
	}

	// A node that is down does not hold up the others.
	first.must(nodes.Servers[1].Stop())
	nodes.Servers[1] = nil
	if !shared {
		first.user(engine.User{Name: "late", ResourceID: "late"})
		first.must(first.login("late", password, nil))
	}
}
