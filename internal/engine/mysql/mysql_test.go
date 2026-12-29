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

package mysql

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/mysqlserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// images to test, from TEST_MYSQL_IMAGES (separated by spaces).
func images() []string {
	if v := strings.Fields(os.Getenv("TEST_MYSQL_IMAGES")); len(v) > 0 {
		return v
	}
	return []string{"mysql:8.4", "mariadb:11.4"}
}

type fixture struct {
	*testing.T
	Engine
	server *mysqlserver.Server
	cfg    engine.Config
}

func TestServers(t *testing.T) {
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Databases", testDatabases},
		{"DropDatabase", testDropDatabase},
		{"UserOwnership", testUserOwnership},
		{"Privileges", testPrivileges},
		{"NativeGrants", testNativeGrants},
		{"Drift", testDrift},
		{"Passwords", testPasswords},
		{"Certificates", testCertificates},
		{"DropUsers", testDropUsers},
		{"AWSIAM", testAWSIAM},
		{"EntraID", testEntraID},
	}
	for _, image := range images() {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			server, err := mysqlserver.StartCloud(t.Context(), image)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			cfg := engine.Config{
				Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}},
				TLS:       trust(server.CA), Username: mysqlserver.AdminUser, Password: mysqlserver.Password,
			}
			if server.MariaDB {
				cfg.PasswordPlugin = pluginEd25519
			}
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					test.run(fixture{T: t, Engine: Engine{MariaDB: server.MariaDB}, server: server, cfg: cfg})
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

func (f fixture) isTrue(expression string) bool {
	f.Helper()
	result, err := f.server.QueryBool(f.Context(), expression)
	f.must(err)
	return result
}

func (f fixture) issue(ca *pgserver.CA, name string) *tls.Certificate {
	f.Helper()
	certPEM, keyPEM, err := ca.Issue(name)
	f.must(err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	f.must(err)
	return &pair
}

// login tries to log in as a user, over TLS.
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
	f.must(f.SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: mysqlserver.Password}))
	return state
}

func (f fixture) as(user string, statements ...string) error {
	return f.server.ExecAs(f.Context(), user, mysqlserver.Password, statements...)
}

func (f fixture) database(name string) {
	f.Helper()
	_, err := f.EnsureDatabase(f.Context(), f.cfg, engine.Database{Name: name, ResourceID: "id-" + name})
	f.must(err)
}

func testInspect(f fixture) {
	admin := f.issue(f.server.CA, mysqlserver.CertAdminUser)
	otherCA, err := pgserver.NewCA()
	f.must(err)
	for _, test := range []struct {
		name    string
		change  func(*engine.Config)
		wrong   bool
		want    error
		missing string
	}{
		{name: "password", change: func(*engine.Config) {}},
		{name: "certificate", change: func(c *engine.Config) {
			c.Username, c.Password, c.TLS = mysqlserver.CertAdminUser, "", trust(f.server.CA, *admin)
		}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			c.Username, c.Password = mysqlserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(otherCA, mysqlserver.CertAdminUser))
		}, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "limited", change: func(c *engine.Config) { c.Username = mysqlserver.LimitedUser }, missing: "CREATE USER"},
		{name: "wrong product", change: func(*engine.Config) {}, wrong: true, want: engine.ErrUnsupportedServer},
	} {
		f.Run(test.name, func(t *testing.T) {
			cfg := f.cfg
			test.change(&cfg)
			info, err := Engine{MariaDB: f.MariaDB != test.wrong}.Inspect(t.Context(), cfg)
			if !errors.Is(err, test.want) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
			if err != nil {
				return
			}
			if info.Version == "" || (len(info.MissingPrivileges) > 0) != (test.missing != "") ||
				(test.missing != "" && !slices.Contains(info.MissingPrivileges, test.missing)) {
				t.Errorf("unexpected result: %+v", info)
			}
		})
	}
	if f.MariaDB {
		cfg := f.cfg
		cfg.PasswordPlugin = "not_installed"
		_, err := f.Inspect(f.Context(), cfg)
		f.wantError(err, engine.ErrUnsupportedServer)
	}
}

// A server, or someone in between, that offers no TLS must not get anything from the client.
func TestNoPlaintextFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan int, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// A greeting with CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION and CLIENT_PLUGIN_AUTH, but not CLIENT_SSL.
		greeting := append([]byte{10}, "8.4.0\x00\x01\x00\x00\x00abcdefgh\x00"...)
		greeting = append(greeting, 0x00, 0x82, 45, 2, 0, 0x08, 0x00, 21)
		greeting = append(greeting, make([]byte, 10)...)
		greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
		_, _ = conn.Write(append([]byte{byte(len(greeting)), 0, 0, 0}, greeting...))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _ := conn.Read(make([]byte, 1024))
		received <- n
	}()
	_, err = Engine{}.Inspect(t.Context(), engine.Config{
		Endpoints: []engine.Endpoint{{Host: "127.0.0.1", Port: int32(listener.Addr().(*net.TCPAddr).Port)}},
		TLS:       &tls.Config{MinVersion: tls.VersionTLS12}, Username: "operator", Password: "secret",
	})
	if !errors.Is(err, engine.ErrConnection) || !strings.Contains(err.Error(), "TLS") {
		t.Errorf("got error %v, want one about TLS", err)
	}
	if n := <-received; n != 0 {
		t.Errorf("the client sent %d bytes without TLS", n)
	}
}

func testDatabases(f fixture) {
	ctx := f.Context()
	db := engine.Database{Name: "shop_1", ResourceID: "a", Encoding: "utf8mb4", Collate: "utf8mb4_bin"}
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		if state.Adopted {
			f.Error("a new database must not count as adopted")
		}
	}
	if !f.isTrue(`default_collation_name = 'utf8mb4_bin' FROM information_schema.schemata WHERE schema_name = 'shop_1'`) {
		f.Error("the collation was not applied")
	}
	db.Collate = "utf8mb4_unicode_ci"
	_, err := f.EnsureDatabase(ctx, f.cfg, db)
	f.must(err)
	if !f.isTrue(`default_collation_name = 'utf8mb4_unicode_ci' FROM information_schema.schemata WHERE schema_name = 'shop_1'`) {
		f.Error("the collation was not changed")
	}

	other := engine.Database{Name: "shop_1", ResourceID: "b"}
	_, err = f.EnsureDatabase(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Adopt = true
	state, err := f.EnsureDatabase(ctx, f.cfg, other)
	f.must(err)
	if state.Adopted {
		f.Error("the operator created this database")
	}
	db.PreviouslyOwned, db.Adopt = true, true
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrOwnershipLost)

	f.must(f.server.Exec(ctx, "CREATE DATABASE legacy"))
	legacy := engine.Database{Name: "legacy", ResourceID: "c"}
	_, err = f.EnsureDatabase(ctx, f.cfg, legacy)
	f.wantError(err, engine.ErrAlreadyExists)
	legacy.Adopt = true
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, legacy)
		f.must(err)
		if !state.Adopted {
			f.Error("the database existed before")
		}
	}

	for _, name := range []string{"mysql", "SYS", ledgerDatabase} {
		_, err := f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}

	// The operator stopped after recording the owner.
	f.must(f.server.Exec(ctx, "INSERT INTO "+ledgerTable+" VALUES ('database', 'interrupted', 'e', 'created')"))
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "interrupted", ResourceID: "e"})
	f.must(err)
	if !f.isTrue(`COUNT(*) = 1 FROM information_schema.schemata WHERE schema_name = 'interrupted'`) {
		f.Error("the database was not created")
	}
}

func testDropDatabase(f fixture) {
	ctx := f.Context()
	f.database("victim")
	exists := func() bool {
		return f.isTrue(`COUNT(*) = 1 FROM information_schema.schemata WHERE schema_name = 'victim'`)
	}
	dropped, err := f.DropDatabase(ctx, f.cfg, engine.Database{Name: "victim", ResourceID: "someone else"})
	f.must(err)
	if dropped || !exists() {
		f.Fatal("a database of another resource was dropped")
	}

	db, err := f.server.Connect(mysqlserver.RootUser, mysqlserver.Password, true, nil)
	f.must(err)
	_, err = db.ExecContext(ctx, "USE victim")
	f.must(err)
	_, err = f.DropDatabase(ctx, f.cfg, engine.Database{Name: "victim", ResourceID: "id-victim"})
	f.refused(err, "dropping a database in use")
	f.must(db.Close())

	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		dropped, err = f.DropDatabase(ctx, f.cfg, engine.Database{Name: "victim", ResourceID: "id-victim"})
		if err == nil || time.Now().After(deadline) {
			break
		}
	}
	f.must(err)
	if !dropped || exists() {
		f.Error("the database was not dropped")
	}
	if !f.isTrue("COUNT(*) = 0 FROM " + ledgerTable + " WHERE name = 'victim'") {
		f.Error("the record of the owner was left behind")
	}
}

func testUserOwnership(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "ns-app", ResourceID: "a"}
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.refused(f.login("ns-app", "", nil), "logging in before the user has credentials")
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "first"}))
	f.must(f.login("ns-app", "first", nil))

	other := engine.User{Name: "ns-app", ResourceID: "b"}
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Adopt = true
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.must(err)
	user.PreviouslyOwned = true
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrOwnershipLost)

	f.must(f.server.Exec(ctx, "CREATE USER plain IDENTIFIED BY 'x'", "CREATE USER boss IDENTIFIED BY 'x'",
		"GRANT CREATE USER ON *.* TO boss", "CREATE USER local@'10.0.0.1' IDENTIFIED BY 'x'"))
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	state, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c", Adopt: true})
	f.must(err)
	if !state.Adopted {
		f.Error("the user existed before")
	}
	if !f.isTrue(`ssl_type = 'ANY' FROM mysql.user WHERE user = 'plain'`) {
		f.Error("an adopted user must need TLS")
	}
	for _, name := range []string{mysqlserver.AdminUser, mysqlserver.RootUser, "boss", "local"} {
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

func testPrivileges(f fixture) {
	ctx := f.Context()
	f.database("p_x")
	f.database("pax") // matches p_x as a pattern
	f.must(f.server.Exec(ctx, "CREATE TABLE p_x.t (i INT)", "CREATE TABLE pax.t (i INT)"))
	user := engine.User{Name: "priv", ResourceID: "priv"}
	set := func(level engine.AccessLevel) {
		f.Helper()
		user.Access = []engine.DatabaseAccess{{Database: "p_x", Level: level}}
		if state := f.user(user); len(state.MissingObjects) > 0 {
			f.Errorf("unexpected missing objects: %v", state.MissingObjects)
		}
	}
	set(engine.AccessOwner)
	f.must(f.as("priv", "CREATE TABLE p_x.made (i INT)", "ALTER TABLE p_x.made ADD j INT", "INSERT INTO p_x.t VALUES (1)",
		"CREATE VIEW p_x.v AS SELECT * FROM p_x.t", "DROP VIEW p_x.v", "DROP TABLE p_x.made"))
	f.refused(f.as("priv", "SELECT * FROM pax.t"), "reading a database whose name matches as a pattern")
	f.refused(f.as("priv", "SELECT * FROM mysql.user"), "reading the accounts")

	set(engine.AccessReadWrite)
	f.must(f.as("priv", "INSERT INTO p_x.t VALUES (2)", "DELETE FROM p_x.t WHERE i = 2"))
	f.refused(f.as("priv", "CREATE TABLE p_x.made (i INT)"), "creating a table with ReadWrite")

	set(engine.AccessReadOnly)
	f.must(f.as("priv", "SELECT * FROM p_x.t"))
	f.refused(f.as("priv", "INSERT INTO p_x.t VALUES (3)"), "writing with ReadOnly")

	user.Access = nil
	f.user(user)
	f.refused(f.as("priv", "SELECT * FROM p_x.t"), "reading without a grant")
}

func testNativeGrants(f fixture) {
	ctx := f.Context()
	f.database("n_1")
	f.must(f.server.Exec(ctx, "CREATE TABLE n_1.a (i INT)", "CREATE TABLE n_1.b (i INT)"))
	user := engine.User{Name: "native", ResourceID: "native", MySQLGrants: []engine.MySQLGrant{
		{Database: "n_1", Tables: []string{"a", "later"}, Privileges: []string{"SELECT", "INSERT"}},
		{Database: "n_1", Privileges: []string{"CREATE TEMPORARY TABLES"}},
	}}
	if state := f.user(user); len(state.MissingObjects) != 1 || !strings.Contains(state.MissingObjects[0], "later") {
		f.Errorf("unexpected missing objects: %v", state.MissingObjects)
	}
	f.must(f.as("native", "INSERT INTO n_1.a VALUES (1)", "SELECT * FROM n_1.a"))
	f.refused(f.as("native", "SELECT * FROM n_1.b"), "reading another table")

	f.must(f.server.Exec(ctx, "CREATE TABLE n_1.later (i INT)"))
	if state := f.user(user); len(state.MissingObjects) > 0 {
		f.Errorf("unexpected missing objects: %v", state.MissingObjects)
	}
	f.must(f.as("native", "SELECT * FROM n_1.later"))
}

func testDrift(f fixture) {
	ctx := f.Context()
	f.database("d1")
	f.database("d2")
	f.must(f.server.Exec(ctx, "CREATE TABLE d1.t (i INT, j INT)", "CREATE TABLE d2.t (i INT, j INT)",
		"CREATE PROCEDURE d2.p() SELECT 1", "CREATE ROLE helper", "GRANT SELECT ON d2.* TO helper"))
	user := engine.User{Name: "drift", ResourceID: "drift", Access: []engine.DatabaseAccess{
		{Database: "d1", Level: engine.AccessReadOnly},
	}}
	f.user(user)
	grants := func() []string {
		f.Helper()
		db, err := f.server.Connect(mysqlserver.RootUser, mysqlserver.Password, true, nil)
		f.must(err)
		defer func() { _ = db.Close() }()
		rows, err := db.QueryContext(ctx, "SHOW GRANTS FOR drift")
		f.must(err)
		defer func() { _ = rows.Close() }()
		var result []string
		for rows.Next() {
			var grant string
			f.must(rows.Scan(&grant))
			// MariaDB adds the password, which changes each time in this test.
			grant, _, _ = strings.Cut(grant, " IDENTIFIED")
			result = append(result, grant)
		}
		f.must(rows.Err())
		slices.Sort(result)
		return result
	}
	before := grants()
	if len(before) != 2 {
		f.Fatalf("unexpected grants: %q", before)
	}
	for _, change := range []string{
		"GRANT INSERT ON d1.* TO drift",
		"GRANT SELECT ON `d_`.* TO drift",
		"GRANT SELECT ON d2.t TO drift",
		"GRANT SELECT ON *.* TO drift",
		"GRANT SELECT ON d1.* TO drift WITH GRANT OPTION",
		"GRANT SELECT (i) ON d2.t TO drift",
		"GRANT EXECUTE ON PROCEDURE d2.p TO drift",
		"GRANT helper TO drift",
		"REVOKE SELECT ON d1.* FROM drift",
	} {
		f.must(f.server.Exec(ctx, change))
		if slices.Equal(grants(), before) {
			f.Fatalf("%s: had no effect", change)
		}
		_, err := f.EnsureUser(ctx, f.cfg, user)
		if change == "GRANT helper TO drift" && !f.MariaDB {
			if err == nil || !strings.Contains(err.Error(), "ROLE_ADMIN") {
				f.Fatalf("got error %v, want one about the role", err)
			}
			f.must(f.server.Exec(ctx, "GRANT ROLE_ADMIN ON *.* TO "+mysqlserver.AdminUser))
			_, err = f.EnsureUser(ctx, f.cfg, user)
			f.must(f.server.Exec(ctx, "REVOKE ROLE_ADMIN ON *.* FROM "+mysqlserver.AdminUser))
		}
		f.must(err)
		if after := grants(); !slices.Equal(after, before) {
			f.Errorf("%s: not reverted, got %q", change, after)
		}
	}
	f.must(f.server.Exec(ctx, "ALTER USER drift REQUIRE NONE"))
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if !f.isTrue(`ssl_type = 'ANY' FROM mysql.user WHERE user = 'drift'`) {
		f.Error("the user no longer needs TLS")
	}
}

func testPasswords(f fixture) {
	ctx := f.Context()
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "pw", ResourceID: "pw"})
	f.must(err)
	set := func(password string, keep bool) {
		f.Helper()
		f.must(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{Password: password, KeepOldPassword: keep}))
	}
	long := strings.Repeat("0123456789", 5)
	set(long, false)
	f.must(f.login("pw", long, nil))
	f.wantError(f.login("pw", "x", nil), engine.ErrAuthentication)
	db, err := f.server.Connect("pw", long, false, nil)
	f.must(err)
	f.refused(db.PingContext(ctx), "logging in without TLS")
	_ = db.Close()

	set("second", true)
	f.must(f.login("pw", "second", nil))
	if err := f.login("pw", long, nil); (err == nil) == f.MariaDB {
		f.Errorf("logging in with the previous password: %v", err)
	}
	f.must(f.ForgetOldPassword(ctx, f.cfg, "pw", "second"))
	f.refused(f.login("pw", long, nil), "a password that was forgotten")
	f.must(f.login("pw", "second", nil))

	set("third", true)
	set("fourth", false)
	for _, old := range []string{"second", "third"} {
		f.refused(f.login("pw", old, nil), "a password after a change that keeps none")
	}
	f.refused(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{}), "an empty password")
	if !f.MariaDB {
		return
	}
	native := f.cfg
	native.PasswordPlugin = pluginNative
	f.must(f.SetCredentials(ctx, native, "pw", engine.Credentials{Password: "native"}))
	f.must(f.login("pw", "native", nil))
	native.PasswordPlugin = "not_installed"
	f.wantError(f.SetCredentials(ctx, native, "pw", engine.Credentials{Password: "x"}), engine.ErrUnsupportedServer)
}

func testCertificates(f fixture) {
	ctx := f.Context()
	f.user(engine.User{Name: "ns-cert", ResourceID: "cert"})
	set := func(certificate *tls.Certificate) {
		f.Helper()
		f.must(f.SetCredentials(ctx, f.cfg, "ns-cert", engine.Credentials{Certificate: certificate.Leaf}))
	}
	certificate, next := f.issue(f.server.CA, "ns-cert"), f.issue(f.server.NextCA, "ns-cert")
	set(certificate)
	f.must(f.login("ns-cert", "", certificate))
	f.must(f.login("ns-cert", "", f.issue(f.server.CA, "ns-cert"))) // renewed
	for what, login := range map[string]error{
		"no certificate":                      f.login("ns-cert", "", nil),
		"the previous password":               f.login("ns-cert", mysqlserver.Password, nil),
		"the previous password with the cert": f.login("ns-cert", mysqlserver.Password, certificate),
		"the certificate of another user":     f.login("ns-cert", "", f.issue(f.server.CA, "ns-other")),
		"a certificate of another trusted CA": f.login("ns-cert", "", next),
	} {
		f.refused(login, what)
	}

	f.must(f.server.Exec(ctx, "ALTER USER `ns-cert` REQUIRE NONE"))
	f.must(f.login("ns-cert", "", nil)) // anyone can get in
	set(certificate)
	f.refused(f.login("ns-cert", "", nil), "no certificate after the account was repaired")

	set(next)
	f.must(f.login("ns-cert", "", next))
	f.refused(f.login("ns-cert", "", certificate), "a certificate of the previous CA")

	f.must(f.SetCredentials(ctx, f.cfg, "ns-cert", engine.Credentials{Password: "again"}))
	f.must(f.login("ns-cert", "again", nil))
	f.refused(f.login("ns-cert", "", next), "a certificate after the move to a password")
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	f.database("stay")
	f.must(f.server.Exec(ctx, "CREATE TABLE stay.t (i INT)"))
	access := []engine.DatabaseAccess{{Database: "stay", Level: engine.AccessOwner}}
	for _, name := range []string{"old", "new"} {
		f.user(engine.User{Name: name, ResourceID: "both", Access: access})
	}
	f.user(engine.User{Name: "bystander", ResourceID: "other"})

	session, err := f.server.Connect("old", mysqlserver.Password, true, nil)
	f.must(err)
	defer func() { _ = session.Close() }()
	conn, err := session.Conn(ctx)
	f.must(err)
	f.must(conn.PingContext(ctx))
	dropped, err := f.DropUsers(ctx, f.cfg, "both", "new")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.refused(conn.PingContext(ctx), "using a session of a dropped user")
	f.must(f.login("new", mysqlserver.Password, nil))

	f.must(f.as("new", "CREATE VIEW stay.v AS SELECT * FROM stay.t"))
	_, err = f.DropUsers(ctx, f.cfg, "both", "")
	if err == nil || !strings.Contains(err.Error(), "view stay.v") {
		f.Errorf("got error %v, want one about the view", err)
	}
	f.refused(f.login("new", mysqlserver.Password, nil), "logging in while the user waits to be dropped")
	if !f.isTrue(`COUNT(*) = 0 FROM stay.v`) {
		f.Error("the view must keep working")
	}
	f.must(f.server.Exec(ctx, "DROP VIEW stay.v"))
	for _, want := range [][]string{{"new"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "both", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
	f.must(f.login("bystander", mysqlserver.Password, nil))
}

func TestHashes(t *testing.T) {
	if got := nativeHash("password"); got != "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19" {
		t.Errorf("native: %s", got)
	}
	// Made by a MariaDB server.
	if got, err := ed25519Hash("x"); err != nil || got != "Gv2JI8Env2fd5YGonZ082tX3UAW+yJYldOlj4R1bfK4" {
		t.Errorf("ed25519: %s, %v", got, err)
	}
}

func TestVersions(t *testing.T) {
	for version, ok := range map[string][2]bool{
		"8.4.13": {true, false}, "26.7.1": {true, false}, "5.7.44-log": {false, false},
		"11.4.14-MariaDB-ubu2404": {false, true}, "10.3.39-MariaDB": {false, false}, "10.11.6-MariaDB": {false, true},
	} {
		for i, e := range []Engine{{}, {MariaDB: true}} {
			if err := e.checkVersion(version); (err == nil) != ok[i] {
				t.Errorf("%s as %s: %v", version, e.name(), err)
			}
		}
	}
}
