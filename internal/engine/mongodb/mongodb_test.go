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

package mongodb

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/mongoserver"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

const password = mongoserver.Password

// images to test, from TEST_MONGODB_IMAGES (separated by spaces). Newer versions do not start on every
// Linux kernel.
func images() []string {
	if v := strings.Fields(os.Getenv("TEST_MONGODB_IMAGES")); len(v) > 0 {
		return v
	}
	return []string{"mongo:7.0"}
}

type fixture struct {
	*testing.T
	Engine
	server *mongoserver.Server
	cfg    engine.Config
}

func TestServers(t *testing.T) {
	intercept = simulate
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Databases", testDatabases},
		{"Ownership", testOwnership},
		{"Presets", testPresets},
		{"NativePermissions", testNativePermissions},
		{"RefusedRoles", testRefusedRoles},
		{"Drift", testDrift},
		{"Credentials", testCredentials},
		{"Certificates", testCertificates},
		{"DropUsers", testDropUsers},
		{"AmazonDocumentDB", testAmazonDocumentDB},
		{"AzureDocumentDB", testAzureDocumentDB},
		{"CosmosDB", testCosmosDB},
	}
	for _, image := range images() {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			server, err := mongoserver.Start(t.Context(), image)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					test.run(fixture{T: t, Engine: Engine{Product: MongoDB}, server: server, cfg: engine.Config{
						Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
						Username: mongoserver.AdminUser, Password: password, ClientCertificates: true,
					}})
				})
			}
		})
	}
}

func trust(ca *pgserver.CA, certificates ...tls.Certificate) *tls.Config {
	return trustPEM(ca.PEM, certificates...)
}

func trustPEM(ca []byte, certificates ...tls.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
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

func command(name string, value any, fields ...any) bson.D {
	result := bson.D{{Key: name, Value: value}}
	for i := 0; i < len(fields); i += 2 {
		result = append(result, bson.E{Key: fields[i].(string), Value: fields[i+1]})
	}
	return result
}

func insert(collection string) bson.D {
	return command("insert", collection, "documents", bson.A{bson.D{{Key: "a", Value: 1}}})
}

func (f fixture) root(database string, command bson.D) bson.M {
	f.Helper()
	answer, err := f.server.Run(f.Context(), database, command)
	f.must(err)
	return answer
}

func (f fixture) issue(ca *pgserver.CA, name string, organization ...string) *tls.Certificate {
	f.Helper()
	certPEM, keyPEM, err := ca.Issue(name, organization...)
	f.must(err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	f.must(err)
	return &pair
}

func (f fixture) loginConfig(user, password string, certificate *tls.Certificate) engine.Config {
	cfg := f.cfg
	cfg.Username, cfg.Password, cfg.TLS = user, password, trust(f.server.CA)
	if certificate != nil {
		cfg.TLS = trust(f.server.CA, *certificate)
	}
	return cfg
}

func (f fixture) login(user, password string, certificate *tls.Certificate) error {
	return f.CheckLogin(f.Context(), f.loginConfig(user, password, certificate))
}

// user creates a user that logs in with the test password.
func (f fixture) user(user engine.User) engine.UserState {
	f.Helper()
	state, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
	f.must(f.SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: password}))
	return state
}

// session logs in with the test password. The result runs a command.
func (f fixture) session(user string) func(database string, command bson.D) error {
	f.Helper()
	c, err := Engine{Product: MongoDB}.connect(f.Context(), f.loginConfig(user, password, nil))
	f.must(err)
	f.Cleanup(c.close)
	return func(database string, command bson.D) error { return c.run(f.Context(), database, command, nil) }
}

func access(database string, level engine.AccessLevel) []engine.DatabaseAccess {
	return []engine.DatabaseAccess{{Database: database, Level: level}}
}

func testInspect(f fixture) {
	otherCA, err := pgserver.NewCA()
	f.must(err)
	const admin, adminName = mongoserver.CertAdminUser, mongoserver.CertAdminName
	for _, test := range []struct {
		name    string
		change  func(*engine.Config)
		want    error
		missing []string
	}{
		{name: "password", change: func(*engine.Config) {}},
		{name: "certificate", change: func(c *engine.Config) {
			*c = f.loginConfig(admin, "", f.issue(f.server.CA, adminName))
		}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "unknown user", change: func(c *engine.Config) { c.Username = "nobody" }, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "wrong port", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "localhost", Port: 1}}
		}, want: engine.ErrConnection},
		{name: "wrong replica set", change: func(c *engine.Config) { c.ReplicaSet = "rs0" }, want: engine.ErrConnection},
		{name: "no TLS", change: func(c *engine.Config) { c.TLS = nil }, want: engine.ErrConnection},
		{name: "no certificate", change: func(c *engine.Config) {
			*c = f.loginConfig(admin, "", nil)
		}, want: engine.ErrAuthentication},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			*c = f.loginConfig(admin, "", f.issue(otherCA, adminName))
		}, want: engine.ErrAuthentication},
		{name: "certificate of somebody else", change: func(c *engine.Config) {
			*c = f.loginConfig("CN=other", "", f.issue(f.server.CA, adminName))
		}, want: engine.ErrAuthentication},
		{name: "address of another product", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "x.global.mongocluster.cosmos.azure.com"}}
		}, want: engine.ErrUnsupportedServer},
		{name: "limited", change: func(c *engine.Config) { c.Username = mongoserver.LimitedUser },
			missing: slices.Concat([]string{"listDatabases"}, adminActions, []string{
				"find on the database " + ledgerDatabase, "insert on the database " + ledgerDatabase,
				"remove on the database " + ledgerDatabase, "update on the database " + ledgerDatabase,
			})},
		{name: "root", change: func(c *engine.Config) { c.Username = mongoserver.RootUser }},
	} {
		f.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := f.cfg
			test.change(&cfg)
			info, err := f.Inspect(t.Context(), cfg)
			if !errors.Is(err, test.want) || (err != nil && test.want == nil) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
			if err != nil {
				return
			}
			if info.Version == "" || !slices.Equal(info.MissingPrivileges, test.missing) {
				t.Errorf("unexpected result: %+v", info)
			}
		})
	}
}

func testDatabases(f fixture) {
	ctx := f.Context()
	db := engine.Database{Name: "Shop", ResourceID: "a"}
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		if state.Adopted || !state.CreatedOnWrite {
			f.Errorf("unexpected state: %+v", state)
		}
	}
	other := engine.Database{Name: "Shop", ResourceID: "b"}
	_, err := f.EnsureDatabase(ctx, f.cfg, other) // reserved, although the server does not have it yet
	f.wantError(err, engine.ErrAlreadyExists)

	f.root("Shop", insert("orders"))
	state, err := f.EnsureDatabase(ctx, f.cfg, db)
	f.must(err)
	if state.Adopted || state.CreatedOnWrite {
		f.Errorf("unexpected state: %+v", state)
	}
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "shop", ResourceID: "c"})
	f.wantError(err, engine.ErrMismatch)

	other.Adopt = true
	state, err = f.EnsureDatabase(ctx, f.cfg, other)
	f.must(err)
	if state.Adopted {
		f.Error("the operator created this database")
	}
	db.PreviouslyOwned, db.Adopt = true, true
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrOwnershipLost)
	dropped, err := f.DropDatabase(ctx, f.cfg, db)
	f.must(err)
	if dropped {
		f.Error("dropped the database of another resource")
	}
	f.root("Shop", command("find", "orders"))
	dropped, err = f.DropDatabase(ctx, f.cfg, other)
	f.must(err)
	if count := f.root("Shop", command("count", "orders"))["n"]; !dropped || count != int32(0) {
		f.Errorf("dropped: %v, documents left: %v", dropped, count)
	}
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "Shop", ResourceID: "d"})
	f.must(err) // the name is free again

	f.root("legacy", insert("orders"))
	limited := f.cfg
	limited.Username = mongoserver.LimitedUser
	c, err := f.connect(ctx, limited)
	f.must(err)
	defer c.close()
	if _, err := c.databaseExists(ctx, "legacy"); !hasCode(err, codeUnauthorized) {
		f.Errorf("the server hides databases: %v", err)
	}
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "legacy", ResourceID: "e"})
	f.wantError(err, engine.ErrAlreadyExists)
	for range 2 {
		state, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "legacy", ResourceID: "e", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the database existed before")
		}
	}
	for _, name := range []string{"admin", "Config", "local", ledgerDatabase} {
		_, err := f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: name, ResourceID: "f", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
		_, err = f.DropDatabase(ctx, f.cfg, engine.Database{Name: name, ResourceID: "f"})
		f.must(err)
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
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "first"}))
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.login("ns-app", "first", nil)) // a check keeps the password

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

	f.root(adminDatabase, command("createUser", "plain", "pwd", "x", "roles", bson.A{"read"}))
	f.root(adminDatabase, command("createUser", "boss", "pwd", "x", "roles", bson.A{"userAdminAnyDatabase"}))
	f.root(externalDatabase, command("createUser", engine.MongoDBSubject("outside").String(), "roles", bson.A{}))
	for _, name := range []string{"plain", "outside"} {
		_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: name})
		f.wantError(err, engine.ErrAlreadyExists)
		for range 2 {
			state, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: name, Adopt: true})
			f.must(err)
			if !state.Adopted {
				f.Errorf("%s existed before", name)
			}
		}
	}
	for _, name := range []string{mongoserver.AdminUser, mongoserver.RootUser, "boss"} {
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

var createIndex = command("createIndexes", "orders",
	"indexes", bson.A{bson.D{{Key: "key", Value: bson.D{{Key: "a", Value: 1}}}, {Key: "name", Value: "a"}}})

func testPresets(f fixture) {
	f.root("presets", insert("orders"))
	f.root("elsewhere", insert("orders"))
	all := []struct {
		command bson.D
		level   engine.AccessLevel // the weakest that allows it
	}{
		{command("find", "orders"), engine.AccessReadOnly},
		{command("listCollections", 1), engine.AccessReadOnly},
		{insert("orders"), engine.AccessReadWrite},
		{insert("new"), engine.AccessReadWrite},
		{createIndex, engine.AccessReadWrite},
		{command("collMod", "orders", "validationLevel", "moderate"), engine.AccessOwner},
		{command("profile", 0), engine.AccessOwner},
	}
	never := map[string][]bson.D{
		"presets": {
			command("createUser", "x", "pwd", "x", "roles", bson.A{}),
			command("createRole", "x", "privileges", bson.A{}, "roles", bson.A{}),
			command("usersInfo", 1),
		},
		"elsewhere":    {command("find", "orders"), insert("orders")},
		ledgerDatabase: {command("find", ledgerCollection), insert(ledgerCollection)},
		adminDatabase:  {command("shutdown", 1), command("getLog", "global"), command("find", "system.users")},
	}
	for level, name := range map[engine.AccessLevel]string{
		engine.AccessReadOnly: "reader", engine.AccessReadWrite: "writer", engine.AccessOwner: "owner",
	} {
		f.user(engine.User{Name: name, ResourceID: name, Access: access("presets", level)})
		run := f.session(name)
		for _, test := range all {
			err := run("presets", test.command)
			if hasCode(err, codeUnauthorized) != (level < test.level) || (err != nil && level >= test.level) {
				f.Errorf("%s: %v: %v", name, test.command, err)
			}
		}
		for database, commands := range never {
			for _, command := range commands {
				if err := run(database, command); !hasCode(err, codeUnauthorized) {
					f.Errorf("%s: %v on %s must be refused, got %v", name, command, database, err)
				}
			}
		}
	}
	f.user(engine.User{Name: "nothing", ResourceID: "nothing"})
	if err := f.session("nothing")("presets", command("find", "orders")); !hasCode(err, codeUnauthorized) {
		f.Errorf("a user without permissions: %v", err)
	}
}

func testNativePermissions(f fixture) {
	ctx := f.Context()
	f.root("catalog", command("createRole", "browse", "roles", bson.A{}, "privileges", bson.A{bson.D{
		{Key: "resource", Value: bson.D{{Key: "db", Value: "catalog"}, {Key: "collection", Value: "items"}}},
		{Key: "actions", Value: bson.A{"find"}},
	}}))
	user := engine.User{Name: "native", ResourceID: "native", MongoDB: &engine.MongoDBAccess{
		Roles: []engine.MongoDBRole{
			{Role: "browse", Database: "catalog"}, {Role: "read", Database: "stock"}, {Role: "clusterMonitor", Database: "admin"},
			{Role: "later", Database: "catalog"},
		},
		Privileges: []engine.MongoDBPrivilege{
			{Database: "native", Collection: "orders", Actions: []string{"find", "insert"}},
			{Database: "native", Collection: "log", Actions: []string{"insert"}},
		},
	}}
	state := f.user(user)
	if !slices.Equal(state.MissingObjects, []string{"role later in catalog"}) {
		f.Errorf("missing objects: %q", state.MissingObjects)
	}
	run := f.session("native")
	check := func(allowed bool, database string, command bson.D) {
		f.Helper()
		if err := run(database, command); hasCode(err, codeUnauthorized) == allowed || (allowed && err != nil) {
			f.Errorf("%v on %s: %v", command, database, err)
		}
	}
	check(true, "catalog", command("find", "items"))
	check(false, "catalog", command("find", "other"))
	check(true, "stock", command("find", "anything"))
	check(true, "admin", command("serverStatus", 1))
	check(true, "native", command("find", "orders"))
	check(true, "native", insert("orders"))
	check(true, "native", insert("log"))
	check(false, "native", command("find", "log"))

	user.MongoDB.Privileges = []engine.MongoDBPrivilege{{Database: "native", Collection: "log", Actions: []string{"find"}}}
	user.MongoDB.Roles = nil
	f.user(user)
	check(true, "native", command("find", "log"))
	check(false, "native", insert("log"))
	check(false, "native", command("find", "orders"))
	check(false, "catalog", command("find", "items"))

	user.MongoDB = nil
	f.user(user)
	check(false, "native", command("find", "log"))
	role := command("rolesInfo", userRole("native").Name)
	if roles := f.root(adminDatabase, role)["roles"].(bson.A); len(roles) != 0 {
		f.Errorf("the role of the user is still there: %v", roles)
	}

	user.MongoDB = &engine.MongoDBAccess{Privileges: []engine.MongoDBPrivilege{{Database: ledgerDatabase, Actions: []string{"find"}}}}
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrNotAllowed)
}

func testRefusedRoles(f fixture) {
	custom := func(name string, resource bson.D, roles bson.A, actions ...string) {
		privileges := bson.A{}
		if len(actions) > 0 {
			privileges = append(privileges, bson.D{{Key: "resource", Value: resource}, {Key: "actions", Value: actions}})
		}
		f.root(adminDatabase, command("createRole", name, "privileges", privileges, "roles", roles))
	}
	in := func(database string) bson.D {
		return bson.D{{Key: "db", Value: database}, {Key: "collection", Value: ""}}
	}
	custom("harmless", in("shop"), bson.A{}, "find", "insert")
	custom("readsAll", in(""), bson.A{}, "find")
	custom("addsUsers", in("shop"), bson.A{}, "createUser")
	custom("writesAll", in(""), bson.A{}, "insert")
	custom("writesLedger", in(ledgerDatabase), bson.A{}, "update")
	custom("stopsServer", bson.D{{Key: "cluster", Value: true}}, bson.A{}, "shutdown")
	custom("inherits", nil, bson.A{"writesAll"})
	custom("anything", bson.D{{Key: "anyResource", Value: true}}, bson.A{}, "anyAction")
	custom("edo_other", in("shop"), bson.A{}, "find")
	try := func(role, database string) error {
		_, err := f.EnsureUser(f.Context(), f.cfg, engine.User{Name: "climber", ResourceID: "climber", MongoDB: &engine.MongoDBAccess{
			Roles: []engine.MongoDBRole{{Role: role, Database: database}},
		}})
		return err
	}
	for _, role := range []string{
		"addsUsers", "writesAll", "writesLedger", "stopsServer", "inherits", "anything", "edo_other",
		"root", "__system", "userAdmin", "userAdminAnyDatabase", "dbOwner", "dbAdminAnyDatabase", "readWriteAnyDatabase",
		"clusterAdmin", "clusterManager", "hostManager", "backup", "restore", "read", "readWrite",
	} {
		if err := try(role, adminDatabase); !errors.Is(err, engine.ErrNotAllowed) {
			f.Errorf("role %s: got %v", role, err)
		}
	}
	for _, role := range []string{"userAdmin", "dbOwner"} {
		f.wantError(try(role, "shop"), engine.ErrNotAllowed)
	}
	f.wantError(try("readWrite", ledgerDatabase), engine.ErrNotAllowed)
	for _, role := range []string{"harmless", "readsAll", "readAnyDatabase", "clusterMonitor"} {
		if err := try(role, adminDatabase); err != nil {
			f.Errorf("role %s: %v", role, err)
		}
	}
}

func (f fixture) rolesOf(user, database string) []string {
	f.Helper()
	c, err := f.connect(f.Context(), f.cfg)
	f.must(err)
	defer c.close()
	info, err := c.readUser(f.Context(), identity{user, database})
	f.must(err)
	if info == nil {
		return nil
	}
	names := []string{}
	for _, role := range info.Roles {
		names = append(names, role.Name+"@"+role.Database)
	}
	slices.Sort(names)
	return names
}

func testDrift(f fixture) {
	user := engine.User{Name: "drift", ResourceID: "drift", Access: access("drift", engine.AccessReadWrite),
		MongoDB: &engine.MongoDBAccess{Privileges: []engine.MongoDBPrivilege{
			{Database: "drift2", Actions: []string{"find"}},
		}}}
	f.user(user)
	own := userRole("drift").Name
	want := []string{own + "@admin", "readWrite@drift"}
	for _, change := range []bson.D{
		command("grantRolesToUser", "drift", "roles", bson.A{"root"}),
		command("revokeRolesFromUser", "drift", "roles", bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: "drift"}}}),
		command("dropRole", own),
		command("dropUser", "drift"),
	} {
		f.root(adminDatabase, change)
		if slices.Equal(f.rolesOf("drift", adminDatabase), want) {
			f.Fatalf("%v had no effect", change)
		}
		f.user(user)
		if got := f.rolesOf("drift", adminDatabase); !slices.Equal(got, want) {
			f.Errorf("%v was not reverted: %v", change, got)
		}
	}
	run := f.session("drift")
	f.root(adminDatabase, command("grantPrivilegesToRole", own, "privileges", bson.A{bson.D{
		{Key: "resource", Value: bson.D{{Key: "db", Value: "drift3"}, {Key: "collection", Value: ""}}},
		{Key: "actions", Value: bson.A{"find"}},
	}}))
	f.must(run("drift3", command("find", "x")))
	f.user(user)
	if err := run("drift3", command("find", "x")); !hasCode(err, codeUnauthorized) {
		f.Errorf("the added privilege was not removed: %v", err)
	}
	f.must(run("drift2", command("find", "x")))
}

func testCredentials(f fixture) {
	ctx := f.Context()
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "pw", ResourceID: "pw"})
	f.must(err)
	for _, new := range []string{"first", "second"} {
		f.must(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{Password: new, KeepOldPassword: true}))
		f.must(f.login("pw", new, nil))
	}
	f.wantError(f.login("pw", "first", nil), engine.ErrAuthentication)
	f.must(f.ForgetOldPassword(ctx, f.cfg, "pw", "second"))
	f.must(f.login("pw", "second", nil))
	f.refused(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{}), "an empty password")

	info := f.root(adminDatabase, command("usersInfo", "pw"))["users"].(bson.A)[0].(bson.D)
	for _, field := range info {
		if field.Key == "mechanisms" && !slices.Equal(field.Value.(bson.A), bson.A{"SCRAM-SHA-256"}) {
			f.Errorf("mechanisms: %v", field.Value)
		}
	}
}

func testCertificates(f fixture) {
	ctx := f.Context()
	const organization = engine.CertificateOrganization
	user := engine.User{Name: "ns-cert", ResourceID: "cert", Access: access("cert", engine.AccessReadWrite)}
	f.user(user)
	certificate := f.issue(f.server.CA, "ns-cert", organization)
	f.refused(f.login("ns-cert", "", certificate), "a certificate of a user with a password")

	user.ClientCertificate = true
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.login("ns-cert", password, nil)) // until the certificate is issued
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cert", engine.Credentials{Certificate: certificate.Leaf}))
	f.wantError(f.login("ns-cert", password, nil), engine.ErrAuthentication)
	f.must(f.login("ns-cert", "", certificate))
	f.must(f.login("ns-cert", "", f.issue(f.server.NextCA, "ns-cert", organization)))
	subject := engine.MongoDBSubject("ns-cert").String()
	if got := f.rolesOf(subject, externalDatabase); !slices.Equal(got, []string{"readWrite@cert"}) {
		f.Errorf("roles: %v", got)
	}
	for what, certificate := range map[string]*tls.Certificate{
		"no certificate":                     nil,
		"the certificate of another user":    f.issue(f.server.CA, "ns-other", organization),
		"a certificate without organisation": f.issue(f.server.CA, "ns-cert"),
	} {
		if err := f.login("ns-cert", "", certificate); !errors.Is(err, engine.ErrAuthentication) {
			f.Errorf("%s: %v", what, err)
		}
	}

	user.ClientCertificate = false
	f.user(user)
	f.wantError(f.login("ns-cert", "", certificate), engine.ErrAuthentication)
	f.must(f.login("ns-cert", password, nil))
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	for _, name := range []string{"old", "new"} {
		f.user(engine.User{Name: name, ResourceID: "both", Access: access("stay", engine.AccessReadWrite),
			MongoDB: &engine.MongoDBAccess{Privileges: []engine.MongoDBPrivilege{{Database: "x", Actions: []string{"find"}}}}})
	}
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "old", ResourceID: "both", ClientCertificate: true})
	f.must(err) // both identities exist while the user switches
	f.user(engine.User{Name: "old", ResourceID: "both", Access: access("stay", engine.AccessReadWrite)})
	f.user(engine.User{Name: "bystander", ResourceID: "both-of-us"})
	run := f.session("old")
	f.must(run("stay", insert("orders")))
	dropped, err := f.DropUsers(ctx, f.cfg, "both", "new")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.refused(run("stay", command("find", "orders")), "using a session of a dropped user")
	if count := f.root("stay", command("count", "orders"))["n"]; count != int32(1) {
		f.Errorf("the documents are gone: %v", count)
	}
	for _, want := range [][]string{{"new"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "both", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
	if roles := f.root(adminDatabase, command("rolesInfo", userRole("new").Name))["roles"].(bson.A); len(roles) != 0 {
		f.Errorf("the role is still there: %v", roles)
	}
	f.must(f.login("bystander", password, nil))
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "old", ResourceID: "someone else"})
	f.must(err) // the name is free again
}

func TestCheckHosts(t *testing.T) {
	for host, product := range map[string]Product{
		"db.example.com": MongoDB,
		"shop.cluster-abc.eu-west-1.docdb.amazonaws.com": AmazonDocumentDB,
		"shop-1.eu-west-1.docdb-elastic.amazonaws.com":   AmazonDocumentDB,
		"shop.global.mongocluster.cosmos.azure.com":      AzureDocumentDB,
		"Shop.mongo.cosmos.azure.com":                    CosmosDB,
		"docdb.amazonaws.com.example.com":                MongoDB,
	} {
		for _, other := range []Product{MongoDB, AmazonDocumentDB, AzureDocumentDB, CosmosDB} {
			err := Engine{Product: other}.checkHosts([]engine.Endpoint{{Host: host}})
			if known := product != MongoDB; (err != nil) != (known && other != product) {
				t.Errorf("%s as %s: %v", host, other, err)
			}
		}
	}
}
