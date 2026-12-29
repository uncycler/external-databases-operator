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

package sqlserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
	"github.com/uncycler/external-databases-operator/test/sqlserver"
)

const adminPassword = sqlserver.Password

// versions to test, from TEST_SQLSERVER_VERSIONS (separated by spaces).
func versions() []string {
	if v := strings.Fields(os.Getenv("TEST_SQLSERVER_VERSIONS")); len(v) > 0 {
		return v
	}
	return []string{"2022"}
}

type fixture struct {
	*testing.T
	Engine
	server  *sqlserver.Server
	version string
	cfg     engine.Config
}

func TestServers(t *testing.T) {
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Transport", testTransport},
		{"Databases", testDatabases},
		{"InterruptedCreation", testInterruptedCreation},
		{"DropDatabase", testDropDatabase},
		{"Presets", testPresets},
		{"NativePermissions", testNativePermissions},
		{"RefusedRoles", testRefusedRoles},
		{"Drift", testDrift},
		{"ReducedOwner", testReducedOwner},
		{"RefusedUsers", testRefusedUsers},
		{"UserOwnership", testUserOwnership},
		{"AdoptUser", testAdoptUser},
		{"RestoredUser", testRestoredUser},
		{"Credentials", testCredentials},
		{"DropUsers", testDropUsers},
		{"ExecuteAs", testExecuteAs},
		{"Azure", testAzure},
	}
	// SQL Server, which stands in for Azure here, only takes SIDs without this.
	prefix := azurePrefix
	azurePrefix = nil
	t.Cleanup(func() { azurePrefix = prefix })
	for _, version := range versions() {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			server, err := sqlserver.Start(t.Context(), version)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			f := fixture{T: t, server: server, version: version, cfg: engine.Config{
				Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
				Username: sqlserver.AdminUser, Password: adminPassword, MaintenanceDatabase: masterDB,
			}}
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					f := f
					f.T = t
					test.run(f)
				})
			}
			t.Run("EndSessions", func(t *testing.T) { // it needs more permissions than the others
				f := f
				f.T = t
				testEndSessions(f)
			})
		})
	}
}

func trust(ca *pgserver.CA) *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

func (f fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f fixture) wantError(err, want error, texts ...string) {
	f.Helper()
	if !errors.Is(err, want) {
		f.Fatalf("got error %v, want %v", err, want)
	}
	f.wantText(err, texts...)
}

func (f fixture) wantText(err error, texts ...string) {
	f.Helper()
	if err == nil {
		f.Fatalf("no error, want %q", texts)
	}
	for _, text := range texts {
		if !strings.Contains(err.Error(), text) {
			f.Fatalf("error %q does not mention %q", err, text)
		}
	}
}

// sa runs statements as the owner of the server.
func (f fixture) sa(database string, statements ...string) {
	f.Helper()
	f.must(f.server.Exec(context.WithoutCancel(f.Context()), database, statements...)) // cleanups need it too
}

func (f fixture) value(database, query string) string {
	f.Helper()
	db := f.server.Connect(sqlserver.RootUser, adminPassword, database)
	defer func() { _ = db.Close() }()
	var value sql.NullString
	f.must(db.QueryRowContext(f.Context(), query).Scan(&value))
	return value.String
}

func (f fixture) wantValue(database, query, want string) {
	f.Helper()
	if got := f.value(database, query); got != want {
		f.Fatalf("%s: got %q, want %q", query, got, want)
	}
}

func (f fixture) database(name string) engine.Database {
	f.Helper()
	db := engine.Database{Name: name, ResourceID: name + "-id"}
	_, err := f.EnsureDatabase(f.Context(), f.cfg, db)
	f.must(err)
	f.Cleanup(func() {
		_ = f.server.Exec(context.WithoutCancel(f.Context()), masterDB, // the test may have dropped it
			"IF DB_ID('"+name+"') IS NOT NULL ALTER DATABASE ["+name+"] SET SINGLE_USER WITH ROLLBACK IMMEDIATE",
			"DROP DATABASE IF EXISTS ["+name+"]")
	})
	return db
}

func password(name string) string {
	return "Password-1-of-" + strings.ToUpper(hex.EncodeToString([]byte(name)))
}

// user creates a user that can log in.
func (f fixture) user(user engine.User) engine.UserState {
	f.Helper()
	state, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
	f.must(f.SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: password(user.Name)}))
	f.Cleanup(func() { _, _ = f.DropUsers(context.WithoutCancel(f.Context()), f.cfg, user.ResourceID, "") })
	return state
}

func access(database string, level engine.AccessLevel) []engine.DatabaseAccess {
	return []engine.DatabaseAccess{{Database: database, Level: level}}
}

func (f fixture) as(name, database string, statements ...string) error {
	return f.server.ExecAs(f.Context(), name, password(name), database, statements...)
}

func (f fixture) allowed(name, database string, statements ...string) {
	f.Helper()
	f.must(f.as(name, database, statements...))
}

func (f fixture) refused(name, database string, statements ...string) {
	f.Helper()
	for _, statement := range statements {
		if err := f.as(name, database, statement); err == nil {
			f.Errorf("%s was allowed in %s: %s", name, database, statement)
		}
	}
}

func testInspect(f fixture) {
	info, err := f.Inspect(f.Context(), f.cfg)
	f.must(err)
	major := map[string]string{"2017": "14.", "2019": "15.", "2022": "16.", "2025": "17."}[f.version]
	if !strings.HasPrefix(info.Version, major) || len(info.MissingPrivileges) > 0 {
		f.Errorf("unexpected info: %+v", info)
	}

	limited := f.cfg
	limited.Username = sqlserver.LimitedUser
	info, err = f.Inspect(f.Context(), limited)
	f.must(err)
	if !slices.Equal(info.MissingPrivileges, []string{"ALTER ANY LOGIN", "CREATE ANY DATABASE"}) {
		f.Errorf("missing privileges: %q", info.MissingPrivileges)
	}

	wrong := f.cfg
	wrong.Password = "x"
	_, err = f.Inspect(f.Context(), wrong)
	f.wantError(err, engine.ErrAuthentication)
	_, err = Engine{Azure: true}.Inspect(f.Context(), f.cfg)
	f.wantError(err, engine.ErrUnsupportedServer, "Azure SQL Database")
}

func testTransport(f fixture) {
	other, err := pgserver.NewCA()
	f.must(err)
	for name, change := range map[string]func(*engine.Config){
		"another CA":   func(c *engine.Config) { c.TLS = trust(other) },
		"another name": func(c *engine.Config) { c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}} },
		"no server":    func(c *engine.Config) { c.Endpoints = []engine.Endpoint{{Host: f.server.Host, Port: 1}} },
		"no endpoint":  func(c *engine.Config) { c.Endpoints = nil },
	} {
		cfg := f.cfg
		change(&cfg)
		if _, err := f.Inspect(f.Context(), cfg); !errors.Is(err, engine.ErrConnection) {
			f.Errorf("%s: got %v", name, err)
		}
	}

	encrypted := func(cfg engine.Config) string {
		c, err := f.connect(f.Context(), cfg)
		f.must(err)
		defer c.close()
		return f.value(masterDB, `SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = `+
			fmt.Sprint(c.sessionID(f.T)))
	}
	if got := encrypted(f.cfg); got != "TRUE" {
		f.Errorf("the connection is not encrypted: %s", got)
	}
	plain := f.cfg
	plain.TLS = nil
	if got := encrypted(plain); got != "FALSE" {
		f.Errorf("the connection is encrypted: %s", got)
	}
	skip := f.cfg
	skip.TLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	if got := encrypted(skip); got != "TRUE" {
		f.Errorf("the connection is not encrypted: %s", got)
	}
}

func (c *conn) sessionID(t *testing.T) (id int) {
	if err := c.queryRow(t.Context(), `SELECT @@SPID`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func testDatabases(f fixture) {
	ctx := f.Context()
	db := engine.Database{Name: "Shop-1", ResourceID: "shop", Collate: "Latin1_General_100_CS_AS"}
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS [Shop-1]") })
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		if state.Adopted {
			f.Error("the database was not adopted")
		}
	}
	f.wantValue("Shop-1", "SELECT DATABASEPROPERTYEX('Shop-1', 'Collation')", db.Collate)
	f.wantValue("Shop-1", "SELECT CAST(value AS nvarchar(100)) FROM sys.extended_properties WHERE class = 0", "created:shop")

	db.Collate = "Latin1_General_100_CI_AS"
	_, err := f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrMismatch)

	other := engine.Database{Name: "Shop-1", ResourceID: "other"}
	_, err = f.EnsureDatabase(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Name = "shop-1"
	_, err = f.EnsureDatabase(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists, "Shop-1", "case")
	other.Name, other.Adopt = "Shop-1", true
	state, err := f.EnsureDatabase(ctx, f.cfg, other)
	f.must(err)
	if state.Adopted {
		f.Error("a database that the operator created was reported as adopted")
	}
	db.Collate, db.Adopt, db.PreviouslyOwned = "", true, true
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrOwnershipLost)

	for _, name := range []string{"master", "TempDB", "msdb", "model", "rdsadmin"} {
		_, err := f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: name, ResourceID: "x", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}

	// A database that belongs to someone else.
	f.sa(masterDB, "CREATE DATABASE legacy")
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS legacy") })
	legacy := engine.Database{Name: "legacy", ResourceID: "legacy", Adopt: true}
	_, err = f.EnsureDatabase(ctx, f.cfg, legacy)
	f.wantError(err, engine.ErrNotAllowed, "db_owner")
	dropped, err := f.DropDatabase(ctx, f.cfg, legacy)
	f.must(err)
	if dropped {
		f.Error("a database that belongs to someone else was dropped")
	}
	legacy.PreviouslyOwned = true
	_, err = f.DropDatabase(ctx, f.cfg, legacy)
	f.wantText(err, "db_owner")
	legacy.PreviouslyOwned = false

	f.sa("legacy", "CREATE USER operator FOR LOGIN operator", "ALTER ROLE db_owner ADD MEMBER operator")
	legacy.Adopt = false
	_, err = f.EnsureDatabase(ctx, f.cfg, legacy)
	f.wantError(err, engine.ErrAlreadyExists)
	legacy.Adopt = true
	for range 2 {
		state, err := f.EnsureDatabase(ctx, f.cfg, legacy)
		f.must(err)
		if !state.Adopted {
			f.Error("the database was adopted")
		}
	}
	f.sa(masterDB, "ALTER DATABASE legacy SET OFFLINE")
	_, err = f.EnsureDatabase(ctx, f.cfg, legacy)
	f.wantText(err, "not online")
	f.sa(masterDB, "ALTER DATABASE legacy SET ONLINE")
	dropped, err = f.DropDatabase(ctx, f.cfg, legacy)
	f.must(err)
	if !dropped {
		f.Error("the adopted database was not dropped")
	}
}

func testInterruptedCreation(f fixture) {
	ctx := f.Context()
	f.must(f.server.ExecAs(ctx, sqlserver.AdminUser, adminPassword, masterDB, "CREATE DATABASE half", "CREATE DATABASE used"))
	f.must(f.server.ExecAs(ctx, sqlserver.AdminUser, adminPassword, "used", "CREATE TABLE t (i int)"))
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS half", "DROP DATABASE IF EXISTS used") })
	state, err := f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "half", ResourceID: "half"})
	f.must(err)
	if state.Adopted {
		f.Error("an unfinished database was reported as adopted")
	}
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "used", ResourceID: "used"})
	f.wantError(err, engine.ErrAlreadyExists)

	// Of resources that ask at the same time, one gets the database.
	const contenders = 4
	results := make([]error, contenders)
	var wait sync.WaitGroup
	for i := range contenders {
		wait.Go(func() {
			// The server sometimes gives up on one of the sessions, and the operator tries again after any error.
			for range 5 {
				_, results[i] = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "race", ResourceID: fmt.Sprint("race", i)})
				if results[i] == nil || errors.Is(results[i], engine.ErrAlreadyExists) {
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
		})
	}
	wait.Wait()
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS race") })
	won := 0
	for _, err := range results {
		if err == nil {
			won++
		} else if !errors.Is(err, engine.ErrAlreadyExists) {
			f.Errorf("unexpected error: %v", err)
		}
	}
	if won != 1 {
		f.Errorf("%d resources got the database", won)
	}
}

func testDropDatabase(f fixture) {
	ctx := f.Context()
	db := f.database("dropme")
	for _, other := range []engine.Database{{Name: "dropme", ResourceID: "x"}, {Name: "DROPME", ResourceID: db.ResourceID}, {Name: "master"}} {
		dropped, err := f.DropDatabase(ctx, f.cfg, other)
		f.must(err)
		if dropped {
			f.Errorf("%+v was dropped", other)
		}
	}
	session := f.server.Connect(sqlserver.RootUser, adminPassword, "dropme")
	f.must(session.PingContext(ctx))
	_, err := f.DropDatabase(ctx, f.cfg, db)
	f.wantText(err, "in use")
	f.must(session.Close())
	for range 2 {
		dropped, err := f.DropDatabase(ctx, f.cfg, db)
		f.must(err)
		if !dropped {
			f.Error("the database was not dropped")
		}
	}
	f.wantValue(masterDB, "SELECT COUNT(*) FROM sys.databases WHERE name = 'dropme'", "0")
}

func testPresets(f fixture) {
	f.database("presets")
	f.database("elsewhere")
	f.sa("presets", "CREATE TABLE orders (i int)", "INSERT orders VALUES (1)", "CREATE PROCEDURE list AS SELECT i FROM orders",
		"CREATE VIEW seen AS SELECT i FROM orders")
	for name, level := range map[string]engine.AccessLevel{
		"connector": engine.AccessConnect, "reader": engine.AccessReadOnly,
		"writer": engine.AccessReadWrite, "owner": engine.AccessOwner,
	} {
		f.user(engine.User{Name: name, ResourceID: name, Access: access("presets", level)})
		f.refused(name, "elsewhere", "SELECT 1")
		f.refused(name, "presets", "CREATE USER friend WITHOUT LOGIN", "GRANT SELECT ON orders TO public",
			"ALTER ROLE db_owner ADD MEMBER "+name, "EXECUTE AS USER = 'dbo'", "ALTER DATABASE presets SET READ_ONLY")
		f.refused(name, masterDB, "CREATE DATABASE mine", "CREATE LOGIN friend WITH PASSWORD = 'Xyz-1234567'")
	}
	f.allowed("connector", "presets", "SELECT 1")
	f.refused("connector", "presets", "SELECT i FROM orders", "EXEC list")
	f.allowed("reader", "presets", "SELECT i FROM orders", "SELECT i FROM seen")
	f.refused("reader", "presets", "INSERT orders VALUES (2)", "EXEC list", "CREATE TABLE x (i int)")
	f.allowed("writer", "presets", "INSERT orders VALUES (2)", "UPDATE orders SET i = 3 WHERE i = 2", "DELETE orders WHERE i = 3",
		"EXEC list")
	f.refused("writer", "presets", "CREATE TABLE x (i int)", "ALTER TABLE orders ADD j int", "DROP TABLE orders", "TRUNCATE TABLE orders")
	f.allowed("owner", "presets", "CREATE TABLE x (i int)", "ALTER TABLE orders ADD j int", "CREATE SCHEMA private",
		"CREATE TABLE private.t (i int)", "INSERT private.t VALUES (1)", "SELECT i FROM private.t", "DROP TABLE x",
		"CREATE PROCEDURE private.p AS SELECT i FROM private.t", "EXEC private.p", "TRUNCATE TABLE private.t")

	// Objects created later are included.
	f.allowed("reader", "presets", "SELECT i FROM private.t")
}

func testNativePermissions(f fixture) {
	f.database("native")
	f.database("native2")
	f.sa("native", "CREATE SCHEMA Sales", "CREATE TABLE Sales.Orders (i int)", "CREATE TABLE Sales.secrets (i int)",
		"CREATE PROCEDURE Sales.report AS SELECT 1", "CREATE TABLE dbo.t (i int)",
		"CREATE ROLE auditors", "GRANT SELECT ON dbo.t TO auditors")
	user := engine.User{Name: "native-user", ResourceID: "native-user", Access: []engine.DatabaseAccess{
		{Database: "native"}, {Database: "native2"},
	}, SQLServerRoles: []engine.SQLServerRole{{Database: "native", Role: "Auditors"}, {Database: "native", Role: "missing"}},
		SQLServerGrants: []engine.SQLServerGrant{
			// The names differ from those on the server, which ignores case.
			{Database: "native", Schema: "sales", Objects: []string{"orders", "nothing"}, Permissions: []string{"SELECT", "INSERT"}},
			{Database: "native", Schema: "sales", Permissions: []string{"EXECUTE"}},
			{Database: "native", Schema: "absent", Permissions: []string{"SELECT"}},
			{Database: "native2", Permissions: []string{"CREATE TABLE", "SELECT"}},
			{Database: "native2", Schema: "dbo", Permissions: []string{"ALTER"}},
		}}
	for range 2 {
		state := f.user(user)
		want := []string{"role missing in database native", "sales.nothing in database native", "schema absent in database native"}
		if !slices.Equal(state.MissingObjects, want) {
			f.Errorf("missing objects: %q", state.MissingObjects)
		}
		f.allowed(user.Name, "native", "SELECT i FROM Sales.Orders", "INSERT Sales.Orders VALUES (1)", "EXEC Sales.report", "SELECT i FROM t")
		f.refused(user.Name, "native", "SELECT i FROM Sales.secrets", "DELETE Sales.Orders", "INSERT t VALUES (1)")
		f.allowed(user.Name, "native2", "CREATE TABLE made (i int)", "SELECT i FROM made", "DROP TABLE made")
	}

	user.SQLServerRoles, user.SQLServerGrants = nil, user.SQLServerGrants[1:2]
	user.Access = user.Access[:1]
	f.user(user)
	f.allowed(user.Name, "native", "EXEC Sales.report")
	f.refused(user.Name, "native", "SELECT i FROM Sales.Orders", "SELECT i FROM t")
	f.refused(user.Name, "native2", "SELECT 1")
	f.wantValue("native2", "SELECT COUNT(*) FROM sys.database_principals WHERE name = 'native-user'", "0")
}

func testRefusedRoles(f fixture) {
	f.database("roles")
	f.sa("roles", "CREATE ROLE nested", "CREATE ROLE outer_role", "ALTER ROLE outer_role ADD MEMBER nested",
		"ALTER ROLE db_securityadmin ADD MEMBER outer_role", "CREATE ROLE controller", "GRANT CONTROL TO controller",
		"CREATE ROLE impersonator", "GRANT IMPERSONATE ON USER::dbo TO impersonator", "CREATE ROLE manager", "GRANT ALTER ANY ROLE TO manager",
		"CREATE ROLE harmless", "GRANT ALTER ANY SCHEMA TO harmless")
	user := engine.User{Name: "roles-user", ResourceID: "roles-user", Access: access("roles", engine.AccessConnect)}
	f.user(user)
	for role, reason := range map[string]string{
		"db_owner": "db_owner", "db_accessadmin": "db_accessadmin", "nested": "db_securityadmin", "controller": "CONTROL",
		"impersonator": "IMPERSONATE", "manager": "ALTER ANY ROLE",
	} {
		user.SQLServerRoles = []engine.SQLServerRole{{Database: "roles", Role: role}}
		_, err := f.EnsureUser(f.Context(), f.cfg, user)
		f.wantError(err, engine.ErrNotAllowed, reason)
	}
	user.SQLServerRoles = []engine.SQLServerRole{{Database: "roles", Role: "harmless"}, {Database: "roles", Role: "db_ddladmin"}}
	_, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
}

func testDrift(f fixture) {
	f.database("drift")
	f.database("drift2")
	f.sa("drift", "CREATE TABLE t (i int, j int)", "CREATE TYPE ty FROM int", "CREATE USER victim WITHOUT LOGIN")
	user := engine.User{Name: "drift-user", ResourceID: "drift-user", Access: access("drift", engine.AccessReadWrite)}
	f.user(user)
	f.sa("drift", "ALTER ROLE db_owner ADD MEMBER [drift-user]", "ALTER ROLE db_datareader DROP MEMBER [drift-user]",
		"DENY SELECT ON t TO [drift-user]", "GRANT ALTER ON SCHEMA::dbo TO [drift-user]", "GRANT UPDATE ON t (j) TO [drift-user]",
		"GRANT EXECUTE ON TYPE::ty TO [drift-user]", "GRANT IMPERSONATE ON USER::victim TO [drift-user]",
		"GRANT EXECUTE TO [drift-user] WITH GRANT OPTION", "DENY CONNECT TO [drift-user]")
	f.sa("drift2", "CREATE USER [drift-user] FOR LOGIN [drift-user]", "ALTER ROLE db_owner ADD MEMBER [drift-user]")
	f.user(user)
	f.allowed("drift-user", "drift", "SELECT i FROM t", "INSERT t VALUES (1, 1)")
	f.wantValue("drift", `SELECT STRING_AGG(CONCAT(class, ' ', permission_name, ' ', RTRIM(state)), ', ') WITHIN GROUP (ORDER BY permission_name)
		FROM sys.database_permissions WHERE grantee_principal_id = USER_ID('drift-user')`, "0 CONNECT G, 0 EXECUTE G")
	f.wantValue("drift", `SELECT STRING_AGG(USER_NAME(role_principal_id), ', ') WITHIN GROUP (ORDER BY role_principal_id)
		FROM sys.database_role_members WHERE member_principal_id = USER_ID('drift-user')`, "db_datareader, db_datawriter")
	f.refused("drift-user", "drift2", "SELECT 1")

	f.sa(masterDB, "ALTER SERVER ROLE sysadmin ADD MEMBER [drift-user]")
	_, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.wantError(err, engine.ErrNotAllowed, "sysadmin")
	f.sa(masterDB, "ALTER SERVER ROLE sysadmin DROP MEMBER [drift-user]", "GRANT VIEW ANY DEFINITION TO [drift-user]")
	_, err = f.EnsureUser(f.Context(), f.cfg, user)
	f.wantError(err, engine.ErrNotAllowed, "VIEW ANY DEFINITION")
	f.sa(masterDB, "REVOKE VIEW ANY DEFINITION FROM [drift-user]", "DROP LOGIN [drift-user]")

	// A login that was dropped by hand comes back, and finds its user.
	f.user(user)
	f.allowed("drift-user", "drift", "SELECT i FROM t")
}

// others is a query for the permissions that others have on what the test user owns.
const others = `SELECT STRING_AGG(CONCAT(USER_NAME(grantee_principal_id), ' ', permission_name, ' ', minor_id, ' ', RTRIM(state)), ', ')
	WITHIN GROUP (ORDER BY USER_NAME(grantee_principal_id), permission_name) FROM sys.database_permissions
	WHERE class IN (1, 3, 6) AND grantee_principal_id > 4`

const wantOthers = "db role SELECT 1 G, friend DELETE 0 D, friend EXECUTE 0 G, friend INSERT 0 W, friend SELECT 0 G"

// ownThings makes a user own a schema, a table, a type and a role, and share them.
func (f fixture) ownThings(name, database string) {
	f.Helper()
	f.sa(database, "CREATE USER friend WITHOUT LOGIN", "CREATE ROLE [db role]", "CREATE TABLE dbo.theirs (i int)",
		"ALTER AUTHORIZATION ON OBJECT::dbo.theirs TO ["+name+"]", "CREATE ROLE theirs AUTHORIZATION ["+name+"]")
	f.allowed(name, database, "CREATE SCHEMA mine", "CREATE TABLE mine.t (i int, j int)", "CREATE TYPE mine.ty FROM int",
		"INSERT mine.t VALUES (1, 1)",
		"GRANT SELECT ON mine.t (i) TO [db role]", "GRANT SELECT ON dbo.theirs TO friend", "DENY DELETE ON mine.t TO friend",
		"GRANT INSERT ON SCHEMA::mine TO friend WITH GRANT OPTION", "GRANT EXECUTE ON TYPE::mine.ty TO friend")
	f.wantValue(database, others, wantOthers)
}

func testReducedOwner(f fixture) {
	f.database("reduced")
	user := engine.User{Name: "reduced-user", ResourceID: "reduced-user", Access: access("reduced", engine.AccessOwner)}
	f.user(user)
	f.ownThings(user.Name, "reduced")
	f.user(user)
	f.wantValue("reduced", "SELECT USER_NAME(principal_id) FROM sys.schemas WHERE name = 'mine'", user.Name)

	user.Access = access("reduced", engine.AccessReadOnly)
	f.user(user)
	f.refused(user.Name, "reduced", "INSERT mine.t VALUES (1, 1)", "DROP TABLE mine.t", "GRANT SELECT ON mine.t TO friend",
		"DROP TABLE theirs", "ALTER ROLE theirs ADD MEMBER friend")
	f.allowed(user.Name, "reduced", "SELECT i FROM mine.t")
	f.wantValue("reduced", others, wantOthers)
}

func testRefusedUsers(f fixture) {
	ctx := f.Context()
	f.database("refused")
	f.sa(masterDB, "CREATE LOGIN boss WITH PASSWORD = 'Xyz-1234567'", "ALTER SERVER ROLE sysadmin ADD MEMBER boss",
		"CREATE LOGIN landlord WITH PASSWORD = 'Xyz-1234567'", "CREATE DATABASE land", "ALTER AUTHORIZATION ON DATABASE::land TO landlord")
	f.Cleanup(func() { f.sa(masterDB, "DROP LOGIN boss", "DROP DATABASE land", "DROP LOGIN landlord") })
	for name, reason := range map[string]string{
		"SA": "belongs to the server", "dbo": "belongs to the server", "guest": "belongs to the server",
		sqlserver.AdminUser: "logs in with it", "boss": "sysadmin", "landlord": "owner of database land",
		"securityadmin": "not an account with a password",
	} {
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "x", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed, reason)
	}
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "x", ResourceID: "x", Identity: engine.Identity{EntraClientID: clientID}})
	f.wantError(err, engine.ErrUnsupportedServer)
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "x", ResourceID: "x", Access: access("land", engine.AccessOwner)})
	f.wantText(err, "cannot manage users", "land")
	f.wantValue(masterDB, "SELECT COUNT(*) FROM sys.sql_logins WHERE name = 'x'", "0")
}

func testUserOwnership(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "owned-user", ResourceID: "one"}
	if state := f.user(user); state.Adopted {
		f.Error("the user was reported as adopted")
	}
	other := engine.User{Name: "owned-user", ResourceID: "two"}
	_, err := f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Name, other.Adopt = "OWNED-user", true
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists, "case")
	other.Name = "owned-user"
	if state := f.user(other); state.Adopted {
		f.Error("a user that the operator created was reported as adopted")
	}
	f.allowed("owned-user", masterDB, "SELECT 1")
	user.PreviouslyOwned, user.Adopt = true, true
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrOwnershipLost)
	dropped, err := f.DropUsers(ctx, f.cfg, "one", "")
	f.must(err)
	if len(dropped) > 0 {
		f.Errorf("dropped %q", dropped)
	}
	f.allowed("owned-user", masterDB, "SELECT 1")
}

func testAdoptUser(f fixture) {
	ctx := f.Context()
	f.database("adopt1")
	f.database("adopt2")
	f.sa(masterDB, "CREATE LOGIN veteran WITH PASSWORD = '"+password("veteran")+"'")
	f.Cleanup(func() { f.sa(masterDB, "IF SUSER_ID('veteran') IS NOT NULL DROP LOGIN veteran") })
	f.sa("adopt1", "CREATE USER alias FOR LOGIN veteran", "ALTER ROLE db_owner ADD MEMBER alias", "CREATE SCHEMA old AUTHORIZATION alias",
		"CREATE TABLE old.t (i int)")
	f.sa("adopt2", "CREATE USER veteran FOR LOGIN veteran")
	user := engine.User{Name: "veteran", ResourceID: "veteran", Access: access("adopt1", engine.AccessReadOnly)}
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrAlreadyExists)

	user.Adopt = true
	f.sa(masterDB, "CREATE DATABASE hidden")
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS hidden") })
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrNotAllowed, "hidden")
	f.allowed("veteran", "adopt2", "SELECT 1")
	f.sa(masterDB, "DROP DATABASE hidden")

	// The operator may not end sessions here.
	session := f.server.Connect("veteran", password("veteran"), masterDB)
	f.must(session.PingContext(ctx))
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantText(err, "open sessions")
	f.must(session.Close())
	f.allowed("veteran", "adopt2", "SELECT 1") // it still works as before

	for range 2 {
		if state := f.user(user); !state.Adopted {
			f.Error("the user was adopted")
		}
		f.allowed("veteran", "adopt1", "SELECT i FROM old.t")
		f.refused("veteran", "adopt1", "INSERT old.t VALUES (1)")
		f.refused("veteran", "adopt2", "SELECT 1")
	}
	f.wantValue("adopt1", "SELECT COUNT(*) FROM sys.database_principals WHERE name = 'veteran'", "0")
	dropped, err := f.DropUsers(ctx, f.cfg, "veteran", "")
	f.must(err)
	if !slices.Equal(dropped, []string{"veteran"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.wantValue("adopt1", "SELECT COUNT(*) FROM sys.database_principals WHERE name = 'alias'", "0")
}

// testRestoredUser starts with a user whose login is gone, as after a restore on another server.
func testRestoredUser(f fixture) {
	f.database("restored")
	f.sa(masterDB, "CREATE LOGIN restored WITH PASSWORD = 'Xyz-1234567'", "CREATE LOGIN present WITH PASSWORD = 'Xyz-1234567'")
	f.sa("restored", "CREATE USER restored FOR LOGIN restored", "DROP LOGIN restored", "CREATE USER taken FOR LOGIN present",
		"CREATE USER nobody WITHOUT LOGIN")
	f.Cleanup(func() { f.sa(masterDB, "DROP LOGIN present") })
	user := engine.User{Name: "restored", ResourceID: "restored", Access: access("restored", engine.AccessReadOnly)}
	f.Cleanup(func() { _, _ = f.DropUsers(context.WithoutCancel(f.Context()), f.cfg, user.ResourceID, "") })
	_, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.wantError(err, engine.ErrAlreadyExists)
	for _, name := range []string{"taken", "nobody"} {
		_, err = f.EnsureUser(f.Context(), f.cfg, engine.User{
			Name: name, ResourceID: "restored", Adopt: true, Access: access("restored", engine.AccessReadOnly),
		})
		f.wantError(err, engine.ErrAlreadyExists, "someone else")
	}
	user.Adopt = true
	f.user(user)
	f.allowed("restored", "restored", "SELECT 1")
}

func testCredentials(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "login-user", ResourceID: "login-user"}
	f.Cleanup(func() { _, _ = f.DropUsers(context.WithoutCancel(ctx), f.cfg, user.ResourceID, "") })
	_, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.wantValue(masterDB, "SELECT is_disabled FROM sys.sql_logins WHERE name = 'login-user'", "true")

	login := f.cfg
	login.Username = user.Name
	for _, secret := range []string{"ABCDEFGHIJKLMNOPQRSTUVWXYZ-a1", `it's "odd" ]; --`} {
		login.Password = secret
		f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)
		f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: secret}))
		f.must(f.CheckLogin(ctx, login))
		f.must(f.ForgetOldPassword(ctx, f.cfg, user.Name, secret))
		f.must(f.CheckLogin(ctx, login))
	}
	login.Password = "ABCDEFGHIJKLMNOPQRSTUVWXYZ-a1"
	f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)
	f.wantValue(masterDB, "SELECT CONCAT(is_policy_checked, is_expiration_checked) FROM sys.sql_logins WHERE name = 'login-user'", "00")

	login.Password = `it's "odd" ]; --`
	login.MaintenanceDatabase = "absent"
	f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)
	login.MaintenanceDatabase = masterDB
	f.sa(masterDB, "ALTER LOGIN [login-user] DISABLE")
	f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)

	f.wantText(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{}), "empty")
	f.wantError(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Certificate: &x509.Certificate{}}), engine.ErrUnsupportedServer)
	f.wantText(f.SetCredentials(ctx, f.cfg, "absent", engine.Credentials{Password: "x"}), "setting the password")
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	f.database("drops")
	for _, name := range []string{"old-name", "new-name"} {
		f.user(engine.User{Name: name, ResourceID: "renamed", Access: access("drops", engine.AccessOwner)})
	}
	f.user(engine.User{Name: "bystander", ResourceID: "bystander", Access: access("drops", engine.AccessOwner)})
	f.ownThings("old-name", "drops")
	dropped, err := f.DropUsers(ctx, f.cfg, "renamed", "new-name")
	f.must(err)
	if !slices.Equal(dropped, []string{"old-name"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.allowed("new-name", "drops", "SELECT i FROM mine.t")
	f.allowed("bystander", "drops", "SELECT i FROM mine.t")
	f.wantValue("drops", others, wantOthers)
	f.wantValue("drops", "SELECT USER_NAME(principal_id) FROM sys.schemas WHERE name = 'mine'", "dbo")

	// Without the right to end sessions, the user still loses its access at once.
	session := f.server.Connect("new-name", password("new-name"), "drops")
	defer func() { _ = session.Close() }()
	var one int
	f.must(session.QueryRowContext(ctx, "SELECT TOP 1 i FROM mine.t").Scan(&one))
	_, err = f.DropUsers(ctx, f.cfg, "renamed", "")
	f.wantText(err, "open sessions")
	if err := session.QueryRowContext(ctx, "SELECT TOP 1 i FROM mine.t").Scan(&one); err == nil {
		f.Error("a dropped user can still read")
	}
	f.refused("new-name", masterDB, "SELECT 1")
	f.must(session.Close())
	for _, want := range [][]string{{"new-name"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "renamed", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
}

func testExecuteAs(f fixture) {
	ctx := f.Context()
	f.database("modules")
	user := engine.User{Name: "definer", ResourceID: "definer", Access: access("modules", engine.AccessOwner)}
	f.user(user)
	f.allowed("definer", "modules", "CREATE PROCEDURE nightly WITH EXECUTE AS 'definer' AS SELECT 1")
	_, err := f.DropUsers(ctx, f.cfg, user.ResourceID, "")
	f.wantText(err, "dbo.nightly", "EXECUTE AS", "modules")
	f.refused("definer", masterDB, "SELECT 1")
	f.wantValue("modules", "SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = USER_ID('definer')", "0")
	f.sa("modules", "DROP PROCEDURE nightly")
	_, err = f.DropUsers(ctx, f.cfg, user.ResourceID, "")
	f.must(err)
}

func testEndSessions(f fixture) {
	ctx := f.Context()
	f.sa(masterDB, sqlserver.SessionSetup)
	f.database("sessions")
	f.user(engine.User{Name: "busy", ResourceID: "busy", Access: access("sessions", engine.AccessReadOnly)})
	session := f.server.Connect("busy", password("busy"), "sessions")
	defer func() { _ = session.Close() }()
	c, err := session.Conn(ctx)
	f.must(err)
	dropped, err := f.DropUsers(ctx, f.cfg, "busy", "")
	f.must(err)
	if !slices.Equal(dropped, []string{"busy"}) {
		f.Errorf("dropped %q", dropped)
	}
	if err := c.PingContext(ctx); err == nil {
		f.Error("the session of a dropped user still works")
	}

	f.sa(masterDB, "CREATE LOGIN occupied WITH PASSWORD = '"+password("occupied")+"'")
	other := f.server.Connect("occupied", password("occupied"), masterDB)
	defer func() { _ = other.Close() }()
	f.must(other.PingContext(ctx))
	f.user(engine.User{Name: "occupied", ResourceID: "occupied", Adopt: true})
	f.allowed("occupied", masterDB, "SELECT 1")
}

const clientID = "00112233-4455-6677-8899-aabbccddeeff"

// azure runs what only Azure understands on SQL Server: it takes note of the size of databases, and gives
// identities of Entra ID a login. The rest is what both have in common.
type azure struct {
	mu         sync.Mutex
	statements []string
	// foreignOwner makes databases look as if another login had created them.
	foreignOwner bool
}

var (
	azureOptions = regexp.MustCompile(`^(CREATE DATABASE \[\w+\](?: COLLATE \w+)?) \(.*\)$`)
	azureModify  = regexp.MustCompile(`^ALTER DATABASE \[(\w+)\] MODIFY \((\w+) = (.*)\)$`)
	azureCreate  = regexp.MustCompile(`SERVICE_OBJECTIVE = '(\w+)'`)
	azureEntra   = regexp.MustCompile(`^CREATE USER \[([\w-]+)\] WITH SID = (0x\w+), TYPE = E$`)
)

func (a *azure) rewrite(query string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.HasPrefix(query, "CREATE DATABASE") || strings.HasPrefix(query, "ALTER DATABASE") {
		a.statements = append(a.statements, query)
	}
	if strings.HasPrefix(query, "CREATE LOGIN") && strings.Contains(query, "CHECK_POLICY") {
		return "Azure does not know CHECK_POLICY"
	}
	if strings.HasPrefix(query, "USE ") {
		return "Azure does not know USE"
	}
	if a.foreignOwner {
		query = strings.ReplaceAll(query, "sid = SUSER_SID()", "sid = 0x00")
	}
	if m := azureOptions.FindStringSubmatch(query); m != nil {
		objective := ""
		if o := azureCreate.FindStringSubmatch(query); o != nil {
			objective = o[1]
		}
		name := regexp.MustCompile(`\[(\w+)\]`).FindStringSubmatch(query)[1]
		return m[1] + "; INSERT azure.dbo.sizes VALUES ('" + name + "', '" + objective + "', NULL, 1073741824)"
	}
	if m := azureModify.FindStringSubmatch(query); m != nil {
		set := map[string]string{
			"SERVICE_OBJECTIVE = 'S1'":                             "objective = 'S1', pool = NULL",
			"SERVICE_OBJECTIVE = ELASTIC_POOL (NAME = [pool one])": "objective = 'ElasticPool', pool = 'pool one'",
			"MAXSIZE = 5 GB":                                       "size = CAST(5 AS bigint) * 1073741824",
		}[m[2]+" = "+m[3]]
		return "UPDATE azure.dbo.sizes SET " + set + " WHERE name = '" + m[1] + "'"
	}
	if m := azureEntra.FindStringSubmatch(query); m != nil {
		// The login has the SID of the identity, and another name.
		return "IF SUSER_SNAME(" + m[2] + ") IS NULL EXEC azure.dbo.identity_login " + m[2] + "; " +
			"DECLARE @sql nvarchar(max) = N'CREATE USER [" + m[1] + "] FOR LOGIN ' + QUOTENAME(SUSER_SNAME(" + m[2] + ")); EXEC (@sql)"
	}
	return strings.NewReplacer(
		"CAST(SERVERPROPERTY('EngineEdition') AS int)", "5",
		"u.type = 'E'", "SUSER_SNAME(u.sid) LIKE 'identity-%'",
		"CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS bigint)", "(SELECT size FROM azure.dbo.sizes WHERE name = DB_NAME())",
		"sys.database_service_objectives", "(SELECT DB_ID(name) AS database_id, objective AS service_objective, pool AS elastic_pool_name FROM azure.dbo.sizes)",
		"sys.dm_operation_status", "azure.dbo.operations",
	).Replace(query)
}

func testAzure(f fixture) {
	if f.version < "2022" {
		f.Skip("the roles of Azure do not exist on this version")
	}
	ctx := f.Context()
	// The admin of an Azure server may do all of this.
	f.sa(masterDB, "CREATE DATABASE azure", "GRANT CONTROL SERVER TO operator")
	f.Cleanup(func() {
		_ = f.server.Exec(context.WithoutCancel(ctx), masterDB, "REVOKE CONTROL SERVER FROM operator", "DROP DATABASE azure")
	})
	f.sa("azure", "CREATE TABLE sizes (name sysname, objective sysname, pool sysname NULL, size bigint)",
		"CREATE TABLE operations (major_resource_id sysname, state int)",
		`CREATE PROCEDURE identity_login @sid varbinary(85) AS
			DECLARE @sql nvarchar(max) = CONCAT(N'CREATE LOGIN [identity-', CONVERT(varchar(100), @sid, 1),
				N'] WITH PASSWORD = ''`+adminPassword+`'', SID = ', CONVERT(varchar(100), @sid, 1)); EXEC (@sql)`)
	service := &azure{}
	f.Engine = Engine{Azure: true, rewrite: service.rewrite}
	info, err := f.Inspect(ctx, f.cfg)
	f.must(err)
	if len(info.MissingPrivileges) > 0 {
		f.Errorf("missing privileges: %q", info.MissingPrivileges)
	}

	db := engine.Database{Name: "cloud", ResourceID: "cloud"}
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.wantError(err, engine.ErrNotAllowed, "serviceObjective")
	db.Collate = "Latin1_General_100_CS_AS"
	// An admin that is a group in Entra ID does not own what it creates under its own SID.
	service.foreignOwner = true
	db.AzureSQL = engine.AzureSQLResources{ServiceObjective: "S0", MaxSize: "1GB"}
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE IF EXISTS cloud") })
	ensure := func(want ...string) {
		f.Helper()
		service.statements = nil
		_, err := f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
		if !slices.Equal(service.statements, want) {
			f.Errorf("statements: %q, want %q", service.statements, want)
		}
	}
	ensure("CREATE DATABASE [cloud] COLLATE Latin1_General_100_CS_AS (SERVICE_OBJECTIVE = 'S0', MAXSIZE = 1 GB)")
	service.foreignOwner = false
	ensure()
	db.AzureSQL = engine.AzureSQLResources{ServiceObjective: "S1", MaxSize: "5GB"}
	f.sa("azure", "INSERT operations VALUES ('cloud', 1), ('other', 1)")
	ensure() // Azure is still busy
	f.sa("azure", "UPDATE operations SET state = 2 WHERE major_resource_id = 'cloud'")
	ensure("ALTER DATABASE [cloud] MODIFY (MAXSIZE = 5 GB)", "ALTER DATABASE [cloud] MODIFY (SERVICE_OBJECTIVE = 'S1')")
	ensure()
	db.AzureSQL = engine.AzureSQLResources{ElasticPool: "pool one"}
	ensure("ALTER DATABASE [cloud] MODIFY (SERVICE_OBJECTIVE = ELASTIC_POOL (NAME = [pool one]))")
	ensure()
	db.AzureSQL = engine.AzureSQLResources{}
	ensure()
	db.AzureSQL = engine.AzureSQLResources{ServiceObjective: "S1"}
	ensure("ALTER DATABASE [cloud] MODIFY (SERVICE_OBJECTIVE = 'S1')")

	// This admin can open every database, so an empty one is not necessarily its own.
	f.sa(masterDB, "CREATE DATABASE theirs")
	f.Cleanup(func() { f.sa(masterDB, "DROP DATABASE theirs") })
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: "theirs", ResourceID: "theirs"})
	f.wantError(err, engine.ErrAlreadyExists)

	// A user with a password.
	f.cfg.UserDatabases = []string{"cloud", "gone"}
	user := engine.User{Name: "cloud-user", ResourceID: "cloud-user", Access: access("cloud", engine.AccessReadWrite)}
	f.user(user)
	f.sa("cloud", "CREATE TABLE t (i int)")
	f.allowed(user.Name, "cloud", "INSERT t VALUES (1)")

	// Nothing in master shows that a login owns another database.
	owner := engine.User{Name: "cloud-owner", ResourceID: "cloud-owner"}
	_, err = f.EnsureUser(ctx, f.cfg, owner)
	f.must(err)
	f.sa(masterDB, "ALTER AUTHORIZATION ON DATABASE::cloud TO [cloud-owner]")
	owner.Access = user.Access
	_, err = f.EnsureUser(ctx, f.cfg, owner)
	f.wantError(err, engine.ErrNotAllowed, "owns the database")
	f.sa(masterDB, "ALTER AUTHORIZATION ON DATABASE::cloud TO operator")
	_, err = f.DropUsers(ctx, f.cfg, owner.ResourceID, "")
	f.must(err)

	// The same user with an identity.
	user.EntraClientID = clientID
	entraUsers := `SELECT CONCAT(u.name, ' ', CONVERT(varchar(100), u.sid, 1), ' ', CAST(p.value AS nvarchar(100)))
		FROM sys.database_principals u JOIN sys.extended_properties p ON p.class = 4 AND p.major_id = u.principal_id`
	for range 2 {
		state, err := f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		if state.Adopted {
			f.Error("the user was reported as adopted")
		}
		f.wantValue("cloud", entraUsers, "cloud-user 0x33221100554477668899AABBCCDDEEFF created:cloud-user")
		f.refused(user.Name, masterDB, "SELECT 1")
		f.wantValue(masterDB, "SELECT COUNT(*) FROM sys.sql_logins WHERE name = 'cloud-user'", "0")
	}
	other := engine.User{Name: "stranger", ResourceID: "stranger", Identity: engine.Identity{EntraClientID: clientID}, Access: user.Access}
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists, "cloud-user")
	other.Name, other.EntraClientID = "cloud-user", strings.Replace(clientID, "0", "1", 1)
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)

	user.Name = "cloud-user2"
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.wantValue("cloud", entraUsers, "cloud-user2 0x33221100554477668899AABBCCDDEEFF created:cloud-user")
	user.EntraClientID = other.EntraClientID
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.wantValue("cloud", entraUsers, "cloud-user2 0x33221110554477668899AABBCCDDEEFF created:cloud-user")

	// Back to a password.
	user.EntraClientID = ""
	f.user(user)
	f.allowed(user.Name, "cloud", "INSERT t VALUES (1)")
	user.EntraClientID = clientID
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	dropped, err := f.DropUsers(ctx, f.cfg, user.ResourceID, user.Name)
	f.must(err)
	if len(dropped) > 0 {
		f.Errorf("dropped %q", dropped)
	}
	user.Access = nil
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.wantValue("cloud", "SELECT COUNT(*) FROM sys.database_principals WHERE name LIKE 'cloud-user%'", "0")
	user.Access = access("cloud", engine.AccessReadOnly)
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	for _, want := range [][]string{{user.Name}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, user.ResourceID, "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}

	f.sa(masterDB, "CREATE LOGIN existing WITH PASSWORD = 'Xyz-1234567'")
	f.Cleanup(func() { f.sa(masterDB, "DROP LOGIN existing") })
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "existing", ResourceID: "x", Adopt: true})
	f.wantError(err, engine.ErrNotAllowed, "one step")

	session := f.server.Connect(sqlserver.RootUser, adminPassword, "cloud")
	f.must(session.PingContext(ctx))
	_, err = f.DropDatabase(ctx, f.cfg, db)
	f.wantText(err, "used by 1 sessions")
	f.must(session.Close())
	gone, err := f.DropDatabase(ctx, f.cfg, db)
	f.must(err)
	if !gone {
		f.Error("the database was not dropped")
	}
}

// TestAzureAccount runs on a server of Azure SQL Database, if there is one. See the documentation.
func TestAzureAccount(t *testing.T) {
	host := os.Getenv("TEST_AZURE_SQL_HOST")
	if host == "" {
		t.Skip("TEST_AZURE_SQL_HOST is not set")
	}
	f := fixture{T: t, Engine: Engine{Azure: true}, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: host}}, TLS: &tls.Config{MinVersion: tls.VersionTLS12}, MaintenanceDatabase: masterDB,
		Username: os.Getenv("TEST_AZURE_SQL_USERNAME"), Password: os.Getenv("TEST_AZURE_SQL_PASSWORD"),
		Token:         os.Getenv("TEST_AZURE_SQL_TOKEN"),
		UserDatabases: []string{"edotest"},
	}}
	ctx := t.Context()
	info, err := f.Inspect(ctx, f.cfg)
	f.must(err)
	t.Logf("%+v", info)
	db := engine.Database{Name: "edotest", ResourceID: "edotest", AzureSQL: engine.AzureSQLResources{ServiceObjective: "S0"}}
	t.Cleanup(func() {
		cleanup := context.WithoutCancel(ctx)
		if _, err := f.DropUsers(cleanup, f.cfg, "edotest", ""); err != nil {
			t.Errorf("remove the login edotest yourself: %v", err)
		}
		if dropped, err := f.DropDatabase(cleanup, f.cfg, db); err != nil || !dropped {
			t.Errorf("drop the database edotest yourself: %v", err)
		}
	})
	for range 2 {
		_, err = f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
	}

	user := engine.User{Name: "edotest", ResourceID: "edotest", Access: access("edotest", engine.AccessReadWrite)}
	login := f.cfg
	login.Username, login.Password, login.Token, login.MaintenanceDatabase = user.Name, password("edotest"), "", "edotest"
	for range 2 {
		_, err = f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: login.Password}))
		f.must(f.CheckLogin(ctx, login))
	}
	if user.EntraClientID = os.Getenv("TEST_AZURE_SQL_CLIENT_ID"); user.EntraClientID != "" {
		for range 2 {
			_, err = f.EnsureUser(ctx, f.cfg, user)
			f.must(err)
		}
		f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)
	}
}

// TestSilentServer makes sure that a server that accepts connections but never answers is given up.
func TestSilentServer(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Engine{}.Inspect(ctx, engine.Config{
		Endpoints: []engine.Endpoint{{Host: "127.0.0.1", Port: int32(listener.Addr().(*net.TCPAddr).Port)}}, TLS: &tls.Config{},
	})
	if !errors.Is(err, engine.ErrConnection) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Errorf("gave up after %s", waited)
	}
}

func TestTokenNeedsVerifiedTLS(t *testing.T) {
	for _, config := range []*tls.Config{nil, {InsecureSkipVerify: true}} {
		_, err := open(t.Context(), engine.Config{Endpoints: []engine.Endpoint{{Host: "localhost"}}, TLS: config, Token: "token"})
		if !errors.Is(err, engine.ErrConnection) || !strings.Contains(err.Error(), "verified certificate") {
			t.Errorf("got error %v", err)
		}
	}
}

func TestCheckEdition(t *testing.T) {
	for _, test := range []struct {
		azure   bool
		edition int
		version string
		ok      bool
	}{
		{false, 3, "14.0.3456.2", true}, {false, 2, "17.0.1", true}, {false, 4, "13.0.1", false}, {false, 5, "12.0.2000.8", false},
		{false, 8, "12.0.2000.8", true}, {false, 6, "12.0", false}, {false, 9, "15.0", false}, {false, 12, "12.0", false},
		{true, 5, "12.0.2000.8", true}, {true, 8, "12.0", false}, {true, 12, "12.0", false},
	} {
		if err := (Engine{Azure: test.azure}).checkEdition(test.edition, test.version); (err == nil) != test.ok {
			t.Errorf("%+v: %v", test, err)
		}
	}
}

func TestLoginSID(t *testing.T) {
	if got := binary((Engine{Azure: true}).loginSID("app", mark{originCreated, "one"})[:20]); got != "0x01060000000000640000000000000000"+"65646F63" {
		t.Errorf("SID on Azure: %s", got)
	}
	for _, e := range []Engine{{}, {Azure: true}} {
		for _, origin := range []string{originCreated, originAdopted} {
			own := mark{origin, "one"}
			sid := e.loginSID("app", own)
			if owner := e.loginOwner(sid, "app", "one"); owner == nil || *owner != own {
				t.Errorf("%s: owner %v", origin, owner)
			}
			for _, other := range [][2]string{{"app", "two"}, {"ap", "pone"}, {"App", "one"}} {
				if owner := e.loginOwner(sid, other[0], other[1]); owner == nil || owner.resourceID != "" || owner.origin != origin {
					t.Errorf("%q: owner %v", other, owner)
				}
			}
			if owner := (Engine{Azure: !e.Azure}).loginOwner(sid, "app", "one"); owner != nil {
				t.Errorf("a SID of another kind of server was accepted: %v", owner)
			}
		}
		if owner := e.loginOwner(bytes.Repeat([]byte{7}, 16), "app", "one"); owner != nil {
			t.Errorf("a foreign SID was accepted: %v", owner)
		}
	}
}

func TestEntraSID(t *testing.T) {
	sid, err := entraSID(clientID)
	if got := hex.EncodeToString(sid); err != nil || got != "33221100554477668899aabbccddeeff" {
		t.Errorf("got %s, %v", got, err)
	}
	for _, id := range []string{"", "x", clientID[2:]} {
		if _, err := entraSID(id); err == nil {
			t.Errorf("%q was accepted", id)
		}
	}
}

func TestMaxSize(t *testing.T) {
	for size, want := range map[string]string{"500MB": "500 MB", "250GB": "250 GB", "4TB": "4096 GB"} {
		if got := maxSize(engine.AzureSQLResources{MaxSize: size}); got != want {
			t.Errorf("%s: got %s, want %s", size, got, want)
		}
	}
	if number, unit := parseSize("250GB"); number*unit != 268435456000 {
		t.Errorf("got %d * %d", number, unit)
	}
}
