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
	"crypto/x509"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

func (f fixture) ensureUser(user engine.User) engine.UserState {
	f.Helper()
	state, err := Engine{}.EnsureUser(f.Context(), f.cfg, user)
	if err != nil {
		f.Fatal(err)
	}
	return state
}

func (f fixture) ensureUserFails(user engine.User, want error) {
	f.Helper()
	if _, err := (Engine{}).EnsureUser(f.Context(), f.cfg, user); !errors.Is(err, want) {
		f.Errorf("got error %v, want %v", err, want)
	}
}

// login makes sure that the user exists, and connects with it.
func (f fixture) login(user engine.User, database string) *pgx.Conn {
	f.Helper()
	f.ensureUser(user)
	if err := (Engine{}).SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: pgserver.Password}); err != nil {
		f.Fatal(err)
	}
	conn, err := f.server.Connect(f.Context(), user.Name, database)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = conn.Close(f.Context()) })
	return conn
}

func (f fixture) allowed(conn *pgx.Conn, statements ...string) {
	f.Helper()
	for _, sql := range statements {
		if _, err := conn.Exec(f.Context(), sql); err != nil {
			f.Errorf("%s: %v", sql, err)
		}
	}
}

func (f fixture) denied(conn *pgx.Conn, statements ...string) {
	f.Helper()
	for _, sql := range statements {
		if _, err := conn.Exec(f.Context(), sql); err == nil || !strings.Contains(err.Error(), codeInsufficientPrivilege) {
			f.Errorf("%s: got error %v, want permission denied", sql, err)
		}
	}
}

func (f fixture) dropUsers(resourceID, except string, want ...string) {
	f.Helper()
	dropped, err := Engine{}.DropUsers(f.Context(), f.cfg, resourceID, except)
	if err != nil {
		f.Fatal(err)
	}
	if !slices.Equal(dropped, want) {
		f.Errorf("dropped %v, want %v", dropped, want)
	}
}

func userOn(name string, db engine.Database, level engine.AccessLevel) engine.User {
	return engine.User{
		Name:       name,
		ResourceID: "id-of-" + name,
		Access:     []engine.DatabaseAccess{{Database: db.Name, OwnerRole: db.OwnerRole, Level: level}},
	}
}

func TestPresets(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db, other := database("presets"), database("presets_other")
		f.ensure(db)
		f.ensure(other)

		owner := f.login(userOn("p_owner", db, engine.AccessOwner), db.Name)
		f.allowed(owner, `CREATE TABLE public.before (id serial, v text)`)
		readerUser, writerUser := userOn("p_reader", db, engine.AccessReadOnly), userOn("p_writer", db, engine.AccessReadWrite)
		reader, writer := f.login(readerUser, db.Name), f.login(writerUser, db.Name)
		// Everything created later must be covered as well, without another check.
		f.allowed(owner, `CREATE SCHEMA app`, `CREATE TABLE app.after (id serial, v text)`,
			`ALTER TABLE public.before ADD COLUMN w text`)
		f.check(db.Name, `(SELECT count(*) = 2 FROM pg_tables
			WHERE tablename IN ('before', 'after') AND tableowner = 'presets_owner')`)

		for _, table := range []string{"public.before", "app.after"} {
			f.allowed(writer, `INSERT INTO `+table+` (v) VALUES ('x')`, `UPDATE `+table+` SET v = 'y'`,
				`SELECT * FROM `+table, `DELETE FROM `+table)
			f.allowed(reader, `SELECT * FROM `+table)
			f.denied(reader, `INSERT INTO `+table+` (v) VALUES ('x')`, `UPDATE `+table+` SET v = 'y'`,
				`DELETE FROM `+table)
		}
		f.allowed(writer, `CREATE TEMPORARY TABLE scratch (id int)`)
		f.denied(writer, `CREATE TABLE app.mine (id int)`, `TRUNCATE app.after`, `CREATE SCHEMA mine`)

		// Nobody gets into another database of the same server.
		for _, name := range []string{"p_owner", "p_reader", "p_writer"} {
			if conn, err := server.Connect(t.Context(), name, other.Name); err == nil {
				_ = conn.Close(t.Context())
				t.Errorf("%s can connect to another database", name)
			}
		}

		// Less access.
		writerUser.Access[0].Level = engine.AccessReadOnly
		f.ensureUser(writerUser)
		f.denied(writer, `INSERT INTO app.after (v) VALUES ('x')`)
		f.allowed(writer, `SELECT * FROM app.after`)
		// Access to another database instead.
		moved := userOn("p_writer", other, engine.AccessReadWrite)
		f.ensureUser(moved)
		f.denied(writer, `SELECT * FROM app.after`)
		f.allowed(owner, `CREATE TABLE app.latest (id int)`)
		f.check(db.Name, `NOT has_table_privilege('p_writer', 'app.latest', 'SELECT')`)
		f.check(db.Name, `NOT has_database_privilege('p_writer', 'presets', 'CONNECT')`)
		f.check(db.Name, `has_database_privilege('p_writer', 'presets_other', 'CONNECT')`)

		// An owner that becomes a reader.
		f.ensureUser(userOn("p_owner", db, engine.AccessReadOnly))
		demoted, err := server.Connect(t.Context(), "p_owner", db.Name)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = demoted.Close(t.Context()) }()
		f.allowed(demoted, `SELECT * FROM app.after`)
		f.denied(demoted, `DROP SCHEMA app CASCADE`, `INSERT INTO app.after (v) VALUES ('x')`)
	})
}

func TestManualPermissionChanges(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("drift")
		f.ensure(db)
		user := userOn("d_reader", db, engine.AccessReadOnly)
		f.exec(db.Name, `SET ROLE drift_owner`, `CREATE TABLE public.t (id int, secret text)`)
		f.ensureUser(user)
		f.exec(maintenance, `CREATE ROLE d_powerful NOLOGIN`, `GRANT d_powerful TO operator WITH ADMIN OPTION`,
			`SET ROLE operator`, `GRANT d_powerful TO d_reader`, `RESET ROLE`,
			`ALTER ROLE d_reader CREATEDB CREATEROLE NOINHERIT VALID UNTIL '2001-01-01'`)
		f.exec(db.Name, `SET ROLE drift_owner`,
			`REVOKE USAGE ON SCHEMA public FROM d_reader`,
			`GRANT DELETE ON public.t TO d_reader`,
			`GRANT SELECT ON public.t TO d_reader WITH GRANT OPTION`,
			`GRANT UPDATE (secret) ON public.t TO d_reader`,
			`GRANT CREATE ON SCHEMA public TO d_reader`,
			`GRANT CREATE ON DATABASE drift TO d_reader`,
			`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT TRUNCATE ON TABLES TO d_reader`,
			`ALTER DEFAULT PRIVILEGES REVOKE SELECT ON TABLES FROM d_reader`)

		f.ensureUser(user)
		f.check(maintenance, `(SELECT rolcanlogin AND rolinherit AND NOT rolcreatedb AND NOT rolcreaterole
			AND rolvaliduntil = 'infinity' FROM pg_roles WHERE rolname = 'd_reader')`)
		f.check(maintenance, `NOT EXISTS (SELECT FROM pg_auth_members WHERE member = 'd_reader'::regrole)`)
		f.check(db.Name, `(SELECT relacl::text LIKE '%d_reader=r/%' FROM pg_class WHERE relname = 't')`)
		f.check(db.Name, `NOT has_any_column_privilege('d_reader', 'public.t', 'UPDATE')`)
		f.check(db.Name, `has_schema_privilege('d_reader', 'public', 'USAGE')`)
		f.check(db.Name, `NOT has_schema_privilege('d_reader', 'public', 'CREATE')`)
		f.check(db.Name, `NOT has_database_privilege('d_reader', 'drift', 'CREATE')`)
		f.exec(db.Name, `SET ROLE drift_owner`, `CREATE TABLE public.later (id int)`)
		f.check(db.Name, `(SELECT relacl::text LIKE '%d_reader=r/%' FROM pg_class WHERE relname = 'later')`)
	})
}

func TestPermissionsTheAdminCannotGive(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("powerless")
		f.ensure(db)
		// PostgreSQL only warns about this grant, because the admin has some right on the table.
		f.exec(db.Name, `CREATE TABLE public.foreign_table (id int)`, `GRANT SELECT ON public.foreign_table TO operator`)
		_, err := Engine{}.EnsureUser(t.Context(), f.cfg, userOn("l_user", db, engine.AccessReadOnly))
		if err == nil || !strings.Contains(err.Error(), "foreign_table") {
			t.Errorf("got error %v", err)
		}
	})
}

func TestNativeGrants(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("native")
		db.Schemas = []string{"app"}
		f.ensure(db)
		f.exec(db.Name, `SET ROLE native_owner`,
			`CREATE TABLE app.orders (id int)`, `CREATE TABLE app."Odd ""name""" (id int)`,
			`CREATE FUNCTION app.f(a int, b text) RETURNS int LANGUAGE sql AS 'SELECT 1'`,
			`REVOKE EXECUTE ON FUNCTION app.f FROM PUBLIC`)
		f.exec(maintenance, `CREATE ROLE n_group NOLOGIN`, `GRANT n_group TO operator WITH ADMIN OPTION`)

		user := userOn("n_user", db, engine.AccessConnect)
		user.PostgreSQLMemberOf = []string{"n_group"}
		grant := func(objectType string, objects []string, privileges ...string) engine.PostgreSQLGrant {
			return engine.PostgreSQLGrant{
				Database: db.Name, Schema: "app", ObjectType: objectType, Objects: objects, Privileges: privileges,
			}
		}
		user.PostgreSQLGrants = []engine.PostgreSQLGrant{
			grant("Schema", nil, "USAGE"),
			grant("Table", []string{"orders", `Odd "name"`, "not_yet"}, "SELECT", "TRUNCATE"),
			grant("Function", nil, "EXECUTE"),
			{Database: db.Name, Schema: "no_schema", ObjectType: "Table", Privileges: []string{"SELECT"}},
		}
		conn := f.login(user, db.Name)
		missing := f.ensureUser(user).MissingObjects
		if want := []string{"schema native.no_schema", "table native.app.not_yet"}; !slices.Equal(missing, want) {
			t.Errorf("got missing objects %q, want %q", missing, want)
		}
		f.exec(db.Name, `SET ROLE native_owner`, `CREATE TABLE app.unlisted (id int)`,
			`CREATE FUNCTION app.g() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
			`REVOKE EXECUTE ON FUNCTION app.g FROM PUBLIC`)
		f.allowed(conn, `SELECT * FROM app.orders`, `TRUNCATE app."Odd ""name"""`, `SELECT app.f(1, 'x')`, `SELECT app.g()`)
		f.denied(conn, `INSERT INTO app.orders VALUES (1)`, `SELECT * FROM app.unlisted`)
		f.check(maintenance, `pg_has_role('n_user', 'n_group', 'MEMBER')`)

		user.PostgreSQLGrants, user.PostgreSQLMemberOf = user.PostgreSQLGrants[:1], nil
		f.ensureUser(user)
		f.denied(conn, `SELECT * FROM app.orders`, `SELECT app.f(1, 'x')`, `SELECT app.g()`)
		f.check(maintenance, `NOT pg_has_role('n_user', 'n_group', 'MEMBER')`)
	})
}

func TestUserOwnership(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("userowner")
		f.ensure(db)
		for _, name := range []string{pgserver.SuperUser, pgserver.AdminUser, db.OwnerRole} {
			user := userOn(name, db, engine.AccessReadOnly)
			user.Adopt = true
			f.ensureUserFails(user, engine.ErrNotAllowed)
			f.dropUsers(user.ResourceID, "")
		}

		f.exec(maintenance, `SET ROLE operator`, `CREATE ROLE u_existing LOGIN`, `COMMENT ON ROLE u_existing IS 'Ask Bob'`)
		first := userOn("u_existing", db, engine.AccessReadOnly)
		f.ensureUserFails(first, engine.ErrAlreadyExists)
		f.dropUsers(first.ResourceID, "")
		first.Adopt = true
		if !f.ensureUser(first).Adopted {
			t.Error("the user is not reported as adopted")
		}
		f.check(maintenance, `shobj_description('u_existing'::regrole, 'pg_authid') LIKE 'Ask Bob%'`)

		second := first
		second.ResourceID = "someone-else"
		second.Adopt = false
		f.ensureUserFails(second, engine.ErrAlreadyExists)
		second.Adopt = true
		f.ensureUser(second)
		first.PreviouslyOwned = true
		f.ensureUserFails(first, engine.ErrOwnershipLost)
		f.dropUsers(first.ResourceID, "")
		f.roleExists("u_existing", true)
	})
}

func TestDropUsers(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("dropuser")
		f.ensure(db)
		old := userOn("x_old", db, engine.AccessOwner)
		conn := f.login(old, db.Name)
		// The user leaves the owner role, so that it owns the table itself.
		f.allowed(conn, `CREATE SCHEMA app`, `GRANT CREATE ON SCHEMA app TO x_old`, `RESET ROLE`, `SET ROLE NONE`,
			`CREATE TABLE app.precious AS SELECT 42 AS id`)
		f.check(db.Name, `(SELECT tableowner = 'x_old' FROM pg_tables WHERE tablename = 'precious')`)

		renamed := old
		renamed.Name = "x_new"
		f.ensureUser(renamed)
		f.dropUsers(old.ResourceID, "x_new", "x_old")
		f.roleExists("x_old", false)
		f.roleExists("x_new", true)
		if err := conn.Ping(t.Context()); err == nil {
			t.Error("the session of a dropped user still works")
		}
		f.check(db.Name, `(SELECT id = 42 FROM app.precious)`)
		f.check(db.Name, `(SELECT tableowner = 'dropuser_owner' FROM pg_tables WHERE tablename = 'precious')`)
		f.dropUsers(old.ResourceID, "", "x_new")
		f.dropUsers(old.ResourceID, "")

		// A user that owns a database is only locked out.
		landlord := userOn("x_landlord", db, engine.AccessReadOnly)
		f.ensureUser(landlord)
		f.exec(maintenance, `CREATE DATABASE x_property OWNER x_landlord`)
		f.exec("x_property", `SET ROLE x_landlord`, `CREATE TABLE t AS SELECT 1 AS id`)
		if _, err := (Engine{}).DropUsers(t.Context(), f.cfg, landlord.ResourceID, ""); err == nil {
			t.Error("a user that owns a database was dropped")
		}
		f.check(maintenance, `(SELECT NOT rolcanlogin FROM pg_roles WHERE rolname = 'x_landlord')`)
		f.check("x_property", `(SELECT count(*) = 1 FROM t)`)
	})
}

func TestPassword(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("password")
		f.ensure(db)
		user := userOn("w_user", db, engine.AccessReadOnly)
		f.ensureUser(user)
		cfg := f.cfg
		cfg.Username, cfg.Password, cfg.MaintenanceDatabase = user.Name, "first", db.Name
		check := func(want error) {
			t.Helper()
			if err := (Engine{}).CheckLogin(t.Context(), cfg); !errors.Is(err, want) {
				t.Errorf("got error %v, want %v", err, want)
			}
		}
		check(engine.ErrAuthentication)
		for _, password := range []string{"first", "second"} {
			if err := (Engine{}).SetCredentials(t.Context(), f.cfg, user.Name, engine.Credentials{Password: password}); err != nil {
				t.Fatal(err)
			}
			cfg.Password = password
			check(nil)
		}
		cfg.Password = "first"
		check(engine.ErrAuthentication)
		if err := (Engine{}).SetCredentials(t.Context(), f.cfg, user.Name, engine.Credentials{Certificate: &x509.Certificate{}}); err != nil {
			t.Fatal(err)
		}
		cfg.Password = "second"
		check(engine.ErrAuthentication)
		if err := (Engine{}).SetCredentials(t.Context(), f.cfg, user.Name, engine.Credentials{Password: "second"}); err != nil {
			t.Fatal(err)
		}
		// The credentials are right even where the user has no access.
		f.ensure(database("password_other"))
		cfg.Password, cfg.MaintenanceDatabase = "second", "password_other"
		check(nil)
	})
}
