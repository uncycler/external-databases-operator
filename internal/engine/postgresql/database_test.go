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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

const maintenance = "postgres"

// fixture runs the engine as the documented admin, which is not a superuser.
type fixture struct {
	*testing.T
	server *pgserver.Server
	cfg    engine.Config
}

func newFixture(t *testing.T, server *pgserver.Server) fixture {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(server.CA.PEM)
	return fixture{T: t, server: server, cfg: engine.Config{
		Endpoints:           []engine.Endpoint{{Host: server.Host, Port: server.Port}},
		TLS:                 &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		Username:            pgserver.AdminUser,
		Password:            pgserver.Password,
		MaintenanceDatabase: maintenance,
	}}
}

func database(name string) engine.Database {
	return engine.Database{Name: name, OwnerRole: name + "_owner", ResourceID: "id-of-" + name}
}

func (f fixture) exec(database string, statements ...string) {
	f.Helper()
	if err := f.server.Exec(f.Context(), database, statements...); err != nil {
		f.Fatal(err)
	}
}

func (f fixture) check(database, expression string, args ...any) {
	f.Helper()
	ok, err := f.server.QueryBool(f.Context(), database, expression, args...)
	if err != nil {
		f.Fatal(err)
	}
	if !ok {
		f.Errorf("not true: %s %v", expression, args)
	}
}

func (f fixture) databaseExists(name string, want bool) {
	f.Helper()
	f.check(maintenance, "EXISTS (SELECT FROM pg_database WHERE datname = $1) = $2", name, want)
}

func (f fixture) roleExists(name string, want bool) {
	f.Helper()
	f.check(maintenance, "EXISTS (SELECT FROM pg_roles WHERE rolname = $1) = $2", name, want)
}

func (f fixture) ensure(db engine.Database) engine.DatabaseState {
	f.Helper()
	state, err := Engine{}.EnsureDatabase(f.Context(), f.cfg, db)
	if err != nil {
		f.Fatal(err)
	}
	return state
}

func (f fixture) ensureFails(db engine.Database, want error) {
	f.Helper()
	if _, err := (Engine{}).EnsureDatabase(f.Context(), f.cfg, db); !errors.Is(err, want) {
		f.Errorf("got error %v, want %v", err, want)
	}
}

func (f fixture) drop(db engine.Database, want bool) {
	f.Helper()
	dropped, err := Engine{}.DropDatabase(f.Context(), f.cfg, db)
	if err != nil {
		f.Fatal(err)
	}
	if dropped != want {
		f.Errorf("got dropped = %t, want %t", dropped, want)
	}
}

func TestCreateDatabase(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		// Quotes must never end an identifier.
		const schema = `odd"; DROP SCHEMA public; --`
		db := database("create")
		db.Encoding, db.Collate, db.CType = "LATIN1", "C", "C"
		db.Schemas = []string{"app", schema}
		db.Extensions = []engine.Extension{{Name: "pg_trgm"}, {Name: "hstore", Schema: "app", Version: "1.8"}}

		// The second call checks that nothing is created twice.
		for range 2 {
			if f.ensure(db).Adopted {
				t.Error("a created database is reported as adopted")
			}
		}
		f.check(maintenance, `(SELECT pg_get_userbyid(datdba) = 'create_owner' AND datcollate = 'C'
			AND pg_encoding_to_char(encoding) = 'LATIN1' FROM pg_database WHERE datname = 'create')`)
		f.check(maintenance, `(SELECT NOT rolcanlogin FROM pg_roles WHERE rolname = 'create_owner')`)
		f.check("create", `(SELECT count(*) = 2 FROM pg_namespace
			WHERE nspname IN ('app', $1) AND pg_get_userbyid(nspowner) = 'create_owner')`, schema)
		f.check("create", `EXISTS (SELECT FROM pg_namespace WHERE nspname = 'public')`)
		f.check("create", `(SELECT array_agg(extname || ':' || extnamespace::regnamespace ORDER BY extname)
			= '{hstore:app,pg_trgm:public}' FROM pg_extension WHERE extname <> 'plpgsql')`)

		if conn, err := server.Connect(t.Context(), pgserver.LimitedUser, "create"); err == nil {
			_ = conn.Close(t.Context())
			t.Error("an unrelated user can connect to the new database")
		}

		// Manual changes are reverted, and additions are applied.
		f.exec("create", `GRANT CONNECT ON DATABASE "create" TO PUBLIC`, `DROP SCHEMA app CASCADE`)
		db.Schemas = append(db.Schemas, "later")
		f.ensure(db)
		f.check("create", `NOT has_database_privilege('public', 'create', 'CONNECT')`)
		f.check("create", `(SELECT count(*) = 2 FROM pg_namespace WHERE nspname IN ('app', 'later'))`)
	})
}

func TestCreateDatabaseAfterCrash(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("crash")
		f.ensure(db)
		// This is what a crash right after the first transaction leaves behind.
		f.exec(maintenance, `DROP DATABASE crash`)
		if f.ensure(db).Adopted {
			t.Error("the database is reported as adopted")
		}
		f.databaseExists("crash", true)
	})
}

func TestAdoptDatabase(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		f.exec(maintenance,
			`CREATE ROLE legacy LOGIN PASSWORD '`+pgserver.Password+`'`,
			`CREATE DATABASE adopt OWNER legacy`,
			`GRANT legacy TO operator`)
		f.exec("adopt", `CREATE TABLE precious AS SELECT 1 AS id`, `ALTER TABLE precious OWNER TO legacy`)

		db := database("adopt")
		f.ensureFails(db, engine.ErrAlreadyExists)
		f.check(maintenance, `(SELECT pg_get_userbyid(datdba) = 'legacy' FROM pg_database WHERE datname = 'adopt')`)
		f.roleExists("adopt_owner", false)
		f.drop(db, false)

		db.Adopt = true
		mismatch := db
		mismatch.Encoding = "LATIN1"
		f.ensureFails(mismatch, engine.ErrMismatch)
		f.roleExists("adopt_owner", false)

		for range 2 {
			if !f.ensure(db).Adopted {
				t.Error("the database is not reported as adopted")
			}
		}
		f.check("adopt", `(SELECT count(*) = 1 FROM precious)`)
		// Running applications must keep working.
		f.check(maintenance, `has_database_privilege('public', 'adopt', 'CONNECT')`)
		legacy, err := server.Connect(t.Context(), "legacy", "adopt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacy.Exec(t.Context(), `CREATE SCHEMA still_allowed`); err != nil {
			t.Errorf("the previous owner lost its rights: %v", err)
		}

		// An open connection means that the database is still in use.
		if _, err := (Engine{}).DropDatabase(t.Context(), f.cfg, db); err == nil {
			t.Error("a database in use was dropped")
		}
		f.databaseExists("adopt", true)
		_ = legacy.Close(t.Context())
		f.drop(db, true)
		f.databaseExists("adopt", false)
	})
}

func TestOwnershipBetweenResources(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		first := database("contested")
		f.ensure(first)

		second := first
		second.ResourceID = "someone-else"
		f.ensureFails(second, engine.ErrAlreadyExists)
		f.drop(second, false)
		f.databaseExists("contested", true)

		second.Adopt = true
		if f.ensure(second).Adopted {
			t.Error("a database that the operator created is reported as adopted")
		}
		// The first resource neither takes it back, even if it may adopt, nor drops it.
		first.PreviouslyOwned, first.Adopt = true, true
		f.ensureFails(first, engine.ErrOwnershipLost)
		f.drop(first, false)
		f.databaseExists("contested", true)
	})
}

func TestDropDatabase(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)

		db := database("dropped")
		f.ensure(db)
		for range 2 {
			f.drop(db, true)
			f.databaseExists("dropped", false)
			f.roleExists("dropped_owner", false)
		}

		// Someone replaced the database by another one with the same name.
		replaced := database("replaced")
		f.ensure(replaced)
		f.exec(maintenance, `DROP DATABASE replaced`, `CREATE DATABASE replaced`)
		f.ensureFails(replaced, engine.ErrAlreadyExists)
		f.drop(replaced, false)
		f.databaseExists("replaced", true)

		// The owner role owns something else.
		shared := database("shared")
		f.ensure(shared)
		f.exec(maintenance, `CREATE DATABASE elsewhere OWNER shared_owner`)
		f.drop(shared, true)
		f.databaseExists("shared", false)
		f.databaseExists("elsewhere", true)
		f.check(maintenance, `coalesce(shobj_description('shared_owner'::regrole, 'pg_authid'), '') = ''`)
	})
}

func TestExistingOwnerRole(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		f.exec(maintenance,
			`CREATE ROLE team NOLOGIN`, `COMMENT ON ROLE team IS 'Ask Alice'`,
			// PostgreSQL 16 and later only let the admin use roles it was made an admin of.
			`GRANT team TO operator WITH ADMIN OPTION`)
		db := database("teamdb")
		db.OwnerRole = "team"
		f.ensureFails(db, engine.ErrAlreadyExists)
		f.databaseExists("teamdb", false)

		db.Adopt = true
		if f.ensure(db).Adopted {
			t.Error("only the role existed, not the database")
		}
		f.check(maintenance, `shobj_description('team'::regrole, 'pg_authid') LIKE 'Ask Alice%owner=id-of-teamdb%'`)

		f.drop(db, true)
		f.databaseExists("teamdb", false)
		f.roleExists("team", true)
		f.check(maintenance, `shobj_description('team'::regrole, 'pg_authid') = 'Ask Alice'`)
	})
}

func TestRefusedDatabases(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		f.exec(maintenance, `CREATE DATABASE a_template IS_TEMPLATE true`)

		login := database("login")
		login.OwnerRole = pgserver.LimitedUser
		for _, db := range []engine.Database{database(maintenance), database("a_template"), login} {
			db.Adopt = true
			f.ensureFails(db, engine.ErrNotAllowed)
			f.drop(db, db.Name == "login")
		}
		f.databaseExists("a_template", true)
		f.roleExists(pgserver.LimitedUser, true)

		refused := database("refused")
		refused.Extensions = []engine.Extension{
			{Name: "pageinspect"}, {Name: "no_such_extension"}, {Name: "earthdistance"}, {Name: "pg_trgm"},
		}
		_, err := Engine{}.EnsureDatabase(t.Context(), f.cfg, refused)
		if !errors.Is(err, engine.ErrExtension) {
			t.Fatalf("got error %v", err)
		}
		for _, want := range []string{
			`"pageinspect"`, "superuser", `"no_such_extension"`, "not available", `"earthdistance"`, "list that one before it",
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q does not mention %q", err, want)
			}
		}
		f.check("refused", `EXISTS (SELECT FROM pg_extension WHERE extname = 'pg_trgm')`)
	})
}

func TestMarker(t *testing.T) {
	m := marker{resourceID: "1234", database: originAdopted, role: originCreated}
	for _, comment := range []string{"", "Ask Alice", "two\nlines"} {
		marked := withMarker(comment, &m)
		if got := parseMarker(marked); got == nil || *got != m {
			t.Errorf("%q: got marker %v", comment, got)
		}
		if got := withMarker(marked, nil); got != comment {
			t.Errorf("got comment %q, want %q", got, comment)
		}
		if again := withMarker(marked, &m); again != marked {
			t.Errorf("marking twice gives %q", again)
		}
	}
}
