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
	"errors"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
)

// identify makes the user log in with its cloud identity only.
func (f fixture) identify(user engine.User) {
	f.Helper()
	f.ensureUser(user)
	if err := (Engine{}).SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Identity: &user.Identity}); err != nil {
		f.Fatal(err)
	}
	f.check(maintenance, `rolpassword IS NULL FROM pg_catalog.pg_authid WHERE rolname = '`+user.Name+`'`)
}

func (f fixture) passwordWorks(user engine.User, database string, want bool) {
	f.Helper()
	cfg := f.cfg
	cfg.Username, cfg.MaintenanceDatabase = user.Name, database
	if err := (Engine{}).CheckLogin(f.Context(), cfg); (err == nil) != want || (!want && !errors.Is(err, engine.ErrAuthentication)) {
		f.Errorf("logging in with a password: %v", err)
	}
}

func TestAWSIAM(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		db := database("iam")
		f.ensure(db)
		user := userOn("iam-user", db, engine.AccessReadOnly)
		f.login(user, db.Name)
		const member = `count(*) = 1 FROM pg_catalog.pg_auth_members m WHERE m.member = '"iam-user"'::regrole
			AND m.roleid = 'rds_iam'::regrole AND NOT m.admin_option`

		withIdentity := user
		withIdentity.AWSIAM = true
		for range 2 {
			f.identify(withIdentity)
			f.check(maintenance, member)
		}
		f.passwordWorks(user, db.Name, false)
		f.exec(maintenance, `REVOKE rds_iam FROM "iam-user"`)
		f.ensureUser(withIdentity)
		f.check(maintenance, member)

		f.login(user, db.Name)
		f.passwordWorks(user, db.Name, true)
	})
}

func TestAWSIAMRefused(t *testing.T) {
	t.Parallel()
	server, err := pgserver.Start(t.Context(), versions()[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	f := newFixture(t, server)
	user := engine.User{Name: "iam", ResourceID: "iam", Identity: engine.Identity{AWSIAM: true}}
	f.exec(maintenance, `REVOKE rds_iam FROM operator`, `ALTER ROLE rds_iam SUPERUSER`)
	if _, err := (Engine{}).EnsureUser(t.Context(), f.cfg, user); err == nil || !strings.Contains(err.Error(), "WITH ADMIN OPTION") {
		t.Errorf("got error %v", err)
	}
	f.exec(maintenance, `DROP ROLE rds_iam`)
	f.ensureUserFails(user, engine.ErrUnsupportedServer)
}

func TestEntraID(t *testing.T) {
	t.Parallel()
	const first, second = "00112233-4455-6677-8899-aabbccddeeff", "10112233-4455-6677-8899-aabbccddeeff"
	server, err := pgserver.StartEntra(t.Context(), versions()[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	f := newFixture(t, server)
	db := database("entra")
	f.ensure(db)
	user := userOn("entra-user", db, engine.AccessOwner)
	conn := f.login(user, db.Name)
	f.allowed(conn, `CREATE TABLE kept (i int)`)
	label := func(want string) {
		t.Helper()
		f.check(maintenance, `coalesce((SELECT label FROM pg_catalog.pg_seclabels WHERE objtype = 'role' AND provider = 'pgaadauth'
			AND objoid = '"entra-user"'::regrole), '') = '`+want+`'`)
	}
	label("")
	for _, id := range []string{first, first, second} {
		user.EntraObjectID = id
		f.identify(user)
		label("aadauth,oid=" + id + ",type=service")
	}
	f.passwordWorks(user, db.Name, false)

	notAdmin := f.cfg
	notAdmin.Username, notAdmin.TLS = pgserver.PlaintextUser, nil
	other := engine.User{Name: "entra-other", ResourceID: "other", Identity: engine.Identity{EntraObjectID: first}}
	if _, err := (Engine{}).EnsureUser(t.Context(), notAdmin, other); err == nil || !strings.Contains(err.Error(), "only a Microsoft Entra admin") {
		t.Errorf("got error %v", err)
	}
	f.roleExists("entra-other", false)

	user.EntraObjectID = ""
	f.login(user, db.Name)
	label("")
	f.passwordWorks(user, db.Name, true)
}

func TestEntraIDElsewhere(t *testing.T) {
	forEachVersion(t, func(t *testing.T, _ string, server *pgserver.Server) {
		f := newFixture(t, server)
		f.ensureUserFails(engine.User{Name: "no-entra", ResourceID: "no-entra",
			Identity: engine.Identity{EntraObjectID: "00112233-4455-6677-8899-aabbccddeeff"}}, engine.ErrUnsupportedServer)
		f.roleExists("no-entra", false)
	})
}
