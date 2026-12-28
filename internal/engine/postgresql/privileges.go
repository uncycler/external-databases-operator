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
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	objectDatabase = "Database"
	objectSchema   = "Schema"
	objectTable    = "Table"
	objectSequence = "Sequence"
	objectFunction = "Function"

	privilegeConnect = "CONNECT"
	privilegeUsage   = "USAGE"
	privilegeSelect  = "SELECT"
)

// presets are the privileges on all objects of a database. Owners are members of the owner role
// instead.
var presets = map[engine.AccessLevel]map[string][]string{
	engine.AccessConnect: {objectDatabase: {privilegeConnect}},
	engine.AccessReadOnly: {
		objectDatabase: {privilegeConnect},
		objectSchema:   {privilegeUsage},
		objectTable:    {privilegeSelect},
		objectSequence: {privilegeSelect},
	},
	engine.AccessReadWrite: {
		objectDatabase: {privilegeConnect, "TEMPORARY"},
		objectSchema:   {privilegeUsage},
		objectTable:    {privilegeSelect, "INSERT", "UPDATE", "DELETE"},
		objectSequence: {privilegeSelect, "UPDATE", privilegeUsage},
	},
	engine.AccessOwner: {objectDatabase: {privilegeConnect}},
}

// defaultObjects maps the object types of pg_default_acl to their keyword and object type.
var defaultObjects = map[string]struct{ keyword, objectType string }{
	"n": {"SCHEMAS", objectSchema},
	"r": {"TABLES", objectTable},
	"S": {"SEQUENCES", objectSequence},
	"f": {"ROUTINES", objectFunction},
	"T": {"TYPES", ""},
}

// object is something that privileges can be granted on.
type object struct {
	Type, Schema, Name string
	// Target is the object as written in a GRANT statement, already quoted.
	Target string
	// Privileges the user has now. A star follows those it can pass on to others.
	Privileges []string
}

// futureObjects are the privileges that objects get when Creator creates them.
type futureObjects struct {
	Creator    string
	Schema     string // empty for all schemas
	ObjectType string // key of defaultObjects
}

// privileges computes what one user should have in one database.
type privileges struct {
	user   string
	access *engine.DatabaseAccess // nil when the user should have nothing
	grants []engine.PostgreSQLGrant
}

func (p privileges) onObject(o object) map[string]bool {
	want := map[string]bool{}
	if p.access == nil {
		return want
	}
	for _, privilege := range presets[p.access.Level][o.Type] {
		want[privilege] = true
	}
	for _, g := range p.grants {
		if g.ObjectType == o.Type && g.Schema == o.Schema && (len(g.Objects) == 0 || slices.Contains(g.Objects, o.Name)) {
			for _, privilege := range g.Privileges {
				want[privilege] = true
			}
		}
	}
	return want
}

// onFuture only covers what the owner role creates. Objects of other roles get their privileges at
// the next check.
func (p privileges) onFuture() map[futureObjects]map[string]bool {
	want := map[futureObjects]map[string]bool{}
	if p.access == nil {
		return want
	}
	add := func(schema, objectType string, names []string) {
		for key, o := range defaultObjects {
			if o.objectType != objectType || len(names) == 0 {
				continue
			}
			future := futureObjects{Creator: p.access.OwnerRole, Schema: schema, ObjectType: key}
			if want[future] == nil {
				want[future] = map[string]bool{}
			}
			for _, name := range names {
				want[future][name] = true
			}
		}
	}
	for objectType, names := range presets[p.access.Level] {
		add("", objectType, names)
	}
	for _, g := range p.grants {
		if g.ObjectType != objectSchema && len(g.Objects) == 0 {
			add(g.Schema, g.ObjectType, g.Privileges)
		}
	}
	return want
}

// missing lists the schemas and objects that grants name but do not exist.
func (p privileges) missing(database string, objects []object) []string {
	exists := map[[3]string]bool{}
	for _, o := range objects {
		exists[[3]string{o.Type, o.Schema, o.Name}] = true
	}
	var missing []string
	for _, g := range p.grants {
		if !exists[[3]string{objectSchema, g.Schema, ""}] {
			missing = append(missing, fmt.Sprintf("schema %s.%s", database, g.Schema))
			continue
		}
		for _, name := range g.Objects {
			if !exists[[3]string{g.ObjectType, g.Schema, name}] {
				missing = append(missing, fmt.Sprintf("%s %s.%s.%s", strings.ToLower(g.ObjectType), database, g.Schema, name))
			}
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

// syncPrivileges makes the privileges of a user in one database exactly the requested ones, and
// returns the objects that do not exist.
func syncPrivileges(
	ctx context.Context, cfg engine.Config, database string, user engine.User, oid uint32,
) ([]string, error) {
	want := privileges{user: user.Name}
	for _, access := range user.Access {
		if access.Database == database {
			want.access = &access
		}
	}
	for _, g := range user.PostgreSQLGrants {
		if g.Database == database {
			want.grants = append(want.grants, g)
		}
	}

	conn, err := connect(ctx, cfg, database)
	if err != nil {
		return nil, err
	}
	defer closeConn(ctx, conn)

	var missing []string
	err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		statements, objects, err := want.statements(ctx, tx, oid)
		if err != nil {
			return err
		}
		missing = want.missing(database, objects)
		for _, sql := range statements {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return fmt.Errorf("%s: %w", sql, err)
			}
		}
		if len(statements) == 0 {
			return nil
		}
		// PostgreSQL only warns when the admin may not grant or revoke something.
		remaining, _, err := want.statements(ctx, tx, oid)
		if err != nil {
			return err
		}
		if len(remaining) > 0 {
			return fmt.Errorf("the admin account may not run: %s", remaining[0])
		}
		return nil
	})
	return missing, err
}

// currentPrivileges is a subquery that lists the privileges of role $1 in an ACL.
func currentPrivileges(acl string) string {
	return `ARRAY(SELECT a.privilege_type || CASE WHEN a.is_grantable THEN '*' ELSE '' END
		FROM pg_catalog.aclexplode(` + acl + `) a WHERE a.grantee = $1)`
}

const userSchemas = `n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'`

// Owners have every right on their objects anyway, so what the user owns is left out.
var objectsQuery = `
	SELECT 'Database', '', '', pg_catalog.format('DATABASE %I', datname), ` + currentPrivileges("datacl") + `
	FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database() AND datdba <> $1
	UNION ALL
	SELECT 'Schema', n.nspname::text, '', pg_catalog.format('SCHEMA %I', n.nspname), ` + currentPrivileges("n.nspacl") + `
	FROM pg_catalog.pg_namespace n WHERE ` + userSchemas + ` AND n.nspowner <> $1
	UNION ALL
	SELECT CASE c.relkind WHEN 'S' THEN 'Sequence' ELSE 'Table' END, n.nspname::text, c.relname::text,
		pg_catalog.format('%s %I.%I', CASE c.relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, n.nspname, c.relname),
		` + currentPrivileges("c.relacl") + `
	FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	WHERE ` + userSchemas + ` AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') AND c.relowner <> $1
	UNION ALL
	SELECT 'Function', n.nspname::text, p.proname::text,
		pg_catalog.format('ROUTINE %I.%I(%s)', n.nspname, p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid)),
		` + currentPrivileges("p.proacl") + `
	FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
	WHERE ` + userSchemas + ` AND p.proowner <> $1`

var columnsQuery = `
	SELECT pg_catalog.format('REVOKE ALL (%I) ON TABLE %I.%I FROM %I CASCADE', a.attname, n.nspname, c.relname, $2::text)
	FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
	WHERE a.attacl IS NOT NULL AND c.relowner <> $1 AND ` + userSchemas + `
		AND EXISTS (SELECT FROM pg_catalog.aclexplode(a.attacl) x WHERE x.grantee = $1)`

var futureQuery = `
	SELECT r.rolname::text, coalesce(n.nspname::text, ''), d.defaclobjtype::text, ` + currentPrivileges("d.defaclacl") + `
	FROM pg_catalog.pg_default_acl d JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole
		LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace
	WHERE d.defaclrole <> $1`

// statements returns what must run to give the user exactly the requested privileges.
func (p privileges) statements(ctx context.Context, tx pgx.Tx, oid uint32) ([]string, []object, error) {
	grantee := pgx.Identifier{p.user}.Sanitize()

	// Column privileges cannot be requested, so all of them are manual changes.
	rows, _ := tx.Query(ctx, columnsQuery, oid, p.user)
	statements, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, fmt.Errorf("reading column privileges: %w", err)
	}

	rows, _ = tx.Query(ctx, objectsQuery, oid)
	objects, err := pgx.CollectRows(rows, pgx.RowToStructByPos[object])
	if err != nil {
		return nil, nil, fmt.Errorf("reading privileges: %w", err)
	}
	for _, o := range objects {
		statements = append(statements, difference(p.onObject(o), o.Privileges, "", o.Target, grantee)...)
	}

	type current struct {
		futureObjects
		Privileges []string
	}
	rows, _ = tx.Query(ctx, futureQuery, oid)
	future, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c current, err error) {
		err = row.Scan(&c.Creator, &c.Schema, &c.ObjectType, &c.Privileges)
		return c, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("reading default privileges: %w", err)
	}
	want := p.onFuture()
	has := map[futureObjects][]string{}
	for _, c := range future {
		if _, known := defaultObjects[c.ObjectType]; known && len(c.Privileges) > 0 {
			has[c.futureObjects] = c.Privileges
			if want[c.futureObjects] == nil {
				want[c.futureObjects] = map[string]bool{}
			}
		}
	}
	for key, names := range want {
		prefix := "ALTER DEFAULT PRIVILEGES FOR ROLE " + pgx.Identifier{key.Creator}.Sanitize() + " "
		if key.Schema != "" {
			// A schema that does not exist yet is reported as missing.
			if !slices.ContainsFunc(objects, func(o object) bool { return o.Type == objectSchema && o.Schema == key.Schema }) &&
				len(has[key]) == 0 {
				continue
			}
			prefix += "IN SCHEMA " + pgx.Identifier{key.Schema}.Sanitize() + " "
		}
		statements = append(statements,
			difference(names, has[key], prefix, defaultObjects[key.ObjectType].keyword, grantee)...)
	}
	return statements, objects, nil
}

// difference returns the statements that turn the current privileges into the wanted ones. All names
// come from PostgreSQL itself or from the enumeration in the API, so they need no quoting.
func difference(want map[string]bool, current []string, prefix, target, grantee string) []string {
	var statements, revoke, restrict []string
	missing := map[string]bool{}
	for name := range want {
		missing[name] = true
	}
	for _, c := range current {
		name, grantable := strings.CutSuffix(c, "*")
		switch {
		case !want[name]:
			revoke = append(revoke, name)
		case grantable:
			restrict = append(restrict, name)
		}
		delete(missing, name)
	}
	if len(revoke) > 0 {
		slices.Sort(revoke)
		statements = append(statements, fmt.Sprintf("%sREVOKE %s ON %s FROM %s CASCADE",
			prefix, strings.Join(slices.Compact(revoke), ", "), target, grantee))
	}
	if len(restrict) > 0 {
		slices.Sort(restrict)
		statements = append(statements, fmt.Sprintf("%sREVOKE GRANT OPTION FOR %s ON %s FROM %s CASCADE",
			prefix, strings.Join(slices.Compact(restrict), ", "), target, grantee))
	}
	if len(missing) > 0 {
		statements = append(statements, fmt.Sprintf("%sGRANT %s ON %s TO %s",
			prefix, strings.Join(sortedKeys(missing), ", "), target, grantee))
	}
	return statements
}
