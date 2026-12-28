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
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

var (
	readPrivileges  = []string{"SELECT", "SHOW VIEW"}
	writePrivileges = append([]string{
		"INSERT", "UPDATE", "DELETE", "CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE",
	}, readPrivileges...)
	ownerPrivileges = append([]string{
		"CREATE", "DROP", "ALTER", "INDEX", "REFERENCES", "CREATE VIEW", "CREATE ROUTINE", "ALTER ROUTINE",
		"TRIGGER", "EVENT",
	}, writePrivileges...)
)

var presets = map[engine.AccessLevel][]string{
	engine.AccessReadOnly:  readPrivileges,
	engine.AccessReadWrite: writePrivileges,
	engine.AccessOwner:     ownerPrivileges,
}

// scope is what a grant applies to. Without a table, it is a whole database, and the server reads its
// name as a pattern.
type scope struct{ database, table string }

func (s scope) String() string {
	if s.table == "" {
		return identifier(s.database) + ".*"
	}
	return identifier(s.database) + "." + identifier(s.table)
}

// wholeDatabase returns the pattern that only matches this database. An underscore would match any
// character, and open other databases.
func wholeDatabase(name string) scope {
	return scope{database: strings.NewReplacer(`\`, `\\`, `_`, `\_`, `%`, `\%`).Replace(name)}
}

type privilege struct {
	scope
	name      string
	grantable bool
}

func (c *conn) privileges(ctx context.Context, query string, args ...any) ([]privilege, error) {
	rows, err := c.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []privilege
	for rows.Next() {
		var p privilege
		if err := rows.Scan(&p.database, &p.table, &p.name, &p.grantable); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

// syncPrivileges gives the user exactly the requested privileges. It returns the tables that do not
// exist yet.
func (c *conn) syncPrivileges(ctx context.Context, user engine.User) (missing []string, err error) {
	want := map[scope]map[string]bool{}
	add := func(s scope, privileges []string) {
		if want[s] == nil {
			want[s] = map[string]bool{}
		}
		for _, name := range privileges {
			want[s][name] = true
		}
	}
	for _, access := range user.Access {
		if privileges := presets[access.Level]; len(privileges) > 0 {
			add(wholeDatabase(c.databaseName(access.Database)), privileges)
		}
	}
	for _, grant := range user.MySQLGrants {
		database := c.databaseName(grant.Database)
		if len(grant.Tables) == 0 {
			add(wholeDatabase(database), grant.Privileges)
		}
		for _, table := range grant.Tables {
			table = c.databaseName(table)
			var exists bool
			if err := c.QueryRowContext(ctx, `SELECT COUNT(*) > 0 FROM information_schema.tables
				WHERE table_schema = ? AND table_name = ?`, database, table).Scan(&exists); err != nil {
				return nil, fmt.Errorf("looking for table %q: %w", table, err)
			}
			if !exists {
				missing = append(missing, fmt.Sprintf("table %q in database %q", table, database))
				continue
			}
			add(scope{database, table}, grant.Privileges)
		}
	}

	who := account{user.Name, anyHost}
	if err := c.revokeOthers(ctx, who); err != nil {
		return nil, err
	}
	current, err := c.privileges(ctx, `
		SELECT table_schema, '', privilege_type, FALSE FROM information_schema.schema_privileges WHERE grantee = ?
		UNION ALL
		SELECT table_schema, table_name, privilege_type, FALSE FROM information_schema.table_privileges WHERE grantee = ?`,
		who.String(), who.String())
	if err != nil {
		return nil, fmt.Errorf("reading privileges: %w", err)
	}
	extra := map[scope]map[string]bool{}
	for _, p := range current {
		if want[p.scope][p.name] {
			delete(want[p.scope], p.name)
			continue
		}
		if p.name == "USAGE" {
			continue // means none
		}
		if extra[p.scope] == nil {
			extra[p.scope] = map[string]bool{}
		}
		extra[p.scope][p.name] = true
	}
	for _, s := range sortedScopes(extra) {
		if _, err := c.ExecContext(ctx, fmt.Sprintf(`REVOKE %s ON %s FROM %s`, list(extra[s]), s, who)); err != nil {
			return nil, fmt.Errorf("revoking privileges on %s: %w", s, err)
		}
	}
	for _, s := range sortedScopes(want) {
		if len(want[s]) == 0 {
			continue
		}
		if _, err := c.ExecContext(ctx, fmt.Sprintf(`GRANT %s ON %s TO %s`, list(want[s]), s, who)); err != nil {
			return nil, fmt.Errorf("granting privileges on %s: %w", s, err)
		}
	}
	return missing, nil
}

// revokeOthers removes roles, and kinds of privileges that the operator never grants: on the server, on
// columns, on routines, and the right to pass privileges on. The last three can only be removed together
// with all others, which syncPrivileges then grants again.
func (c *conn) revokeOthers(ctx context.Context, who account) error {
	rolesQuery := `SELECT CONCAT(QUOTE(from_user), '@', QUOTE(from_host)) FROM mysql.role_edges
		WHERE to_user = ? AND to_host = ?`
	if c.mariaDB {
		rolesQuery = `SELECT Role FROM mysql.roles_mapping WHERE User = ? AND Host = ?`
	}
	roles, err := c.strings(ctx, rolesQuery, who.user, who.host)
	if err != nil {
		return fmt.Errorf("reading roles: %w", err)
	}
	// MariaDB removes roles along with all privileges below. Taking away a single role would need the right
	// to administer it.
	if !c.mariaDB {
		for _, role := range roles {
			_, err := c.ExecContext(ctx, fmt.Sprintf(`REVOKE %s FROM %s`, role, who))
			if hasCode(err, codeSpecificAccessDenied) {
				return fmt.Errorf("the user has the role %s, which the operator may not remove: "+
					"run REVOKE %s FROM %s, or grant ROLE_ADMIN to the operator", role, role, who)
			}
			if err != nil {
				return fmt.Errorf("removing the user from role %s: %w", role, err)
			}
		}
	}

	var others bool
	grantee := who.String()
	if err := c.QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM information_schema.user_privileges
			WHERE grantee = ? AND (privilege_type <> 'USAGE' OR is_grantable = 'YES'))
		OR EXISTS (SELECT 1 FROM information_schema.schema_privileges WHERE grantee = ? AND is_grantable = 'YES')
		OR EXISTS (SELECT 1 FROM information_schema.table_privileges WHERE grantee = ? AND is_grantable = 'YES')
		OR EXISTS (SELECT 1 FROM information_schema.column_privileges WHERE grantee = ?)
		OR EXISTS (SELECT 1 FROM mysql.procs_priv WHERE User = ? AND Host = ?)`,
		grantee, grantee, grantee, grantee, who.user, who.host).Scan(&others); err != nil {
		return fmt.Errorf("reading privileges: %w", err)
	}
	if others || (c.mariaDB && len(roles) > 0) {
		if _, err := c.ExecContext(ctx, `REVOKE ALL PRIVILEGES, GRANT OPTION FROM `+grantee); err != nil {
			return fmt.Errorf("revoking privileges: %w", err)
		}
	}
	return nil
}

func list(privileges map[string]bool) string {
	return strings.Join(slices.Sorted(maps.Keys(privileges)), ", ")
}

func sortedScopes(m map[scope]map[string]bool) []scope {
	return slices.SortedFunc(maps.Keys(m), func(a, b scope) int { return strings.Compare(a.String(), b.String()) })
}
