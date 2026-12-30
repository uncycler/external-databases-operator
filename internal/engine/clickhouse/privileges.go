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
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

var (
	// adminPrivileges are what the operator needs for itself.
	adminPrivileges = []string{
		"CREATE USER", "ALTER USER", "DROP USER", "CREATE ROLE", "ALTER ROLE", "DROP ROLE", "ROLE ADMIN", "SHOW ACCESS",
		"KILL QUERY", "CREATE DATABASE", "DROP DATABASE",
	}
	readPrivileges  = []string{"SHOW", "SELECT", "dictGet"}
	writePrivileges = append([]string{"INSERT", "ALTER UPDATE", "ALTER DELETE"}, readPrivileges...)
	// ownerPrivileges leaves out privileges on the database itself, and those that reach files or other servers.
	ownerPrivileges = []string{
		"SHOW", "SELECT", "INSERT", "ALTER", "CREATE TABLE", "CREATE VIEW", "CREATE DICTIONARY",
		"DROP TABLE", "DROP VIEW", "DROP DICTIONARY", "TRUNCATE", "OPTIMIZE", "dictGet",
	}
)

func presetPrivileges(level engine.AccessLevel) []string {
	switch level {
	case engine.AccessReadOnly:
		return readPrivileges
	case engine.AccessReadWrite:
		return writePrivileges
	case engine.AccessOwner:
		return ownerPrivileges
	}
	return nil
}

// scope is what a privilege applies to. The table is empty for a whole database, and both are for everything.
type scope struct{ database, table string }

func (s scope) String() string { return s.pattern("") }

// pattern writes the scope for a statement. The suffix * makes it cover every name that starts the same.
func (s scope) pattern(suffix string) string {
	switch {
	case s.database == "":
		return "*.*"
	case s.table == "":
		return identifier(s.database) + suffix + ".*"
	}
	return identifier(s.database) + "." + identifier(s.table) + suffix
}

// grantRow is a row of system.grants. Its columns depend on the version.
type grantRow struct {
	User          string `json:"user_name"`
	Privilege     string `json:"access_type"`
	Object        string `json:"access_object"`
	Database      string `json:"database"`
	Table         string `json:"table"`
	Column        string `json:"column"`
	PartialRevoke int    `json:"is_partial_revoke"`
	GrantOption   int    `json:"grant_option"`
	Wildcard      int    `json:"is_wildcard"`
}

func (r grantRow) scope() scope { return scope{r.Database, r.Table} }

// readGrants also reads which privileges are parts of others, once.
func (c *client) readGrants(ctx context.Context, condition string) ([]grantRow, error) {
	if c.privileges == nil {
		all, err := rows[struct{ Privilege, Parent string }](ctx, c, `SELECT toString(privilege) AS Privilege,
			ifNull(toString(parent_group), '') AS Parent FROM system.privileges`)
		if err != nil {
			return nil, fmt.Errorf("reading the privileges that exist: %w", err)
		}
		c.privileges = map[string][]string{}
		for _, row := range all {
			c.privileges[row.Parent] = append(c.privileges[row.Parent], row.Privilege)
		}
	}
	result, err := rows[grantRow](ctx, c, `SELECT * FROM system.grants WHERE `+condition)
	if err != nil {
		return nil, fmt.Errorf("reading grants: %w", err)
	}
	return result, nil
}

// expand returns the smallest parts of a privilege.
func (c *client) expand(privilege string) []string {
	parts := c.privileges[privilege]
	if len(parts) == 0 {
		return []string{privilege}
	}
	var result []string
	for _, part := range parts {
		result = append(result, c.expand(part)...)
	}
	return result
}

// administers reports whether a user could change others.
func (c *client) administers(ctx context.Context, name string) (bool, error) {
	grants, err := c.readGrants(ctx, `user_name = `+literal(name)+
		` OR role_name IN (SELECT granted_role_name FROM system.role_grants WHERE user_name = `+literal(name)+`)`)
	if err != nil {
		return false, err
	}
	var management []string
	for _, privilege := range []string{"CREATE USER", "ALTER USER", "DROP USER", "ROLE ADMIN"} {
		management = append(management, c.expand(privilege)...)
	}
	return slices.ContainsFunc(grants, func(row grantRow) bool {
		return row.PartialRevoke == 0 && row.Database == "" &&
			slices.ContainsFunc(c.expand(row.Privilege), func(part string) bool { return slices.Contains(management, part) })
	}), nil
}

// wantedGrants holds the privileges that a user must have.
type wantedGrants struct {
	// scopes keeps the order, so that the statement is always the same.
	scopes     []scope
	privileges map[scope][]string
}

func wanted(user engine.User) wantedGrants {
	w := wantedGrants{privileges: map[scope][]string{}}
	add := func(s scope, privileges []string) {
		if len(privileges) == 0 {
			return
		}
		if _, ok := w.privileges[s]; !ok {
			w.scopes = append(w.scopes, s)
		}
		for _, privilege := range privileges {
			if !slices.Contains(w.privileges[s], privilege) {
				w.privileges[s] = append(w.privileges[s], privilege)
			}
		}
	}
	for _, access := range user.Access {
		add(scope{database: access.Database}, presetPrivileges(access.Level))
	}
	for _, grant := range user.ClickHouseGrants {
		if len(grant.Tables) == 0 {
			add(scope{database: grant.Database}, grant.Privileges)
		}
		for _, table := range grant.Tables {
			add(scope{grant.Database, table}, grant.Privileges)
		}
	}
	return w
}

func (w wantedGrants) statement() string {
	parts := make([]string, len(w.scopes))
	for i, s := range w.scopes {
		parts[i] = strings.Join(w.privileges[s], ", ") + ` ON ` + s.String()
	}
	return strings.Join(parts, ", ")
}

// partsByScope holds the smallest parts of privileges.
type partsByScope map[scope]map[string]bool

func (p partsByScope) add(s scope, parts []string) {
	if p[s] == nil {
		p[s] = map[string]bool{}
	}
	for _, part := range parts {
		p[s][part] = true
	}
}

// covers also looks at the whole database, for a table.
func (p partsByScope) covers(s scope, part string) bool {
	return p[s][part] || p[scope{database: s.database}][part]
}

// wildcardGrant finds names such as shop*, which cover others that start the same. Older versions do
// not mark them in system.grants.
var wildcardGrant = regexp.MustCompile(`[^ .,]\*`)

// syncGrants makes the direct privileges of a user exactly the wanted ones.
func (c *client) syncGrants(ctx context.Context, user engine.User) error {
	who := identifier(user.Name)
	condition := `user_name = ` + literal(user.Name)
	want := wanted(user)
	needed := partsByScope{}
	for s, privileges := range want.privileges {
		for _, privilege := range privileges {
			needed.add(s, c.expand(privilege))
		}
	}

	current, err := c.readGrants(ctx, condition)
	if err != nil {
		return err
	}
	shown, err := c.send(ctx, `SHOW GRANTS FOR `+who+` FORMAT TSVRaw`)
	if err != nil {
		return fmt.Errorf("reading grants: %w", err)
	}
	wildcards := wildcardGrant.Match(shown)

	incomplete := false
	has := partsByScope{}
	for _, row := range current {
		if row.PartialRevoke != 0 {
			incomplete = true // granting again, or revoking what it is an exception of, removes it
			continue
		}
		s, parts := row.scope(), c.expand(row.Privilege)
		plain := row.Wildcard == 0 && row.Column == "" && row.Object == ""
		if plain {
			has.add(s, parts)
		}
		var extra []string
		for _, part := range parts {
			if !plain || row.GrantOption != 0 || !needed.covers(s, part) {
				extra = append(extra, part)
			}
		}
		if len(extra) == 0 && !wildcards {
			continue
		}
		incomplete = true
		if len(extra) == len(parts) || wildcards {
			extra = []string{row.Privilege}
		}
		if err := c.revoke(ctx, who, row, extra, wildcards); err != nil {
			return err
		}
	}
	for s, parts := range needed {
		for part := range parts {
			incomplete = incomplete || !has.covers(s, part)
		}
	}
	if len(want.scopes) == 0 || !incomplete && !c.eachNode() {
		return nil
	}
	if err := c.exec(ctx, `GRANT`+c.onUsers()+` `+want.statement()+` TO `+who); err != nil {
		return fmt.Errorf("granting privileges: %w", err)
	}
	return nil
}

// revoke takes privileges of a row away.
func (c *client) revoke(ctx context.Context, who string, row grantRow, privileges []string, wildcards bool) error {
	targets := make([]string, 0, 2)
	if row.Object != "" {
		targets = append(targets, identifier(row.Object))
	} else {
		targets = append(targets, row.scope().String())
		if wildcards && row.Database != "" {
			targets = append(targets, row.scope().pattern("*"))
		}
	}
	for i, privilege := range privileges {
		if row.Column != "" {
			privileges[i] = privilege + `(` + identifier(row.Column) + `)`
		}
	}
	for _, target := range targets {
		statement := strings.Join(privileges, ` ON `+target+`, `) + ` ON ` + target
		if err := c.exec(ctx, `REVOKE`+c.onUsers()+` `+statement+` FROM `+who); err != nil {
			return fmt.Errorf("revoking %s, which the resource does not list: %w", strings.Join(privileges, ", "), err)
		}
	}
	return nil
}

// syncRoles takes every role away, since the resource cannot give any.
func (c *client) syncRoles(ctx context.Context, name string) error {
	roles, err := rows[struct{ Role string }](ctx, c,
		`SELECT granted_role_name AS Role FROM system.role_grants WHERE user_name = `+literal(name))
	if err != nil {
		return fmt.Errorf("reading the roles of the user: %w", err)
	}
	for _, role := range roles {
		if err := c.exec(ctx, `REVOKE`+c.onUsers()+` `+identifier(role.Role)+` FROM `+identifier(name)); err != nil {
			return fmt.Errorf("taking the role %q away: %w", role.Role, err)
		}
	}
	return nil
}
