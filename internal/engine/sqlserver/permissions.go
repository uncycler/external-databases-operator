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
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	permissionConnect = "CONNECT"
	permissionExecute = "EXECUTE"

	roleReader = "db_datareader"
	roleWriter = "db_datawriter"
	roleDDL    = "db_ddladmin"
)

// administrativeRoles could give a user, or its friends, any permission in a database.
var administrativeRoles = []string{"db_owner", "db_securityadmin", "db_accessadmin", "db_backupoperator"}

// The kinds of securables in sys.database_permissions that the operator can handle.
const (
	classDatabase  = 0
	classObject    = 1
	classSchema    = 3
	classPrincipal = 4
	classType      = 6
)

// The states in sys.database_permissions.
const (
	stateDeny      = "D"
	stateGrant     = "G"
	stateWithGrant = "W"
)

// permission is a row of sys.database_permissions, for one grantee.
type permission struct {
	name string
	// on names the securable, as in ON SCHEMA::[dbo]. It is empty for the database.
	on string
}

type heldPermission struct {
	permission
	state   string
	grantee string
}

// rights is what a user must have in one database.
type rights struct {
	roles       []string
	permissions []permission
	// owner is set for the preset that lets a user keep the schemas it creates.
	owner bool
	// missing lists what the grants refer to but does not exist.
	missing []string
}

func onSchema(name string) string { return " ON SCHEMA::" + identifier(name) }

func onObject(schema, name, column string) string {
	on := " ON OBJECT::" + identifier(schema) + "." + identifier(name)
	if column != "" {
		on += " (" + identifier(column) + ")"
	}
	return on
}

// resolve finds what a user must have in the current database. Names are spelled as the server does, so
// that they can be compared to what the user has.
func (c *conn) resolve(ctx context.Context, user engine.User, database string) (rights, error) {
	want := rights{permissions: []permission{{name: permissionConnect}}}
	for _, a := range user.Access {
		if a.Database != database {
			continue
		}
		if a.Level >= engine.AccessReadOnly {
			want.roles = append(want.roles, roleReader)
		}
		if a.Level >= engine.AccessReadWrite {
			want.roles = append(want.roles, roleWriter)
			want.permissions = append(want.permissions, permission{name: permissionExecute})
		}
		if a.Level >= engine.AccessOwner {
			want.roles = append(want.roles, roleDDL)
			want.owner = true
		}
	}
	for _, role := range user.SQLServerRoles {
		if role.Database != database {
			continue
		}
		name, err := c.checkRole(ctx, role.Role)
		switch {
		case err != nil:
			return rights{}, err
		case name == "":
			want.missing = append(want.missing, fmt.Sprintf("role %s in database %s", role.Role, database))
		case !slices.Contains(want.roles, name):
			want.roles = append(want.roles, name)
		}
	}
	for _, grant := range user.SQLServerGrants {
		if grant.Database != database {
			continue
		}
		on, missing, err := c.securables(ctx, grant)
		if err != nil {
			return rights{}, err
		}
		want.missing = append(want.missing, missing...)
		for _, target := range on {
			for _, name := range grant.Permissions {
				if p := (permission{name, target}); !slices.Contains(want.permissions, p) {
					want.permissions = append(want.permissions, p)
				}
			}
		}
	}
	return want, nil
}

// securables names what a grant is about, and what of it does not exist.
func (c *conn) securables(ctx context.Context, grant engine.SQLServerGrant) (on, missing []string, err error) {
	if grant.Schema == "" {
		return []string{""}, nil, nil
	}
	var schema string
	if err := c.queryRow(ctx, `SELECT COALESCE(SCHEMA_NAME(SCHEMA_ID(@p1)), '')`, grant.Schema).Scan(&schema); err != nil {
		return nil, nil, fmt.Errorf("looking for schema %q: %w", grant.Schema, err)
	}
	if schema == "" {
		return nil, []string{fmt.Sprintf("schema %s in database %s", grant.Schema, grant.Database)}, nil
	}
	if len(grant.Objects) == 0 {
		return []string{onSchema(schema)}, nil, nil
	}
	for _, object := range grant.Objects {
		var name string
		if err := c.queryRow(ctx, `SELECT COALESCE(OBJECT_NAME(OBJECT_ID(@p1)), '')`,
			identifier(schema)+"."+identifier(object)).Scan(&name); err != nil {
			return nil, nil, fmt.Errorf("looking for object %q: %w", object, err)
		}
		if name == "" {
			missing = append(missing, fmt.Sprintf("%s.%s in database %s", grant.Schema, object, grant.Database))
			continue
		}
		on = append(on, onObject(schema, name, ""))
	}
	return on, missing, nil
}

// checkRole returns the name of a role as the server spells it, or nothing when it does not exist. It
// refuses a role that could be used to get more permissions, directly or through another role.
func (c *conn) checkRole(ctx context.Context, role string) (string, error) {
	var name string
	if err := c.queryRow(ctx, `SELECT COALESCE((SELECT name FROM sys.database_principals WHERE type = 'R' AND name = @p1), '')`,
		role).Scan(&name); err != nil {
		return "", fmt.Errorf("looking for role %q: %w", role, err)
	}
	if name == "" {
		return "", nil
	}
	reasons, err := c.strings(ctx, `
		WITH roles AS (
			SELECT principal_id FROM sys.database_principals WHERE type = 'R' AND name = @p1
			UNION ALL
			SELECT m.role_principal_id FROM sys.database_role_members m JOIN roles r ON r.principal_id = m.member_principal_id
		)
		SELECT name COLLATE DATABASE_DEFAULT FROM sys.database_principals WHERE principal_id IN (SELECT principal_id FROM roles)
			AND name IN ('`+strings.Join(administrativeRoles, "', '")+`')
		UNION
		SELECT permission_name COLLATE DATABASE_DEFAULT FROM sys.database_permissions
		WHERE grantee_principal_id IN (SELECT principal_id FROM roles) AND state IN ('G', 'W') AND (
			class = `+fmt.Sprint(classDatabase)+` AND (permission_name IN ('CONTROL', 'ALTER', 'TAKE OWNERSHIP', 'AUTHENTICATE')
				OR permission_name LIKE 'ALTER ANY %' AND permission_name <> 'ALTER ANY SCHEMA')
			OR class = `+fmt.Sprint(classPrincipal)+` AND permission_name <> 'VIEW DEFINITION')`, role)
	if err != nil {
		return "", fmt.Errorf("reading role %q: %w", role, err)
	}
	if len(reasons) > 0 {
		return "", fmt.Errorf("%w members of role %q, because it gives administrative rights: %s",
			engine.ErrNotAllowed, role, strings.Join(reasons, ", "))
	}
	return name, nil
}

// permissionColumns describes the securables of sys.database_permissions p.
const permissionColumns = `p.permission_name, RTRIM(p.state), USER_NAME(p.grantee_principal_id), p.class,
	COALESCE(CASE p.class WHEN 1 THEN OBJECT_SCHEMA_NAME(p.major_id) WHEN 3 THEN SCHEMA_NAME(p.major_id)
		WHEN 4 THEN (SELECT RTRIM(type) FROM sys.database_principals WHERE principal_id = p.major_id)
		WHEN 6 THEN (SELECT SCHEMA_NAME(schema_id) FROM sys.types WHERE user_type_id = p.major_id) END, ''),
	COALESCE(CASE p.class WHEN 1 THEN OBJECT_NAME(p.major_id) WHEN 4 THEN USER_NAME(p.major_id)
		WHEN 6 THEN TYPE_NAME(p.major_id) END, ''),
	COALESCE(CASE WHEN p.class = 1 AND p.minor_id > 0 THEN COL_NAME(p.major_id, p.minor_id) END, ''), p.class_desc`

// readPermissions returns the permissions that match a condition.
func (c *conn) readPermissions(ctx context.Context, condition string, args ...any) ([]heldPermission, error) {
	var held []heldPermission
	err := c.each(ctx, func(rows *sql.Rows) error {
		var p heldPermission
		var class int
		var first, second, column, description string
		if err := rows.Scan(&p.name, &p.state, &p.grantee, &class, &first, &second, &column, &description); err != nil {
			return err
		}
		switch class {
		case classDatabase:
		case classObject:
			p.on = onObject(first, second, column)
		case classSchema:
			p.on = onSchema(first)
		case classPrincipal:
			kind := "USER"
			switch first {
			case "R":
				kind = "ROLE"
			case "A":
				kind = "APPLICATION ROLE"
			}
			p.on = " ON " + kind + "::" + identifier(second)
		case classType:
			p.on = " ON TYPE::" + identifier(first) + "." + identifier(second)
		default:
			return fmt.Errorf("%s has the permission %s on something the operator cannot handle: %s", p.grantee, p.name, description)
		}
		held = append(held, p)
		return nil
	}, `SELECT `+permissionColumns+` FROM sys.database_permissions p WHERE `+condition, args...)
	if err != nil {
		return nil, fmt.Errorf("reading permissions: %w", err)
	}
	return held, nil
}

// syncAccess gives a user of the current database exactly what it must have.
func (c *conn) syncAccess(ctx context.Context, user databaseUser, want rights) error {
	who := identifier(user.name)
	if !want.owner {
		// The owner of a schema can do everything in it, whatever its permissions are.
		if err := c.takeOwned(ctx, user); err != nil {
			return err
		}
	}

	current, err := c.strings(ctx, `SELECT USER_NAME(role_principal_id) FROM sys.database_role_members
		WHERE member_principal_id = @p1`, user.id)
	if err != nil {
		return fmt.Errorf("reading roles: %w", err)
	}
	for _, role := range want.roles {
		if !slices.Contains(current, role) {
			if err := c.exec(ctx, `ALTER ROLE `+identifier(role)+` ADD MEMBER `+who); err != nil {
				return fmt.Errorf("adding to role %q: %w", role, err)
			}
		}
	}
	for _, role := range current {
		if !slices.Contains(want.roles, role) {
			if err := c.exec(ctx, `ALTER ROLE `+identifier(role)+` DROP MEMBER `+who); err != nil {
				return fmt.Errorf("removing from role %q: %w", role, err)
			}
		}
	}

	held, err := c.readPermissions(ctx, `p.grantee_principal_id = @p1`, user.id)
	if err != nil {
		return err
	}
	var granted []permission
	for _, p := range held {
		wanted := slices.Contains(want.permissions, p.permission)
		var statement string
		switch {
		case wanted && p.state == stateGrant:
			granted = append(granted, p.permission)
			continue
		case wanted && p.state == stateWithGrant:
			statement = `REVOKE GRANT OPTION FOR ` + p.name + p.on + ` FROM ` + who + ` CASCADE`
			granted = append(granted, p.permission)
		default:
			statement = `REVOKE ` + p.name + p.on + ` FROM ` + who + ` CASCADE`
		}
		if err := c.exec(ctx, statement); err != nil {
			return fmt.Errorf("revoking %s: %w", p.name+p.on, err)
		}
	}
	for _, p := range want.permissions {
		if slices.Contains(granted, p) {
			continue
		}
		if err := c.exec(ctx, `GRANT `+p.name+p.on+` TO `+who); err != nil {
			return fmt.Errorf("granting %s: %w", p.name+p.on, err)
		}
	}
	return nil
}

// takeOwned gives what a user owns in the current database to dbo, so that the user can lose its rights or
// go away. The server drops the permissions of everyone else on what changes hands, so they are put back.
func (c *conn) takeOwned(ctx context.Context, user databaseUser) error {
	var transfers []string
	if err := c.each(ctx, func(rows *sql.Rows) error {
		var kind, schema, name string
		if err := rows.Scan(&kind, &schema, &name); err != nil {
			return err
		}
		target, owner := identifier(name), "dbo"
		if schema != "" {
			target, owner = identifier(schema)+"."+target, "SCHEMA OWNER"
		}
		transfers = append(transfers, `ALTER AUTHORIZATION ON `+kind+`::`+target+` TO `+owner)
		return nil
	}, `SELECT 'SCHEMA', '', name FROM sys.schemas WHERE principal_id = @p1
		UNION ALL SELECT 'OBJECT', SCHEMA_NAME(schema_id), name FROM sys.objects WHERE principal_id = @p1
		UNION ALL SELECT 'TYPE', SCHEMA_NAME(schema_id), name FROM sys.types WHERE principal_id = @p1
		UNION ALL SELECT 'ROLE', '', name FROM sys.database_principals WHERE type = 'R' AND owning_principal_id = @p1
		ORDER BY 1 DESC, 2, 3`, user.id); err != nil {
		return fmt.Errorf("looking for what the user owns: %w", err)
	}
	if len(transfers) == 0 {
		return nil
	}
	return c.transaction(ctx, func() error {
		held, err := c.readPermissions(ctx, `p.grantee_principal_id <> @p1 AND (
			p.class = 3 AND p.major_id IN (SELECT schema_id FROM sys.schemas WHERE principal_id = @p1)
			OR p.class = 1 AND p.major_id IN (SELECT o.object_id FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
				WHERE @p1 IN (o.principal_id, s.principal_id))
			OR p.class = 6 AND p.major_id IN (SELECT t.user_type_id FROM sys.types t JOIN sys.schemas s ON s.schema_id = t.schema_id
				WHERE @p1 IN (t.principal_id, s.principal_id))
			OR p.class = 4 AND p.major_id IN (SELECT principal_id FROM sys.database_principals
				WHERE type = 'R' AND owning_principal_id = @p1))`, user.id)
		if err != nil {
			return err
		}
		for _, statement := range transfers {
			if err := c.exec(ctx, statement); err != nil {
				return fmt.Errorf("taking over what the user owns: %w", err)
			}
		}
		for _, p := range held {
			statement := `GRANT ` + p.name + p.on + ` TO ` + identifier(p.grantee)
			switch p.state {
			case stateDeny:
				statement = `DENY ` + p.name + p.on + ` TO ` + identifier(p.grantee)
			case stateWithGrant:
				statement += ` WITH GRANT OPTION`
			}
			if err := c.exec(ctx, statement); err != nil {
				return fmt.Errorf("restoring the permissions of others: %w", err)
			}
		}
		return nil
	})
}
