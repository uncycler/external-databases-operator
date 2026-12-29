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
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	codeDependentObjects = "2BP01"

	originCreated = "created"
	originAdopted = "adopted"
)

// marker is stored in the comment of the owner role. It is written in the same transaction that
// creates or adopts the role, before the database is touched. Ownership therefore survives a crash
// at any point, and does not depend on the status of the Kubernetes resource.
type marker struct {
	resourceID string
	// database and role record whether each existed before the operator managed it.
	database, role string
}

var markerPattern = regexp.MustCompile(
	`external-databases-operator: owner=(\S+) database=(created|adopted) role=(created|adopted)`)

func parseMarker(comment string) *marker {
	m := markerPattern.FindStringSubmatch(comment)
	if m == nil {
		return nil
	}
	return &marker{resourceID: m[1], database: m[2], role: m[3]}
}

// withMarker replaces the marker in comment, and keeps any other text. A nil marker removes it.
func withMarker(comment string, m *marker) string {
	rest := strings.TrimSpace(markerPattern.ReplaceAllString(comment, ""))
	if m == nil {
		return rest
	}
	text := fmt.Sprintf("external-databases-operator: owner=%s database=%s role=%s", m.resourceID, m.database, m.role)
	return strings.TrimSpace(rest + "\n" + text)
}

type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// execf runs a statement that cannot take parameters. The server quotes the arguments, with %I for
// identifiers and %L for literals.
func execf(ctx context.Context, q querier, format string, args ...string) error {
	var sql string
	err := q.QueryRow(ctx, `SELECT pg_catalog.format($1::text, VARIADIC $2::text[])`, format, args).Scan(&sql)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, sql)
	return err
}

type databaseInfo struct {
	exists         bool
	owner          string
	ownerSuperuser bool
	template       bool
	encodingOK     bool
	collate, ctype string
	publicConnect  bool
}

type roleInfo struct {
	exists     bool
	privileged bool // can log in or is a superuser
	comment    string
	marker     *marker
}

func readDatabase(ctx context.Context, q querier, db engine.Database) (databaseInfo, error) {
	info := databaseInfo{exists: true}
	err := q.QueryRow(ctx, `
		SELECT r.rolname, r.rolsuper, d.datistemplate, d.datcollate, d.datctype,
			$2::text = '' OR d.encoding = pg_catalog.pg_char_to_encoding($2::text),
			pg_catalog.has_database_privilege('public', d.oid, 'CONNECT, TEMPORARY')
		FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid = d.datdba
		WHERE d.datname = $1`, db.Name, db.Encoding,
	).Scan(&info.owner, &info.ownerSuperuser, &info.template, &info.collate, &info.ctype,
		&info.encodingOK, &info.publicConnect)
	if errors.Is(err, pgx.ErrNoRows) {
		return databaseInfo{}, nil
	}
	if err != nil {
		return databaseInfo{}, fmt.Errorf("reading database: %w", err)
	}
	return info, nil
}

func readRole(ctx context.Context, q querier, name string) (roleInfo, error) {
	info := roleInfo{exists: true}
	err := q.QueryRow(ctx, `
		SELECT rolcanlogin OR rolsuper, coalesce(pg_catalog.shobj_description(oid, 'pg_authid'), '')
		FROM pg_catalog.pg_roles WHERE rolname = $1`, name,
	).Scan(&info.privileged, &info.comment)
	if errors.Is(err, pgx.ErrNoRows) {
		return roleInfo{}, nil
	}
	if err != nil {
		return roleInfo{}, fmt.Errorf("reading owner role: %w", err)
	}
	info.marker = parseMarker(info.comment)
	return info, nil
}

// planMarker decides whether the resource may manage the database, and returns the marker that the
// owner role must carry. It only looks at what it is given, and changes nothing.
func planMarker(db engine.Database, database databaseInfo, role roleInfo) (marker, error) {
	databaseOwned := database.exists && role.exists && database.owner == db.OwnerRole
	want := marker{resourceID: db.ResourceID, database: originCreated, role: originCreated}

	switch {
	case database.template:
		return marker{}, fmt.Errorf("%w template database %q", engine.ErrNotAllowed, db.Name)
	case role.exists && role.marker == nil && role.privileged:
		return marker{}, fmt.Errorf("%w role %q as an owner, because it can log in or is a superuser",
			engine.ErrNotAllowed, db.OwnerRole)
	case role.marker != nil && role.marker.resourceID == db.ResourceID:
		want = *role.marker
		if !database.exists {
			want.database = originCreated
		}
		// Either an adoption was interrupted, or someone replaced the database or its owner.
		if database.exists && !databaseOwned {
			if !db.Adopt {
				return marker{}, fmt.Errorf("database %q %w and belongs to %q",
					db.Name, engine.ErrAlreadyExists, database.owner)
			}
			want.database = originAdopted
		}
		return want, nil
	case role.marker != nil && db.PreviouslyOwned:
		return marker{}, fmt.Errorf("database %q is %w (ID %s)",
			db.Name, engine.ErrOwnershipLost, role.marker.resourceID)
	}

	if !db.Adopt {
		if database.exists {
			return marker{}, fmt.Errorf("database %q %w", db.Name, engine.ErrAlreadyExists)
		}
		if role.exists {
			return marker{}, fmt.Errorf("owner role %q %w", db.OwnerRole, engine.ErrAlreadyExists)
		}
	}
	if role.marker != nil {
		want.role = role.marker.role
	} else if role.exists {
		want.role = originAdopted
	}
	if database.exists {
		want.database = originAdopted
		if databaseOwned && role.marker != nil {
			want.database = role.marker.database
		}
	}
	return want, nil
}

func checkSettings(db engine.Database, info databaseInfo) error {
	var differences []string
	if !info.encodingOK {
		differences = append(differences, "encoding")
	}
	if db.Collate != "" && db.Collate != info.collate {
		differences = append(differences, fmt.Sprintf("collate (is %q)", info.collate))
	}
	if db.CType != "" && db.CType != info.ctype {
		differences = append(differences, fmt.Sprintf("ctype (is %q)", info.ctype))
	}
	if len(differences) > 0 {
		return fmt.Errorf("%w from existing database %q and cannot be changed: %s",
			engine.ErrMismatch, db.Name, strings.Join(differences, ", "))
	}
	return nil
}

// EnsureDatabase implements engine.Engine.
func (Engine) EnsureDatabase(
	ctx context.Context, cfg engine.Config, db engine.Database,
) (engine.DatabaseState, error) {
	if db.Name == cfg.MaintenanceDatabase {
		return engine.DatabaseState{}, fmt.Errorf("%w database %q, because the operator connects to it",
			engine.ErrNotAllowed, db.Name)
	}
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	defer closeConn(ctx, conn)

	database, err := readDatabase(ctx, conn, db)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	role, err := readRole(ctx, conn, db.OwnerRole)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	want, err := planMarker(db, database, role)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	if database.exists {
		if err := checkSettings(db, database); err != nil {
			return engine.DatabaseState{}, err
		}
	}

	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		return ensureOwnerRole(ctx, tx, db.OwnerRole, role, want)
	}); err != nil {
		return engine.DatabaseState{}, err
	}

	switch {
	case !database.exists:
		if err := createDatabase(ctx, conn, db); err != nil {
			return engine.DatabaseState{}, err
		}
		database.publicConnect = true
	case database.owner != db.OwnerRole:
		if err := changeOwner(ctx, conn, db, database); err != nil {
			return engine.DatabaseState{}, err
		}
	}

	// By default every role of the server can connect to a new database. Adopted databases keep
	// their settings, since existing applications may depend on them.
	if want.database == originCreated && database.publicConnect {
		if err := execf(ctx, conn, `REVOKE ALL ON DATABASE %I FROM PUBLIC`, db.Name); err != nil {
			return engine.DatabaseState{}, fmt.Errorf("revoking public access: %w", err)
		}
	}

	if err := ensureContents(ctx, cfg, db); err != nil {
		return engine.DatabaseState{}, err
	}
	return engine.DatabaseState{Adopted: want.database == originAdopted}, nil
}

// ensureOwnerRole creates or marks the owner role, and makes the admin a member of it.
func ensureOwnerRole(ctx context.Context, q querier, name string, role roleInfo, want marker) error {
	if !role.exists {
		if err := execf(ctx, q, `CREATE ROLE %I NOLOGIN`, name); err != nil {
			return fmt.Errorf("creating owner role: %w", err)
		}
	}
	if role.marker == nil || *role.marker != want {
		if err := execf(ctx, q, `COMMENT ON ROLE %I IS %L`, name, withMarker(role.comment, &want)); err != nil {
			return fmt.Errorf("marking owner role: %w", err)
		}
	}

	// An admin that is not a superuser needs this to create databases for the role, and to work on
	// what the role owns.
	return joinRole(ctx, q, name)
}

// joinRole gives the admin the rights of a role. Since PostgreSQL 16, creating a role no longer
// implies that.
func joinRole(ctx context.Context, q querier, name string) error {
	version, err := serverVersion(ctx, q)
	if err != nil {
		return err
	}
	privilege, options := privilegeUsage, ``
	if version >= 160000 {
		privilege, options = `SET`, ` WITH INHERIT TRUE, SET TRUE`
	}
	var member bool
	if err := q.QueryRow(ctx, `
		SELECT pg_catalog.pg_has_role(current_user, $1::name, 'USAGE')
			AND pg_catalog.pg_has_role(current_user, $1::name, $2)`, name, privilege,
	).Scan(&member); err != nil {
		return fmt.Errorf("checking membership of role %q: %w", name, err)
	}
	if member {
		return nil
	}
	if err := execf(ctx, q, `GRANT %I TO CURRENT_USER`+options, name); err != nil {
		return fmt.Errorf("joining role %q: %w", name, err)
	}
	return nil
}

func createDatabase(ctx context.Context, q querier, db engine.Database) error {
	// template0 accepts every encoding and locale. Unlike template1, nobody can be connected to it,
	// which would make the statement fail.
	sql, args := `CREATE DATABASE %I OWNER %I TEMPLATE template0`, []string{db.Name, db.OwnerRole}
	for _, option := range []struct{ keyword, value string }{
		{"ENCODING", db.Encoding}, {"LC_COLLATE", db.Collate}, {"LC_CTYPE", db.CType},
	} {
		if option.value != "" {
			sql += " " + option.keyword + " %L"
			args = append(args, option.value)
		}
	}
	if err := execf(ctx, q, sql, args...); err != nil {
		return fmt.Errorf("creating database: %w", err)
	}
	return nil
}

// changeOwner finishes an adoption.
func changeOwner(ctx context.Context, q querier, db engine.Database, database databaseInfo) error {
	// Applications that log in as the previous owner keep the rights they had. Superusers do not
	// need them.
	if !database.ownerSuperuser {
		var isAdmin bool
		if err := q.QueryRow(ctx, `SELECT current_user = $1::name`, database.owner).Scan(&isAdmin); err != nil {
			return fmt.Errorf("reading admin role: %w", err)
		}
		if !isAdmin {
			if err := execf(ctx, q, `GRANT %I TO %I`, db.OwnerRole, database.owner); err != nil {
				return fmt.Errorf("keeping the rights of previous owner %q: %w", database.owner, err)
			}
		}
	}
	if err := execf(ctx, q, `ALTER DATABASE %I OWNER TO %I`, db.Name, db.OwnerRole); err != nil {
		return fmt.Errorf("taking the database over from %q: %w", database.owner, err)
	}
	return nil
}

// ensureContents creates schemas and extensions, which needs a connection to the database itself.
func ensureContents(ctx context.Context, cfg engine.Config, db engine.Database) error {
	if len(db.Schemas) == 0 && len(db.Extensions) == 0 {
		return nil
	}
	conn, err := connect(ctx, cfg, db.Name)
	if err != nil {
		return err
	}
	defer closeConn(ctx, conn)

	for _, schema := range db.Schemas {
		var exists bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname = $1)`, schema,
		).Scan(&exists); err != nil {
			return fmt.Errorf("reading schema %q: %w", schema, err)
		}
		if exists {
			continue
		}
		if err := execf(ctx, conn, `CREATE SCHEMA %I AUTHORIZATION %I`, schema, db.OwnerRole); err != nil {
			return fmt.Errorf("creating schema %q: %w", schema, err)
		}
	}
	// One that the server refuses must not keep the others from being installed.
	var problems []error
	for _, extension := range db.Extensions {
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			return ensureExtension(ctx, tx, extension)
		})
		if conn.IsClosed() {
			return fmt.Errorf("installing extension %q: %w", extension.Name, err)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("%w: %q: %w", engine.ErrExtension, extension.Name, explainExtension(err)))
		}
	}
	return errors.Join(problems...)
}

// explainExtension adds what the admin of the server can do about it.
func explainExtension(err error) error {
	refused, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return err
	}
	switch {
	case strings.HasPrefix(refused.Message, "required extension"):
		return fmt.Errorf("%w: list that one before it", err)
	case refused.Hint != "":
		return fmt.Errorf("%w: %s", err, refused.Hint)
	case refused.Detail != "":
		return fmt.Errorf("%w: %s", err, refused.Detail)
	}
	return err
}

func ensureExtension(ctx context.Context, tx pgx.Tx, extension engine.Extension) error {
	var installed string
	err := tx.QueryRow(ctx,
		`SELECT extversion FROM pg_catalog.pg_extension WHERE extname = $1`, extension.Name).Scan(&installed)
	if err == nil {
		if extension.Version == "" || extension.Version == installed {
			return nil
		}
		return execf(ctx, tx, `ALTER EXTENSION %I UPDATE TO %I`, extension.Name, extension.Version)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}

	sql, args := `CREATE EXTENSION %I`, []string{extension.Name}
	if extension.Schema != "" {
		sql += ` SCHEMA %I`
		args = append(args, extension.Schema)
	} else if _, err := tx.Exec(ctx, `SET LOCAL search_path = public`); err != nil {
		// Extensions that do not choose a schema go to the first one of the search path.
		return err
	}
	if extension.Version != "" {
		sql += ` VERSION %I`
		args = append(args, extension.Version)
	}
	return execf(ctx, tx, sql, args...)
}

// DropDatabase implements engine.Engine.
func (Engine) DropDatabase(ctx context.Context, cfg engine.Config, db engine.Database) (bool, error) {
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return false, err
	}
	defer closeConn(ctx, conn)

	database, err := readDatabase(ctx, conn, db)
	if err != nil {
		return false, err
	}
	role, err := readRole(ctx, conn, db.OwnerRole)
	if err != nil {
		return false, err
	}
	if role.marker == nil || role.marker.resourceID != db.ResourceID {
		return !database.exists, nil
	}

	// Someone may have replaced the database, or given it to another role.
	owned := database.exists && database.owner == db.OwnerRole && !database.template
	if owned {
		// Without FORCE, this fails while anyone is connected, which means it is still in use.
		if err := execf(ctx, conn, `DROP DATABASE %I`, db.Name); err != nil {
			return false, fmt.Errorf("dropping database: %w", err)
		}
	}
	if err := releaseOwnerRole(ctx, conn, db.OwnerRole, role); err != nil {
		return false, err
	}
	return owned || !database.exists, nil
}

// releaseOwnerRole drops the owner role if the operator created it. A role that existed before, or
// that still owns something elsewhere, only loses its marker.
func releaseOwnerRole(ctx context.Context, q querier, name string, role roleInfo) error {
	if role.marker.role == originCreated {
		err := execf(ctx, q, `DROP ROLE %I`, name)
		if err == nil {
			return nil
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != codeDependentObjects {
			return fmt.Errorf("dropping owner role: %w", err)
		}
	}
	if err := execf(ctx, q, `COMMENT ON ROLE %I IS %L`, name, withMarker(role.comment, nil)); err != nil {
		return fmt.Errorf("releasing owner role: %w", err)
	}
	return nil
}
