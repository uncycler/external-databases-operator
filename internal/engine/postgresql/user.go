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
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	codeInsufficientPrivilege = "42501"
	codeInvalidParameter      = "22023"

	// rdsIAMRole makes its members log in with tokens of AWS, on Amazon RDS and Aurora.
	rdsIAMRole = "rds_iam"
	// entraLabels is the provider of the security labels that tie roles to identities of Entra ID, on Azure
	// Database for PostgreSQL.
	entraLabels = "pgaadauth"

	scramIterations = 4096
	scramSaltLength = 16
)

// userMarkerPattern matches the marker in the comment of a user. It plays the same part as the
// marker of an owner role, but looks different so that one is never taken for the other.
var userMarkerPattern = regexp.MustCompile(`external-databases-operator: user=(\S+) role=(created|adopted)`)

type userMarker struct{ resourceID, role string }

func parseUserMarker(comment string) *userMarker {
	m := userMarkerPattern.FindStringSubmatch(comment)
	if m == nil {
		return nil
	}
	return &userMarker{resourceID: m[1], role: m[2]}
}

func withUserMarker(comment string, m userMarker) string {
	rest := strings.TrimSpace(userMarkerPattern.ReplaceAllString(comment, ""))
	return strings.TrimSpace(fmt.Sprintf("%s\nexternal-databases-operator: user=%s role=%s", rest, m.resourceID, m.role))
}

type userRole struct {
	exists    bool
	oid       uint32
	superuser bool
	isAdmin   bool
	comment   string
	// entraLabel ties the role to an identity of Entra ID.
	entraLabel string
	// corrections are the attributes that differ from those of an ordinary user.
	corrections []string
}

func readUserRole(ctx context.Context, q querier, name string) (userRole, error) {
	role := userRole{exists: true}
	err := q.QueryRow(ctx, `
		SELECT oid, rolsuper, rolname = current_user,
			coalesce(pg_catalog.shobj_description(oid, 'pg_authid'), ''),
			coalesce((SELECT label FROM pg_catalog.pg_shseclabel l WHERE l.objoid = r.oid
				AND l.classoid = 'pg_catalog.pg_authid'::regclass AND l.provider = '`+entraLabels+`'), ''),
			pg_catalog.array_remove(ARRAY[
				CASE WHEN NOT rolcanlogin THEN 'LOGIN' END,
				CASE WHEN NOT rolinherit THEN 'INHERIT' END,
				CASE WHEN rolcreatedb THEN 'NOCREATEDB' END,
				CASE WHEN rolcreaterole THEN 'NOCREATEROLE' END,
				CASE WHEN rolreplication THEN 'NOREPLICATION' END,
				CASE WHEN rolbypassrls THEN 'NOBYPASSRLS' END,
				CASE WHEN rolvaliduntil < 'infinity' THEN 'VALID UNTIL ''infinity''' END
			], NULL)
		FROM pg_catalog.pg_roles r WHERE rolname = $1`, name,
	).Scan(&role.oid, &role.superuser, &role.isAdmin, &role.comment, &role.entraLabel, &role.corrections)
	if errors.Is(err, pgx.ErrNoRows) {
		return userRole{}, nil
	}
	if err != nil {
		return userRole{}, fmt.Errorf("reading user: %w", err)
	}
	return role, nil
}

// planUser decides whether the resource may manage the user, and returns the marker it must carry.
func planUser(user engine.User, role userRole) (userMarker, error) {
	want := userMarker{resourceID: user.ResourceID, role: originCreated}
	if !role.exists {
		return want, nil
	}
	current := parseUserMarker(role.comment)
	switch {
	case role.isAdmin:
		return want, fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, user.Name)
	case role.superuser:
		return want, fmt.Errorf("%w user %q, because it is a superuser", engine.ErrNotAllowed, user.Name)
	case parseMarker(role.comment) != nil:
		return want, fmt.Errorf("%w user %q, because it is the owner role of a database",
			engine.ErrNotAllowed, user.Name)
	case current != nil && current.resourceID == user.ResourceID:
		return *current, nil
	case current != nil && user.PreviouslyOwned:
		return want, fmt.Errorf("user %q is %w (ID %s)", user.Name, engine.ErrOwnershipLost, current.resourceID)
	case !user.Adopt:
		return want, fmt.Errorf("user %q %w", user.Name, engine.ErrAlreadyExists)
	case current != nil:
		want.role = current.role
	default:
		want.role = originAdopted
	}
	return want, nil
}

// EnsureUser implements engine.Engine.
func (Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return engine.UserState{}, err
	}
	defer closeConn(ctx, conn)

	role, err := readUserRole(ctx, conn, user.Name)
	if err != nil {
		return engine.UserState{}, err
	}
	want, err := planUser(user, role)
	if err != nil {
		return engine.UserState{}, err
	}

	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := ensureRole(ctx, tx, user.Name, role, want); err != nil {
			return err
		}
		return ensureEntraLabel(ctx, tx, user, role.entraLabel)
	}); err != nil {
		return engine.UserState{}, err
	}
	if role, err = readUserRole(ctx, conn, user.Name); err != nil {
		return engine.UserState{}, err
	}
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		if err := syncMemberships(ctx, tx, user, role.oid); err != nil {
			return err
		}
		return syncSessionRoles(ctx, tx, user, role.oid)
	}); err != nil {
		return engine.UserState{}, err
	}

	state := engine.UserState{Adopted: want.role == originAdopted}
	databases, err := databasesWithRole(ctx, conn, role.oid)
	if err != nil {
		return engine.UserState{}, err
	}
	for _, access := range user.Access {
		databases = append(databases, access.Database)
	}
	slices.Sort(databases)
	for _, database := range slices.Compact(databases) {
		missing, err := syncPrivileges(ctx, cfg, database, user, role.oid)
		if err != nil {
			return engine.UserState{}, fmt.Errorf("permissions on database %q: %w", database, err)
		}
		state.MissingObjects = append(state.MissingObjects, missing...)
	}
	return state, nil
}

// ensureEntraLabel ties the role to an identity of Entra ID, or to none. Azure then only accepts tokens of
// that identity.
func ensureEntraLabel(ctx context.Context, q querier, user engine.User, current string) error {
	var want string
	if user.EntraObjectID != "" {
		// Azure calls every identity of an application a service.
		want = "aadauth,oid=" + user.EntraObjectID + ",type=service"
	}
	if want == current {
		return nil
	}
	format, args := `SECURITY LABEL FOR %I ON ROLE %I IS %L`, []string{entraLabels, user.Name, want}
	if want == "" {
		format, args = `SECURITY LABEL FOR %I ON ROLE %I IS NULL`, args[:2]
	}
	err := execf(ctx, q, format, args...)
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	switch {
	case err == nil:
		return nil
	case ok && pgErr.Code == codeInvalidParameter && strings.Contains(pgErr.Message, "is not loaded"):
		return fmt.Errorf("%w: Microsoft Entra authentication is not turned on: %w", engine.ErrUnsupportedServer, err)
	}
	return fmt.Errorf("setting the identity of the user, which only a Microsoft Entra admin can do: %w", err)
}

func ensureRole(ctx context.Context, q querier, name string, role userRole, want userMarker) error {
	if !role.exists {
		if err := execf(ctx, q, `CREATE ROLE %I LOGIN`, name); err != nil {
			return fmt.Errorf("creating user: %w", err)
		}
	}
	if current := parseUserMarker(role.comment); current == nil || *current != want {
		if err := execf(ctx, q, `COMMENT ON ROLE %I IS %L`, name, withUserMarker(role.comment, want)); err != nil {
			return fmt.Errorf("marking user: %w", err)
		}
	}
	// One at a time, because naming an attribute may need privileges even when it does not change.
	for _, attribute := range role.corrections {
		if err := execf(ctx, q, `ALTER ROLE %I `+attribute, name); err != nil {
			return fmt.Errorf("setting %s on user: %w", attribute, err)
		}
	}
	return nil
}

func serverVersion(ctx context.Context, q querier) (int, error) {
	var version int
	if err := q.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		return 0, fmt.Errorf("reading server version: %w", err)
	}
	return version, nil
}

// syncMemberships makes the user a member of exactly the owner roles and native roles it needs.
func syncMemberships(ctx context.Context, tx pgx.Tx, user engine.User, oid uint32) error {
	want := map[string]bool{}
	for _, access := range user.Access {
		if access.Level == engine.AccessOwner {
			want[access.OwnerRole] = true
		}
	}
	for _, role := range user.PostgreSQLMemberOf {
		want[role] = true
	}
	if user.AWSIAM {
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = $1)`, rdsIAMRole).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: it has no role %s, which servers on Amazon RDS have", engine.ErrUnsupportedServer, rdsIAMRole)
		}
		want[rdsIAMRole] = true
	}

	version, err := serverVersion(ctx, tx)
	if err != nil {
		return err
	}
	// Since PostgreSQL 16, a membership can exist without giving anything.
	correct, options := `NOT m.admin_option`, ``
	if version >= 160000 {
		correct += ` AND m.inherit_option AND m.set_option`
		options = ` WITH ADMIN FALSE, INHERIT TRUE, SET TRUE`
	}
	type membership struct {
		Role    string
		Correct bool
	}
	rows, _ := tx.Query(ctx, `
		SELECT r.rolname::text, bool_and(`+correct+`)
		FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
		WHERE m.member = $1 GROUP BY 1 ORDER BY 1`, oid)
	current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[membership])
	if err != nil {
		return fmt.Errorf("reading memberships: %w", err)
	}
	for _, m := range current {
		if want[m.Role] && m.Correct {
			delete(want, m.Role)
			continue
		}
		if err := execf(ctx, tx, `REVOKE %I FROM %I CASCADE`, m.Role, user.Name); err != nil {
			return fmt.Errorf("removing the user from role %q: %w", m.Role, err)
		}
		var remains bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
				WHERE m.member = $1 AND r.rolname = $2)`, oid, m.Role).Scan(&remains); err != nil {
			return err
		}
		if remains {
			return fmt.Errorf("the user cannot be removed from role %q, because another role added it", m.Role)
		}
	}
	for _, role := range sortedKeys(want) {
		if err := execf(ctx, tx, `GRANT %I TO %I`+options, role, user.Name); err != nil {
			pgErr, ok := errors.AsType[*pgconn.PgError](err)
			if role == rdsIAMRole && ok && pgErr.Code == codeInsufficientPrivilege {
				return fmt.Errorf("letting the user log in with IAM: the account of the operator needs %s WITH ADMIN OPTION: %w",
					rdsIAMRole, err)
			}
			return fmt.Errorf("adding the user to role %q: %w", role, err)
		}
	}
	return nil
}

// syncSessionRoles makes owners act as the owner role in their databases. What they create then
// belongs to that role, which other owners can change and which outlives the user.
func syncSessionRoles(ctx context.Context, tx pgx.Tx, user engine.User, oid uint32) error {
	want := map[string]string{}
	for _, access := range user.Access {
		if access.Level == engine.AccessOwner {
			want[access.Database] = access.OwnerRole
		}
	}
	type setting struct{ Database, Role string }
	rows, _ := tx.Query(ctx, `
		SELECT d.datname::text, pg_catalog.substr(c, 6)
		FROM pg_catalog.pg_db_role_setting s
			JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase, pg_catalog.unnest(s.setconfig) c
		WHERE s.setrole = $1 AND c LIKE 'role=%' ORDER BY 1`, oid)
	current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[setting])
	if err != nil {
		return fmt.Errorf("reading user settings: %w", err)
	}
	for _, s := range current {
		switch want[s.Database] {
		case s.Role:
			delete(want, s.Database)
		case "":
			if err := execf(ctx, tx, `ALTER ROLE %I IN DATABASE %I RESET role`, user.Name, s.Database); err != nil {
				return fmt.Errorf("resetting the role used in database %q: %w", s.Database, err)
			}
		}
	}
	for _, database := range sortedKeys(want) {
		if err := execf(ctx, tx, `ALTER ROLE %I IN DATABASE %I SET role = %L`,
			user.Name, database, want[database]); err != nil {
			return fmt.Errorf("setting the role used in database %q: %w", database, err)
		}
	}
	return nil
}

// databasesWithRole lists the databases where a role owns something or has privileges.
func databasesWithRole(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, oid uint32) ([]string, error) {
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT d.datname::text
		FROM pg_catalog.pg_shdepend s JOIN pg_catalog.pg_database d
			ON d.oid = CASE WHEN s.classid = 'pg_catalog.pg_database'::regclass THEN s.objid ELSE s.dbid END
		WHERE s.refclassid = 'pg_catalog.pg_authid'::regclass AND s.refobjid = $1 AND d.datallowconn
		ORDER BY 1`, oid)
	databases, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("listing the databases of the user: %w", err)
	}
	return databases, nil
}

// SetCredentials implements engine.Engine. The server only sees a hash, because it may log statements.
// Certificates are matched in pg_hba.conf, and EnsureUser sets identities, so for them there is only a
// password to remove.
func (Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	sql, args := `ALTER ROLE %I PASSWORD NULL`, []string{username}
	if credentials.Certificate == nil && credentials.Identity == nil {
		if credentials.Password == "" {
			return errors.New("the password is empty")
		}
		verifier, err := scramVerifier(credentials.Password)
		if err != nil {
			return err
		}
		sql, args = `ALTER ROLE %I PASSWORD %L`, []string{username, verifier}
	}
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return err
	}
	defer closeConn(ctx, conn)
	if err := execf(ctx, conn, sql, args...); err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	return nil
}

// ForgetOldPassword implements engine.Engine. PostgreSQL never keeps an old password.
func (Engine) ForgetOldPassword(context.Context, engine.Config, string, string) error { return nil }

// scramVerifier hashes a password the way PostgreSQL stores it, see RFC 5803. The password must be
// ASCII, which needs no normalisation.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, scramSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, scramIterations, sha256.Size)
	if err != nil {
		return "", fmt.Errorf("hashing password: %w", err)
	}
	sign := func(message string) []byte {
		mac := hmac.New(sha256.New, salted)
		mac.Write([]byte(message))
		return mac.Sum(nil)
	}
	storedKey := sha256.Sum256(sign("Client Key"))
	encode := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s",
		scramIterations, encode(salt), encode(storedKey[:]), encode(sign("Server Key"))), nil
}

// CheckLogin implements engine.Engine.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		// The server checks this after the credentials, which are therefore correct.
		pgErr, ok := errors.AsType[*pgconn.PgError](err)
		if ok && pgErr.Code == codeInsufficientPrivilege {
			return nil
		}
		return err
	}
	closeConn(ctx, conn)
	return nil
}

// DropUsers implements engine.Engine.
func (Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return nil, err
	}
	defer closeConn(ctx, conn)

	type candidate struct {
		OID           uint32
		Name, Comment string
	}
	rows, _ := conn.Query(ctx, `
		SELECT oid, rolname::text, pg_catalog.shobj_description(oid, 'pg_authid') FROM pg_catalog.pg_roles
		WHERE pg_catalog.strpos(pg_catalog.shobj_description(oid, 'pg_authid'), $1) > 0
			AND rolname <> $2 AND NOT rolsuper AND rolname <> current_user
		ORDER BY 2`, resourceID, except)
	candidates, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var dropped []string
	for _, c := range candidates {
		if m := parseUserMarker(c.Comment); m == nil || m.resourceID != resourceID {
			continue
		}
		if err := dropUser(ctx, cfg, conn, c.Name, c.OID); err != nil {
			return dropped, fmt.Errorf("user %q can no longer log in, but was not dropped: %w", c.Name, err)
		}
		dropped = append(dropped, c.Name)
	}
	return dropped, nil
}

func dropUser(ctx context.Context, cfg engine.Config, conn *pgx.Conn, name string, oid uint32) error {
	// Committed first, so that the user is locked out whatever happens next.
	if err := execf(ctx, conn, `ALTER ROLE %I NOLOGIN`, name); err != nil {
		return fmt.Errorf("blocking login: %w", err)
	}
	// Ending sessions and handing over objects both need the rights of the user.
	if err := joinRole(ctx, conn, name); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, `
		SELECT pg_catalog.pg_terminate_backend(pid) FROM pg_catalog.pg_stat_activity WHERE usesysid = $1`, oid,
	); err != nil {
		return fmt.Errorf("ending sessions: %w", err)
	}

	var ownsDatabase bool
	if err := conn.QueryRow(ctx,
		`SELECT EXISTS (SELECT FROM pg_catalog.pg_database WHERE datdba = $1)`, oid).Scan(&ownsDatabase); err != nil {
		return err
	}
	if ownsDatabase {
		return errors.New("it owns a database, which needs another owner first")
	}
	databases, err := databasesWithRole(ctx, conn, oid)
	if err != nil {
		return err
	}
	for _, database := range databases {
		if err := handOver(ctx, cfg, database, name, oid); err != nil {
			return fmt.Errorf("handing over its objects in database %q: %w", database, err)
		}
	}
	if err := execf(ctx, conn, `DROP ROLE %I`, name); err != nil {
		return fmt.Errorf("dropping: %w", err)
	}
	return nil
}

// handOver gives everything a user owns in a database to the owner of that database, and removes its
// privileges.
func handOver(ctx context.Context, cfg engine.Config, database, name string, oid uint32) error {
	conn, err := connect(ctx, cfg, database)
	if err != nil {
		return err
	}
	defer closeConn(ctx, conn)
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		owned := func() (result bool, err error) {
			err = tx.QueryRow(ctx, `
				SELECT EXISTS (SELECT FROM pg_catalog.pg_shdepend s JOIN pg_catalog.pg_database d ON d.oid = s.dbid
					WHERE d.datname = pg_catalog.current_database() AND s.deptype = 'o'
						AND s.refclassid = 'pg_catalog.pg_authid'::regclass AND s.refobjid = $1)`, oid).Scan(&result)
			return result, err
		}
		owns, err := owned()
		if err != nil {
			return err
		}
		if owns {
			var owner string
			if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_get_userbyid(datdba)::text
				FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()`).Scan(&owner); err != nil {
				return err
			}
			if err := execf(ctx, tx, `REASSIGN OWNED BY %I TO %I`, name, owner); err != nil {
				return err
			}
			// DROP OWNED below would delete whatever is left, and the data with it.
			if owns, err = owned(); err != nil {
				return err
			}
			if owns {
				return errors.New("some objects still belong to it")
			}
		}
		return execf(ctx, tx, `DROP OWNED BY %I`, name)
	})
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
