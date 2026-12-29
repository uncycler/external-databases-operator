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
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// reservedNames are principals that exist in every database, or on every server.
var reservedNames = []string{"sa", "dbo", "guest", "sys", "information_schema", "public"}

// login is an account of the server.
type login struct {
	name string
	sid  []byte
	id   int
	// password is set for accounts with a password, as opposed to those of Windows or Entra ID.
	password bool
	disabled bool
}

// databaseUser is an account in a database.
type databaseUser struct {
	name string
	id   int
	sid  []byte
	// entra is set when it belongs to an identity in Entra ID.
	entra bool
	// ownLogin is set when it was made for a login of a server.
	ownLogin bool
	mark     *mark
}

func (c *conn) readLogins(ctx context.Context, condition string, args ...any) ([]login, error) {
	query := `SELECT name, sid, principal_id, CASE WHEN type = 'S' THEN 1 ELSE 0 END, is_disabled FROM sys.server_principals`
	if c.engine.Azure {
		query = `SELECT name, sid, principal_id, 1, is_disabled FROM sys.sql_logins`
	}
	var logins []login
	err := c.each(ctx, func(rows *sql.Rows) error {
		var l login
		err := rows.Scan(&l.name, &l.sid, &l.id, &l.password, &l.disabled)
		logins = append(logins, l)
		return err
	}, query+` WHERE `+condition, args...)
	if err != nil {
		return nil, fmt.Errorf("reading logins: %w", err)
	}
	return logins, nil
}

// serverRights lists what a login may do outside of databases. The operator never gives any such right,
// and is not allowed to take it away.
func (c *conn) serverRights(ctx context.Context, l login) ([]string, error) {
	// These names do not all have the same collation.
	query := `SELECT r.name COLLATE DATABASE_DEFAULT FROM sys.server_role_members m
			JOIN sys.server_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = @p1
		UNION SELECT permission_name COLLATE DATABASE_DEFAULT FROM sys.server_permissions
			WHERE grantee_principal_id = @p1 AND state <> 'D' AND permission_name <> 'CONNECT SQL'
		UNION SELECT 'owner of database ' + name COLLATE DATABASE_DEFAULT FROM sys.databases WHERE owner_sid = @p2`
	if c.engine.Azure {
		query = `SELECT r.name COLLATE DATABASE_DEFAULT FROM sys.database_role_members m
				JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
				JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE u.sid = @p2 AND @p1 = @p1
			UNION SELECT r.name COLLATE DATABASE_DEFAULT FROM sys.server_role_members m
				JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
				JOIN sys.server_principals u ON u.principal_id = m.member_principal_id WHERE u.sid = @p2
			UNION SELECT 'server admin' FROM sys.database_principals WHERE principal_id = 1 AND sid = @p2`
	}
	rights, err := c.strings(ctx, query, l.id, l.sid)
	if err != nil {
		return nil, fmt.Errorf("reading what login %q may do on the server: %w", l.name, err)
	}
	return rights, nil
}

// userDatabases lists the databases where the operator can manage users, and those where it cannot. On
// Azure SQL Database, it only lists those that may hold the user in question.
func (c *conn) userDatabases(ctx context.Context) (usable, others []string, err error) {
	managed := `HAS_PERMS_BY_NAME(QUOTENAME(name), 'DATABASE', 'CONTROL') = 1 AND state = 0 AND is_read_only = 0
		AND source_database_id IS NULL`
	if c.engine.Azure {
		managed = `1 = 1`
	}
	err = c.each(ctx, func(rows *sql.Rows) error {
		var name string
		var ok bool
		if err := rows.Scan(&name, &ok); err != nil {
			return err
		}
		switch {
		case slices.Contains(systemDatabases, strings.ToLower(name)):
		case c.engine.Azure && !slices.Contains(c.cfg.UserDatabases, name):
		case ok:
			usable = append(usable, name)
		default:
			others = append(others, name)
		}
		return nil
	}, `SELECT name, CASE WHEN `+managed+` THEN 1 ELSE 0 END FROM sys.databases ORDER BY name`)
	if err != nil {
		return nil, nil, fmt.Errorf("listing databases: %w", err)
	}
	return usable, others, nil
}

// EnsureUser implements engine.Engine.
func (e Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	if slices.Contains(reservedNames, strings.ToLower(user.Name)) {
		return engine.UserState{}, fmt.Errorf("%w user %q, because it belongs to the server", engine.ErrNotAllowed, user.Name)
	}
	if user.EntraClientID != "" && !e.Azure {
		return engine.UserState{}, fmt.Errorf("%w: SQL Server cannot have users of Entra ID without looking them up there",
			engine.ErrUnsupportedServer)
	}
	for _, a := range user.Access {
		if !slices.Contains(cfg.UserDatabases, a.Database) {
			cfg.UserDatabases = append(slices.Clone(cfg.UserDatabases), a.Database)
		}
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.UserState{}, err
	}
	defer c.close()

	databases, others, err := c.userDatabases(ctx)
	if err != nil {
		return engine.UserState{}, err
	}
	for _, a := range user.Access {
		if !slices.Contains(databases, a.Database) {
			return engine.UserState{}, fmt.Errorf("the operator cannot manage users in database %q", a.Database)
		}
	}

	existing, err := c.readLogins(ctx, `name = @p1`, user.Name)
	if err != nil {
		return engine.UserState{}, err
	}
	var account *login
	if len(existing) > 0 {
		account = &existing[0]
	}
	who := claim{user.ResourceID, user.Adopt, user.PreviouslyOwned}
	want := databaseUser{name: user.Name}
	var state engine.UserState
	if user.EntraClientID != "" {
		if want.sid, err = entraSID(user.EntraClientID); err != nil {
			return engine.UserState{}, err
		}
		want.entra = true
	} else {
		if want.sid, state.Adopted, err = c.ensureLogin(ctx, account, user.Name, who, databases, others); err != nil {
			return engine.UserState{}, err
		}
	}

	for _, database := range databases {
		if err := c.in(ctx, database, func(d *conn) error {
			if !slices.ContainsFunc(user.Access, func(a engine.DatabaseAccess) bool { return a.Database == database }) {
				return d.dropDatabaseUsers(ctx, func(u databaseUser) bool {
					return bytes.Equal(u.sid, want.sid) && !u.entra || u.name == want.name && d.owns(u, user.ResourceID)
				}, nil)
			}
			found, adopted, err := d.ensureDatabaseUser(ctx, want, who)
			if err != nil {
				return err
			}
			state.Adopted = state.Adopted || adopted
			must, err := d.resolve(ctx, user, database)
			if err != nil {
				return err
			}
			state.MissingObjects = append(state.MissingObjects, must.missing...)
			return d.syncAccess(ctx, found, must)
		}); err != nil {
			return engine.UserState{}, fmt.Errorf("database %q: %w", database, err)
		}
	}

	// A user that had a password before must not be able to log in with it.
	if want.entra && account != nil {
		if owner := e.loginOwner(account.sid, account.name, user.ResourceID); owner != nil && owner.resourceID != "" {
			if err := c.blockLogin(ctx, *account); err != nil {
				return engine.UserState{}, err
			}
			if err := c.dropLogin(ctx, *account); err != nil {
				return engine.UserState{}, err
			}
		}
	}
	return state, nil
}

// ensureLogin creates or adopts a login, and returns its SID.
func (c *conn) ensureLogin(
	ctx context.Context, existing *login, name string, who claim, databases, others []string,
) (sid []byte, adopted bool, err error) {
	if existing == nil {
		sid := c.engine.loginSID(name, mark{originCreated, who.resourceID})
		return sid, false, c.createLogin(ctx, name, sid)
	}
	switch {
	case bytes.Equal(existing.sid, c.adminSID):
		return nil, false, fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, name)
	case !existing.password:
		return nil, false, fmt.Errorf("%w user %q, because it is not an account with a password", engine.ErrNotAllowed, name)
	}
	rights, err := c.serverRights(ctx, *existing)
	if err != nil {
		return nil, false, err
	}
	if len(rights) > 0 {
		return nil, false, fmt.Errorf("%w user %q, because it has rights on the whole server that the operator cannot take away: %s",
			engine.ErrNotAllowed, name, strings.Join(rights, ", "))
	}
	if existing.name != name {
		return nil, false, fmt.Errorf("user %q %w as %q, and the server ignores case", name, engine.ErrAlreadyExists, existing.name)
	}
	current := c.engine.loginOwner(existing.sid, name, who.resourceID)
	want, err := who.plan(fmt.Sprintf("user %q", name), current)
	if err != nil {
		return nil, false, err
	}
	if current == nil || *current != want {
		sid := c.engine.loginSID(name, want)
		if err := c.adoptLogin(ctx, *existing, sid, databases, others); err != nil {
			return nil, false, fmt.Errorf("adopting user %q: %w", name, err)
		}
		return sid, want.origin == originAdopted, nil
	}
	return existing.sid, want.origin == originAdopted, nil
}

// passwordClause sets a password. The server does not log statements that hold one.
func (c *conn) passwordClause(password string) string {
	clause := `PASSWORD = ` + literal(password)
	if !c.engine.Azure {
		// The password is random. With a policy, anyone could lock the user out with a few wrong passwords,
		// and it would expire.
		clause += `, CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF`
	}
	return clause
}

// createLogin creates a login that cannot be used before it gets a password.
func (c *conn) createLogin(ctx context.Context, name string, sid []byte) error {
	err := c.exec(ctx, `CREATE LOGIN `+identifier(name)+` WITH `+c.passwordClause(rand.Text()+"-a1")+`, SID = `+binary(sid))
	if hasCode(err, codeLoginNameTaken) {
		return fmt.Errorf("user %q %w", name, engine.ErrAlreadyExists)
	}
	if err != nil {
		return fmt.Errorf("creating login: %w", err)
	}
	// Until then, nobody knows the password anyway.
	if err := c.exec(ctx, `ALTER LOGIN `+identifier(name)+` DISABLE`); err != nil {
		return fmt.Errorf("disabling login: %w", err)
	}
	return nil
}

// adoptLogin replaces a login by one that carries the mark of the operator, since a SID cannot be changed,
// and connects its users in the databases to the new one.
func (c *conn) adoptLogin(ctx context.Context, old login, sid []byte, databases, others []string) error {
	if c.engine.Azure {
		return fmt.Errorf("%w an existing login of Azure SQL Database, because it cannot be replaced in one step",
			engine.ErrNotAllowed)
	}
	if len(others) > 0 {
		return fmt.Errorf("%w a login that may have users in databases the operator does not control: %s",
			engine.ErrNotAllowed, strings.Join(others, ", "))
	}
	if err := c.blockLogin(ctx, old); err != nil {
		return err
	}
	err := c.transaction(ctx, func() error {
		if err := c.dropLogin(ctx, old); err != nil {
			return err
		}
		if err := c.createLogin(ctx, old.name, sid); err != nil {
			return err
		}
		for _, database := range databases {
			if err := c.in(ctx, database, func(d *conn) error {
				users, err := d.readUsers(ctx, `u.sid = @p2`, old.sid)
				if err != nil {
					return err
				}
				for _, user := range users {
					if err := d.exec(ctx, `ALTER USER `+identifier(user.name)+` WITH LOGIN = `+identifier(old.name)); err != nil {
						return fmt.Errorf("connecting user %q in database %q to the new login: %w", user.name, database, err)
					}
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil && !old.disabled {
		// Nothing was changed, so the login must work as before.
		return errors.Join(err, c.exec(ctx, `ALTER LOGIN `+identifier(old.name)+` ENABLE`))
	}
	return err
}

// readUsers lists users of the current database. In the condition, @p1 is the name of the mark.
func (c *conn) readUsers(ctx context.Context, condition string, args ...any) ([]databaseUser, error) {
	var users []databaseUser
	err := c.each(ctx, func(rows *sql.Rows) error {
		var u databaseUser
		var value sql.NullString
		if err := rows.Scan(&u.name, &u.id, &u.sid, &u.entra, &u.ownLogin, &value); err != nil {
			return err
		}
		u.mark = parseMark(value)
		users = append(users, u)
		return nil
	}, `SELECT u.name, u.principal_id, COALESCE(u.sid, 0x), CASE WHEN u.type = 'E' THEN 1 ELSE 0 END,
			CASE WHEN u.type = 'S' AND u.authentication_type = 1 THEN 1 ELSE 0 END, CAST(p.value AS nvarchar(400))
		FROM sys.database_principals u
		LEFT JOIN sys.extended_properties p ON p.class = 4 AND p.major_id = u.principal_id AND p.minor_id = 0 AND p.name = @p1
		WHERE u.type NOT IN ('R', 'A') AND (`+condition+`) ORDER BY u.principal_id`, append([]any{markName}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("reading database users: %w", err)
	}
	return users, nil
}

// owns reports whether a user of the current database belongs to a resource.
func (c *conn) owns(u databaseUser, resourceID string) bool {
	if u.mark != nil {
		return u.mark.resourceID == resourceID
	}
	owner := c.engine.loginOwner(u.sid, u.name, resourceID)
	return owner != nil && owner.resourceID == resourceID
}

// ensureDatabaseUser makes sure that a login or an identity has a user in the current database.
func (c *conn) ensureDatabaseUser(ctx context.Context, want databaseUser, who claim) (found databaseUser, adopted bool, err error) {
	users, err := c.readUsers(ctx, `u.sid = @p2 OR u.name = @p3`, want.sid, want.name)
	if err != nil {
		return found, false, err
	}
	what := fmt.Sprintf("user %q", want.name)
	for _, u := range users {
		if !bytes.Equal(u.sid, want.sid) {
			continue
		}
		if u.id == 1 {
			return found, false, fmt.Errorf("%w %s, because it owns the database", engine.ErrNotAllowed, what)
		}
		if !want.entra {
			// An adopted login may have a user with another name, which works just as well.
			return u, false, nil
		}
		owner, err := who.plan(fmt.Sprintf("the user of this client ID, %q,", u.name), u.mark)
		if err != nil {
			return found, false, err
		}
		if u.name != want.name {
			if err := c.exec(ctx, `ALTER USER `+identifier(u.name)+` WITH NAME = `+identifier(want.name)); err != nil {
				return found, false, fmt.Errorf("renaming user %q: %w", u.name, err)
			}
			u.name = want.name
		}
		if u.mark == nil || *u.mark != owner {
			if err := c.markUser(ctx, u.name, owner, u.mark != nil); err != nil {
				return found, false, err
			}
		}
		return u, owner.origin == originAdopted, nil
	}

	for _, u := range users {
		orphan := false
		if u.ownLogin && !c.engine.Azure {
			if err := c.queryRow(ctx, `SELECT CASE WHEN SUSER_SNAME(@p1) IS NULL THEN 1 ELSE 0 END`, u.sid).Scan(&orphan); err != nil {
				return found, false, fmt.Errorf("looking for the login of user %q: %w", u.name, err)
			}
		}
		switch {
		case c.owns(u, who.resourceID):
			// It logged in another way, or as another identity.
			if err := c.dropDatabaseUser(ctx, u); err != nil {
				return found, false, err
			}
		case orphan && who.adopt && !want.entra:
			// Typically after a backup was restored on another server.
			if err := c.exec(ctx, `ALTER USER `+identifier(u.name)+` WITH LOGIN = `+identifier(want.name)); err != nil {
				return found, false, fmt.Errorf("connecting user %q to its login: %w", u.name, err)
			}
			u.sid = want.sid
			return u, true, nil
		default:
			return found, false, fmt.Errorf("%s %w in the database, for someone else", what, engine.ErrAlreadyExists)
		}
	}

	if want.entra {
		err = c.transaction(ctx, func() error {
			if err := c.exec(ctx, `CREATE USER `+identifier(want.name)+` WITH SID = `+binary(want.sid)+`, TYPE = E`); err != nil {
				return err
			}
			return c.markUser(ctx, want.name, mark{originCreated, who.resourceID}, false)
		})
	} else {
		err = c.exec(ctx, `CREATE USER `+identifier(want.name)+` FOR LOGIN `+identifier(want.name)+` WITH DEFAULT_SCHEMA = dbo`)
	}
	if hasCode(err, codeNameTaken) {
		return found, false, fmt.Errorf("%s %w in the database", what, engine.ErrAlreadyExists)
	}
	if err != nil {
		return found, false, fmt.Errorf("creating the user in the database: %w", err)
	}
	if users, err = c.readUsers(ctx, `u.sid = @p2`, want.sid); err != nil {
		return found, false, err
	}
	if len(users) != 1 {
		return found, false, fmt.Errorf("%s disappeared", what)
	}
	return users[0], false, nil
}

// dropDatabaseUser drops a user of the current database. What it owns goes to dbo.
func (c *conn) dropDatabaseUser(ctx context.Context, u databaseUser) error {
	// These run with the rights of the user, and break without it.
	modules, err := c.strings(ctx, `SELECT COALESCE(OBJECT_SCHEMA_NAME(m.object_id) + '.' + OBJECT_NAME(m.object_id), t.name, 'an object')
		FROM sys.sql_modules m LEFT JOIN sys.triggers t ON t.object_id = m.object_id
		WHERE m.execute_as_principal_id = @p1 ORDER BY 1`, u.id)
	if err != nil {
		return fmt.Errorf("looking for what runs as user %q: %w", u.name, err)
	}
	if len(modules) > 0 {
		if err := c.syncAccess(ctx, u, rights{}); err != nil {
			return err
		}
		const shown = 5
		text := strings.Join(modules[:min(len(modules), shown)], ", ")
		if len(modules) > shown {
			text += fmt.Sprintf(" and %d more", len(modules)-shown)
		}
		return fmt.Errorf("user %q has no access to database %q anymore, but these have EXECUTE AS with its name and need another one first: %s",
			u.name, c.current(ctx), text)
	}
	if err := c.takeOwned(ctx, u); err != nil {
		return err
	}
	if err := c.exec(ctx, `DROP USER `+identifier(u.name)); err != nil {
		return fmt.Errorf("dropping user %q from database %q: %w", u.name, c.current(ctx), err)
	}
	return nil
}

// current returns the name of the current database, for messages.
func (c *conn) current(ctx context.Context) string {
	var name string
	_ = c.queryRow(ctx, `SELECT DB_NAME()`).Scan(&name)
	return name
}

// dropDatabaseUsers drops the users of the current database that match, and reports their names.
func (c *conn) dropDatabaseUsers(ctx context.Context, match func(databaseUser) bool, dropped func(databaseUser)) error {
	users, err := c.readUsers(ctx, `u.principal_id > 4`)
	if err != nil {
		return err
	}
	for _, u := range users {
		if !match(u) {
			continue
		}
		if c.engine.Azure {
			if err := c.endSessions(ctx, u.sid); err != nil {
				return err
			}
		}
		if err := c.dropDatabaseUser(ctx, u); err != nil {
			return err
		}
		if dropped != nil {
			dropped(u)
		}
	}
	return nil
}

// blockLogin keeps a login from being used, and ends its sessions if the operator may do that.
func (c *conn) blockLogin(ctx context.Context, l login) error {
	if err := c.exec(ctx, `ALTER LOGIN `+identifier(l.name)+` DISABLE`); err != nil {
		return fmt.Errorf("blocking login %q: %w", l.name, err)
	}
	return c.endSessions(ctx, l.sid)
}

// endSessions ends the sessions that the operator can see and end, and waits until they are gone. On SQL
// Server, that takes VIEW SERVER STATE and ALTER ANY CONNECTION, which are optional.
func (c *conn) endSessions(ctx context.Context, sid []byte) error {
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		sessions, err := c.strings(ctx, `SELECT CAST(session_id AS varchar(10)) FROM sys.dm_exec_sessions
			WHERE original_security_id = @p1 AND session_id <> @@SPID`, sid)
		if hasCode(err, codeViewDenied, codeViewStateDenied) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("listing sessions: %w", err)
		}
		if len(sessions) == 0 || time.Now().After(deadline) {
			return nil
		}
		for _, id := range sessions {
			if _, err := strconv.Atoi(id); err != nil {
				return err
			}
			err := c.exec(ctx, `KILL `+id)
			if hasCode(err, codeKillDenied) {
				return nil
			}
			if err != nil && !hasCode(err, codeNoSuchSession) {
				return fmt.Errorf("ending sessions: %w", err)
			}
		}
	}
}

func (c *conn) dropLogin(ctx context.Context, l login) error {
	err := c.exec(ctx, `DROP LOGIN `+identifier(l.name))
	if hasCode(err, codeLoggedIn) {
		return fmt.Errorf("login %q still has open sessions, which the operator may not end", l.name)
	}
	if err != nil && !hasCode(err, codeDoesNotExist) {
		return fmt.Errorf("dropping login %q: %w", l.name, err)
	}
	return nil
}

// SetCredentials implements engine.Engine.
func (e Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	if credentials.Certificate != nil {
		return fmt.Errorf("%w: %s does not accept client certificates", engine.ErrUnsupportedServer, e.name())
	}
	if credentials.Password == "" {
		return errors.New("the password is empty")
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	if err := c.exec(ctx, `ALTER LOGIN `+identifier(username)+` WITH `+c.passwordClause(credentials.Password)); err != nil {
		return fmt.Errorf("setting the password: %w", err)
	}
	if err := c.exec(ctx, `ALTER LOGIN `+identifier(username)+` ENABLE`); err != nil {
		return fmt.Errorf("enabling login: %w", err)
	}
	return nil
}

// ForgetOldPassword implements engine.Engine. A login only has one password.
func (Engine) ForgetOldPassword(context.Context, engine.Config, string, string) error { return nil }

// DropUsers implements engine.Engine.
func (e Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	all, err := c.readLogins(ctx, `1 = 1`)
	if err != nil {
		return nil, err
	}
	var logins []login
	for _, l := range all {
		owner := e.loginOwner(l.sid, l.name, resourceID)
		if owner == nil || owner.resourceID != resourceID || l.name == except {
			continue
		}
		if err := c.blockLogin(ctx, l); err != nil {
			return nil, err
		}
		logins = append(logins, l)
	}
	if len(logins) == 0 && !e.Azure {
		return nil, nil // the users in databases always go before the login
	}

	databases, _, err := c.userDatabases(ctx)
	if err != nil {
		return nil, err
	}
	var dropped []string
	for _, database := range databases {
		if err := c.in(ctx, database, func(d *conn) error {
			return d.dropDatabaseUsers(ctx, func(u databaseUser) bool {
				return slices.ContainsFunc(logins, func(l login) bool { return bytes.Equal(l.sid, u.sid) }) ||
					u.name != except && d.owns(u, resourceID)
			}, func(u databaseUser) {
				if u.entra && !slices.Contains(dropped, u.name) {
					dropped = append(dropped, u.name)
				}
			})
		}); err != nil {
			return dropped, err
		}
	}
	for _, l := range logins {
		if err := c.dropLogin(ctx, l); err != nil {
			return dropped, err
		}
		dropped = append(dropped, l.name)
	}
	return dropped, nil
}
