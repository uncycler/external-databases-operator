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
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/ca"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

type userInfo struct {
	exists bool
	// administrator is set for accounts that could change others.
	administrator bool
	hasPassword   bool
	// awsIAM is set when the account takes tokens of AWS. hasPassword is then set too.
	awsIAM bool
	// external is set when the server asks someone else about the login, as for Entra ID.
	external bool
	// requirement is what a client must present: nothing when it is empty, ANY for TLS, or SPECIFIED for
	// a certificate from issuer for subject.
	requirement     string
	issuer, subject string
	locked          bool
	hasOldPassword  bool
}

func (c *conn) readUser(ctx context.Context, name string) (userInfo, error) {
	info := userInfo{exists: true}
	state := `account_locked = 'Y', COALESCE(JSON_EXTRACT(user_attributes, '$.additional_password') IS NOT NULL, FALSE)
		FROM mysql.user`
	if c.mariaDB {
		// The view mysql.user does not show whether an account is locked.
		state = `COALESCE((SELECT JSON_VALUE(Priv, '$.account_locked') FROM mysql.global_priv g
			WHERE g.User = u.User AND g.Host = u.Host), 0) = 1, FALSE FROM mysql.user u`
	}
	var plugin, authentication string
	err := c.QueryRowContext(ctx, `
		SELECT super_priv = 'Y' OR create_user_priv = 'Y', plugin, COALESCE(authentication_string, ''),
			CAST(ssl_type AS CHAR), CAST(x509_issuer AS CHAR), CAST(x509_subject AS CHAR), `+state+`
		WHERE user = ? AND host = ?`, name, anyHost,
	).Scan(&info.administrator, &plugin, &authentication, &info.requirement, &info.issuer, &info.subject,
		&info.locked, &info.hasOldPassword)
	if errors.Is(err, sql.ErrNoRows) {
		return userInfo{}, nil
	}
	if err != nil {
		return userInfo{}, fmt.Errorf("reading user: %w", err)
	}
	info.hasPassword = authentication != ""
	info.awsIAM = strings.EqualFold(plugin, pluginAWS) && authentication == awsAuthentication
	info.external = !slices.Contains([]string{pluginCachingSHA2, pluginEd25519, pluginNative, pluginSHA256, pluginAWS}, plugin)
	return info, nil
}

// EnsureUser implements engine.Engine.
func (e Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.UserState{}, err
	}
	defer c.close()

	info, err := c.readUser(ctx, user.Name)
	if err != nil {
		return engine.UserState{}, err
	}
	owner, err := c.readRecord(ctx, kindUser, user.Name)
	if err != nil {
		return engine.UserState{}, err
	}
	switch {
	case user.Name == c.admin.user:
		return engine.UserState{}, fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, user.Name)
	case info.administrator && owner == nil:
		return engine.UserState{}, fmt.Errorf("%w user %q, because it is an administrator", engine.ErrNotAllowed, user.Name)
	}
	// The server prefers the account with the most precise host, which would have other credentials and
	// permissions than those managed here.
	hosts, err := c.strings(ctx, `SELECT host FROM mysql.user WHERE user = ? AND host <> ? ORDER BY 1`, user.Name, anyHost)
	if err != nil {
		return engine.UserState{}, fmt.Errorf("looking for other accounts: %w", err)
	}
	if len(hosts) > 0 {
		return engine.UserState{}, fmt.Errorf("%w user %q, because it also has accounts for some hosts only: %s",
			engine.ErrNotAllowed, user.Name, strings.Join(hosts, ", "))
	}

	record, err := c.claim(ctx, object{
		kind: kindUser, name: user.Name, exists: info.exists,
		resourceID: user.ResourceID, adopt: user.Adopt, previouslyOwned: user.PreviouslyOwned,
	})
	if err != nil {
		return engine.UserState{}, err
	}
	if info, err = c.syncEntraUser(ctx, user, info); err != nil {
		return engine.UserState{}, err
	}
	who := account{user.Name, anyHost}
	if !info.exists {
		// It is locked until it gets credentials. The password makes sure that unlocking it by hand is
		// not enough to get in.
		identification, err := c.identification(pluginNative, rand.Text())
		if err != nil {
			return engine.UserState{}, err
		}
		if user.AWSIAM {
			identification = awsIdentification
		}
		_, err = c.ExecContext(ctx, `CREATE USER `+who.String()+` `+identification+requireTLS(cfg)+` ACCOUNT LOCK`)
		if hasCode(err, codeCannotUser) {
			// Someone else created it since it was looked up.
			return engine.UserState{}, errors.Join(
				fmt.Errorf("user %q %w", user.Name, engine.ErrAlreadyExists),
				c.release(ctx, kindUser, user.Name, user.ResourceID))
		}
		if err != nil {
			return engine.UserState{}, fmt.Errorf("creating user: %w", identityError(err))
		}
	} else if user.EntraClientID == "" && info.requirement == "" && info.hasPassword && cfg.TLS != nil {
		if _, err := c.ExecContext(ctx, `ALTER USER `+who.String()+requireTLS(cfg)); err != nil {
			return engine.UserState{}, fmt.Errorf("requiring TLS: %w", err)
		}
	}

	missing, err := c.syncPrivileges(ctx, user)
	if err != nil {
		return engine.UserState{}, err
	}
	return engine.UserState{Adopted: record.origin == originAdopted, MissingObjects: missing}, nil
}

// syncEntraUser makes an account belong to an identity of Entra ID, or to none. Azure only documents how to
// create such an account, so any other one with this name is dropped first. It returns the account as it
// is then.
func (c *conn) syncEntraUser(ctx context.Context, user engine.User, info userInfo) (userInfo, error) {
	current, err := c.readRecord(ctx, kindIdentity, user.Name)
	if err != nil {
		return info, err
	}
	switch {
	case user.EntraClientID == "" && current == nil:
		return info, nil
	case info.exists && info.external && current != nil && current.resourceID == user.EntraClientID:
		return info, nil
	}
	if info.exists && (user.EntraClientID != "" || info.external) {
		if _, err := c.dropUser(ctx, user.Name); err != nil {
			return info, fmt.Errorf("replacing the user, to change how it logs in: %w", err)
		}
		info = userInfo{}
	}
	if err := c.forgetIdentity(ctx, user.Name); err != nil || user.EntraClientID == "" {
		return info, err
	}
	// First, so that an account with an unknown identity is never taken for the right one.
	if _, err := c.ExecContext(ctx, `INSERT INTO `+ledgerTable+` (kind, name, resource_id, origin) VALUES (?, ?, ?, ?)`,
		kindIdentity, user.Name, user.EntraClientID, originCreated); err != nil {
		return info, fmt.Errorf("recording the identity of user %q: %w", user.Name, err)
	}
	for _, statement := range []string{
		// The server would otherwise look the identity up, for which it needs permissions in the tenant.
		`SET aad_auth_validate_oids_in_tenant = OFF`,
		`CREATE AADUSER ` + literal(user.Name) + ` IDENTIFIED BY ` + literal(user.EntraClientID),
	} {
		if _, err := c.ExecContext(ctx, statement); err != nil {
			return info, fmt.Errorf("creating a user for the identity, which only a Microsoft Entra admin can do: %w", err)
		}
	}
	return c.readUser(ctx, user.Name)
}

func (c *conn) forgetIdentity(ctx context.Context, name string) error {
	if _, err := c.ExecContext(ctx, `DELETE FROM `+ledgerTable+` WHERE kind = ? AND name = ?`, kindIdentity, name); err != nil {
		return fmt.Errorf("forgetting the identity of user %q: %w", name, err)
	}
	return nil
}

func identityError(err error) error {
	if hasCode(err, codePluginNotLoaded) {
		return fmt.Errorf("%w: IAM authentication is not turned on: %w", engine.ErrUnsupportedServer, err)
	}
	return err
}

func requireTLS(cfg engine.Config) string {
	if cfg.TLS == nil {
		return ` REQUIRE NONE`
	}
	return ` REQUIRE SSL`
}

// SetCredentials implements engine.Engine. What an account accepts is changed in a single statement, so
// that it is never open in between.
func (e Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	info, err := c.readUser(ctx, username)
	if err != nil {
		return err
	}
	if !info.exists {
		return fmt.Errorf("user %q does not exist", username)
	}
	if credentials.Identity != nil {
		return c.setIdentity(ctx, cfg, username, info, *credentials.Identity)
	}

	var requirement string
	password := credentials.Password
	if cert := credentials.Certificate; cert != nil {
		// The account has no password, but only accepts a certificate with this subject and issuer.
		password = ""
		subject, err := ca.OpenSSLName(cert.RawSubject)
		if err != nil {
			return err
		}
		issuer, err := ca.OpenSSLName(cert.RawIssuer)
		if err != nil {
			return err
		}
		if info.requirement == "SPECIFIED" && info.subject == subject && info.issuer == issuer &&
			!info.hasPassword && !info.external && !info.hasOldPassword && !info.locked {
			return nil
		}
		requirement = ` REQUIRE SUBJECT ` + literal(subject) + ` AND ISSUER ` + literal(issuer)
	} else {
		if password == "" {
			return errors.New("the password is empty")
		}
		if err := c.checkPasswordPlugin(ctx, cfg.PasswordPlugin); err != nil {
			return err
		}
		requirement = requireTLS(cfg)
	}

	who := account{username, anyHost}.String()
	identification, err := c.identification(cfg.PasswordPlugin, password)
	if err != nil {
		return err
	}
	keep := credentials.KeepOldPassword && !c.mariaDB && info.hasPassword && !info.awsIAM && password != ""
	if keep {
		identification += ` RETAIN CURRENT PASSWORD`
	} else if info.hasOldPassword {
		if _, err := c.ExecContext(ctx, `ALTER USER `+who+` DISCARD OLD PASSWORD`); err != nil {
			return fmt.Errorf("removing the old password: %w", err)
		}
	}
	// The operator decides when passwords change, so the server must not expire them.
	if _, err := c.ExecContext(ctx,
		`ALTER USER `+who+` `+identification+requirement+` PASSWORD EXPIRE NEVER ACCOUNT UNLOCK`); err != nil {
		return fmt.Errorf("setting credentials: %w", err)
	}
	return nil
}

// setIdentity lets an account in with its cloud identity only. For Entra ID, EnsureUser did that already.
func (c *conn) setIdentity(
	ctx context.Context, cfg engine.Config, username string, info userInfo, identity engine.Identity,
) error {
	who := account{username, anyHost}.String()
	var change string
	if identity.AWSIAM {
		if !info.awsIAM {
			// This also ends an old password that still works.
			change = ` ` + awsIdentification
		}
		if !info.awsIAM || info.requirement != "ANY" {
			change += requireTLS(cfg)
		}
	}
	if info.locked {
		change += ` ACCOUNT UNLOCK`
	}
	if change == "" {
		return nil
	}
	if _, err := c.ExecContext(ctx, `ALTER USER `+who+change); err != nil {
		return fmt.Errorf("setting the identity: %w", identityError(err))
	}
	return nil
}

// ForgetOldPassword implements engine.Engine.
func (e Engine) ForgetOldPassword(ctx context.Context, cfg engine.Config, username, _ string) error {
	if e.MariaDB {
		return nil
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	info, err := c.readUser(ctx, username)
	if err != nil || !info.hasOldPassword {
		return err
	}
	if _, err := c.ExecContext(ctx, `ALTER USER `+account{username, anyHost}.String()+` DISCARD OLD PASSWORD`); err != nil {
		return fmt.Errorf("removing the old password: %w", err)
	}
	return nil
}

// CheckLogin implements engine.Engine.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	c, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	c.close()
	return nil
}

// DropUsers implements engine.Engine.
func (e Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	names, err := c.strings(ctx, `SELECT name FROM `+ledgerTable+`
		WHERE kind = ? AND resource_id = ? AND name <> ? ORDER BY name`, kindUser, resourceID, except)
	if hasCode(err, codeNoSuchTable, codeUnknownDatabase) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var dropped []string
	for _, name := range names {
		existed, err := c.dropUser(ctx, name)
		if err != nil {
			return dropped, fmt.Errorf("user %q was not dropped: %w", name, err)
		}
		if err := c.forgetIdentity(ctx, name); err != nil {
			return dropped, err
		}
		if err := c.release(ctx, kindUser, name, resourceID); err != nil {
			return dropped, err
		}
		if existed {
			dropped = append(dropped, name)
		}
	}
	return dropped, nil
}

func (c *conn) dropUser(ctx context.Context, name string) (existed bool, err error) {
	info, err := c.readUser(ctx, name)
	if err != nil || !info.exists {
		return false, err
	}
	who := account{name, anyHost}.String()
	// First, so that the user is locked out whatever happens next.
	if _, err := c.ExecContext(ctx, `ALTER USER `+who+` ACCOUNT LOCK`); err != nil {
		return true, fmt.Errorf("blocking login: %w", err)
	}
	sessions, err := c.strings(ctx, `SELECT id FROM information_schema.processlist WHERE user = ?`, name)
	if err != nil {
		return true, fmt.Errorf("listing sessions: %w", err)
	}
	for _, id := range sessions {
		if _, err := c.ExecContext(ctx, `KILL `+id); err != nil && !hasCode(err, codeNoSuchThread) {
			return true, fmt.Errorf("ending sessions: %w", err)
		}
	}

	// Views and routines run with the rights of the user that defined them, and break without it.
	definer := name + "@" + anyHost
	defined, err := c.strings(ctx, `
		SELECT CONCAT('view ', table_schema, '.', table_name) FROM information_schema.views WHERE definer = ?
		UNION ALL SELECT CONCAT(LOWER(routine_type), ' ', routine_schema, '.', routine_name)
			FROM information_schema.routines WHERE definer = ?
		UNION ALL SELECT CONCAT('trigger ', trigger_schema, '.', trigger_name)
			FROM information_schema.triggers WHERE definer = ?
		UNION ALL SELECT CONCAT('event ', event_schema, '.', event_name)
			FROM information_schema.events WHERE definer = ?
		ORDER BY 1`, definer, definer, definer, definer)
	if err != nil {
		return true, fmt.Errorf("looking for what it defined: %w", err)
	}
	if len(defined) > 0 {
		const shown = 5
		text := strings.Join(defined[:min(len(defined), shown)], ", ")
		if len(defined) > shown {
			text += fmt.Sprintf(" and %d more", len(defined)-shown)
		}
		return true, fmt.Errorf("it can no longer log in, but these run with its rights and need another definer first: %s", text)
	}
	if _, err := c.ExecContext(ctx, `DROP USER `+who); err != nil {
		return true, err
	}
	return true, nil
}
