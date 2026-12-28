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
	"strings"

	"github.com/uncycler/external-databases-operator/internal/ca"
	"github.com/uncycler/external-databases-operator/internal/engine"
)

type userInfo struct {
	exists bool
	// administrator is set for accounts that could change others.
	administrator bool
	hasPassword   bool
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
	err := c.QueryRowContext(ctx, `
		SELECT super_priv = 'Y' OR create_user_priv = 'Y', COALESCE(authentication_string, '') <> '',
			CAST(ssl_type AS CHAR), CAST(x509_issuer AS CHAR), CAST(x509_subject AS CHAR), `+state+`
		WHERE user = ? AND host = ?`, name, anyHost,
	).Scan(&info.administrator, &info.hasPassword, &info.requirement, &info.issuer, &info.subject,
		&info.locked, &info.hasOldPassword)
	if errors.Is(err, sql.ErrNoRows) {
		return userInfo{}, nil
	}
	if err != nil {
		return userInfo{}, fmt.Errorf("reading user: %w", err)
	}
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
	who := account{user.Name, anyHost}
	if !info.exists {
		// It is locked until it gets credentials. The password makes sure that unlocking it by hand is
		// not enough to get in.
		identification, err := c.identification(pluginNative, rand.Text())
		if err != nil {
			return engine.UserState{}, err
		}
		_, err = c.ExecContext(ctx, `CREATE USER `+who.String()+` `+identification+requireTLS(cfg)+` ACCOUNT LOCK`)
		if hasCode(err, codeCannotUser) {
			// Someone else created it since it was looked up.
			return engine.UserState{}, errors.Join(
				fmt.Errorf("user %q %w", user.Name, engine.ErrAlreadyExists),
				c.release(ctx, kindUser, user.Name, user.ResourceID))
		}
		if err != nil {
			return engine.UserState{}, fmt.Errorf("creating user: %w", err)
		}
	} else if info.requirement == "" && info.hasPassword && cfg.TLS != nil {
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
			!info.hasPassword && !info.hasOldPassword && !info.locked {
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
	keep := credentials.KeepOldPassword && !c.mariaDB && info.hasPassword && password != ""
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
