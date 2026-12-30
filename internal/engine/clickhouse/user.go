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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	authPassword    = "sha256_password"
	authCertificate = "ssl_certificate"
)

type userInfo struct {
	Storage string   `json:"storage"`
	Methods []string `json:"auth_type"`
	// Parameters holds a JSON object for each method.
	Parameters  []string `json:"auth_params"`
	HostIP      []string `json:"host_ip"`
	HostNames   []string `json:"host_names"`
	HostRegexps []string `json:"host_names_regexp"`
	HostLike    []string `json:"host_names_like"`
}

// readUser returns nil when the user does not exist.
func (c *client) readUser(ctx context.Context, name string) (*userInfo, error) {
	found, err := rows[userInfo](ctx, c, `SELECT storage, auth_type, auth_params, host_ip, host_names, host_names_regexp,
		host_names_like FROM system.users WHERE name = `+literal(name))
	if err != nil {
		return nil, fmt.Errorf("reading user: %w", err)
	}
	if len(found) == 0 {
		return nil, nil
	}
	return &found[0], nil
}

// fromAnywhere reports whether the user can connect from every address.
func (u *userInfo) fromAnywhere() bool { return slices.Equal(u.HostIP, []string{"::/0"}) }

// fromSome reports whether someone chose where the user can connect from.
func (u *userInfo) fromSome() bool {
	return !u.fromAnywhere() && len(u.HostIP)+len(u.HostNames)+len(u.HostRegexps)+len(u.HostLike) > 0
}

// hasCertificate reports whether a certificate for this name is the only way in.
func (u *userInfo) hasCertificate(commonName string) bool {
	if !u.fromAnywhere() || !slices.Equal(u.Methods, []string{authCertificate}) || len(u.Parameters) != 1 {
		return false
	}
	var names map[string][]string
	err := json.Unmarshal([]byte(u.Parameters[0]), &names)
	return err == nil && len(names) == 1 && slices.Equal(names["common_names"], []string{commonName})
}

// identifiedByPassword only sends a hash. Statements are logged, and kept in ClickHouse Keeper for a while.
func identifiedByPassword(password string) string {
	salt := rand.Text()
	hash := sha256.Sum256([]byte(password + salt))
	return ` IDENTIFIED WITH sha256_hash BY ` + literal(hex.EncodeToString(hash[:])) + ` SALT ` + literal(salt)
}

// EnsureUser implements engine.Engine.
func (Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	c, err := connect(ctx, cfg)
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
	if err := c.checkUser(ctx, user, info, owner != nil); err != nil {
		return engine.UserState{}, err
	}
	o := object{
		kind: kindUser, name: user.Name, exists: info != nil,
		resourceID: user.ResourceID, adopt: user.Adopt, previouslyOwned: user.PreviouslyOwned,
	}
	record, err := c.claim(ctx, o)
	if err != nil {
		return engine.UserState{}, err
	}
	// Nobody can connect until SetCredentials. The password makes sure that opening the user by hand is not
	// enough to get in.
	definition := identifier(user.Name) + c.onUsers() + identifiedByPassword(rand.Text()) + ` HOST NONE`
	switch {
	case info == nil:
		err = c.exec(ctx, `CREATE USER `+definition)
		if hasCode(err, codeEntityExists) {
			// Someone else created it since it was looked up, or it exists on another node.
			return engine.UserState{}, errors.Join(
				fmt.Errorf("%s %w: %w", o, engine.ErrAlreadyExists, err), c.release(ctx, kindUser, user.Name))
		}
	case c.eachNode():
		// A node may have been added.
		err = c.exec(ctx, `CREATE USER IF NOT EXISTS `+definition)
	}
	if err != nil {
		return engine.UserState{}, fmt.Errorf("creating user: %w", err)
	}
	if err := c.syncRoles(ctx, user.Name); err != nil {
		return engine.UserState{}, err
	}
	if err := c.syncGrants(ctx, user); err != nil {
		return engine.UserState{}, err
	}
	return engine.UserState{Adopted: record.origin == originAdopted}, nil
}

// checkUser refuses users that the operator must not change.
func (c *client) checkUser(ctx context.Context, user engine.User, info *userInfo, owned bool) error {
	if user.Name == c.username {
		return fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, user.Name)
	}
	if info == nil {
		return nil
	}
	if !slices.Contains(c.writable, info.Storage) {
		return fmt.Errorf("%w user %q, because it comes from %s, which cannot be changed with SQL",
			engine.ErrNotAllowed, user.Name, info.Storage)
	}
	if owned {
		return nil
	}
	if info.fromSome() {
		return fmt.Errorf("%w user %q, because it can only connect from some addresses, and the operator would lift that",
			engine.ErrNotAllowed, user.Name)
	}
	administers, err := c.administers(ctx, user.Name)
	if err != nil {
		return err
	}
	if administers {
		return fmt.Errorf("%w user %q, because it is an administrator", engine.ErrNotAllowed, user.Name)
	}
	return nil
}

// SetCredentials implements engine.Engine. A single statement replaces every way to log in.
func (Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	c, err := connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	info, err := c.readUser(ctx, username)
	if err != nil {
		return err
	}
	if info == nil {
		return fmt.Errorf("user %q does not exist", username)
	}
	if cert := credentials.Certificate; cert != nil {
		if info.hasCertificate(cert.Subject.CommonName) && !c.eachNode() {
			return nil
		}
		return c.setCredentials(ctx, username, ` IDENTIFIED WITH ssl_certificate CN `+literal(cert.Subject.CommonName))
	}
	if credentials.Password == "" {
		return errors.New("the password is empty")
	}
	onlyPasswords := !slices.ContainsFunc(info.Methods, func(method string) bool { return method != authPassword })
	if !credentials.KeepOldPassword || !onlyPasswords || !info.fromAnywhere() {
		return c.setCredentials(ctx, username, identifiedByPassword(credentials.Password))
	}
	if len(info.Methods) > 1 {
		// Only the latest password stays, next to the new one.
		if err := c.setCredentials(ctx, username, ` RESET AUTHENTICATION METHODS TO NEW`); err != nil {
			return err
		}
	}
	return c.setCredentials(ctx, username, ` ADD`+identifiedByPassword(credentials.Password))
}

func (c *client) setCredentials(ctx context.Context, username, change string) error {
	if err := c.exec(ctx, `ALTER USER `+identifier(username)+c.onUsers()+change+` HOST ANY`); err != nil {
		return fmt.Errorf("setting credentials: %w", err)
	}
	return nil
}

// ForgetOldPassword implements engine.Engine.
func (Engine) ForgetOldPassword(ctx context.Context, cfg engine.Config, username, password string) error {
	c, err := connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	info, err := c.readUser(ctx, username)
	if err != nil || info == nil {
		return err
	}
	// The user has no password yet on a node that was just added.
	if len(info.Methods) < 2 && !c.eachNode() {
		return nil
	}
	return c.setCredentials(ctx, username, identifiedByPassword(password))
}

// DropUsers implements engine.Engine.
func (Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	prefix := ledgerRole(kindUser, "")
	owned, err := c.readLedger(ctx, `startsWith(role_name, `+literal(prefix)+`) AND startsWith(value, `+literal(resourceID+" ")+`)`)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var dropped []string
	for _, row := range owned {
		name := row.Role[len(prefix):]
		if name == except {
			continue
		}
		existed, err := c.dropUser(ctx, name)
		if err != nil {
			return dropped, fmt.Errorf("user %q was not dropped: %w", name, err)
		}
		if err := c.release(ctx, kindUser, name); err != nil {
			return dropped, err
		}
		if existed {
			dropped = append(dropped, name)
		}
	}
	return dropped, nil
}

func (c *client) dropUser(ctx context.Context, name string) (existed bool, err error) {
	info, err := c.readUser(ctx, name)
	if err != nil {
		return false, err
	}
	if info != nil {
		// First, so that the user is locked out whatever happens next.
		if err := c.exec(ctx, `ALTER USER IF EXISTS `+identifier(name)+c.onUsers()+` HOST NONE`); err != nil {
			return true, fmt.Errorf("blocking login: %w", err)
		}
		err := c.exec(ctx, `KILL QUERY`+c.onDatabases()+` WHERE user = `+literal(name))
		if err != nil && !hasCode(err, codeNothingToKill) {
			return true, fmt.Errorf("ending its queries: %w", err)
		}
	}
	// Even when this node does not have it, because another one may.
	err = c.exec(ctx, `DROP USER IF EXISTS `+identifier(name)+c.onUsers())
	if hasCode(err, codeHasDependents) {
		return true, fmt.Errorf("it can no longer log in, but views run with its rights and need another definer first: %w", err)
	}
	return info != nil, err
}
