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

package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	// markerPrefix starts the key pattern that records the owner of a user. It is in a selector that
	// allows no command, so it gives access to nothing.
	markerPrefix = "external-databases-operator:owner:"

	originCreated = "created"
	originAdopted = "adopted"
)

func marker(resourceID, origin string) string {
	return "(~" + markerPrefix + resourceID + ":" + origin + ")"
}

// userInfo is a user as a node knows it.
type userInfo struct {
	enabled    bool
	noPassword bool
	// passwords are hashes, the latest one last.
	passwords []string
	commands  string
	// resourceID and origin are empty when no resource owns the user.
	resourceID, origin string
	raw                any
}

// readUser returns nil when the user does not exist.
func (c *conn) readUser(name string) (*userInfo, error) {
	answer, err := c.acl("GETUSER", name)
	if err != nil {
		return nil, fmt.Errorf("reading user %q: %w", name, err)
	}
	if answer == nil {
		return nil, nil
	}
	fields := toMap(answer)
	info := &userInfo{passwords: toStrings(fields["passwords"]), raw: answer}
	info.commands, _ = fields["commands"].(string)
	for _, flag := range toStrings(fields["flags"]) {
		switch flag {
		case "on":
			info.enabled = true
		case "nopass":
			info.noPassword = true
		}
	}
	selectors, _ := fields["selectors"].([]any)
	for _, selector := range selectors {
		keys, _ := toMap(selector)["keys"].(string)
		if id, ok := strings.CutPrefix(keys, "~"+markerPrefix); ok {
			info.resourceID, info.origin, _ = strings.Cut(id, ":")
		}
	}
	return info, nil
}

func toMap(answer any) map[string]any {
	items, _ := answer.([]any)
	fields := map[string]any{}
	for i := 0; i+1 < len(items); i += 2 {
		if name, ok := items[i].(string); ok {
			fields[name] = items[i+1]
		}
	}
	return fields
}

func toStrings(answer any) []string {
	items, _ := answer.([]any)
	var result []string
	for _, item := range items {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

// Every session needs these: clients use them to connect, and to find the nodes of a cluster.
var sessionRules = []string{
	"resetchannels", "-@all", "+@connection", "+cluster|slots", "+cluster|shards", "+cluster|nodes", "+cluster|keyslot",
	"+cluster|info", "+cluster|myid",
}

const noDangerous = "-@dangerous"

var presets = map[engine.AccessLevel][]string{
	engine.AccessReadOnly: {
		"+@read", "+@transaction", "+subscribe", "+psubscribe", "+ssubscribe", "+unsubscribe", "+punsubscribe",
		"+sunsubscribe", "+eval_ro", "+evalsha_ro", "+fcall_ro", "+script|load", "+script|exists", noDangerous,
	},
	engine.AccessReadWrite: {
		"+@read", "+@write", "+@transaction", "+@pubsub", "+@scripting", "-function", "-script|flush", "-script|kill",
		noDangerous,
	},
	engine.AccessOwner: {"+@all", noDangerous, "+keys", "+sort", "+sort_ro", "+restore", "+info"},
}

// rules returns the permissions of a user.
func rules(user engine.User) []string {
	result := slices.Clone(sessionRules)
	if redis := user.Redis; redis != nil {
		result = append(result, presets[redis.Level]...)
		result = append(result, redis.Commands...)
		prefix := "~"
		if redis.Level == engine.AccessReadOnly {
			prefix = "%R~"
		}
		for _, key := range redis.Keys {
			if key == "*" && prefix == "~" {
				// The server refuses other patterns after this one.
				result = append(result, "resetkeys", "~*")
				break
			}
			result = append(result, prefix+key)
		}
		if slices.Contains(redis.Channels, "*") {
			result = append(result, "&*")
		} else {
			for _, channel := range redis.Channels {
				result = append(result, "&"+channel)
			}
		}
	}
	// Last, because whoever can run these commands controls the server. WHOAMI is how a login is checked.
	return append(result, "-@admin", "+acl|whoami")
}

// planOwner decides whether a resource may manage a user, and returns the origin to record.
func planOwner(user engine.User, info *userInfo) (origin string, err error) {
	switch {
	case info == nil:
		return originCreated, nil
	case info.resourceID == user.ResourceID:
		return info.origin, nil
	case info.resourceID != "" && user.PreviouslyOwned:
		return "", fmt.Errorf("user %q is %w (ID %s)", user.Name, engine.ErrOwnershipLost, info.resourceID)
	case !user.Adopt:
		return "", fmt.Errorf("user %q %w", user.Name, engine.ErrAlreadyExists)
	case info.resourceID != "":
		return info.origin, nil
	}
	return originAdopted, nil
}

// setUser replaces everything about a user at once, so that it is never open in between, and saves the
// result.
func (c *conn) setUser(name string, before *userInfo, enabled bool, passwords, permissions []string) error {
	args := []string{"SETUSER", name, "reset"}
	if enabled {
		args = append(args, "on")
	}
	for _, hash := range passwords {
		args = append(args, "#"+hash)
	}
	if _, err := c.acl(append(args, permissions...)...); err != nil {
		return err
	}
	after, err := c.readUser(name)
	if err != nil {
		return err
	}
	return c.save(before == nil || after == nil || !reflect.DeepEqual(before.raw, after.raw))
}

// unsaved remembers the nodes where saving failed, since they show no difference at the next check.
var unsaved sync.Map

// save makes changes survive a restart, on servers that have an ACL file. The operator creates lost
// users again on the others.
func (c *conn) save(changed bool) error {
	if _, pending := unsaved.Load(c.address); !changed && !pending {
		return nil
	}
	if _, err := c.acl("SAVE"); err != nil && !strings.Contains(err.Error(), "not configured to use an ACL file") {
		unsaved.Store(c.address, true)
		return fmt.Errorf("saving users in the ACL file: %w", err)
	}
	unsaved.Delete(c.address)
	return nil
}

// EnsureUser implements engine.Engine.
func (e Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	if user.Name == defaultUser || user.Name == cfg.Username {
		return engine.UserState{}, fmt.Errorf("%w user %q, because it is the default user or the one of the operator",
			engine.ErrNotAllowed, user.Name)
	}
	nodes, connectErr := e.connect(ctx, cfg)
	defer closeAll(nodes)

	// Nothing is changed before every node agrees.
	var state engine.UserState
	current := map[*conn]*userInfo{}
	origins := map[*conn]string{}
	err := eachNode(nodes, func(c *conn) error {
		if cfg.ClientCertificates {
			if open, err := c.defaultUserOpen(); err != nil {
				return err
			} else if open {
				return errOpenDefaultUser
			}
		}
		info, err := c.readUser(user.Name)
		if err != nil {
			return err
		}
		if info != nil && info.resourceID == "" {
			if admin, err := c.allows(user.Name, "setuser", "x"); err != nil {
				return fmt.Errorf("checking permissions: %w", err)
			} else if admin {
				return fmt.Errorf("%w user %q, because it is an administrator", engine.ErrNotAllowed, user.Name)
			}
		}
		current[c] = info
		if origins[c], err = planOwner(user, info); err != nil {
			return err
		}
		state.Adopted = state.Adopted || origins[c] == originAdopted
		return nil
	})
	if err != nil {
		return engine.UserState{}, errors.Join(err, connectErr)
	}

	err = eachNode(nodes, func(c *conn) error {
		info := current[c]
		enabled, passwords := false, []string(nil)
		if info != nil {
			// Not nopass, which accepts any password. SetCredentials takes care of the rest.
			enabled, passwords = info.enabled && !info.noPassword, info.passwords
		}
		if err := c.setUser(user.Name, info, enabled, passwords,
			append(rules(user), marker(user.ResourceID, origins[c]))); err != nil {
			return fmt.Errorf("updating user: %w", err)
		}
		return nil
	})
	return state, errors.Join(err, connectErr)
}

func hash(password string) string {
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:])
}

// SetCredentials implements engine.Engine.
func (e Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	if credentials.Certificate == nil && credentials.Password == "" {
		return errors.New("the password is empty")
	}
	return e.updatePasswords(ctx, cfg, username, func(info *userInfo) []string {
		if credentials.Certificate != nil {
			// The server takes the name from the certificate. Without a password, there is no other way in.
			return nil
		}
		wanted := hash(credentials.Password)
		switch {
		case slices.Contains(info.passwords, wanted):
			return info.passwords // this node already has it, and maybe the previous one as well
		case credentials.KeepOldPassword && len(info.passwords) > 0:
			return []string{info.passwords[len(info.passwords)-1], wanted}
		}
		return []string{wanted}
	})
}

// ForgetOldPassword implements engine.Engine.
func (e Engine) ForgetOldPassword(ctx context.Context, cfg engine.Config, username, password string) error {
	return e.updatePasswords(ctx, cfg, username, func(*userInfo) []string { return []string{hash(password)} })
}

// updatePasswords enables a user with the passwords that choose returns.
func (e Engine) updatePasswords(
	ctx context.Context, cfg engine.Config, username string, choose func(*userInfo) []string,
) error {
	nodes, connectErr := e.connect(ctx, cfg)
	defer closeAll(nodes)
	err := eachNode(nodes, func(c *conn) error {
		info, err := c.readUser(username)
		if err != nil {
			return err
		}
		if info == nil {
			return fmt.Errorf("user %q does not exist", username)
		}
		passwords := choose(info)
		if info.enabled && !info.noPassword && slices.Equal(info.passwords, passwords) {
			return c.save(false)
		}
		args := []string{"SETUSER", username, "resetpass", "on"}
		for _, hash := range passwords {
			args = append(args, "#"+hash)
		}
		if _, err := c.acl(args...); err != nil {
			return fmt.Errorf("setting credentials: %w", err)
		}
		return c.save(true)
	})
	return errors.Join(err, connectErr)
}

// CheckLogin implements engine.Engine. The user must be able to log in to every node.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	var result error
	for _, endpoint := range cfg.Endpoints {
		c, err := open(ctx, cfg, endpoint)
		if err != nil {
			if len(cfg.Endpoints) > 1 {
				err = fmt.Errorf("%s: %w", endpoint.Host, err)
			}
			result = errors.Join(result, err)
			continue
		}
		c.close()
	}
	return result
}

// DropUsers implements engine.Engine. The keys of the users stay.
func (e Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	nodes, connectErr := e.connect(ctx, cfg)
	defer closeAll(nodes)
	var dropped []string
	err := eachNode(nodes, func(c *conn) error {
		answer, err := c.acl("LIST")
		if err != nil {
			return fmt.Errorf("listing users: %w", err)
		}
		changed := false
		for _, line := range toStrings(answer) {
			// No name or pattern contains a space, so this can only be a selector.
			if !strings.Contains(line, " (~"+markerPrefix+resourceID+":") {
				continue
			}
			name := strings.Fields(line)[1]
			if name == except {
				continue
			}
			// This also ends the sessions of the user.
			if _, err := c.acl("DELUSER", name); err != nil {
				return fmt.Errorf("dropping user %q: %w", name, err)
			}
			changed = true
			if !slices.Contains(dropped, name) {
				dropped = append(dropped, name)
			}
		}
		return c.save(changed)
	})
	return dropped, errors.Join(err, connectErr)
}
