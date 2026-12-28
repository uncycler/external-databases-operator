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

// Package redis manages users on Redis and Valkey servers. Every node keeps its own users, so
// everything is done on each endpoint.
package redis

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// Engine manages Redis servers, or Valkey servers.
type Engine struct{ Valkey bool }

var _ engine.Engine = Engine{}

func (e Engine) name() string {
	if e.Valkey {
		return "Valkey"
	}
	return "Redis"
}

// adminCommands are the subcommands of ACL that the operator runs.
var adminCommands = [][]string{
	{"setuser", "x"},
	{"getuser", "x"},
	{"deluser", "x"},
	{"list"},
	{"save"},
	{"dryrun", "x", "ping"},
}

// connect logs in to every endpoint as the admin. It returns the nodes it could reach, along with an
// error about the others.
func (e Engine) connect(ctx context.Context, cfg engine.Config) (nodes []*conn, err error) {
	if len(cfg.Endpoints) == 0 {
		return nil, fmt.Errorf("%w: no endpoint", engine.ErrConnection)
	}
	type result struct {
		node *conn
		err  error
	}
	results := make([]result, len(cfg.Endpoints))
	var wait sync.WaitGroup
	for i, endpoint := range cfg.Endpoints {
		wait.Go(func() {
			node, err := open(ctx, cfg, endpoint)
			if err == nil {
				if _, err = e.version(node); err != nil {
					node.close()
				}
			}
			if err != nil && len(cfg.Endpoints) > 1 {
				err = fmt.Errorf("%s: %w", endpoint.Host, err)
			}
			results[i] = result{node, err}
		})
	}
	wait.Wait()
	for _, r := range results {
		if r.err != nil {
			err = errors.Join(err, r.err)
		} else {
			nodes = append(nodes, r.node)
		}
	}
	return nodes, err
}

func closeAll(nodes []*conn) {
	for _, node := range nodes {
		node.close()
	}
}

// eachNode runs f on every node. A node that fails does not keep the others from being updated.
func eachNode(nodes []*conn, f func(*conn) error) error {
	var result error
	for _, node := range nodes {
		if err := f(node); err != nil {
			if len(nodes) > 1 {
				err = fmt.Errorf("%s: %w", node.address, err)
			}
			result = errors.Join(result, err)
		}
	}
	return result
}

// version returns the version of a node, and an error if this engine cannot manage it.
func (e Engine) version(c *conn) (string, error) {
	info, err := c.text("INFO", "server")
	if err != nil {
		if hasCode(err, "NOPERM") {
			return "", fmt.Errorf("%w: the admin account must be allowed to run INFO: %w", engine.ErrUnsupportedServer, err)
		}
		return "", fmt.Errorf("reading server version: %w", err)
	}
	fields := map[string]string{}
	for line := range strings.Lines(info) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		fields[name] = value
	}
	return e.checkVersion(fields["redis_version"], fields["valkey_version"])
}

func (e Engine) checkVersion(redisVersion, valkeyVersion string) (string, error) {
	isValkey := valkeyVersion != ""
	if isValkey != e.Valkey {
		return "", fmt.Errorf("%w: it runs %s, and the resource says %s",
			engine.ErrUnsupportedServer, Engine{Valkey: isValkey}.name(), e.name())
	}
	version := redisVersion
	if isValkey {
		version = valkeyVersion
	}
	major, _, _ := strings.Cut(version, ".")
	if number, _ := strconv.Atoi(major); number < 7 {
		return "", fmt.Errorf("%w: %s %s is too old, the oldest usable version is 7",
			engine.ErrUnsupportedServer, e.name(), version)
	}
	return version, nil
}

// Inspect implements engine.Engine.
func (e Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	nodes, err := e.connect(ctx, cfg)
	defer closeAll(nodes)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	var info engine.ServerInfo
	err = eachNode(nodes, func(c *conn) error {
		version, err := e.version(c)
		if err != nil {
			return err
		}
		if info.Version == "" {
			info.Version = version
		}
		for _, command := range adminCommands {
			allowed, err := c.allows(cfg.Username, command...)
			if err != nil && !hasCode(err, "NOPERM") {
				return fmt.Errorf("reading admin privileges: %w", err)
			}
			name := "ACL " + strings.ToUpper(command[0])
			if !allowed && !slices.Contains(info.MissingPrivileges, name) {
				info.MissingPrivileges = append(info.MissingPrivileges, name)
			}
		}
		if len(info.MissingPrivileges) > 0 {
			return nil
		}
		open, err := c.defaultUserOpen()
		if err != nil {
			return err
		}
		info.OpenDefaultUser = info.OpenDefaultUser || open
		// Not every service allows this, and nothing depends on it.
		if answer, err := c.do("CONFIG", "GET", "aclfile"); err == nil {
			if pair, ok := answer.([]any); ok && len(pair) == 2 && pair[1] == "" {
				info.UsersLostOnRestart = true
			}
		}
		return nil
	})
	if err != nil {
		return engine.ServerInfo{}, err
	}
	if info.OpenDefaultUser && cfg.ClientCertificates {
		return engine.ServerInfo{}, errOpenDefaultUser
	}
	return info, nil
}

var errOpenDefaultUser = fmt.Errorf("%w: the user %q is enabled without a password. The server uses it for every client "+
	"certificate it does not know, including those of blocked users. Disable it, or give it a password",
	engine.ErrUnsupportedServer, defaultUser)

// defaultUserOpen reports whether anyone can use the server without credentials.
func (c *conn) defaultUserOpen() (bool, error) {
	user, err := c.readUser(defaultUser)
	if err != nil || user == nil {
		return false, err
	}
	return user.enabled && user.noPassword && user.commands != "-@all", nil
}

// allows reports whether a user may run a subcommand of ACL.
func (c *conn) allows(user string, subcommand ...string) (bool, error) {
	answer, err := c.acl(append([]string{"DRYRUN", user, aclCommand}, subcommand...)...)
	return answer == "OK", err
}

var errNoDatabases = fmt.Errorf("%w databases on this engine: give users access to keys instead", engine.ErrNotAllowed)

// EnsureDatabase implements engine.Engine. There is nothing like a database that users can be limited to.
func (Engine) EnsureDatabase(context.Context, engine.Config, engine.Database) (engine.DatabaseState, error) {
	return engine.DatabaseState{}, errNoDatabases
}

// DropDatabase implements engine.Engine.
func (Engine) DropDatabase(context.Context, engine.Config, engine.Database) (bool, error) {
	return true, nil // it was never created
}
