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

// Package clickhouse implements the engine for ClickHouse, through its HTTP interface.
package clickhouse

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// The oldest version that is tested.
const (
	oldestYear  = 25
	oldestMonth = 8
)

// Engine manages ClickHouse.
type Engine struct{}

var _ engine.Engine = Engine{}

// connect logs in as the admin, and finds out how the server keeps its users.
func connect(ctx context.Context, cfg engine.Config) (*client, error) {
	settings := url.Values{"wait_end_of_query": {"1"}}
	if cfg.Cluster != "" {
		// A node that is down applies the change when it comes back.
		settings.Set("distributed_ddl_output_mode", "throw_only_active")
		settings.Set("distributed_ddl_task_timeout", clusterTimeout)
	}
	c, err := login(ctx, cfg, settings)
	if err != nil {
		return nil, err
	}
	c.cluster = cfg.Cluster
	if err := c.examine(ctx); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *client) examine(ctx context.Context) error {
	if err := checkVersion(c.version); err != nil {
		return err
	}
	storages, err := rows[struct{ Name, Type string }](ctx, c,
		`SELECT name AS Name, toString(type) AS Type FROM system.user_directories ORDER BY precedence`)
	if err != nil {
		return fmt.Errorf("reading where the server keeps its users: %w", err)
	}
	for _, storage := range storages {
		switch storage.Type {
		case "local_directory", "memory", "replicated":
			// The server puts new users in the first of these.
			if len(c.writable) == 0 {
				c.sharedUsers = storage.Type == "replicated"
			}
			c.writable = append(c.writable, storage.Name)
		}
	}
	if len(c.writable) == 0 {
		return fmt.Errorf("%w: it only has users from its configuration files, and cannot create others", engine.ErrUnsupportedServer)
	}
	if c.cluster != "" {
		known, err := rows[struct{ Cluster string }](ctx, c,
			`SELECT DISTINCT cluster AS Cluster FROM system.clusters WHERE cluster = `+literal(c.cluster))
		if err != nil {
			return fmt.Errorf("looking for the cluster: %w", err)
		}
		if len(known) == 0 {
			return fmt.Errorf("%w: it does not know the cluster %q", engine.ErrUnsupportedServer, c.cluster)
		}
	}
	return nil
}

func checkVersion(version string) error {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) == 3 {
		year, yearErr := strconv.Atoi(parts[0])
		month, monthErr := strconv.Atoi(parts[1])
		if yearErr == nil && monthErr == nil {
			if year > oldestYear || year == oldestYear && month >= oldestMonth {
				return nil
			}
			return fmt.Errorf("%w: ClickHouse %s is too old, the oldest usable version is %d.%d",
				engine.ErrUnsupportedServer, version, oldestYear, oldestMonth)
		}
	}
	return fmt.Errorf("%w: ClickHouse has the unknown version %q", engine.ErrUnsupportedServer, version)
}

// eachNode is set when a user has to be created on every node.
func (c *client) eachNode() bool { return c.cluster != "" && !c.sharedUsers }

// onUsers makes a change of users apply to all nodes.
func (c *client) onUsers() string {
	if c.eachNode() {
		return c.onDatabases()
	}
	return ""
}

// onDatabases makes a change of databases apply to all nodes.
func (c *client) onDatabases() string {
	if c.cluster == "" {
		return ""
	}
	return ` ON CLUSTER ` + identifier(c.cluster)
}

// Inspect implements engine.Engine.
func (Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := connect(ctx, cfg)
	if hasCode(err, codeAccessDenied) {
		return engine.ServerInfo{MissingPrivileges: []string{"SELECT WITH GRANT OPTION"}}, nil
	}
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()
	info := engine.ServerInfo{Version: c.version}
	info.MissingPrivileges, err = c.missingPrivileges(ctx)
	return info, err
}

// missingPrivileges returns what the operator lacks. It can only give privileges that it has itself.
func (c *client) missingPrivileges(ctx context.Context) ([]string, error) {
	own, err := c.readGrants(ctx, `user_name = currentUser() OR role_name IN (SELECT role_name FROM system.enabled_roles)`)
	if hasCode(err, codeAccessDenied) {
		return []string{"SHOW ACCESS"}, nil
	}
	if err != nil {
		return nil, err
	}
	has, canGive := map[string]bool{}, map[string]bool{}
	for _, row := range own {
		if row.PartialRevoke != 0 || row.Database != "" || row.Object != "" {
			continue
		}
		for _, privilege := range c.expand(row.Privilege) {
			has[privilege] = true
			canGive[privilege] = canGive[privilege] || row.GrantOption != 0
		}
	}
	lacks := func(privilege string, held map[string]bool) bool {
		return slices.ContainsFunc(c.expand(privilege), func(part string) bool { return !held[part] })
	}
	var missing []string
	needed := slices.Clone(adminPrivileges)
	if c.cluster != "" {
		needed = append(needed, "CLUSTER")
	}
	for _, privilege := range needed {
		if lacks(privilege, has) {
			missing = append(missing, privilege)
		}
	}
	for _, privilege := range ownerPrivileges {
		if lacks(privilege, canGive) {
			missing = append(missing, privilege+" WITH GRANT OPTION")
		}
	}
	return missing, nil
}

// CheckLogin implements engine.Engine.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	c, err := login(ctx, cfg, nil)
	if err != nil {
		return err
	}
	c.close()
	return nil
}
