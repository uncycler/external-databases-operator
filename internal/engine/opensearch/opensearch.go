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

// Package opensearch manages users of the OpenSearch security plugin.
package opensearch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// Engine manages OpenSearch clusters.
type Engine struct{}

var _ engine.Engine = Engine{}

// Kinds of objects of the security plugin. A user of the operator is a role and a mapping with the same
// name, plus an internal user if it has a password. A user with a certificate only exists as a name.
const (
	kindRole    = "roles"
	kindMapping = "rolesmapping"
	kindUser    = "internalusers"
)

const (
	// markerPrefix starts the ID of the resource that owns a user, in the description of its role.
	markerPrefix = "external-databases-operator:owner:"

	originCreated = "created"
	originAdopted = "adopted"

	// bcryptCost is what OpenSearch uses itself.
	bcryptCost = 12
)

type role struct {
	Description string       `json:"description,omitempty"`
	Cluster     []string     `json:"cluster_permissions"`
	Indices     []indexGrant `json:"index_permissions"`
	Tenants     []any        `json:"tenant_permissions"`
	flags
}

type indexGrant struct {
	Patterns []string `json:"index_patterns"`
	Actions  []string `json:"allowed_actions"`
	// These hide documents and fields. The operator does not set them.
	Documents string   `json:"dls,omitempty"`
	Fields    []string `json:"fls"`
	Masked    []string `json:"masked_fields"`
}

type mapping struct {
	Users           []string `json:"users"`
	BackendRoles    []string `json:"backend_roles"`
	AndBackendRoles []string `json:"and_backend_roles"`
	Hosts           []string `json:"hosts"`
	flags
}

type internalUser struct {
	Hash         string            `json:"hash,omitempty"`
	BackendRoles []string          `json:"backend_roles"`
	Roles        []string          `json:"opendistro_security_roles"`
	Attributes   map[string]string `json:"attributes"`
	flags
}

// flags mark objects that belong to the server. They are only read.
type flags struct {
	Reserved bool `json:"reserved,omitempty"`
	Hidden   bool `json:"hidden,omitempty"`
	Static   bool `json:"static,omitempty"`
}

func (f flags) builtIn() bool { return f.Reserved || f.Hidden || f.Static }

// Inspect implements engine.Engine.
func (Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()

	var info engine.ServerInfo
	var server struct {
		Version struct {
			Distribution string `json:"distribution"`
			Number       string `json:"number"`
		} `json:"version"`
	}
	err = c.do(ctx, http.MethodGet, "/", nil, &server)
	if hasStatus(err, http.StatusForbidden) {
		info.MissingPrivileges = append(info.MissingPrivileges, "cluster:monitor/main")
	} else if err != nil {
		return engine.ServerInfo{}, fmt.Errorf("reading server version: %w", err)
	} else if err := checkVersion(server.Version.Distribution, server.Version.Number); err != nil {
		return engine.ServerInfo{}, err
	}
	info.Version = server.Version.Number

	var access struct {
		Allowed  bool                `json:"has_api_access"`
		Disabled map[string][]string `json:"disabled_endpoints"`
	}
	if err := c.do(ctx, http.MethodGet, pathSecurity+"permissionsinfo", nil, &access); err != nil && !hasStatus(err, http.StatusForbidden) {
		return engine.ServerInfo{}, fmt.Errorf("reading admin permissions: %w", err)
	}
	if !access.Allowed {
		info.MissingPrivileges = append(info.MissingPrivileges, "access to the security REST API")
		return info, nil
	}
	for _, name := range []string{"INTERNALUSERS", "ROLES", "ROLESMAPPING"} {
		if len(access.Disabled[name]) > 0 {
			info.MissingPrivileges = append(info.MissingPrivileges, "security REST API: "+name)
		}
	}
	return info, nil
}

func checkVersion(distribution, version string) error {
	if distribution != "opensearch" {
		return fmt.Errorf("%w: it is not OpenSearch", engine.ErrUnsupportedServer)
	}
	major, _, _ := strings.Cut(version, ".")
	if number, _ := strconv.Atoi(major); number < 2 {
		return fmt.Errorf("%w: OpenSearch %s is too old, the oldest usable version is 2", engine.ErrUnsupportedServer, version)
	}
	return nil
}

// EnsureDatabase implements engine.Engine. There is nothing like a database that users can be limited to.
func (Engine) EnsureDatabase(context.Context, engine.Config, engine.Database) (engine.DatabaseState, error) {
	return engine.DatabaseState{}, fmt.Errorf("%w databases on this engine: give users access to indices instead", engine.ErrNotAllowed)
}

// DropDatabase implements engine.Engine.
func (Engine) DropDatabase(context.Context, engine.Config, engine.Database) (bool, error) {
	return true, nil // it was never created
}

var presets = map[engine.AccessLevel][]string{
	engine.AccessReadOnly: {
		"read", "indices:admin/get", "indices:admin/mappings/get", "indices:admin/aliases/get",
	},
	engine.AccessReadWrite: {
		"read", "write", "indices:admin/get", "indices:admin/mappings/get", "indices:admin/aliases/get",
	},
	engine.AccessOwner: {"indices_all"},
}

// Requests on several documents or indices need a permission on the cluster as well. The server still
// checks each index.
const (
	clusterInfo      = "cluster:monitor/main"
	clusterReadMany  = "cluster_composite_ops_ro"
	clusterWriteMany = "cluster_composite_ops"
)

// desiredRole returns the permissions of a user.
func desiredRole(user engine.User) role {
	result := role{Cluster: []string{clusterInfo}, Indices: []indexGrant{}, Tenants: []any{}}
	if user.OpenSearch == nil {
		return result
	}
	many := ""
	for _, grant := range user.OpenSearch.Indices {
		actions := slices.Concat(presets[grant.Level], grant.Actions)
		slices.Sort(actions)
		result.Indices = append(result.Indices, indexGrant{
			Patterns: grant.Patterns, Actions: slices.Compact(actions), Fields: []string{}, Masked: []string{},
		})
		if grant.Level > engine.AccessReadOnly || len(grant.Actions) > 0 {
			many = clusterWriteMany
		} else if many == "" {
			many = clusterReadMany
		}
	}
	if many != "" {
		result.Cluster = append(result.Cluster, many)
	}
	result.Cluster = append(result.Cluster, user.OpenSearch.ClusterPermissions...)
	slices.Sort(result.Cluster)
	result.Cluster = slices.Compact(result.Cluster)
	return result
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func sameRole(a, b role) bool {
	return a.Description == b.Description && sameSet(a.Cluster, b.Cluster) && len(a.Tenants) == len(b.Tenants) &&
		slices.EqualFunc(a.Indices, b.Indices, func(a, b indexGrant) bool {
			return sameSet(a.Patterns, b.Patterns) && sameSet(a.Actions, b.Actions) && a.Documents == b.Documents &&
				len(a.Fields) == len(b.Fields) && len(a.Masked) == len(b.Masked)
		})
}

// onlyFor reports whether a mapping gives its role to one user, and to nobody else.
func (m mapping) onlyFor(name string) bool {
	return slices.Equal(m.Users, []string{name}) &&
		len(m.BackendRoles) == 0 && len(m.AndBackendRoles) == 0 && len(m.Hosts) == 0
}

// owner finds who owns a user in the description of its role.
func owner(description string) (resourceID, origin string) {
	_, marker, found := strings.Cut(description, markerPrefix)
	if !found {
		return "", ""
	}
	marker, _, _ = strings.Cut(marker, " ")
	resourceID, origin, _ = strings.Cut(marker, ":")
	return resourceID, origin
}

func describe(resourceID, origin string) string {
	return "Do not edit. " + markerPrefix + resourceID + ":" + origin
}

// userInfo is everything the server has under the name of a user.
type userInfo struct {
	role        role
	mapping     mapping
	user        internalUser
	hasRole     bool
	hasMapping  bool
	hasPassword bool
}

func (c *client) readUser(ctx context.Context, name string) (info userInfo, err error) {
	if info.role, info.hasRole, err = get[role](ctx, c, kindRole, name); err != nil {
		return info, err
	}
	if info.mapping, info.hasMapping, err = get[mapping](ctx, c, kindMapping, name); err != nil {
		return info, err
	}
	info.user, info.hasPassword, err = get[internalUser](ctx, c, kindUser, name)
	return info, err
}

// planOwner decides whether a resource may manage a user, and returns the origin to record.
func planOwner(user engine.User, info userInfo) (origin string, err error) {
	resourceID, origin := owner(info.role.Description)
	exists := info.hasRole || info.hasMapping || info.hasPassword
	switch {
	case info.role.builtIn() || info.mapping.builtIn() || info.user.builtIn():
		return "", fmt.Errorf("%w user %q, because the server reserves this name", engine.ErrNotAllowed, user.Name)
	case resourceID != "" && resourceID == user.ResourceID:
		return origin, nil
	case resourceID != "" && user.PreviouslyOwned:
		return "", fmt.Errorf("user %q is %w (ID %s)", user.Name, engine.ErrOwnershipLost, resourceID)
	case exists && !user.Adopt:
		return "", fmt.Errorf("user %q, or a role with this name, %w", user.Name, engine.ErrAlreadyExists)
	case resourceID != "":
		return origin, nil
	case info.hasMapping && !info.mapping.onlyFor(user.Name):
		return "", fmt.Errorf("%w user %q, because others use the role with this name", engine.ErrNotAllowed, user.Name)
	case len(info.user.BackendRoles) > 0 || len(info.user.Roles) > 0:
		return "", fmt.Errorf("%w user %q, because it has other roles: %s", engine.ErrNotAllowed, user.Name,
			strings.Join(slices.Concat(info.user.BackendRoles, info.user.Roles), ", "))
	case exists:
		return originAdopted, nil
	}
	return originCreated, nil
}

// EnsureUser implements engine.Engine. The role comes first, because it records the owner.
func (Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	if user.Name == cfg.Username {
		return engine.UserState{}, fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, user.Name)
	}
	c, err := connect(ctx, cfg)
	if err != nil {
		return engine.UserState{}, err
	}
	defer c.close()
	info, err := c.readUser(ctx, user.Name)
	if err != nil {
		return engine.UserState{}, err
	}
	origin, err := planOwner(user, info)
	if err != nil {
		return engine.UserState{}, err
	}
	if err := c.checkOtherRoles(ctx, user.Name); err != nil {
		return engine.UserState{}, err
	}

	// Each write makes every node reload its configuration, so nothing is written without a need.
	wanted := desiredRole(user)
	wanted.Description = describe(user.ResourceID, origin)
	if !info.hasRole || !sameRole(info.role, wanted) {
		if err := c.put(ctx, kindRole, user.Name, wanted); err != nil {
			return engine.UserState{}, err
		}
	}
	if !info.hasMapping || !info.mapping.onlyFor(user.Name) {
		if err := c.put(ctx, kindMapping, user.Name, mapping{
			Users: []string{user.Name}, BackendRoles: []string{}, AndBackendRoles: []string{}, Hosts: []string{},
		}); err != nil {
			return engine.UserState{}, err
		}
	}
	if info.hasPassword && (len(info.user.BackendRoles) > 0 || len(info.user.Roles) > 0) {
		// Without a hash, the server keeps the password.
		if err := c.put(ctx, kindUser, user.Name, newInternalUser("")); err != nil {
			return engine.UserState{}, err
		}
	}
	return engine.UserState{Adopted: origin == originAdopted}, nil
}

func newInternalUser(hash string) internalUser {
	return internalUser{Hash: hash, BackendRoles: []string{}, Roles: []string{}, Attributes: map[string]string{}}
}

// checkOtherRoles reports roles that someone else gave to a user. The operator does not change them,
// because others use them too. Mappings with a pattern, such as * for everyone, do not count.
func (c *client) checkOtherRoles(ctx context.Context, name string) error {
	mappings := map[string]mapping{}
	if err := c.do(ctx, http.MethodGet, pathSecurity+kindMapping, nil, &mappings); err != nil {
		return fmt.Errorf("reading role mappings: %w", err)
	}
	var others []string
	for roleName, m := range mappings {
		if roleName != name && slices.Contains(m.Users, name) {
			others = append(others, roleName)
		}
	}
	if len(others) == 0 {
		return nil
	}
	slices.Sort(others)
	return fmt.Errorf("user %q also has roles that the operator does not change: remove it from the mapping of %s",
		name, strings.Join(others, ", "))
}

// SetCredentials implements engine.Engine. For certificates, the server takes the name from the
// certificate, and an internal user would only add a password as another way in.
func (Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	if credentials.Certificate == nil && credentials.Password == "" {
		return errors.New("the password is empty")
	}
	c, err := connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()
	if credentials.Certificate != nil {
		_, exists, err := get[internalUser](ctx, c, kindUser, username)
		if err != nil || !exists {
			return err
		}
		return c.remove(ctx, kindUser, username)
	}
	// The server only gets a hash, which it accepts whatever its rules for passwords are.
	hash, err := bcrypt.GenerateFromPassword([]byte(credentials.Password), bcryptCost)
	if err != nil {
		return fmt.Errorf("hashing password: %w", err)
	}
	return c.put(ctx, kindUser, username, newInternalUser(string(hash)))
}

// ForgetOldPassword implements engine.Engine. Users have one password.
func (Engine) ForgetOldPassword(context.Context, engine.Config, string, string) error { return nil }

// CheckLogin implements engine.Engine.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	c, err := connect(ctx, cfg)
	if err != nil {
		return err
	}
	c.close()
	return nil
}

// DropUsers implements engine.Engine. The indices stay. The role goes last, because it records the owner.
func (Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	roles := map[string]role{}
	if err := c.do(ctx, http.MethodGet, pathSecurity+kindRole, nil, &roles); err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	var names, dropped []string
	for name, r := range roles {
		if id, _ := owner(r.Description); id == resourceID && name != except {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		for _, kind := range []string{kindUser, kindMapping, kindRole} {
			if err := c.remove(ctx, kind, name); err != nil {
				return dropped, err
			}
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}
