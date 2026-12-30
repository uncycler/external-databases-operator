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

// Package elasticsearch manages users of Elasticsearch, through its security API.
package elasticsearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// Engine manages Elasticsearch clusters.
type Engine struct{}

var _ engine.Engine = Engine{}

// The oldest version that is tested.
const (
	oldestMajor = 8
	oldestMinor = 19
)

// Kinds of objects in the security API. A user of the operator is a role, plus a native user with the same
// name if it has a password, or a role mapping with the same name if it has a certificate.
const (
	kindRole    = "role"
	kindMapping = "role_mapping"
	kindUser    = "user"
)

const (
	// ownerKey and originKey are in the metadata of a role. They hold the ID of the resource that owns the
	// user, and how it got it.
	ownerKey  = "external-databases-operator-owner"
	originKey = "external-databases-operator-origin"

	originCreated = "created"
	originAdopted = "adopted"
)

type role struct {
	Description  string       `json:"description,omitempty"`
	Cluster      []string     `json:"cluster"`
	Indices      []indexGrant `json:"indices"`
	Applications []any        `json:"applications"`
	RunAs        []string     `json:"run_as"`
	Metadata     metadata     `json:"metadata"`
	// The operator does not set these.
	Global        any   `json:"global,omitempty"`
	RemoteIndices []any `json:"remote_indices,omitempty"`
	RemoteCluster []any `json:"remote_cluster,omitempty"`
}

type indexGrant struct {
	Names      []string `json:"names"`
	Privileges []string `json:"privileges"`
	// The operator does not set these. They open system indices, and hide documents and fields.
	Restricted bool `json:"allow_restricted_indices"`
	Query      any  `json:"query,omitempty"`
	Fields     any  `json:"field_security,omitempty"`
}

type mapping struct {
	Enabled       bool     `json:"enabled"`
	Roles         []string `json:"roles,omitempty"`
	RoleTemplates []any    `json:"role_templates,omitempty"`
	Rules         any      `json:"rules"`
	Metadata      metadata `json:"metadata"`
}

type nativeUser struct {
	Password string   `json:"password,omitempty"`
	Roles    []string `json:"roles"`
	Enabled  bool     `json:"enabled"`
	Metadata metadata `json:"metadata"`
}

type metadata map[string]any

func (m metadata) text(key string) string {
	value, _ := m[key].(string)
	return value
}

// builtIn reports whether an object belongs to the server.
func (m metadata) builtIn() bool {
	reserved, _ := m["_reserved"].(bool)
	return reserved
}

// Inspect implements engine.Engine.
func (Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()

	var info engine.ServerInfo
	needed := []string{"manage_security", "monitor"}
	var has struct {
		Cluster map[string]bool `json:"cluster"`
	}
	if err := c.do(ctx, http.MethodPost, pathSecurity+"user/_has_privileges",
		map[string][]string{"cluster": needed}, &has); err != nil {
		return info, fmt.Errorf("reading admin privileges: %w", err)
	}
	for _, privilege := range needed {
		if !has.Cluster[privilege] {
			info.MissingPrivileges = append(info.MissingPrivileges, privilege)
		}
	}
	if !has.Cluster["monitor"] {
		return info, nil // the rest needs it
	}

	var server struct {
		Version struct {
			Flavor string `json:"build_flavor"`
			Number string `json:"number"`
		} `json:"version"`
	}
	if err := c.do(ctx, http.MethodGet, "/", nil, &server); err != nil {
		return info, fmt.Errorf("reading server version: %w", err)
	}
	if err := checkVersion(server.Version.Flavor, server.Version.Number); err != nil {
		return info, err
	}
	info.Version = server.Version.Number
	if cfg.ClientCertificates {
		if _, err := c.certificateRealms(ctx); err != nil {
			return info, err
		}
	}
	return info, nil
}

func checkVersion(flavor, version string) error {
	if flavor != "default" {
		return fmt.Errorf("%w: only Elasticsearch that you or Elastic Cloud Hosted run is supported, not %q",
			engine.ErrUnsupportedServer, flavor)
	}
	parts := strings.SplitN(version, ".", 3)
	if len(parts) == 3 {
		major, majorErr := strconv.Atoi(parts[0])
		minor, minorErr := strconv.Atoi(parts[1])
		if majorErr == nil && minorErr == nil {
			if major > oldestMajor || major == oldestMajor && minor >= oldestMinor {
				return nil
			}
			return fmt.Errorf("%w: Elasticsearch %s is too old, the oldest usable version is %d.%d",
				engine.ErrUnsupportedServer, version, oldestMajor, oldestMinor)
		}
	}
	return fmt.Errorf("%w: Elasticsearch has the unknown version %q", engine.ErrUnsupportedServer, version)
}

// certificateRealms returns the names of the realms that accept client certificates. The server ignores
// certificates when its licence does not include such realms.
func (c *client) certificateRealms(ctx context.Context) ([]string, error) {
	var usage struct {
		Security struct {
			Realms struct {
				PKI struct {
					Available bool     `json:"available"`
					Enabled   bool     `json:"enabled"`
					Names     []string `json:"name"`
				} `json:"pki"`
			} `json:"realms"`
		} `json:"security"`
	}
	if err := c.do(ctx, http.MethodGet, "/_xpack/usage?filter_path=security.realms.pki", nil, &usage); err != nil {
		return nil, fmt.Errorf("looking for a realm for certificates: %w", err)
	}
	pki := usage.Security.Realms.PKI
	switch {
	case !pki.Available:
		return nil, fmt.Errorf("%w: its licence does not allow users to log in with certificates, "+
			"so authMethods can only list Password", engine.ErrUnsupportedServer)
	case !pki.Enabled || len(pki.Names) == 0:
		return nil, fmt.Errorf("%w: it has no PKI realm, which is needed to log in with certificates",
			engine.ErrUnsupportedServer)
	}
	names := slices.Clone(pki.Names)
	slices.Sort(names)
	return names, nil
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
	engine.AccessReadOnly:  {"read", "view_index_metadata"},
	engine.AccessReadWrite: {"read", "view_index_metadata", "write"},
	engine.AccessOwner:     {privilegeAll},
}

// privilegeAll exists for indices and for the cluster.
const privilegeAll = "all"

// clusterInfo allows reading the name and the version of the server, which many clients do first.
const clusterInfo = "cluster:monitor/main"

// desiredRole returns the permissions of a user.
func desiredRole(user engine.User, origin string) role {
	result := role{
		Description: "Managed by external-databases-operator. Do not edit.",
		Cluster:     []string{clusterInfo}, Indices: []indexGrant{}, Applications: []any{}, RunAs: []string{},
		Metadata: metadata{ownerKey: user.ResourceID, originKey: origin},
	}
	if user.Elasticsearch == nil {
		return result
	}
	for _, grant := range user.Elasticsearch.Indices {
		privileges := slices.Concat(presets[grant.Level], grant.Privileges)
		slices.Sort(privileges)
		result.Indices = append(result.Indices, indexGrant{Names: grant.Patterns, Privileges: slices.Compact(privileges)})
	}
	result.Cluster = append(result.Cluster, user.Elasticsearch.ClusterPrivileges...)
	return result
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// is reports whether a role that was read is the wanted one.
func (r role) is(want role) bool {
	return r.Description == want.Description && sameSet(r.Cluster, want.Cluster) &&
		len(r.Applications)+len(r.RunAs)+len(r.RemoteIndices)+len(r.RemoteCluster) == 0 && r.Global == nil &&
		len(r.Metadata) == len(want.Metadata) && r.Metadata.text(ownerKey) == want.Metadata.text(ownerKey) &&
		r.Metadata.text(originKey) == want.Metadata.text(originKey) &&
		slices.EqualFunc(r.Indices, want.Indices, func(a, b indexGrant) bool {
			return sameSet(a.Names, b.Names) && sameSet(a.Privileges, b.Privileges) &&
				!a.Restricted && a.Query == nil && a.Fields == nil
		})
}

// userInfo is everything the server has under the name of a user.
type userInfo struct {
	role        role
	mapping     mapping
	user        nativeUser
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
	info.user, info.hasPassword, err = get[nativeUser](ctx, c, kindUser, name)
	return info, err
}

// planOwner decides whether a resource may manage a user, and returns the origin to record.
func (c *client) planOwner(ctx context.Context, user engine.User, info userInfo) (origin string, err error) {
	resourceID, origin := info.role.Metadata.text(ownerKey), info.role.Metadata.text(originKey)
	exists := info.hasRole || info.hasMapping || info.hasPassword
	switch {
	case info.role.Metadata.builtIn() || info.mapping.Metadata.builtIn() || info.user.Metadata.builtIn():
		return "", fmt.Errorf("%w user %q, because the server reserves this name", engine.ErrNotAllowed, user.Name)
	case resourceID != "" && resourceID == user.ResourceID:
		return origin, nil
	case resourceID != "" && user.PreviouslyOwned:
		return "", fmt.Errorf("user %q is %w (ID %s)", user.Name, engine.ErrOwnershipLost, resourceID)
	case exists && !user.Adopt:
		return "", fmt.Errorf("user %q, or a role with this name, %w", user.Name, engine.ErrAlreadyExists)
	case resourceID != "":
		return origin, nil
	case !exists:
		return originCreated, nil
	}
	if err := c.checkAdoption(ctx, user.Name, info); err != nil {
		return "", err
	}
	// Keys give access as well, and stay when the password changes.
	return originAdopted, c.revokeKeys(ctx, user.Name)
}

// administers reports whether a privilege on the cluster allows changing users.
func administers(privilege string) bool {
	return privilege == privilegeAll || privilege == "manage_security" || strings.HasPrefix(privilege, "*") ||
		strings.HasPrefix(privilege, "cluster:*") || strings.HasPrefix(privilege, "cluster:admin/")
}

// checkAdoption refuses to take over administrators, and roles that others use.
func (c *client) checkAdoption(ctx context.Context, name string, info userInfo) error {
	for _, roleName := range append(slices.Clone(info.user.Roles), name) {
		found, exists, err := get[role](ctx, c, kindRole, roleName)
		if err != nil {
			return err
		}
		if exists && slices.ContainsFunc(found.Cluster, administers) {
			return fmt.Errorf("%w user %q, because it is an administrator, through the role %q",
				engine.ErrNotAllowed, name, roleName)
		}
	}
	users, err := list[nativeUser](ctx, c, kindUser)
	if err != nil {
		return err
	}
	mappings, err := list[mapping](ctx, c, kindMapping)
	if err != nil {
		return err
	}
	for other, u := range users {
		if other != name && slices.Contains(u.Roles, name) {
			return fmt.Errorf("%w user %q, because user %q has the role with this name", engine.ErrNotAllowed, name, other)
		}
	}
	for mappingName, m := range mappings {
		if mappingName == name || slices.Contains(m.Roles, name) {
			return fmt.Errorf("%w user %q, because the role mapping %q uses this name",
				engine.ErrNotAllowed, name, mappingName)
		}
	}
	return nil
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
	origin, err := c.planOwner(ctx, user, info)
	if err != nil {
		return engine.UserState{}, err
	}
	if user.ClientCertificate {
		if err := c.checkOtherRoles(ctx, user.Name); err != nil {
			return engine.UserState{}, err
		}
	}

	// Each write clears caches on every node, so nothing is written without a need.
	if wanted := desiredRole(user, origin); !info.hasRole || !info.role.is(wanted) {
		if err := c.put(ctx, kindRole, user.Name, wanted); err != nil {
			return engine.UserState{}, err
		}
	}
	if info.hasMapping && !user.ClientCertificate {
		if err := c.remove(ctx, kindMapping, user.Name); err != nil {
			return engine.UserState{}, err
		}
	}
	if info.hasPassword && (!slices.Equal(info.user.Roles, []string{user.Name}) || !info.user.Enabled) {
		// Without a password, the server keeps the one it has.
		if err := c.put(ctx, kindUser, user.Name, newNativeUser(user.Name, "")); err != nil {
			return engine.UserState{}, err
		}
	}
	return engine.UserState{Adopted: origin == originAdopted}, nil
}

func newNativeUser(name, password string) nativeUser {
	return nativeUser{Password: password, Roles: []string{name}, Enabled: true, Metadata: metadata{}}
}

// checkOtherRoles reports roles that someone else gave to a user with a certificate. The operator does not
// change them, because others may use the mapping too. Rules that do not name the user do not count.
// Users with a password only have the roles of the native user.
func (c *client) checkOtherRoles(ctx context.Context, name string) error {
	mappings, err := list[mapping](ctx, c, kindMapping)
	if err != nil {
		return err
	}
	var others []string
	for mappingName, m := range mappings {
		if mappingName != name && m.Enabled && names(m.Rules, name) {
			others = append(others, mappingName)
		}
	}
	if len(others) == 0 {
		return nil
	}
	slices.Sort(others)
	return fmt.Errorf("user %q also has roles that the operator does not change: remove it from the role mapping %s",
		name, strings.Join(others, ", "))
}

// names reports whether the rules of a mapping mention a user. Rules contain others.
func names(rules any, username string) bool {
	switch rules := rules.(type) {
	case []any:
		return slices.ContainsFunc(rules, func(rule any) bool { return names(rule, username) })
	case map[string]any:
		for key, value := range rules {
			if key == "except" {
				continue
			}
			if key == "username" {
				several, _ := value.([]any)
				if value == any(username) || slices.Contains(several, any(username)) {
					return true
				}
				continue
			}
			if names(value, username) {
				return true
			}
		}
	}
	return false
}

// certificateMapping gives a role to a certificate with the name of the user.
func certificateMapping(name string, realms []string) mapping {
	field := func(key string, value any) map[string]any {
		return map[string]any{"field": map[string]any{key: value}}
	}
	var realm any = realms
	if len(realms) == 1 {
		realm = realms[0] // the server returns it this way
	}
	return mapping{
		Enabled: true, Roles: []string{name}, Metadata: metadata{},
		Rules: map[string]any{"all": []any{field("realm.name", realm), field("username", name)}},
	}
}

func sameJSON(a, b any) bool {
	first, firstErr := json.Marshal(a)
	second, secondErr := json.Marshal(b)
	return firstErr == nil && secondErr == nil && string(first) == string(second)
}

// SetCredentials implements engine.Engine. A user with a certificate has no native user, which would only add
// a password as another way in.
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
	if credentials.Certificate == nil {
		// Two objects cannot be changed at once. The certificate goes first, so that it never works next to
		// the password.
		if err := c.remove(ctx, kindMapping, username); err != nil {
			return err
		}
		return c.put(ctx, kindUser, username, newNativeUser(username, credentials.Password))
	}
	realms, err := c.certificateRealms(ctx)
	if err != nil {
		return err
	}
	if _, exists, err := get[nativeUser](ctx, c, kindUser, username); err != nil {
		return err
	} else if exists {
		if err := c.remove(ctx, kindUser, username); err != nil {
			return err
		}
	}
	current, exists, err := get[mapping](ctx, c, kindMapping, username)
	if err != nil {
		return err
	}
	wanted := certificateMapping(credentials.Certificate.Subject.CommonName, realms)
	if exists && sameJSON(current, wanted) {
		return nil
	}
	return c.put(ctx, kindMapping, username, wanted)
}

// ForgetOldPassword implements engine.Engine. Users have one password.
func (Engine) ForgetOldPassword(context.Context, engine.Config, string, string) error { return nil }

// CheckLogin implements engine.Engine. The server accepts every certificate from a trusted CA, even for a name
// that it does not know, so the role is what counts.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	c, roles, err := login(ctx, cfg)
	if err != nil {
		return err
	}
	c.close()
	if !slices.Contains(roles, cfg.Username) {
		return fmt.Errorf("%w: the server does not give user %q its role", engine.ErrAuthentication, cfg.Username)
	}
	return nil
}

// revokeKeys ends the API keys of a user, which the server keeps when the user is gone. People from another
// realm can have the same name.
func (c *client) revokeKeys(ctx context.Context, name string) error {
	var found struct {
		Keys []struct {
			ID          string `json:"id"`
			RealmType   string `json:"realm_type"`
			Invalidated bool   `json:"invalidated"`
		} `json:"api_keys"`
	}
	err := c.do(ctx, http.MethodGet, pathSecurity+"api_key?username="+url.QueryEscape(name), nil, &found)
	if hasStatus(err, http.StatusBadRequest) {
		return nil // the server has no API keys
	}
	if err != nil {
		return fmt.Errorf("listing the API keys of user %q: %w", name, err)
	}
	var ids []string
	for _, key := range found.Keys {
		if !key.Invalidated && (key.RealmType == "native" || key.RealmType == "pki") {
			ids = append(ids, key.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if err := c.do(ctx, http.MethodDelete, pathSecurity+"api_key", map[string][]string{"ids": ids}, nil); err != nil {
		return fmt.Errorf("revoking the API keys of user %q: %w", name, err)
	}
	return nil
}

// DropUsers implements engine.Engine. The indices stay. The role goes last, because it records the owner.
func (Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	roles, err := list[role](ctx, c, kindRole)
	if err != nil {
		return nil, err
	}
	var owned, dropped []string
	for name, r := range roles {
		if r.Metadata.text(ownerKey) == resourceID && name != except {
			owned = append(owned, name)
		}
	}
	slices.Sort(owned)
	for _, name := range owned {
		for _, kind := range []string{kindUser, kindMapping} {
			if err := c.remove(ctx, kind, name); err != nil {
				return dropped, err
			}
		}
		if err := c.revokeKeys(ctx, name); err != nil {
			return dropped, err
		}
		if err := c.remove(ctx, kindRole, name); err != nil {
			return dropped, err
		}
		dropped = append(dropped, name)
	}
	return dropped, nil
}
