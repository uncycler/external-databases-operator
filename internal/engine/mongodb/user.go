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
package mongodb

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/internal/naming"
)

const (
	roleRead      = "read"
	roleReadWrite = "readWrite"
	roleDBAdmin   = "dbAdmin"

	// rolePrefix starts the name of the role that holds the native privileges of one user.
	rolePrefix  = "edo_"
	maxRoleName = 63
)

// presets leave out dbOwner, which can also create users and give them permissions.
var presets = map[engine.AccessLevel][]string{
	engine.AccessReadOnly:  {roleRead},
	engine.AccessReadWrite: {roleReadWrite},
	engine.AccessOwner:     {roleReadWrite, roleDBAdmin},
}

// azurePresets are the only actions that a role can have on Azure DocumentDB. Its own roles cover every
// database.
var azurePresets = map[engine.AccessLevel][]string{
	engine.AccessReadOnly:  {"find"},
	engine.AccessReadWrite: {"find", "insert", "remove", "update"},
}

// administrators are the built-in roles whose users are not taken over.
var administrators = []string{
	"root", clusterUser, "userAdmin", "userAdminAnyDatabase", "clusterAdmin", "clusterManager", "hostManager",
	"backup", "restore",
}

// harmless are the built-in roles that a user may get, apart from the presets.
var harmless = []string{"readAnyDatabase", "clusterMonitor"}

type roleRef struct {
	Name     string `bson:"role"`
	Database string `bson:"db"`
}

type resource struct {
	// Database is nil when the privilege is not about databases.
	Database   *string `bson:"db,omitempty"`
	Collection string  `bson:"collection"`
	Cluster    bool    `bson:"cluster,omitempty"`
	Any        bool    `bson:"anyResource,omitempty"`
}

type privilege struct {
	Resource resource `bson:"resource"`
	Actions  []string `bson:"actions"`
}

type userInfo struct {
	Name  string    `bson:"user"`
	Roles []roleRef `bson:"roles"`
}

type roleInfo struct {
	Name       string      `bson:"role"`
	BuiltIn    bool        `bson:"isBuiltin"`
	Privileges []privilege `bson:"privileges"`
	// Inherited includes those of the role itself.
	Inherited []privilege `bson:"inheritedPrivileges"`
}

// identity is a name a user can log in with. Those with a password and those with a certificate are
// different users for the server.
type identity struct{ name, database string }

func passwordIdentity(username string) identity { return identity{username, adminDatabase} }

func certificateIdentity(username string) identity {
	return identity{engine.MongoDBSubject(username).String(), externalDatabase}
}

func (c *client) readUser(ctx context.Context, id identity) (*userInfo, error) {
	var answer struct {
		Users []userInfo `bson:"users"`
	}
	if err := c.run(ctx, id.database, bson.D{{Key: "usersInfo", Value: id.name}}, &answer); err != nil {
		return nil, fmt.Errorf("reading user %q: %w", id.name, err)
	}
	if len(answer.Users) == 0 {
		return nil, nil
	}
	return &answer.Users[0], nil
}

func (c *client) readRole(ctx context.Context, ref roleRef) (*roleInfo, error) {
	var answer struct {
		Roles []roleInfo `bson:"roles"`
	}
	err := c.run(ctx, adminDatabase, bson.D{
		{Key: "rolesInfo", Value: bson.D{{Key: "role", Value: ref.Name}, {Key: "db", Value: ref.Database}}},
		{Key: "showPrivileges", Value: true},
	}, &answer)
	if hasCode(err, codeRoleNotFound) || (err == nil && len(answer.Roles) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading role %q: %w", ref.Name, err)
	}
	return &answer.Roles[0], nil
}

func userRole(username string) roleRef {
	return roleRef{Name: naming.Shorten(rolePrefix+username, maxRoleName), Database: adminDatabase}
}

// grant is one action on one resource, which makes privileges easy to compare.
type grant struct{ database, collection, action string }

func flatten(privileges []privilege) map[grant]bool {
	result := map[grant]bool{}
	for _, p := range privileges {
		if p.Resource.Database == nil {
			continue
		}
		for _, action := range p.Actions {
			if action == "delete" { // another name for the same on Azure DocumentDB
				action = "remove"
			}
			result[grant{*p.Resource.Database, p.Resource.Collection, action}] = true
		}
	}
	return result
}

// missingFrom returns the grants of wanted that current lacks, grouped by resource.
func missingFrom(wanted, current map[grant]bool) bson.A {
	actions := map[grant][]string{}
	for g := range wanted {
		if !current[g] {
			key := grant{database: g.database, collection: g.collection}
			actions[key] = append(actions[key], g.action)
		}
	}
	result := make(bson.A, 0, len(actions))
	for _, key := range slices.SortedFunc(maps.Keys(actions), func(a, b grant) int {
		return strings.Compare(a.database+"\x00"+a.collection, b.database+"\x00"+b.collection)
	}) {
		slices.Sort(actions[key])
		result = append(result, bson.D{
			{Key: "resource", Value: bson.D{{Key: "db", Value: key.database}, {Key: "collection", Value: key.collection}}},
			{Key: "actions", Value: actions[key]},
		})
	}
	return result
}

// permissions is what a user must have: roles, and privileges that go into a role of its own.
type permissions struct {
	roles      []roleRef
	privileges map[grant]bool
}

func (c *client) desiredPermissions(user engine.User) (permissions, error) {
	result := permissions{privileges: map[grant]bool{}}
	for _, access := range user.Access {
		if err := checkDatabaseName(access.Database); err != nil {
			return result, err
		}
		if c.product != AzureDocumentDB {
			for _, role := range presets[access.Level] {
				result.roles = append(result.roles, roleRef{role, access.Database})
			}
			continue
		}
		actions, ok := azurePresets[access.Level]
		if !ok {
			return result, fmt.Errorf("%w a user with full control of a database, because %s only has roles that read and "+
				"write documents: use ReadWrite", engine.ErrNotAllowed, c.product)
		}
		for _, action := range actions {
			result.privileges[grant{access.Database, "", action}] = true
		}
	}
	if native := user.MongoDB; native != nil {
		for _, role := range native.Roles {
			result.roles = append(result.roles, roleRef{role.Role, role.Database})
		}
		for _, p := range native.Privileges {
			if err := checkDatabaseName(p.Database); err != nil {
				return result, err
			}
			for _, action := range p.Actions {
				result.privileges[grant{p.Database, p.Collection, action}] = true
			}
		}
	}
	if c.product == AzureDocumentDB && len(result.roles)+len(result.privileges) == 0 {
		return result, fmt.Errorf("%w a user without permissions, because %s refuses it: add a grant",
			engine.ErrNotAllowed, c.product)
	}
	return result, nil
}

// checkRoles removes the roles that do not exist and returns their names. It refuses those that could
// change users, the cluster, or what the operator records.
func (c *client) checkRoles(ctx context.Context, roles []roleRef) (existing []roleRef, missing []string, err error) {
	for _, ref := range roles {
		preset := ref.Name == roleRead || ref.Name == roleReadWrite || ref.Name == roleDBAdmin
		if preset {
			if err := checkDatabaseName(ref.Database); err != nil {
				return nil, nil, err
			}
			existing = append(existing, ref)
			continue
		}
		info, err := c.readRole(ctx, ref)
		if err != nil {
			return nil, nil, err
		}
		if info == nil {
			missing = append(missing, "role "+ref.Name+" in "+ref.Database)
			continue
		}
		if info.BuiltIn && !slices.Contains(harmless, ref.Name) {
			return nil, nil, fmt.Errorf("%w a user with the role %q, because it administers users or the server",
				engine.ErrNotAllowed, ref.Name)
		}
		if strings.HasPrefix(ref.Name, rolePrefix) {
			return nil, nil, fmt.Errorf("%w a user with the role %q, because it belongs to another user",
				engine.ErrNotAllowed, ref.Name)
		}
		if !info.BuiltIn {
			for _, p := range slices.Concat(info.Privileges, info.Inherited) {
				if action := administrative(p); action != "" {
					return nil, nil, fmt.Errorf("%w a user with the role %q, because it allows %s",
						engine.ErrNotAllowed, ref.Name, action)
				}
			}
		}
		existing = append(existing, ref)
	}
	return existing, missing, nil
}

var (
	userActions = []string{
		"changeCustomData", "changePassword", "createRole", "createUser", "dropRole", "dropUser", "grantRole",
		"revokeRole", "setAuthenticationRestriction",
	}
	// readActions cannot change anything.
	readActions = []string{
		"changeStream", "collStats", "dbHash", "dbStats", "find", "indexStats", "killCursors", "listCollections",
		"listDatabases", "listIndexes", "listSearchIndexes", "planCacheRead", "serverStatus",
	}
)

// administrative returns an action that only administrators should have, or nothing.
func administrative(p privilege) string {
	database := ""
	if p.Resource.Database != nil {
		database = *p.Resource.Database
	}
	// An empty name stands for every database, including that of the operator.
	sensitive := p.Resource.Any || p.Resource.Cluster || database == "" || checkDatabaseName(database) != nil
	for _, action := range p.Actions {
		if slices.Contains(userActions, action) || (sensitive && !slices.Contains(readActions, action)) {
			return action
		}
	}
	return ""
}

// EnsureUser implements engine.Engine.
func (e Engine) EnsureUser(ctx context.Context, cfg engine.Config, user engine.User) (engine.UserState, error) {
	var none engine.UserState
	if e.Product == CosmosDB {
		return none, fmt.Errorf("%w users on %s, which only creates them through the API of Azure", engine.ErrNotAllowed, e.Product)
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return none, err
	}
	defer c.close()

	identities := []identity{passwordIdentity(user.Name)}
	if e.Product == MongoDB {
		identities = append(identities, certificateIdentity(user.Name))
	}
	current := map[identity]*userInfo{}
	exists := false
	for _, id := range identities {
		if id == (identity{c.username, c.authDatabase}) {
			return none, fmt.Errorf("%w user %q, because the operator logs in with it", engine.ErrNotAllowed, user.Name)
		}
		if current[id], err = c.readUser(ctx, id); err != nil {
			return none, err
		}
		exists = exists || current[id] != nil
	}
	owned, err := c.readRecord(ctx, kindUser, user.Name)
	if err != nil {
		return none, err
	}
	if owned == nil {
		for _, info := range current {
			if info == nil {
				continue
			}
			for _, role := range info.Roles {
				if slices.Contains(administrators, role.Name) {
					return none, fmt.Errorf("%w user %q, because it has the role %q", engine.ErrNotAllowed, user.Name, role.Name)
				}
			}
		}
	}
	wanted, err := c.desiredPermissions(user)
	if err != nil {
		return none, err
	}
	roles, missing, err := c.checkRoles(ctx, wanted.roles)
	if err != nil {
		return none, err
	}
	owner, err := c.claim(ctx, object{
		kind: kindUser, name: user.Name, exists: exists,
		resourceID: user.ResourceID, adopt: user.Adopt, previouslyOwned: user.PreviouslyOwned,
	})
	if err != nil {
		return none, err
	}

	own := userRole(user.Name)
	hasOwnRole, err := c.ensureRole(ctx, own, wanted.privileges)
	if err != nil {
		return none, err
	}
	if len(wanted.privileges) > 0 {
		roles = append(roles, own)
	}
	target := passwordIdentity(user.Name)
	if user.ClientCertificate {
		target = certificateIdentity(user.Name)
	}
	for _, id := range identities {
		switch {
		case current[id] != nil:
			err = c.ensureRoles(ctx, id, current[id].Roles, roles)
		case id == target:
			err = c.createUser(ctx, id, roles)
		}
		if err != nil {
			return none, err
		}
	}
	if hasOwnRole && len(wanted.privileges) == 0 {
		if err := c.dropRole(ctx, own); err != nil {
			return none, err
		}
	}
	return engine.UserState{Adopted: owner.Origin == originAdopted, MissingObjects: missing}, nil
}

// ensureRole makes the role of a user hold exactly the wanted privileges, and reports whether the role
// existed. It is not created without privileges.
func (c *client) ensureRole(ctx context.Context, ref roleRef, wanted map[grant]bool) (bool, error) {
	info, err := c.readRole(ctx, ref)
	if hasCode(err, codeCommandNotSupported, codeCommandNotFound) && len(wanted) == 0 {
		return false, nil
	}
	if err == nil && info == nil {
		if len(wanted) == 0 {
			return false, nil
		}
		err = c.run(ctx, ref.Database, bson.D{
			{Key: "createRole", Value: ref.Name}, {Key: "privileges", Value: missingFrom(wanted, nil)},
			{Key: "roles", Value: bson.A{}},
		}, nil)
	}
	if hasCode(err, codeCommandNotSupported, codeCommandNotFound) {
		return false, fmt.Errorf("%w: it does not support custom roles, and its built-in roles give access to every database: %w",
			engine.ErrUnsupportedServer, err)
	}
	if err != nil {
		return false, fmt.Errorf("creating role %q: %w", ref.Name, err)
	}
	if info == nil || len(wanted) == 0 {
		return info != nil, nil
	}
	current := flatten(info.Privileges)
	for _, change := range []struct {
		command    string
		privileges bson.A
	}{
		{"grantPrivilegesToRole", missingFrom(wanted, current)},
		{"revokePrivilegesFromRole", missingFrom(current, wanted)},
	} {
		if len(change.privileges) == 0 {
			continue
		}
		command := bson.D{{Key: change.command, Value: ref.Name}, {Key: "privileges", Value: change.privileges}}
		if err := c.run(ctx, ref.Database, command, nil); err != nil {
			return true, fmt.Errorf("changing the privileges of role %q: %w", ref.Name, err)
		}
	}
	return true, nil
}

func (c *client) dropRole(ctx context.Context, ref roleRef) error {
	err := c.run(ctx, ref.Database, bson.D{{Key: "dropRole", Value: ref.Name}}, nil)
	if err != nil && !hasCode(err, codeRoleNotFound, codeCommandNotSupported, codeCommandNotFound) {
		return fmt.Errorf("dropping role %q: %w", ref.Name, err)
	}
	return nil
}

// ensureRoles gives a user exactly the wanted roles.
func (c *client) ensureRoles(ctx context.Context, id identity, current, wanted []roleRef) error {
	without := func(roles, others []roleRef) []roleRef {
		return slices.DeleteFunc(slices.Clone(roles), func(r roleRef) bool { return slices.Contains(others, r) })
	}
	for _, change := range []struct {
		command string
		roles   []roleRef
	}{
		{"grantRolesToUser", without(wanted, current)},
		{"revokeRolesFromUser", without(current, wanted)},
	} {
		if len(change.roles) == 0 {
			continue
		}
		command := bson.D{{Key: change.command, Value: id.name}, {Key: "roles", Value: change.roles}}
		if err := c.run(ctx, id.database, command, nil); err != nil {
			return fmt.Errorf("changing the roles of user %q: %w", id.name, err)
		}
	}
	return nil
}

func (c *client) createUser(ctx context.Context, id identity, roles []roleRef) error {
	if roles == nil {
		roles = []roleRef{}
	}
	command := bson.D{{Key: "createUser", Value: id.name}, {Key: "roles", Value: roles}}
	if id.database != externalDatabase {
		// Nobody knows this password. SetCredentials replaces it.
		command = append(command, c.password(rand.Text())...)
	}
	if err := c.run(ctx, id.database, command, nil); err != nil {
		return fmt.Errorf("creating user %q: %w", id.name, err)
	}
	return nil
}

// password returns the part of a command that sets a password.
func (c *client) password(password string) bson.D {
	fields := bson.D{{Key: "pwd", Value: password}}
	if c.product == MongoDB {
		// By default, the server also stores the weaker SCRAM-SHA-1.
		fields = append(fields, bson.E{Key: "mechanisms", Value: bson.A{"SCRAM-SHA-256"}})
	}
	return fields
}

func (c *client) dropUser(ctx context.Context, id identity) error {
	// Azure DocumentDB does not tell a missing user from a missing permission.
	info, err := c.readUser(ctx, id)
	if err != nil || info == nil {
		return err
	}
	err = c.run(ctx, id.database, bson.D{{Key: "dropUser", Value: id.name}}, nil)
	if err != nil && !hasCode(err, codeUserNotFound) {
		return fmt.Errorf("dropping user %q: %w", id.name, err)
	}
	return nil
}

// SetCredentials implements engine.Engine. The other way to log in is closed first, so that an
// interruption cannot leave both open.
func (e Engine) SetCredentials(
	ctx context.Context, cfg engine.Config, username string, credentials engine.Credentials,
) error {
	if credentials.Certificate == nil && credentials.Password == "" {
		return errors.New("the password is empty")
	}
	if credentials.Certificate != nil && e.Product != MongoDB {
		return fmt.Errorf("%w: %s does not support client certificates", engine.ErrUnsupportedServer, e.Product)
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.close()

	other := certificateIdentity(username)
	if credentials.Certificate != nil {
		other = passwordIdentity(username)
	}
	if e.Product == MongoDB {
		if err := c.dropUser(ctx, other); err != nil {
			return err
		}
	}
	if credentials.Certificate != nil {
		return nil // EnsureUser created the user, and the server takes its name from the certificate
	}
	command := append(bson.D{{Key: "updateUser", Value: username}}, c.password(credentials.Password)...)
	if err := c.run(ctx, adminDatabase, command, nil); err != nil {
		return fmt.Errorf("setting password: %w", err)
	}
	return nil
}

// ForgetOldPassword implements engine.Engine. Users have one password.
func (Engine) ForgetOldPassword(context.Context, engine.Config, string, string) error { return nil }

// CheckLogin implements engine.Engine.
func (e Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	if cfg.Password == "" {
		cfg.Username = engine.MongoDBSubject(cfg.Username).String()
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return err
	}
	c.close()
	return nil
}

// DropUsers implements engine.Engine. The server ends what the sessions of a dropped user may do.
func (e Engine) DropUsers(ctx context.Context, cfg engine.Config, resourceID, except string) ([]string, error) {
	if e.Product == CosmosDB {
		return nil, nil // there are none
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.close()
	records, err := c.findRecords(ctx, bson.D{{Key: "kind", Value: kindUser}, {Key: "resourceId", Value: resourceID}})
	if err != nil {
		return nil, err
	}
	var dropped []string
	for _, r := range records {
		if r.Name == except {
			continue
		}
		if err := c.dropUser(ctx, passwordIdentity(r.Name)); err != nil {
			return dropped, err
		}
		if e.Product == MongoDB {
			if err := c.dropUser(ctx, certificateIdentity(r.Name)); err != nil {
				return dropped, err
			}
		}
		if err := c.dropRole(ctx, userRole(r.Name)); err != nil {
			return dropped, err
		}
		if err := c.release(ctx, kindUser, r.Name, resourceID); err != nil {
			return dropped, err
		}
		dropped = append(dropped, r.Name)
	}
	return dropped, nil
}
