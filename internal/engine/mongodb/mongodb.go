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
// Package mongodb manages databases and users on MongoDB, and on the cloud services that speak its
// protocol: Amazon DocumentDB, Azure DocumentDB and Azure Cosmos DB for MongoDB.
package mongodb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// Product is a server that speaks the protocol of MongoDB. They differ in what they allow.
type Product string

const (
	MongoDB          Product = "MongoDB"
	AmazonDocumentDB Product = "Amazon DocumentDB"
	// AzureDocumentDB used to be called Cosmos DB for MongoDB vCore.
	AzureDocumentDB Product = "Azure DocumentDB"
	// CosmosDB is Cosmos DB for MongoDB with request units (RU).
	CosmosDB Product = "Azure Cosmos DB"
)

// Engine manages one of the products.
type Engine struct{ Product Product }

var _ engine.Engine = Engine{}

// oldestMongoDB is the oldest version that MongoDB still maintains.
const oldestMongoDB = 7

// Inspect implements engine.Engine.
func (e Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()

	var build struct {
		Version string `bson:"version"`
	}
	if err := c.run(ctx, adminDatabase, bson.D{{Key: "buildInfo", Value: 1}}, &build); err != nil {
		return engine.ServerInfo{}, fmt.Errorf("reading server version: %w", err)
	}
	info := engine.ServerInfo{Version: build.Version}
	if e.Product == MongoDB {
		major, _, _ := strings.Cut(build.Version, ".")
		if number, _ := strconv.Atoi(major); number < oldestMongoDB {
			return engine.ServerInfo{}, fmt.Errorf("%w: MongoDB %s is too old, the oldest usable version is %d",
				engine.ErrUnsupportedServer, build.Version, oldestMongoDB)
		}
	}
	if info.MissingPrivileges, err = c.missingPrivileges(ctx); err != nil {
		return engine.ServerInfo{}, err
	}
	return info, nil
}

// Permissions of the operator's own account, which the documentation lists as well.
var (
	adminActions = []string{
		"changeCustomData", "changePassword", "createRole", "createUser", "dropDatabase", "dropRole", "dropUser",
		"grantRole", "revokeRole", "viewRole", "viewUser",
	}
	ledgerActions = []string{"find", "insert", "remove", "update"}
)

// missingPrivileges returns what the operator's account lacks.
func (c *client) missingPrivileges(ctx context.Context) ([]string, error) {
	var missing []string
	try := func(command bson.D, needed string) error {
		err := c.run(ctx, adminDatabase, command, nil)
		if hasCode(err, codeUnauthorized) {
			missing = append(missing, needed)
			return nil
		}
		return err
	}
	if err := try(c.listDatabases(), "listDatabases"); err != nil {
		return nil, fmt.Errorf("listing databases: %w", err)
	}
	switch c.product {
	case CosmosDB:
		return missing, nil
	case AmazonDocumentDB, AzureDocumentDB:
		if err := try(bson.D{{Key: "usersInfo", Value: 1}}, "managing users"); err != nil {
			return nil, fmt.Errorf("listing users: %w", err)
		}
		return missing, nil
	}

	var status struct {
		AuthInfo struct {
			Privileges []privilege `bson:"authenticatedUserPrivileges"`
		} `bson:"authInfo"`
	}
	command := bson.D{{Key: "connectionStatus", Value: 1}, {Key: "showPrivileges", Value: true}}
	if err := c.run(ctx, adminDatabase, command, &status); err != nil {
		return nil, fmt.Errorf("reading admin privileges: %w", err)
	}
	allowed := map[string]bool{}
	for _, p := range status.AuthInfo.Privileges {
		everywhere := p.Resource.Any || (p.Resource.Database != nil && *p.Resource.Database == "" && p.Resource.Collection == "")
		inLedger := everywhere || (p.Resource.Database != nil && *p.Resource.Database == ledgerDatabase && p.Resource.Collection == "")
		for _, action := range p.Actions {
			allowed[action] = allowed[action] || everywhere
			allowed[ledgerDatabase+"."+action] = allowed[ledgerDatabase+"."+action] || inLedger
		}
	}
	for _, action := range adminActions {
		if !allowed[action] {
			missing = append(missing, action)
		}
	}
	for _, action := range ledgerActions {
		if !allowed[ledgerDatabase+"."+action] {
			missing = append(missing, action+" on the database "+ledgerDatabase)
		}
	}
	return missing, nil
}

var systemDatabases = []string{adminDatabase, "config", "local", externalDatabase, ledgerDatabase}

func checkDatabaseName(name string) error {
	if slices.Contains(systemDatabases, strings.ToLower(name)) {
		return fmt.Errorf("%w database %q, because it belongs to the server or the operator", engine.ErrNotAllowed, name)
	}
	return nil
}

func (c *client) listDatabases() bson.D {
	command := bson.D{{Key: "listDatabases", Value: 1}, {Key: "nameOnly", Value: true}}
	if c.product == MongoDB {
		// Without the permission, it would otherwise leave databases out without an error.
		command = append(command, bson.E{Key: "authorizedDatabases", Value: false})
	}
	return command
}

// databaseExists also refuses names that only differ in case, because the server does.
func (c *client) databaseExists(ctx context.Context, name string) (bool, error) {
	var answer struct {
		Databases []struct {
			Name string `bson:"name"`
		} `bson:"databases"`
	}
	if err := c.run(ctx, adminDatabase, c.listDatabases(), &answer); err != nil {
		return false, fmt.Errorf("looking for the database: %w", err)
	}
	similar := ""
	for _, db := range answer.Databases {
		if db.Name == name {
			return true, nil
		}
		if strings.EqualFold(db.Name, name) {
			similar = db.Name
		}
	}
	if similar != "" {
		return false, fmt.Errorf("%w: the server has the database %q, whose name only differs in case", engine.ErrMismatch, similar)
	}
	if c.product != AmazonDocumentDB && c.product != AzureDocumentDB {
		return false, nil
	}
	// These may leave out databases that the account has no access to. This fails instead.
	var collections struct {
		Cursor struct {
			First []bson.Raw `bson:"firstBatch"`
		} `bson:"cursor"`
	}
	command := bson.D{{Key: "listCollections", Value: 1}, {Key: "nameOnly", Value: true}}
	if err := c.run(ctx, name, command, &collections); err != nil && !hasCode(err, codeNamespaceNotFound) {
		return false, fmt.Errorf("looking into the database: %w", err)
	}
	return len(collections.Cursor.First) > 0, nil
}

// EnsureDatabase implements engine.Engine. MongoDB creates a database when data is first written, so
// until then only the owner is recorded.
func (e Engine) EnsureDatabase(
	ctx context.Context, cfg engine.Config, db engine.Database,
) (engine.DatabaseState, error) {
	if err := checkDatabaseName(db.Name); err != nil {
		return engine.DatabaseState{}, err
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	defer c.close()

	exists, err := c.databaseExists(ctx, db.Name)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	owner, err := c.claim(ctx, object{
		kind: kindDatabase, name: db.Name, exists: exists,
		resourceID: db.ResourceID, adopt: db.Adopt, previouslyOwned: db.PreviouslyOwned,
	})
	if err != nil {
		return engine.DatabaseState{}, err
	}
	state := engine.DatabaseState{Adopted: owner.Origin == originAdopted}
	if e.Product == CosmosDB {
		return state, c.ensureCosmosDatabase(ctx, db.Name, exists, db.Throughput)
	}
	state.CreatedOnWrite = !exists
	return state, nil
}

// DropDatabase implements engine.Engine.
func (e Engine) DropDatabase(ctx context.Context, cfg engine.Config, db engine.Database) (bool, error) {
	if err := checkDatabaseName(db.Name); err != nil {
		return false, nil //nolint:nilerr // it was never managed
	}
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return false, err
	}
	defer c.close()

	exists, err := c.databaseExists(ctx, db.Name)
	if err != nil && !errors.Is(err, engine.ErrMismatch) {
		return false, err
	}
	owner, err := c.readRecord(ctx, kindDatabase, db.Name)
	if err != nil {
		return false, err
	}
	if owner == nil || owner.ResourceID != db.ResourceID {
		return !exists, nil
	}
	if exists {
		if err := c.run(ctx, db.Name, bson.D{{Key: "dropDatabase", Value: 1}}, nil); err != nil {
			return false, fmt.Errorf("dropping database: %w", err)
		}
	}
	return true, c.release(ctx, kindDatabase, db.Name, db.ResourceID)
}
