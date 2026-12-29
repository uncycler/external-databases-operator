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
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

// The cloud services cannot run on a developer's machine. A MongoDB server stands in for them, behind a
// simulation that only lets through what their documentation allows.

var commonCommands = []string{
	"buildInfo", "delete", "dropDatabase", "find", "insert", "listDatabases", "update",
}

var userCommands = []string{
	"connectionStatus", "listCollections", "createUser", "dropUser", "grantRolesToUser", "revokeRolesFromUser", "updateUser", "usersInfo",
	"createRole", "dropRole", "grantPrivilegesToRole", "revokePrivilegesFromRole", "rolesInfo",
}

// allowedCommands comes from the documentation of the services.
var allowedCommands = map[Product][]string{
	AmazonDocumentDB: slices.Concat(commonCommands, userCommands, []string{"hello"}),
	AzureDocumentDB:  slices.Concat(commonCommands, userCommands),
	CosmosDB:         slices.Concat(commonCommands, []string{"customAction"}),
}

func simulate(product Product, next runner) runner {
	if product == MongoDB {
		return next
	}
	return func(ctx context.Context, database string, command bson.D, result any) error {
		name := command[0].Key
		if !slices.Contains(allowedCommands[product], name) {
			return mongo.CommandError{Code: codeCommandNotFound, Message: "no such command: " + name}
		}
		if database == externalDatabase {
			return fmt.Errorf("%s has no database %s", product, database)
		}
		for _, field := range command {
			if field.Key == "mechanisms" || field.Key == "customData" {
				return mongo.CommandError{Code: 9, Message: "unknown field " + field.Key}
			}
			if roles, ok := field.Value.([]roleRef); ok && product == AzureDocumentDB {
				for _, role := range roles {
					if name == "grantRolesToUser" && !strings.HasPrefix(role.Name, rolePrefix) || role.Name == roleReadWrite {
						return mongo.CommandError{Code: codeRoleNotFound, Message: "no such role " + role.Name}
					}
				}
			}
		}
		if name == "customAction" {
			return cosmos.answer(ctx, next, database, command, result)
		}
		return next(ctx, database, command, result)
	}
}

// cosmos answers what only Azure Cosmos DB knows.
var cosmos = &cosmosSimulation{databases: map[string]bson.D{}}

type cosmosSimulation struct {
	sync.Mutex
	// turn is held by the test that uses the simulation, since each version of MongoDB runs it.
	turn      sync.Mutex
	databases map[string]bson.D
	log       []string
}

func (s *cosmosSimulation) answer(ctx context.Context, next runner, database string, command bson.D, result any) error {
	s.Lock()
	defer s.Unlock()
	action := command[0].Value.(string)
	s.log = append(s.log, action)
	settings := bson.D{}
	for _, field := range command[1:] {
		switch field.Key {
		case "offerThroughput":
			settings = append(settings, bson.E{Key: "provisionedThroughput", Value: field.Value})
		case "autoScaleSettings":
			settings = append(settings, field)
		default:
			return mongo.CommandError{Code: 9, Message: "unknown field " + field.Key}
		}
	}
	current, exists := s.databases[database]
	switch action {
	case "CreateDatabase":
		if exists {
			return mongo.CommandError{Code: 48, Message: "the database already exists"}
		}
		s.databases[database] = settings
		// Unlike MongoDB, it exists from now on.
		return next(ctx, ledgerDatabase, bson.D{{Key: "find", Value: ledgerCollection}}, nil)
	case "UpdateDatabase":
		if len(current) != len(settings) || current[0].Key != settings[0].Key {
			return mongo.CommandError{Code: 2, Message: "migrate the throughput first"}
		}
		s.databases[database] = settings
		return nil
	case "GetDatabase":
		raw, err := bson.Marshal(append(bson.D{{Key: "database", Value: database}, {Key: "ok", Value: 1}}, current...))
		if err != nil {
			return err
		}
		return bson.Unmarshal(raw, result)
	}
	return mongo.CommandError{Code: 2, Message: "unknown action"}
}

// lifecycle uses a database and a user the way the operator does, on a server that may be a real one.
func (f fixture) lifecycle(prefix string, levels ...engine.AccessLevel) {
	ctx := f.Context()
	info, err := f.Inspect(ctx, f.cfg)
	f.must(err)
	if info.Version == "" || len(info.MissingPrivileges) > 0 {
		f.Fatalf("unexpected result: %+v", info)
	}
	db := engine.Database{Name: prefix + "_shop", ResourceID: prefix + "-db"}
	f.Cleanup(func() { _, _ = f.DropDatabase(context.WithoutCancel(ctx), f.cfg, db) })
	for range 2 {
		_, err = f.EnsureDatabase(ctx, f.cfg, db)
		f.must(err)
	}
	_, err = f.EnsureDatabase(ctx, f.cfg, engine.Database{Name: db.Name, ResourceID: "other"})
	f.wantError(err, engine.ErrAlreadyExists)

	for _, level := range levels {
		user := engine.User{Name: fmt.Sprintf("%s-user%d", prefix, level), ResourceID: fmt.Sprintf("%s-user%d", prefix, level)}
		f.Cleanup(func() { _, _ = f.DropUsers(context.WithoutCancel(ctx), f.cfg, user.ResourceID, "") })
		user.Access = access(db.Name, level)
		for range 2 {
			_, err = f.EnsureUser(ctx, f.cfg, user)
			f.must(err)
		}
		const first, second = "Correct-Horse-1", "Battery-Staple-2"
		f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: first}))
		f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: second}))
		login := f.cfg
		login.Username, login.Password = user.Name, second
		f.must(f.CheckLogin(ctx, login))
		c, err := f.connect(ctx, login)
		f.must(err)
		f.must(c.run(ctx, db.Name, command("find", "orders"), nil))
		err = c.run(ctx, db.Name, insert("orders"), nil)
		if (err == nil) != (level >= engine.AccessReadWrite) {
			f.Errorf("writing with level %d: %v", level, err)
		}
		f.refused(c.run(ctx, prefix+"_other", command("find", "orders"), nil), "reading another database")
		c.close()

		user.Access = access(db.Name, engine.AccessReadOnly)
		_, err = f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		c, err = f.connect(ctx, login)
		f.must(err)
		err = c.run(ctx, db.Name, insert("orders"), nil)
		f.refused(err, "writing after the access was reduced")
		c.close()

		login.Password = first
		f.wantError(f.CheckLogin(ctx, login), engine.ErrAuthentication)
		dropped, err := f.DropUsers(ctx, f.cfg, user.ResourceID, "")
		f.must(err)
		if !slices.Equal(dropped, []string{user.Name}) {
			f.Errorf("dropped %q", dropped)
		}
	}
	dropped, err := f.DropDatabase(ctx, f.cfg, db)
	f.must(err)
	if !dropped {
		f.Error("the database was not dropped")
	}
}

func (f fixture) refusesCertificates() {
	certificate := f.issue(f.server.CA, "ns-app")
	err := f.SetCredentials(f.Context(), f.cfg, "ns-app", engine.Credentials{Certificate: certificate.Leaf})
	f.wantError(err, engine.ErrUnsupportedServer)
}

func testAmazonDocumentDB(f fixture) {
	f.Engine = Engine{Product: AmazonDocumentDB}
	f.refusesCertificates()
	_, err := f.EnsureDatabase(f.Context(), f.cfg, engine.Database{Name: "unseen", ResourceID: "x"})
	f.refused(err, "a database that the account may not see")
	f.cfg.Username = "root"
	f.lifecycle("amazon", engine.AccessReadOnly, engine.AccessReadWrite, engine.AccessOwner)
	f.cfg.Username = "limited"
	info, err := f.Inspect(f.Context(), f.cfg)
	f.must(err)
	if !slices.Equal(info.MissingPrivileges, []string{"managing users"}) {
		f.Errorf("missing privileges: %q", info.MissingPrivileges)
	}
}

func testAzureDocumentDB(f fixture) {
	f.Engine = Engine{Product: AzureDocumentDB}
	f.refusesCertificates()
	f.cfg.Username = "root"
	f.lifecycle("azure", engine.AccessReadOnly, engine.AccessReadWrite)
	for _, user := range []engine.User{
		{Name: "azure-owner", ResourceID: "x", Access: access("azure", engine.AccessOwner)},
		{Name: "azure-nothing", ResourceID: "x"},
	} {
		_, err := f.EnsureUser(f.Context(), f.cfg, user)
		f.wantError(err, engine.ErrNotAllowed)
	}
}

func testCosmosDB(f fixture) {
	cosmos.turn.Lock()
	defer cosmos.turn.Unlock()
	cosmos.databases = map[string]bson.D{}
	ctx := f.Context()
	f.Engine = Engine{Product: CosmosDB}
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "x", ResourceID: "x"})
	f.wantError(err, engine.ErrNotAllowed)
	dropped, err := f.DropUsers(ctx, f.cfg, "x", "")
	f.must(err)
	if dropped != nil {
		f.Errorf("dropped %q", dropped)
	}
	wrong := f.cfg
	wrong.Password = "x"
	_, err = f.Inspect(ctx, wrong)
	f.wantError(err, engine.ErrAuthentication)

	manual := func(value int64) *engine.Throughput { return &engine.Throughput{Manual: value} }
	auto := func(value int64) *engine.Throughput { return &engine.Throughput{AutoscaleMax: value} }
	for _, test := range []struct {
		name   string
		start  *engine.Throughput
		change *engine.Throughput
		want   string // the actions of the second and third checks
		err    error
	}{
		{"unchanged", manual(400), manual(400), "GetDatabase GetDatabase", nil},
		{"manual", manual(400), manual(800), "GetDatabase UpdateDatabase GetDatabase", nil},
		{"autoscale", auto(1000), auto(4000), "GetDatabase UpdateDatabase GetDatabase", nil},
		{"unmanaged", auto(1000), nil, "", nil},
		{"never", nil, nil, "", nil},
		{"switched", manual(400), auto(1000), "GetDatabase UpdateDatabase", engine.ErrMismatch},
		{"late", nil, manual(400), "GetDatabase", engine.ErrMismatch},
	} {
		f.Run(test.name, func(t *testing.T) {
			f := f
			f.T = t
			db := engine.Database{Name: "cosmos_" + test.name, ResourceID: test.name, Throughput: test.start}
			state, err := f.EnsureDatabase(ctx, f.cfg, db)
			f.must(err)
			if state.CreatedOnWrite || state.Adopted {
				f.Errorf("unexpected state: %+v", state)
			}
			f.root(db.Name, insert("orders")) // now the stand-in also has it
			cosmos.log = nil
			db.Throughput = test.change
			for range 2 {
				if _, err = f.EnsureDatabase(ctx, f.cfg, db); test.err != nil {
					f.wantError(err, test.err)
					break
				}
				f.must(err)
			}
			if got := strings.Join(cosmos.log, " "); got != test.want {
				f.Errorf("got actions %q, want %q", got, test.want)
			}
			dropped, err := f.DropDatabase(ctx, f.cfg, db)
			f.must(err)
			if !dropped {
				f.Error("the database was not dropped")
			}
		})
	}
	db := engine.Database{Name: "cosmos_wire", ResourceID: "wire", Throughput: auto(4000)}
	_, err = f.EnsureDatabase(ctx, f.cfg, db)
	f.must(err)
	want := `{"autoScaleSettings":{"maxThroughput":{"$numberLong":"4000"}}}`
	raw, err := bson.MarshalExtJSON(cosmos.databases[db.Name], true, false)
	f.must(err)
	if string(raw) != want {
		f.Errorf("sent %s, want %s", raw, want)
	}
}

// TestCloudAccount runs against a real account. It creates and drops a database and users whose names
// start with "edotest".
//
//	TEST_CLOUD_PRODUCT="Azure DocumentDB" TEST_CLOUD_HOST=... TEST_CLOUD_USERNAME=... TEST_CLOUD_PASSWORD=...
//	TEST_CLOUD_CA_FILE is optional, and TEST_CLOUD_SRV=true uses mongodb+srv.
func TestCloudAccount(t *testing.T) {
	product := Product(os.Getenv("TEST_CLOUD_PRODUCT"))
	if product == "" {
		t.Skip("TEST_CLOUD_PRODUCT is not set")
	}
	f := fixture{T: t, Engine: Engine{Product: product}, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: os.Getenv("TEST_CLOUD_HOST")}}, SRV: os.Getenv("TEST_CLOUD_SRV") == "true",
		TLS:      &tls.Config{MinVersion: tls.VersionTLS12},
		Username: os.Getenv("TEST_CLOUD_USERNAME"), Password: os.Getenv("TEST_CLOUD_PASSWORD"),
	}}
	if file := os.Getenv("TEST_CLOUD_CA_FILE"); file != "" {
		pem, err := os.ReadFile(file)
		f.must(err)
		f.cfg.TLS = trustPEM(pem)
	}
	f.lifecycle("edotest", map[Product][]engine.AccessLevel{
		MongoDB:          {engine.AccessReadOnly, engine.AccessReadWrite, engine.AccessOwner},
		AmazonDocumentDB: {engine.AccessReadOnly, engine.AccessReadWrite, engine.AccessOwner},
		AzureDocumentDB:  {engine.AccessReadOnly, engine.AccessReadWrite},
	}[product]...)
}

// TestDocumentDB uses the open source server that Azure DocumentDB is made from. It has no custom roles.
func TestDocumentDB(t *testing.T) {
	ctx := t.Context()
	image := cmp.Or(os.Getenv("TEST_DOCUMENTDB_IMAGE"), "ghcr.io/documentdb/documentdb/documentdb-local:latest")
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: image, ExposedPorts: []string{"10260/tcp"},
			Cmd:        []string{"--username", "operator", "--password", password},
			WaitingFor: wait.ForListeningPort("10260/tcp").WithStartupTimeout(3 * time.Minute),
		},
		Started: true,
	})
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(container) })
	if err != nil {
		t.Fatal(err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := container.MappedPort(ctx, "10260/tcp")
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{T: t, Engine: Engine{Product: AzureDocumentDB}, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: host, Port: int32(port.Num())}},
		TLS:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the image signs its own certificate
		Username:  "operator", Password: password,
	}}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		if _, err = f.Inspect(ctx, f.cfg); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	f.lifecycle("local") // without users
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{
		Name: "ns-app", ResourceID: "app", Access: access("local_shop", engine.AccessReadOnly),
	})
	f.wantError(err, engine.ErrUnsupportedServer)
	_, err = f.DropUsers(ctx, f.cfg, "app", "")
	f.must(err)
	for _, product := range []Product{MongoDB, AmazonDocumentDB} {
		_, err = Engine{Product: product}.Inspect(ctx, f.cfg)
		f.wantError(err, engine.ErrUnsupportedServer)
	}
	f.cfg.Password = "x"
	_, err = f.Inspect(ctx, f.cfg)
	f.wantError(err, engine.ErrAuthentication)
}
