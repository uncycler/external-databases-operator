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
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/auth"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/topology"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort       = 27017
	defaultPortAzure  = 10260
	defaultPortCosmos = 10255

	adminDatabase = "admin"
	// externalDatabase holds the users that log in with a certificate.
	externalDatabase = "$external"
	// clusterUser is what a member of the cluster logs in as. It may do everything.
	clusterUser = "__system"

	selectionTimeout = 8 * time.Second
)

// Error codes of the server.
const (
	codeUserNotFound         = 11
	codeUnauthorized         = 13
	codeAuthenticationFailed = 18
	codeNamespaceNotFound    = 26
	codeRoleNotFound         = 31
	codeCommandNotFound      = 59
	codeCommandNotSupported  = 115
	codeDuplicateKey         = 11000
)

func hasCode(err error, codes ...int) bool {
	server, ok := errors.AsType[mongo.ServerError](err)
	if !ok {
		return false
	}
	return slices.ContainsFunc(codes, server.HasErrorCode)
}

// runner sends a command to a database, and decodes the answer into result unless it is nil.
type runner func(ctx context.Context, database string, command bson.D, result any) error

// client is a logged in user.
type client struct {
	run     runner
	product Product
	// username and authDatabase identify the user that is logged in. Cosmos DB does not tell.
	username, authDatabase string
	close                  func()
}

// intercept lets tests replace what only a cloud service can answer.
var intercept func(Product, runner) runner

// connect logs in, and makes sure that the server took the client for the right user.
func (e Engine) connect(ctx context.Context, cfg engine.Config) (*client, error) {
	if err := e.checkHosts(cfg.Endpoints); err != nil {
		return nil, err
	}
	opts, err := e.clientOptions(cfg)
	if err != nil {
		return nil, err
	}
	connection, err := mongo.Connect(opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	c := &client{product: e.Product, close: func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = connection.Disconnect(ctx)
	}}
	c.run = func(ctx context.Context, database string, command bson.D, result any) error {
		answer := connection.Database(database).RunCommand(ctx, command)
		if err := answer.Err(); err != nil {
			return classify(err)
		}
		if result == nil {
			return nil
		}
		return answer.Decode(result)
	}
	if intercept != nil {
		c.run = intercept(e.Product, c.run)
	}
	if err := c.identify(ctx, cfg); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (e Engine) clientOptions(cfg engine.Config) (*options.ClientOptions, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, fmt.Errorf("%w: an endpoint is needed", engine.ErrConnection)
	}
	opts := options.Client()
	if cfg.SRV {
		// The driver looks up the servers in DNS. It insists on hosts of the same domain.
		opts.ApplyURI("mongodb+srv://" + cfg.Endpoints[0].Host + "/")
		if err := opts.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
		}
	} else {
		hosts := make([]string, 0, len(cfg.Endpoints))
		for _, endpoint := range cfg.Endpoints {
			port := int(endpoint.Port)
			switch {
			case port != 0:
			case e.Product == CosmosDB:
				port = defaultPortCosmos
			case e.Product == AzureDocumentDB:
				port = defaultPortAzure
			default:
				port = defaultPort
			}
			hosts = append(hosts, net.JoinHostPort(endpoint.Host, strconv.Itoa(port)))
		}
		opts.SetHosts(hosts)
	}
	opts.SetServerSelectionTimeout(selectionTimeout).SetConnectTimeout(selectionTimeout)
	// Some of the products do not support these.
	opts.SetRetryWrites(false).SetRetryReads(false)
	opts.TLSConfig = nil // a DNS record must not decide this
	if cfg.TLS != nil {
		opts.SetTLSConfig(cfg.TLS.Clone())
	}
	if cfg.ReplicaSet != "" {
		opts.SetReplicaSet(cfg.ReplicaSet)
	}
	if cfg.Password != "" {
		opts.SetAuth(options.Credential{
			AuthSource: adminDatabase, Username: cfg.Username, Password: cfg.Password, PasswordSet: true,
		})
	} else {
		// The server takes the name from the certificate.
		opts.SetAuth(options.Credential{AuthMechanism: "MONGODB-X509", AuthSource: externalDatabase})
	}
	return opts, nil
}

// identify logs in. A server could accept a certificate as that of one of its own members.
func (c *client) identify(ctx context.Context, cfg engine.Config) error {
	if c.product == CosmosDB {
		c.username, c.authDatabase = cfg.Username, adminDatabase
		err := c.run(ctx, adminDatabase, bson.D{{Key: "buildInfo", Value: 1}}, nil)
		return loginError(err)
	}
	var status struct {
		AuthInfo struct {
			Users []struct {
				Name     string `bson:"user"`
				Database string `bson:"db"`
			} `bson:"authenticatedUsers"`
		} `bson:"authInfo"`
	}
	if err := c.run(ctx, adminDatabase, bson.D{{Key: "connectionStatus", Value: 1}}, &status); err != nil {
		return loginError(err)
	}
	if len(status.AuthInfo.Users) != 1 {
		return fmt.Errorf("%w: the server does not ask users to log in", engine.ErrUnsupportedServer)
	}
	user := status.AuthInfo.Users[0]
	c.username, c.authDatabase = user.Name, user.Database
	if cfg.Password == "" && (user.Database != externalDatabase || user.Name == clusterUser) {
		return fmt.Errorf("%w: the server takes this certificate for that of a cluster member", engine.ErrAuthentication)
	}
	if user.Name != cfg.Username {
		return fmt.Errorf("%w: the server logged in user %q instead of %q", engine.ErrAuthentication, user.Name, cfg.Username)
	}

	if c.product == AzureDocumentDB {
		return nil
	}
	var hello struct {
		Internal struct {
			DocumentDB []string `bson:"documentdb_versions"`
		} `bson:"internal"`
	}
	err := c.run(ctx, adminDatabase, bson.D{{Key: "hello", Value: 1}}, &hello)
	if err != nil && !hasCode(err, codeCommandNotFound, codeCommandNotSupported) {
		return fmt.Errorf("reading the kind of server: %w", err)
	}
	if len(hello.Internal.DocumentDB) > 0 {
		return fmt.Errorf("%w: it runs %s, and the resource says %s", engine.ErrUnsupportedServer, AzureDocumentDB, c.product)
	}
	return nil
}

func loginError(err error) error {
	if err == nil || errors.Is(err, engine.ErrAuthentication) || errors.Is(err, engine.ErrConnection) {
		return err
	}
	return fmt.Errorf("checking the login: %w", err)
}

// checkHosts recognises the address of another cloud service than the resource names.
func (e Engine) checkHosts(endpoints []engine.Endpoint) error {
	for _, endpoint := range endpoints {
		host := strings.ToLower(endpoint.Host)
		for _, known := range []struct {
			part    string
			product Product
		}{
			{".docdb.amazonaws.com", AmazonDocumentDB},
			{".docdb-elastic.amazonaws.com", AmazonDocumentDB},
			{".mongocluster.cosmos.azure.", AzureDocumentDB},
			{".mongo.cosmos.azure.", CosmosDB},
		} {
			if strings.Contains(host, known.part) && e.Product != known.product {
				return fmt.Errorf("%w: %s is an address of %s, and the resource says %s",
					engine.ErrUnsupportedServer, endpoint.Host, known.product, e.Product)
			}
		}
	}
	return nil
}

// classify tells failures of the connection and of the login apart from refused commands.
func classify(err error) error {
	if selection, ok := errors.AsType[topology.ServerSelectionError](err); ok {
		// Its own text describes the whole state of the driver.
		for _, server := range selection.Desc.Servers {
			if server.LastError != nil {
				return networkError(server.LastError)
			}
		}
		return fmt.Errorf("%w: no primary server was found", engine.ErrConnection)
	}
	if hasCode(err, codeAuthenticationFailed) {
		return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	}
	if login, ok := errors.AsType[*auth.Error](err); ok {
		if _, isNetwork := errors.AsType[net.Error](err); !isNetwork {
			return fmt.Errorf("%w: %w", engine.ErrAuthentication, login)
		}
	}
	if _, ok := errors.AsType[mongo.ServerError](err); ok && !mongo.IsNetworkError(err) {
		return err
	}
	if mongo.IsNetworkError(err) || mongo.IsTimeout(err) {
		return networkError(err)
	}
	if connection, ok := errors.AsType[topology.ConnectionError](err); ok {
		return networkError(connection)
	}
	return err
}

// networkError recognises a refused client certificate. With TLS 1.3, it only shows up as an alert sent
// by the server.
func networkError(err error) error {
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "remote error" {
		return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	}
	return fmt.Errorf("%w: %w", engine.ErrConnection, err)
}
