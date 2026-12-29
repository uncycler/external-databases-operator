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

// Package sqlserver implements the engines for SQL Server and Azure SQL Database, which share most of
// their SQL.
package sqlserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort = 1433
	masterDB    = "master"

	// lockTimeout keeps the operator from waiting behind a long transaction.
	lockTimeout = 30 * time.Second

	codeViewDenied        = 297
	codeViewStateDenied   = 300
	codeNoAccess          = 916
	codeDatabaseExists    = 1801
	codeInUse             = 3702
	codeCannotOpen        = 4060
	codeUsingDefault      = 4063
	codeKillDenied        = 6102
	codeNoSuchSession     = 6106
	codeNameTaken         = 15023
	codeLoginNameTaken    = 15025
	codeDoesNotExist      = 15151
	codeLoggedIn          = 15434
	codeLoginFailed       = 18456
	codeLoginDisabled     = 18470
	codeLoginLocked       = 18486
	codePasswordExpired   = 18487
	codePasswordChange    = 18488
	codeAzureUnavailable  = 40613
	codeAzureFirewall     = 40615
	codeAzureNetworkRules = 40914
)

// The values of SERVERPROPERTY('EngineEdition') that matter here.
const (
	editionPersonal   = 1
	editionStandard   = 2
	editionEnterprise = 3
	editionExpress    = 4
	editionAzure      = 5
	editionManaged    = 8
)

// oldestVersion is SQL Server 2017.
const oldestVersion = 14

// Engine manages SQL Server, or Azure SQL Database.
type Engine struct {
	Azure bool
	// rewrite changes statements before they are sent. Tests use it to run what only Azure understands on
	// SQL Server.
	rewrite func(string) string
}

var _ engine.Engine = Engine{}

func (e Engine) name() string {
	if e.Azure {
		return "Azure SQL Database"
	}
	return "SQL Server"
}

// Inspect implements engine.Engine.
func (e Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()
	info := engine.ServerInfo{Version: c.version}

	logins := `HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN')`
	databases := `HAS_PERMS_BY_NAME(NULL, NULL, 'CREATE ANY DATABASE')`
	if e.Azure {
		// The admin of the server owns master.
		logins = `CASE WHEN 1 IN (IS_MEMBER('db_owner'), IS_MEMBER('loginmanager'), IS_SRVROLEMEMBER('##MS_LoginManager##')) THEN 1 ELSE 0 END`
		databases = `CASE WHEN 1 IN (IS_MEMBER('db_owner'), IS_MEMBER('dbmanager'), IS_SRVROLEMEMBER('##MS_DatabaseManager##')) THEN 1 ELSE 0 END`
	}
	var canLogins, canDatabases int
	if err := c.queryRow(ctx, `SELECT COALESCE(`+logins+`, 0), COALESCE(`+databases+`, 0)`).
		Scan(&canLogins, &canDatabases); err != nil {
		return engine.ServerInfo{}, fmt.Errorf("reading the permissions of the admin: %w", err)
	}
	if canLogins != 1 {
		info.MissingPrivileges = append(info.MissingPrivileges, "ALTER ANY LOGIN")
	}
	if canDatabases != 1 {
		info.MissingPrivileges = append(info.MissingPrivileges, "CREATE ANY DATABASE")
	}
	return info, nil
}

// conn is a session on a server.
type conn struct {
	*sql.Conn
	db      *sql.DB
	engine  Engine
	cfg     engine.Config
	version string
	// adminSID identifies the login of the operator.
	adminSID []byte
}

func (c *conn) close() {
	// The work is done and the socket is closed either way.
	_ = c.Close()
	_ = c.db.Close()
}

func (c *conn) text(query string) string {
	if c.engine.rewrite != nil {
		return c.engine.rewrite(query)
	}
	return query
}

func (c *conn) exec(ctx context.Context, query string, args ...any) error {
	_, err := c.ExecContext(ctx, c.text(query), args...)
	return err
}

func (c *conn) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return c.QueryRowContext(ctx, c.text(query), args...)
}

// each runs a query, and calls scan for every row.
func (c *conn) each(ctx context.Context, scan func(*sql.Rows) error, query string, args ...any) error {
	rows, err := c.QueryContext(ctx, c.text(query), args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// strings returns the only column of a query.
func (c *conn) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	var values []string
	err := c.each(ctx, func(rows *sql.Rows) error {
		var value string
		err := rows.Scan(&value)
		values = append(values, value)
		return err
	}, query, args...)
	return values, err
}

// transaction runs everything that do sends, or nothing.
func (c *conn) transaction(ctx context.Context, do func() error) error {
	if err := c.exec(ctx, `SET XACT_ABORT ON; BEGIN TRANSACTION`); err != nil {
		return err
	}
	err := do()
	if err == nil {
		err = c.exec(ctx, `COMMIT TRANSACTION`)
	}
	if err != nil {
		// Even when the caller gave up, or the session would keep its locks until it is closed.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, c.exec(cleanup, `IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION`))
	}
	return nil
}

// in calls do with a session in a database. Azure SQL Database needs another connection for that.
func (c *conn) in(ctx context.Context, database string, do func(*conn) error) error {
	if !c.engine.Azure {
		if err := c.exec(ctx, `USE `+identifier(database)); err != nil {
			return fmt.Errorf("opening database %q: %w", database, err)
		}
		err := do(c)
		// Otherwise the session would keep the database from being dropped.
		return errors.Join(err, c.exec(ctx, `USE `+masterDB))
	}
	cfg := c.cfg
	cfg.MaintenanceDatabase = database
	other, err := c.engine.connect(ctx, cfg)
	if err != nil {
		return fmt.Errorf("opening database %q: %w", database, err)
	}
	defer other.close()
	return do(other)
}

// connect logs in, and makes sure that the server is of the right kind.
func (e Engine) connect(ctx context.Context, cfg engine.Config) (*conn, error) {
	c, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	c.engine, c.cfg = e, cfg
	var edition int
	if err := c.queryRow(ctx, `SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)),
		CAST(SERVERPROPERTY('EngineEdition') AS int), SUSER_SID()`).Scan(&c.version, &edition, &c.adminSID); err != nil {
		c.close()
		return nil, fmt.Errorf("reading server version: %w", err)
	}
	if err := e.checkEdition(edition, c.version); err != nil {
		c.close()
		return nil, err
	}
	if err := c.exec(ctx, `SET LOCK_TIMEOUT `+strconv.FormatInt(lockTimeout.Milliseconds(), 10)); err != nil {
		c.close()
		return nil, fmt.Errorf("setting the lock timeout: %w", err)
	}
	return c, nil
}

func (e Engine) checkEdition(edition int, version string) error {
	if e.Azure {
		if edition != editionAzure {
			return fmt.Errorf("%w: it is not Azure SQL Database, as the resource says", engine.ErrUnsupportedServer)
		}
		return nil
	}
	switch edition {
	case editionManaged: // its version does not mean anything
		return nil
	case editionPersonal, editionStandard, editionEnterprise, editionExpress:
	case editionAzure:
		return fmt.Errorf("%w: it is Azure SQL Database, which is the engine AzureSQLDatabase", engine.ErrUnsupportedServer)
	default:
		return fmt.Errorf("%w: it is an edition of SQL Server without databases or logins to manage (%d)",
			engine.ErrUnsupportedServer, edition)
	}
	major, _, _ := strings.Cut(version, ".")
	if number, _ := strconv.Atoi(major); number < oldestVersion {
		return fmt.Errorf("%w: SQL Server %s is too old, the oldest usable version is 2017 (%d.0)",
			engine.ErrUnsupportedServer, version, oldestVersion)
	}
	return nil
}

// dialer opens connections that can be cut off. The driver ignores the context while it logs in.
type dialer struct {
	mu    sync.Mutex
	conns []net.Conn
}

func (d *dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.conns = append(d.conns, c)
	return c, nil
}

func (d *dialer) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		_ = c.Close()
	}
}

// open logs in to a server of any kind.
func open(ctx context.Context, cfg engine.Config) (*conn, error) {
	if len(cfg.Endpoints) != 1 {
		return nil, fmt.Errorf("%w: exactly one endpoint is needed, got %d", engine.ErrConnection, len(cfg.Endpoints))
	}
	if err := cfg.CheckToken(); err != nil {
		return nil, err
	}
	endpoint := cfg.Endpoints[0]
	params := msdsn.Config{
		Host: endpoint.Host, Port: defaultPort, Database: cfg.MaintenanceDatabase,
		User: cfg.Username, Password: cfg.Password,
		AppName: "external-databases-operator", Protocols: []string{"tcp"},
		// The driver refuses to continue without TLS with EncryptionRequired. Its default only encrypts the
		// password.
		Encryption: msdsn.EncryptionRequired,
		// A statement must never run twice.
		DisableRetry: true,
		Encoding:     msdsn.EncodeParameters{Timezone: time.UTC},
	}
	if endpoint.Port != 0 {
		params.Port = uint64(endpoint.Port)
	}
	if params.Database == "" {
		params.Database = masterDB
	}
	if cfg.TLS != nil {
		params.TLSConfig = cfg.TLS.Clone()
		params.TLSConfig.ServerName = endpoint.Host
		// The server expects each of its packets in a single record.
		params.TLSConfig.DynamicRecordSizingDisabled = true
	} else {
		params.Encryption = msdsn.EncryptionDisabled
	}
	connector := mssql.NewConnectorConfig(params)
	if cfg.Token != "" {
		// The server finds the name in the token.
		params.User, params.Password = "", ""
		var err error
		if connector, err = mssql.NewSecurityTokenConnector(params, func(context.Context) (string, error) {
			return cfg.Token, nil
		}); err != nil {
			return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
		}
	}
	dial := &dialer{}
	connector.Dialer = dial
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	stop := context.AfterFunc(ctx, dial.cut)
	session, err := db.Conn(ctx)
	stop()
	if err != nil {
		_ = db.Close()
		if ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err)
		}
		if isAuthError(err) {
			return nil, fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
		}
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	return &conn{Conn: session, db: db}, nil
}

func hasCode(err error, codes ...int32) bool {
	serverErr, ok := errors.AsType[mssql.Error](err)
	if !ok {
		return false
	}
	return slices.Contains(codes, serverErr.Number) ||
		slices.ContainsFunc(serverErr.All, func(e mssql.Error) bool { return slices.Contains(codes, e.Number) })
}

// isAuthError reports whether the server was reached but refused the credentials.
func isAuthError(err error) bool {
	// Azure adds a general error about the login to these.
	if hasCode(err, codeAzureUnavailable, codeAzureFirewall, codeAzureNetworkRules) {
		return false
	}
	return hasCode(err, codeLoginFailed, codeLoginDisabled, codeLoginLocked, codePasswordExpired, codePasswordChange,
		codeCannotOpen, codeUsingDefault, codeNoAccess)
}

// identifier quotes a name.
func identifier(name string) string { return "[" + strings.ReplaceAll(name, "]", "]]") + "]" }

// literal quotes a string, for statements that cannot take parameters.
func literal(value string) string { return "N'" + strings.ReplaceAll(value, "'", "''") + "'" }

// binary writes bytes, for statements that cannot take parameters.
func binary(value []byte) string { return fmt.Sprintf("0x%X", value) }

// CheckLogin implements engine.Engine.
func (Engine) CheckLogin(ctx context.Context, cfg engine.Config) error {
	c, err := open(ctx, cfg)
	if err != nil {
		return err
	}
	c.close()
	return nil
}
