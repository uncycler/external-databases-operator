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

// Package mysql implements the MySQL and MariaDB engines, which share most of their SQL.
package mysql

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/go-sql-driver/mysql"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort = 3306

	codeDatabaseExists       = 1007
	codeDatabaseAccessDenied = 1044
	codeAccessDenied         = 1045
	codeUnknownDatabase      = 1049
	codeDuplicateKey         = 1062
	codeNoSuchThread         = 1094
	codeNoSuchTable          = 1146
	codeSpecificAccessDenied = 1227
	codeCannotUser           = 1396
	codePluginNotLoaded      = 1524
	codeAccessDeniedNoPasswd = 1698
	codeAccountLockedMySQL   = 3118
	codeAccountLockedMariaDB = 4151
)

// adminPrivileges are what the admin account needs. It can only grant what it has itself.
var adminPrivileges = append([]string{"CREATE USER", "PROCESS"}, ownerPrivileges...)

// Engine manages MySQL servers, or MariaDB servers.
type Engine struct{ MariaDB bool }

var _ engine.Engine = Engine{}

func (e Engine) name() string {
	if e.MariaDB {
		return "MariaDB"
	}
	return "MySQL"
}

// Inspect implements engine.Engine.
func (e Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	c, err := e.connect(ctx, cfg)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer c.close()

	info := engine.ServerInfo{Version: c.version}
	// Managed services often give the admin its privileges through a role.
	grantees := []string{c.admin.String()}
	roles := `SELECT CONCAT(QUOTE(role_name), '@', QUOTE(role_host)) FROM information_schema.enabled_roles
		WHERE role_name <> 'NONE'`
	if e.MariaDB {
		roles = `SELECT CONCAT(QUOTE(role_name), '@''''') FROM information_schema.enabled_roles
			WHERE role_name IS NOT NULL`
	}
	enabled, err := c.strings(ctx, roles)
	if err != nil {
		return engine.ServerInfo{}, fmt.Errorf("reading admin roles: %w", err)
	}
	granted := map[string]bool{}
	for _, grantee := range append(grantees, enabled...) {
		privileges, err := c.privileges(ctx, `SELECT '', '', privilege_type, is_grantable = 'YES'
			FROM information_schema.user_privileges WHERE grantee = ?`, grantee)
		if err != nil {
			return engine.ServerInfo{}, fmt.Errorf("reading admin privileges: %w", err)
		}
		for _, p := range privileges {
			granted[p.name] = true
			if p.grantable {
				granted["GRANT OPTION"] = true
			}
		}
	}
	kill := "CONNECTION_ADMIN"
	if e.MariaDB {
		kill = "CONNECTION ADMIN"
	}
	for _, privilege := range append(slices.Clone(adminPrivileges), "GRANT OPTION", kill) {
		if !granted[privilege] && (privilege != kill || !granted["SUPER"]) {
			info.MissingPrivileges = append(info.MissingPrivileges, privilege)
		}
	}
	if err := c.checkPasswordPlugin(ctx, cfg.PasswordPlugin); err != nil {
		return engine.ServerInfo{}, err
	}
	return info, nil
}

// conn is a session on a server.
type conn struct {
	*sql.Conn
	db      *sql.DB
	mariaDB bool
	version string
	admin   account
	// foldNames is set on servers that ignore the case of database names.
	foldNames bool
}

func (c *conn) close() {
	// The work is done and the socket is closed either way.
	_ = c.Close()
	_ = c.db.Close()
}

// databaseName returns the name as the server knows it.
func (c *conn) databaseName(name string) string {
	if c.foldNames {
		return strings.ToLower(name)
	}
	return name
}

// connect logs in, and makes sure that the server is of the right kind.
func (e Engine) connect(ctx context.Context, cfg engine.Config) (*conn, error) {
	c, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	c.mariaDB = e.MariaDB
	var admin string
	var lowerCase int
	err = c.QueryRowContext(ctx, `SELECT version(), current_user(), @@lower_case_table_names`).
		Scan(&c.version, &admin, &lowerCase)
	if err != nil {
		c.close()
		return nil, fmt.Errorf("reading server version: %w", err)
	}
	c.foldNames = lowerCase != 0
	at := strings.LastIndex(admin, "@")
	c.admin = account{user: admin[:max(at, 0)], host: admin[at+1:]}
	if err := e.checkVersion(c.version); err != nil {
		c.close()
		return nil, err
	}
	// Quoting then only depends on doubling quotes, whatever the server is configured to do.
	if _, err := c.ExecContext(ctx,
		`SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES,NO_ENGINE_SUBSTITUTION'`); err != nil {
		c.close()
		return nil, fmt.Errorf("setting SQL mode: %w", err)
	}
	return c, nil
}

func (e Engine) checkVersion(version string) error {
	if isMariaDB := strings.Contains(strings.ToLower(version), "mariadb"); isMariaDB != e.MariaDB {
		actual := Engine{MariaDB: isMariaDB}
		return fmt.Errorf("%w: it runs %s, and the resource says %s", engine.ErrUnsupportedServer, actual.name(), e.name())
	}
	oldest := [2]int{8, 0}
	if e.MariaDB {
		oldest = [2]int{10, 5}
	}
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	var parsed [2]int
	parsed[0], _ = strconv.Atoi(major)
	parsed[1], _ = strconv.Atoi(minor)
	if slices.Compare(parsed[:], oldest[:]) < 0 {
		return fmt.Errorf("%w: %s %s is too old, the oldest usable version is %d.%d",
			engine.ErrUnsupportedServer, e.name(), version, oldest[0], oldest[1])
	}
	return nil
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
	port := endpoint.Port
	if port == 0 {
		port = defaultPort
	}

	log := &errorLog{}
	driverCfg := mysql.NewConfig()
	driverCfg.Net, driverCfg.Addr = "tcp", net.JoinHostPort(endpoint.Host, strconv.Itoa(int(port)))
	driverCfg.User, driverCfg.Passwd = cfg.Username, cfg.Password
	if cfg.Token != "" {
		// Cloud providers want the token as it is. A password must never be sent like that.
		driverCfg.Passwd, driverCfg.AllowCleartextPasswords = cfg.Token, true
	}
	driverCfg.Logger = log
	// The driver never continues without TLS when it is set here.
	driverCfg.AllowFallbackToPlaintext = false
	if cfg.TLS != nil {
		driverCfg.TLS = cfg.TLS.Clone()
		driverCfg.TLS.ServerName = endpoint.Host
	}
	connector, err := mysql.NewConnector(driverCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	db := sql.OpenDB(connector)
	session, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		// The driver replaces network errors by a general one, and logs the cause.
		if cause := log.last(); cause != nil && !isServerError(err) {
			err = fmt.Errorf("%w: %w", err, cause)
		}
		if isAuthError(err) {
			return nil, fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
		}
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	return &conn{Conn: session, db: db}, nil
}

// errorLog keeps the last error that the driver logs.
type errorLog struct {
	mu  sync.Mutex
	err error
}

func (l *errorLog) Print(values ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, value := range values {
		if err, ok := value.(error); ok {
			l.err = err
		}
	}
}

func (l *errorLog) last() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func isServerError(err error) bool {
	_, ok := errors.AsType[*mysql.MySQLError](err)
	return ok
}

func hasCode(err error, codes ...uint16) bool {
	serverErr, ok := errors.AsType[*mysql.MySQLError](err)
	return ok && slices.Contains(codes, serverErr.Number)
}

// isAuthError reports whether the server was reached but refused the credentials.
func isAuthError(err error) bool {
	if isServerError(err) {
		return hasCode(err, codeAccessDenied, codeAccessDeniedNoPasswd, codeDatabaseAccessDenied,
			codeAccountLockedMySQL, codeAccountLockedMariaDB)
	}
	// With TLS 1.3, a refused client certificate only shows up as an alert sent by the server.
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "remote error" {
		return true
	}
	_, alert := errors.AsType[tls.AlertError](err)
	return alert
}

// identifier quotes a name.
func identifier(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }

// literal quotes a string, for statements that cannot take parameters. It relies on the SQL mode set
// by connect.
func literal(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }

// account is a user on the server. The operator only manages accounts for every host.
type account struct{ user, host string }

const anyHost = "%"

func (a account) String() string { return literal(a.user) + "@" + literal(a.host) }

// strings returns the only column of a query.
func (c *conn) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := c.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var values []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, rows.Err()
}
