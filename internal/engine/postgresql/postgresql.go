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

// Package postgresql implements the PostgreSQL engine.
package postgresql

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort     = 5432
	applicationName = "external-databases-operator"
	closeTimeout    = 5 * time.Second

	// Class 28 of the PostgreSQL error codes. 28000 also covers connections that pg_hba.conf
	// rejects, such as a missing client certificate.
	codeInvalidAuthorization = "28000"
	codeInvalidPassword      = "28P01"
)

// Engine manages PostgreSQL servers.
type Engine struct{}

var _ engine.Engine = Engine{}

// Inspect implements engine.Engine.
func (Engine) Inspect(ctx context.Context, cfg engine.Config) (engine.ServerInfo, error) {
	conn, err := connect(ctx, cfg, cfg.MaintenanceDatabase)
	if err != nil {
		return engine.ServerInfo{}, err
	}
	defer closeConn(ctx, conn)

	var (
		info                               engine.ServerInfo
		superuser, createRole, createDBase bool
	)
	err = conn.QueryRow(ctx, `
		SELECT current_setting('server_version'), rolsuper, rolcreaterole, rolcreatedb
		FROM pg_catalog.pg_roles WHERE rolname = current_user`,
	).Scan(&info.Version, &superuser, &createRole, &createDBase)
	if err != nil {
		return engine.ServerInfo{}, fmt.Errorf("reading server version and admin privileges: %w", err)
	}
	if !superuser && !createRole {
		info.MissingPrivileges = append(info.MissingPrivileges, "CREATEROLE")
	}
	if !superuser && !createDBase {
		info.MissingPrivileges = append(info.MissingPrivileges, "CREATEDB")
	}
	return info, nil
}

func connect(ctx context.Context, cfg engine.Config, database string) (*pgx.Conn, error) {
	if len(cfg.Endpoints) != 1 {
		return nil, fmt.Errorf("%w: PostgreSQL needs exactly one endpoint, got %d",
			engine.ErrConnection, len(cfg.Endpoints))
	}
	if err := cfg.CheckToken(); err != nil {
		return nil, err
	}
	endpoint := cfg.Endpoints[0]

	// pgx only accepts configs made by ParseConfig, which also reads PG* environment variables and
	// ~/.pgpass. Everything that matters is overwritten below so that they have no effect.
	pgxCfg, err := pgx.ParseConfig("sslmode=disable")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	pgxCfg.Host = endpoint.Host
	pgxCfg.Port = defaultPort
	if endpoint.Port != 0 {
		pgxCfg.Port = uint16(endpoint.Port)
	}
	pgxCfg.Database = database
	pgxCfg.User = cfg.Username
	pgxCfg.Password = cmp.Or(cfg.Token, cfg.Password)
	pgxCfg.RuntimeParams = map[string]string{
		"application_name": applicationName,
		// Users of a database could otherwise plant objects that the operator would run as admin.
		"search_path": "pg_catalog",
	}
	// Fallbacks would let pgx retry with weaker transport settings.
	pgxCfg.Fallbacks = nil
	pgxCfg.ValidateConnect = nil
	pgxCfg.TLSConfig = nil
	if cfg.TLS != nil {
		pgxCfg.TLSConfig = cfg.TLS.Clone()
		pgxCfg.TLSConfig.ServerName = endpoint.Host
	}

	conn, err := pgx.ConnectConfig(ctx, pgxCfg)
	if err != nil {
		if isAuthError(err) {
			return nil, fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
		}
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	return conn, nil
}

// isAuthError reports whether the server was reached but refused the credentials.
func isAuthError(err error) bool {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pgErr.Code == codeInvalidAuthorization || pgErr.Code == codeInvalidPassword
	}
	// With TLS 1.3, a refused client certificate only shows up as an alert sent by the server.
	opErr, ok := errors.AsType[*net.OpError](err)
	return ok && opErr.Op == "remote error"
}

// closeConn ends the session even when ctx is already cancelled.
func closeConn(ctx context.Context, conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()
	// The work is done and the socket is closed either way.
	_ = conn.Close(ctx)
}
