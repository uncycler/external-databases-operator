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

package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

var systemDatabases = []string{
	"mysql", "sys", "information_schema", "performance_schema", ledgerDatabase,
}

type databaseInfo struct {
	exists                  bool
	characterSet, collation string
}

func (c *conn) readDatabase(ctx context.Context, name string) (databaseInfo, error) {
	info := databaseInfo{exists: true}
	condition := `schema_name`
	if c.foldNames {
		condition = `LOWER(schema_name)`
	}
	err := c.QueryRowContext(ctx, `
		SELECT default_character_set_name, default_collation_name
		FROM information_schema.schemata WHERE CAST(`+condition+` AS BINARY) = ?`, name,
	).Scan(&info.characterSet, &info.collation)
	if errors.Is(err, sql.ErrNoRows) {
		return databaseInfo{}, nil
	}
	if err != nil {
		return databaseInfo{}, fmt.Errorf("reading database: %w", err)
	}
	return info, nil
}

func checkDatabaseName(name string) error {
	if slices.Contains(systemDatabases, strings.ToLower(name)) {
		return fmt.Errorf("%w database %q, because it belongs to the server or the operator", engine.ErrNotAllowed, name)
	}
	return nil
}

// EnsureDatabase implements engine.Engine.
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

	name := c.databaseName(db.Name)
	info, err := c.readDatabase(ctx, name)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	owner, err := c.claim(ctx, object{
		kind: kindDatabase, name: name, exists: info.exists,
		resourceID: db.ResourceID, adopt: db.Adopt, previouslyOwned: db.PreviouslyOwned,
	})
	if err != nil {
		return engine.DatabaseState{}, err
	}

	var options string
	if db.Encoding != "" && db.Encoding != info.characterSet {
		options += ` CHARACTER SET ` + literal(db.Encoding)
	}
	if db.Collate != "" && (db.Collate != info.collation || options != "") {
		options += ` COLLATE ` + literal(db.Collate)
	}
	switch {
	case !info.exists:
		_, err = c.ExecContext(ctx, `CREATE DATABASE `+identifier(name)+options)
		if hasCode(err, codeDatabaseExists) {
			// Someone else created it since it was looked up.
			return engine.DatabaseState{}, errors.Join(
				fmt.Errorf("database %q %w", name, engine.ErrAlreadyExists),
				c.release(ctx, kindDatabase, name, db.ResourceID))
		}
		if err != nil {
			return engine.DatabaseState{}, fmt.Errorf("creating database: %w", err)
		}
	case options != "":
		if _, err := c.ExecContext(ctx, `ALTER DATABASE `+identifier(name)+options); err != nil {
			return engine.DatabaseState{}, fmt.Errorf("changing the defaults of the database: %w", err)
		}
	}
	return engine.DatabaseState{Adopted: owner.origin == originAdopted}, nil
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

	name := c.databaseName(db.Name)
	info, err := c.readDatabase(ctx, name)
	if err != nil {
		return false, err
	}
	owner, err := c.readRecord(ctx, kindDatabase, name)
	if err != nil {
		return false, err
	}
	if owner == nil || owner.resourceID != db.ResourceID {
		return !info.exists, nil
	}
	if info.exists {
		// The server would drop a database that is in use.
		var sessions int
		if err := c.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM information_schema.processlist WHERE db = ? AND id <> CONNECTION_ID()`, name,
		).Scan(&sessions); err != nil {
			return false, fmt.Errorf("looking for sessions: %w", err)
		}
		if sessions > 0 {
			return false, fmt.Errorf("dropping database: it is used by %d sessions", sessions)
		}
		if _, err := c.ExecContext(ctx, `DROP DATABASE `+identifier(name)); err != nil {
			return false, fmt.Errorf("dropping database: %w", err)
		}
	}
	return true, c.release(ctx, kindDatabase, name, db.ResourceID)
}
