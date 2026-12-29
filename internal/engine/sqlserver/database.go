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

package sqlserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

var systemDatabases = []string{masterDB, "model", "msdb", "tempdb", "distribution", "rdsadmin"}

type databaseInfo struct {
	// name is as the server spells it. It is empty when the database does not exist.
	name      string
	collation string
	online    bool
	// accessible is set when the operator controls the database. It is always set on Azure, which only
	// tells inside of the database.
	accessible bool
}

func (c *conn) readDatabase(ctx context.Context, name string) (databaseInfo, error) {
	var info databaseInfo
	accessible := `CASE WHEN HAS_PERMS_BY_NAME(QUOTENAME(name), 'DATABASE', 'CONTROL') = 1 THEN 1 ELSE 0 END`
	if c.engine.Azure {
		accessible = `1`
	}
	err := c.queryRow(ctx, `SELECT name, COALESCE(collation_name, ''), CASE WHEN state = 0 THEN 1 ELSE 0 END, `+accessible+`
		FROM sys.databases WHERE name = @p1`, name).Scan(&info.name, &info.collation, &info.online, &info.accessible)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return databaseInfo{}, fmt.Errorf("reading database: %w", err)
	}
	return info, nil
}

func checkDatabaseName(name string) error {
	if slices.Contains(systemDatabases, strings.ToLower(name)) {
		return fmt.Errorf("%w database %q, because it belongs to the server", engine.ErrNotAllowed, name)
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

	info, err := c.readDatabase(ctx, db.Name)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	var created bool
	if info.name == "" {
		if created, err = c.createDatabase(ctx, db); err != nil {
			return engine.DatabaseState{}, err
		}
		if info, err = c.readDatabase(ctx, db.Name); err != nil {
			return engine.DatabaseState{}, err
		}
	}
	switch {
	case info.name != db.Name && info.name != "":
		return engine.DatabaseState{}, fmt.Errorf("database %q %w as %q, and the server ignores case",
			db.Name, engine.ErrAlreadyExists, info.name)
	case !info.online:
		return engine.DatabaseState{}, fmt.Errorf("database %q is not online", db.Name)
	case !info.accessible:
		return engine.DatabaseState{}, fmt.Errorf(
			"%w database %q, because the operator is not a member of its role db_owner", engine.ErrNotAllowed, db.Name)
	case db.Collate != "" && !strings.EqualFold(db.Collate, info.collation):
		return engine.DatabaseState{}, fmt.Errorf("%w: database %q has the collation %s, and it can only be chosen when a "+
			"database is created", engine.ErrMismatch, db.Name, info.collation)
	}

	var owner mark
	if err := c.in(ctx, db.Name, func(d *conn) error {
		if owner, err = d.claimDatabase(ctx, db, created); err != nil || !e.Azure {
			return err
		}
		return d.checkMaxSize(ctx, c, db)
	}); err != nil {
		return engine.DatabaseState{}, err
	}
	if e.Azure {
		if err := c.syncServiceObjective(ctx, db); err != nil {
			return engine.DatabaseState{}, err
		}
	}
	return engine.DatabaseState{Adopted: owner.origin == originAdopted}, nil
}

// createDatabase reports whether this call created the database, and not someone else at the same time.
func (c *conn) createDatabase(ctx context.Context, db engine.Database) (bool, error) {
	statement := `CREATE DATABASE ` + identifier(db.Name)
	if db.Collate != "" {
		// The server only takes a bare word here. The API restricts what it can be.
		statement += ` COLLATE ` + db.Collate
	}
	if c.engine.Azure {
		size := db.AzureSQL
		if size.ServiceObjective == "" && size.ElasticPool == "" {
			return false, fmt.Errorf("%w database %q, because Azure would choose what it costs: set serviceObjective or elasticPool",
				engine.ErrNotAllowed, db.Name)
		}
		options := []string{serviceObjective(size)}
		if size.MaxSize != "" {
			options = append(options, `MAXSIZE = `+maxSize(size))
		}
		statement += ` (` + strings.Join(options, ", ") + `)`
	}
	err := c.exec(ctx, statement)
	if hasCode(err, codeDatabaseExists) {
		return false, nil // someone else was faster, and the caller finds out who
	}
	if err != nil {
		return false, fmt.Errorf("creating database: %w", err)
	}
	return true, nil
}

// claimDatabase records the owner of the current database, if the resource may have it.
func (c *conn) claimDatabase(ctx context.Context, db engine.Database, created bool) (mark, error) {
	// Another resource may be doing the same. The lock ends with the session if anything goes wrong.
	if err := c.exec(ctx, `DECLARE @result int;
		EXEC @result = sys.sp_getapplock @Resource = @p1, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 30000;
		IF @result < 0 THROW 50000, 'another session holds the lock of the operator', 1`, markName); err != nil {
		return mark{}, fmt.Errorf("locking the database: %w", err)
	}
	value, err := c.readDatabaseMark(ctx)
	if err != nil {
		return mark{}, err
	}
	current := parseMark(value)
	var want mark
	unfinished := created && current == nil
	if current == nil && !created {
		if unfinished, err = c.unfinished(ctx); err != nil {
			return mark{}, err
		}
	}
	if unfinished {
		want = mark{originCreated, db.ResourceID}
	} else {
		who := claim{db.ResourceID, db.Adopt, db.PreviouslyOwned}
		if want, err = who.plan(fmt.Sprintf("database %q", db.Name), current); err != nil {
			return mark{}, err
		}
	}
	if current == nil || *current != want {
		if err := c.markDatabase(ctx, want, value.Valid); err != nil {
			return mark{}, err
		}
	}
	if err := c.exec(ctx, `EXEC sys.sp_releaseapplock @Resource = @p1, @LockOwner = 'Session'`, markName); err != nil {
		return mark{}, fmt.Errorf("unlocking the database: %w", err)
	}
	return want, nil
}

// unfinished reports whether the operator created the current database, but was interrupted before it
// could record the owner. Such a database is still empty.
func (c *conn) unfinished(ctx context.Context) (bool, error) {
	var result bool
	if err := c.queryRow(ctx, `SELECT CASE WHEN
			EXISTS (SELECT 1 FROM sys.database_principals WHERE principal_id = 1 AND sid = SUSER_SID())
			AND NOT EXISTS (SELECT 1 FROM sys.objects WHERE is_ms_shipped = 0)
			AND NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE principal_id > 4 AND is_fixed_role = 0)
		THEN 1 ELSE 0 END`).Scan(&result); err != nil {
		return false, fmt.Errorf("looking at the content of the database: %w", err)
	}
	return result, nil
}

func serviceObjective(size engine.AzureSQLResources) string {
	if size.ElasticPool != "" {
		return `SERVICE_OBJECTIVE = ELASTIC_POOL (NAME = ` + identifier(size.ElasticPool) + `)`
	}
	return `SERVICE_OBJECTIVE = ` + strings.TrimPrefix(literal(size.ServiceObjective), "N")
}

var sizeUnits = map[string]int64{"MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40}

// parseSize splits a size such as 250GB.
func parseSize(value string) (number, unit int64) {
	if len(value) < 3 {
		return 0, 0
	}
	number, _ = strconv.ParseInt(value[:len(value)-2], 10, 64)
	return number, sizeUnits[value[len(value)-2:]]
}

func maxSize(size engine.AzureSQLResources) string {
	number, unit := parseSize(size.MaxSize)
	if unit == sizeUnits["TB"] {
		number, unit = number*1024, sizeUnits["GB"]
	}
	if unit == sizeUnits["MB"] {
		return strconv.FormatInt(number, 10) + ` MB`
	}
	return strconv.FormatInt(number, 10) + ` GB`
}

// resizing reports whether Azure is still changing a database. It refuses another change meanwhile.
func (c *conn) resizing(ctx context.Context, name string) (bool, error) {
	var busy bool
	if err := c.queryRow(ctx, `SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.dm_operation_status
		WHERE major_resource_id = @p1 AND state IN (0, 1)) THEN 1 ELSE 0 END`, name).Scan(&busy); err != nil {
		return false, fmt.Errorf("reading the state of the database: %w", err)
	}
	return busy, nil
}

// checkMaxSize corrects the maximum size of the current database, through a session in master.
func (c *conn) checkMaxSize(ctx context.Context, master *conn, db engine.Database) error {
	if db.AzureSQL.MaxSize == "" {
		return nil
	}
	var actual int64
	if err := c.queryRow(ctx, `SELECT COALESCE(CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS bigint), 0)`).
		Scan(&actual); err != nil {
		return fmt.Errorf("reading the maximum size: %w", err)
	}
	if number, unit := parseSize(db.AzureSQL.MaxSize); actual == number*unit {
		return nil
	}
	if busy, err := master.resizing(ctx, db.Name); err != nil || busy {
		return err
	}
	if err := master.exec(ctx, `ALTER DATABASE `+identifier(db.Name)+` MODIFY (MAXSIZE = `+maxSize(db.AzureSQL)+`)`); err != nil {
		return fmt.Errorf("changing the maximum size: %w", err)
	}
	return nil
}

func (c *conn) syncServiceObjective(ctx context.Context, db engine.Database) error {
	size := db.AzureSQL
	if size.ServiceObjective == "" && size.ElasticPool == "" {
		return nil
	}
	var objective, pool string
	if err := c.queryRow(ctx, `SELECT COALESCE(o.service_objective, ''), COALESCE(o.elastic_pool_name, '')
		FROM sys.database_service_objectives o JOIN sys.databases d ON d.database_id = o.database_id WHERE d.name = @p1`,
		db.Name).Scan(&objective, &pool); err != nil {
		return fmt.Errorf("reading the service objective: %w", err)
	}
	if strings.EqualFold(pool, size.ElasticPool) && (size.ElasticPool != "" || strings.EqualFold(objective, size.ServiceObjective)) {
		return nil
	}
	if busy, err := c.resizing(ctx, db.Name); err != nil || busy {
		return err
	}
	if err := c.exec(ctx, `ALTER DATABASE `+identifier(db.Name)+` MODIFY (`+serviceObjective(size)+`)`); err != nil {
		return fmt.Errorf("changing the service objective: %w", err)
	}
	return nil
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
	info, err := c.readDatabase(ctx, db.Name)
	switch {
	case err != nil:
		return false, err
	case info.name == "":
		return true, nil
	case info.name != db.Name:
		return false, nil
	case !info.online || !info.accessible:
		if !db.PreviouslyOwned {
			return false, nil
		}
		return false, fmt.Errorf("dropping database: it is offline, or the operator is no longer a member of its role db_owner")
	}

	var owned bool
	if err := c.in(ctx, db.Name, func(d *conn) error {
		value, err := d.readDatabaseMark(ctx)
		if err != nil {
			return err
		}
		current := parseMark(value)
		if owned = current != nil && current.resourceID == db.ResourceID; !owned || !e.Azure {
			return nil
		}
		// Unlike SQL Server, Azure would drop a database that is in use.
		var sessions int
		if err := d.queryRow(ctx, `SELECT COUNT(*) FROM sys.dm_exec_sessions
			WHERE is_user_process = 1 AND session_id <> @@SPID AND database_id = DB_ID()`).Scan(&sessions); err != nil {
			return fmt.Errorf("looking for sessions: %w", err)
		}
		if sessions > 0 {
			return fmt.Errorf("dropping database: it is used by %d sessions", sessions)
		}
		return nil
	}); err != nil || !owned {
		return false, err
	}
	err = c.exec(ctx, `DROP DATABASE `+identifier(db.Name))
	if hasCode(err, codeInUse) {
		return false, errors.New("dropping database: it is in use")
	}
	if err != nil {
		return false, fmt.Errorf("dropping database: %w", err)
	}
	return true, nil
}
