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

package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	// ledgerPrefix starts the names of roles that record what the operator owns. Nobody has these roles.
	// They are stored like users, so they exist wherever users do. The names of managed databases and users
	// have no slash.
	ledgerPrefix = "external_databases_operator/"
	// ledgerSetting holds the record. It is the only setting that takes any text.
	ledgerSetting = "log_comment"

	kindDatabase = "database"
	kindUser     = "user"

	originCreated = "created"
	originAdopted = "adopted"
)

// object is a database or a user that a resource wants to manage.
type object struct {
	kind, name      string
	exists          bool
	resourceID      string
	adopt           bool
	previouslyOwned bool
}

func (o object) String() string { return fmt.Sprintf("%s %q", o.kind, o.name) }

// record is written before the object is created or changed, so ownership survives a crash at any point, and
// does not depend on the status of the Kubernetes resource.
type record struct{ resourceID, origin string }

func (r record) setting() string { return ledgerSetting + ` = ` + literal(r.resourceID+" "+r.origin) }

func ledgerRole(kind, name string) string { return ledgerPrefix + kind + "/" + name }

type ledgerRow struct{ Role, Value string }

func (c *client) readLedger(ctx context.Context, condition string) ([]ledgerRow, error) {
	return rows[ledgerRow](ctx, c, `SELECT role_name AS Role, value AS Value FROM system.settings_profile_elements
		WHERE setting_name = `+literal(ledgerSetting)+` AND `+condition+` ORDER BY Role`)
}

// readRecord returns nil when nobody owns the object.
func (c *client) readRecord(ctx context.Context, kind, name string) (*record, error) {
	found, err := c.readLedger(ctx, `role_name = `+literal(ledgerRole(kind, name)))
	if err != nil {
		return nil, fmt.Errorf("reading the owner of %s %q: %w", kind, name, err)
	}
	if len(found) == 0 {
		return nil, nil
	}
	id, origin, _ := strings.Cut(found[0].Value, " ")
	return &record{id, origin}, nil
}

// planRecord decides whether a resource may manage an object, and returns the record it must have.
func planRecord(o object, current *record) (record, error) {
	want := record{resourceID: o.resourceID, origin: originCreated}
	switch {
	case current != nil && current.resourceID == o.resourceID:
		if o.exists {
			want.origin = current.origin
		}
		return want, nil
	case current != nil && o.previouslyOwned:
		return want, fmt.Errorf("%s is %w (ID %s)", o, engine.ErrOwnershipLost, current.resourceID)
	case !o.adopt && (o.exists || current != nil):
		return want, fmt.Errorf("%s %w", o, engine.ErrAlreadyExists)
	case o.exists && current != nil:
		want.origin = current.origin
	case o.exists:
		want.origin = originAdopted
	}
	return want, nil
}

// claim records that a resource owns an object, if it may.
func (c *client) claim(ctx context.Context, o object) (record, error) {
	current, err := c.readRecord(ctx, o.kind, o.name)
	if err != nil {
		return record{}, err
	}
	want, err := planRecord(o, current)
	if err != nil {
		return record{}, err
	}
	role := identifier(ledgerRole(o.kind, o.name))
	switch {
	case current == nil:
		err = c.exec(ctx, `CREATE ROLE `+role+c.onUsers()+` SETTINGS `+want.setting())
		if hasCode(err, codeEntityExists) {
			return record{}, fmt.Errorf("%s %w, because another resource just took it", o, engine.ErrAlreadyExists)
		}
	case *current != want:
		err = c.exec(ctx, `ALTER ROLE `+role+c.onUsers()+` SETTINGS `+want.setting())
	case c.eachNode():
		// A node may have been added.
		err = c.exec(ctx, `CREATE ROLE IF NOT EXISTS `+role+c.onUsers()+` SETTINGS `+want.setting())
	}
	if err != nil {
		return record{}, fmt.Errorf("recording the owner of %s: %w", o, err)
	}
	return want, nil
}

// release forgets an object.
func (c *client) release(ctx context.Context, kind, name string) error {
	if err := c.exec(ctx, `DROP ROLE IF EXISTS `+identifier(ledgerRole(kind, name))+c.onUsers()); err != nil {
		return fmt.Errorf("releasing %s %q: %w", kind, name, err)
	}
	return nil
}

// systemDatabases exist on every server.
var systemDatabases = []string{"system", "information_schema", "INFORMATION_SCHEMA"}

func (c *client) databaseExists(ctx context.Context, name string) (bool, error) {
	found, err := rows[struct{ Name string }](ctx, c,
		`SELECT name AS Name FROM system.databases WHERE name = `+literal(name))
	if err != nil {
		return false, fmt.Errorf("reading database: %w", err)
	}
	return len(found) > 0, nil
}

// EnsureDatabase implements engine.Engine.
func (Engine) EnsureDatabase(
	ctx context.Context, cfg engine.Config, db engine.Database,
) (engine.DatabaseState, error) {
	if slices.Contains(systemDatabases, db.Name) {
		return engine.DatabaseState{}, fmt.Errorf("%w database %q, because it belongs to the server", engine.ErrNotAllowed, db.Name)
	}
	c, err := connect(ctx, cfg)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	defer c.close()
	exists, err := c.databaseExists(ctx, db.Name)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	o := object{
		kind: kindDatabase, name: db.Name, exists: exists,
		resourceID: db.ResourceID, adopt: db.Adopt, previouslyOwned: db.PreviouslyOwned,
	}
	owner, err := c.claim(ctx, o)
	if err != nil {
		return engine.DatabaseState{}, err
	}
	switch {
	case !exists:
		err = c.exec(ctx, `CREATE DATABASE `+identifier(db.Name)+c.onDatabases())
		if hasCode(err, codeDatabaseExists) {
			// Someone else created it since it was looked up, or it exists on another node.
			return engine.DatabaseState{}, errors.Join(
				fmt.Errorf("%s %w: %w", o, engine.ErrAlreadyExists, err), c.release(ctx, kindDatabase, db.Name))
		}
	case c.cluster != "":
		// A node may have been added.
		err = c.exec(ctx, `CREATE DATABASE IF NOT EXISTS `+identifier(db.Name)+c.onDatabases())
	}
	if err != nil {
		return engine.DatabaseState{}, fmt.Errorf("creating database: %w", err)
	}
	return engine.DatabaseState{Adopted: owner.origin == originAdopted}, nil
}

// DropDatabase implements engine.Engine.
func (Engine) DropDatabase(ctx context.Context, cfg engine.Config, db engine.Database) (bool, error) {
	c, err := connect(ctx, cfg)
	if err != nil {
		return false, err
	}
	defer c.close()
	exists, err := c.databaseExists(ctx, db.Name)
	if err != nil {
		return false, err
	}
	owner, err := c.readRecord(ctx, kindDatabase, db.Name)
	if err != nil {
		return false, err
	}
	if owner == nil || owner.resourceID != db.ResourceID {
		return !exists, nil
	}
	// SYNC, so that the same names can be used again right away.
	if err := c.exec(ctx, `DROP DATABASE IF EXISTS `+identifier(db.Name)+c.onDatabases()+` SYNC`); err != nil {
		return false, fmt.Errorf("dropping database: %w", err)
	}
	return true, c.release(ctx, kindDatabase, db.Name)
}
