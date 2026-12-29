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

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	// ledgerDatabase records what the operator owns. MySQL has no comments on databases, and MariaDB
	// has none on users.
	ledgerDatabase = "external_databases_operator"
	ledgerTable    = "`" + ledgerDatabase + "`.`owned`"

	kindDatabase = "database"
	kindUser     = "user"
	// kindIdentity records which identity of Entra ID a user was created for, in place of a resource. Azure
	// does not document where that can be read.
	kindIdentity = "identity"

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

// record is a row of the ledger. It is written before the object is created or changed, so ownership
// survives a crash at any point, and does not depend on the status of the Kubernetes resource.
type record struct{ resourceID, origin string }

// readRecord returns nil when nobody owns the object.
func (c *conn) readRecord(ctx context.Context, kind, name string) (*record, error) {
	r := &record{}
	err := c.QueryRowContext(ctx,
		`SELECT resource_id, origin FROM `+ledgerTable+` WHERE kind = ? AND name = ?`, kind, name,
	).Scan(&r.resourceID, &r.origin)
	if errors.Is(err, sql.ErrNoRows) || hasCode(err, codeNoSuchTable, codeUnknownDatabase) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the owner of %s %q: %w", kind, name, err)
	}
	return r, nil
}

func (c *conn) createLedger(ctx context.Context) error {
	var exists bool
	if err := c.QueryRowContext(ctx, `SELECT COUNT(*) > 0 FROM information_schema.tables
		WHERE table_schema = ? AND table_name = 'owned'`, ledgerDatabase).Scan(&exists); err != nil {
		return fmt.Errorf("looking for the database %s: %w", ledgerDatabase, err)
	}
	if exists {
		return nil
	}
	for _, statement := range []string{
		`CREATE DATABASE IF NOT EXISTS ` + identifier(ledgerDatabase),
		`CREATE TABLE IF NOT EXISTS ` + ledgerTable + ` (
			kind VARCHAR(16) NOT NULL,
			name VARCHAR(128) NOT NULL,
			resource_id VARCHAR(64) NOT NULL,
			origin VARCHAR(16) NOT NULL,
			PRIMARY KEY (kind, name),
			KEY resource_id (resource_id)
		) ENGINE = InnoDB CHARACTER SET utf8mb4 COLLATE utf8mb4_bin
			COMMENT = 'What external-databases-operator owns on this server. Do not edit.'`,
	} {
		if _, err := c.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("creating the database %s, which records what the operator owns: %w", ledgerDatabase, err)
		}
	}
	return nil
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
		return want, fmt.Errorf("%s %q is %w (ID %s)", o.kind, o.name, engine.ErrOwnershipLost, current.resourceID)
	case !o.adopt && (o.exists || current != nil):
		return want, fmt.Errorf("%s %q %w", o.kind, o.name, engine.ErrAlreadyExists)
	case o.exists && current != nil:
		want.origin = current.origin
	case o.exists:
		want.origin = originAdopted
	}
	return want, nil
}

// claim records that a resource owns an object, if it may.
func (c *conn) claim(ctx context.Context, o object) (record, error) {
	current, err := c.readRecord(ctx, o.kind, o.name)
	if err != nil {
		return record{}, err
	}
	want, err := planRecord(o, current)
	if err != nil {
		return record{}, err
	}
	if current != nil && *current == want {
		return want, nil
	}
	if err := c.createLedger(ctx); err != nil {
		return record{}, err
	}
	if current == nil {
		_, err = c.ExecContext(ctx, `INSERT INTO `+ledgerTable+` (kind, name, resource_id, origin) VALUES (?, ?, ?, ?)`,
			o.kind, o.name, want.resourceID, want.origin)
		if hasCode(err, codeDuplicateKey) {
			return record{}, fmt.Errorf("%s %q %w, because another resource just took it", o.kind, o.name, engine.ErrAlreadyExists)
		}
	} else {
		var result sql.Result
		// Only from the owner that was read, in case another resource is doing the same.
		result, err = c.ExecContext(ctx, `UPDATE `+ledgerTable+` SET resource_id = ?, origin = ?
			WHERE kind = ? AND name = ? AND resource_id = ?`,
			want.resourceID, want.origin, o.kind, o.name, current.resourceID)
		if err == nil {
			if changed, countErr := result.RowsAffected(); countErr == nil && changed == 0 {
				return record{}, fmt.Errorf("%s %q %w, because another resource just took it", o.kind, o.name, engine.ErrAlreadyExists)
			}
		}
	}
	if err != nil {
		return record{}, fmt.Errorf("recording the owner of %s %q: %w", o.kind, o.name, err)
	}
	return want, nil
}

// release forgets an object that a resource owns.
func (c *conn) release(ctx context.Context, kind, name, resourceID string) error {
	_, err := c.ExecContext(ctx,
		`DELETE FROM `+ledgerTable+` WHERE kind = ? AND name = ? AND resource_id = ?`, kind, name, resourceID)
	if err != nil {
		return fmt.Errorf("releasing %s %q: %w", kind, name, err)
	}
	return nil
}
