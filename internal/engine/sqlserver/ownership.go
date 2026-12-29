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
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	// markName is the extended property that records the owner of a database, or of a user without a login.
	markName = "external-databases-operator"

	originCreated = "created"
	originAdopted = "adopted"
)

// mark says which resource owns an object, and whether the operator created it.
type mark struct{ origin, resourceID string }

func (m mark) String() string { return m.origin + ":" + m.resourceID }

// parseMark returns nil when the property is missing or was not written by the operator.
func parseMark(value sql.NullString) *mark {
	origin, resourceID, found := strings.Cut(value.String, ":")
	if !found || (origin != originCreated && origin != originAdopted) {
		return nil
	}
	return &mark{origin, resourceID}
}

// claim is a resource that wants to manage an object.
type claim struct {
	resourceID      string
	adopt           bool
	previouslyOwned bool
}

// plan decides whether a resource may manage an existing object, and returns the mark it must have.
// current is nil when nobody owns it.
func (c claim) plan(what string, current *mark) (mark, error) {
	switch {
	case current != nil && current.resourceID == c.resourceID:
		return *current, nil
	case current != nil && c.previouslyOwned:
		return mark{}, fmt.Errorf("%s is %w", what, engine.ErrOwnershipLost)
	case !c.adopt:
		return mark{}, fmt.Errorf("%s %w", what, engine.ErrAlreadyExists)
	case current != nil:
		return mark{current.origin, c.resourceID}, nil
	}
	return mark{originAdopted, c.resourceID}, nil
}

// The server has no place for a note on a login, but lets its creator choose the SID. Those of the
// operator start with sidMark and the origin, followed by a hash of the resource and the name.
var (
	sidMark     = []byte("edo")
	sidOrigins  = map[byte]string{'c': originCreated, 'a': originAdopted}
	azurePrefix = []byte{1, 6, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0}
)

const sidLength = 16

// loginSID returns the SID of a login that belongs to a resource.
func (e Engine) loginSID(name string, m mark) []byte {
	hash := sha256.Sum256([]byte(m.resourceID + "\x00" + name))
	sid := append(bytes.Clone(sidMark), m.origin[0])
	sid = append(sid, hash[:sidLength-len(sid)]...)
	if e.Azure {
		return append(bytes.Clone(azurePrefix), sid...)
	}
	return sid
}

// loginOwner reads the SID of a login. It returns nil when the operator did not choose it. A resource
// other than the given one cannot be named, since the SID only has a hash.
func (e Engine) loginOwner(sid []byte, name, resourceID string) *mark {
	if e.Azure {
		var found bool
		if sid, found = bytes.CutPrefix(sid, azurePrefix); !found {
			return nil
		}
	}
	if len(sid) != sidLength || !bytes.HasPrefix(sid, sidMark) {
		return nil
	}
	origin, known := sidOrigins[sid[len(sidMark)]]
	if !known {
		return nil
	}
	own := Engine{}.loginSID(name, mark{origin, resourceID})
	if bytes.Equal(own, sid) {
		return &mark{origin, resourceID}
	}
	return &mark{origin: origin}
}

// entraSID returns the SID of an identity in Entra ID: its client ID, in the byte order that the server
// uses for a uniqueidentifier.
func entraSID(clientID string) ([]byte, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(clientID, "-", ""))
	if err != nil || len(id) != sidLength {
		return nil, fmt.Errorf("invalid client ID %q", clientID)
	}
	id[0], id[1], id[2], id[3] = id[3], id[2], id[1], id[0]
	id[4], id[5] = id[5], id[4]
	id[6], id[7] = id[7], id[6]
	return id, nil
}

// markDatabase records the owner of the current database.
func (c *conn) markDatabase(ctx context.Context, m mark, exists bool) error {
	procedure := `sys.sp_addextendedproperty`
	if exists {
		procedure = `sys.sp_updateextendedproperty`
	}
	if err := c.exec(ctx, `EXEC `+procedure+` @name = @p1, @value = @p2`, markName, m.String()); err != nil {
		return fmt.Errorf("recording the owner of the database: %w", err)
	}
	return nil
}

// markUser records the owner of a user in the current database.
func (c *conn) markUser(ctx context.Context, name string, m mark, exists bool) error {
	procedure := `sys.sp_addextendedproperty`
	if exists {
		procedure = `sys.sp_updateextendedproperty`
	}
	if err := c.exec(ctx, `EXEC `+procedure+` @name = @p1, @value = @p2, @level0type = 'USER', @level0name = @p3`,
		markName, m.String(), name); err != nil {
		return fmt.Errorf("recording the owner of user %q: %w", name, err)
	}
	return nil
}

// readDatabaseMark returns the raw property of the current database as well, since it may hold anything.
func (c *conn) readDatabaseMark(ctx context.Context) (value sql.NullString, err error) {
	err = c.queryRow(ctx, `SELECT CAST(value AS nvarchar(400)) FROM sys.extended_properties
		WHERE class = 0 AND name = @p1`, markName).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullString{}, nil
	}
	if err != nil {
		return value, fmt.Errorf("reading the owner of the database: %w", err)
	}
	value.Valid = true
	return value, nil
}
