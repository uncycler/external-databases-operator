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
	"fmt"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	// ledgerDatabase records what the operator owns. A database that is still empty does not exist on the
	// server, and the cloud services do not let users carry a note.
	ledgerDatabase   = "external_databases_operator"
	ledgerCollection = "owned"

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

// record is an entry of the ledger. It is written before the object is created or changed, so ownership
// survives a crash at any point, and does not depend on the status of the Kubernetes resource.
type record struct {
	// ID makes sure that an object has one owner.
	ID         string `bson:"_id"`
	Kind       string `bson:"kind"`
	Name       string `bson:"name"`
	ResourceID string `bson:"resourceId"`
	Origin     string `bson:"origin"`
}

func recordID(kind, name string) string { return kind + ":" + name }

func (c *client) findRecords(ctx context.Context, filter bson.D) ([]record, error) {
	var answer struct {
		Cursor struct {
			Records []record `bson:"firstBatch"`
		} `bson:"cursor"`
	}
	err := c.run(ctx, ledgerDatabase, bson.D{
		{Key: "find", Value: ledgerCollection}, {Key: "filter", Value: filter},
		{Key: "batchSize", Value: 1000}, {Key: "singleBatch", Value: true},
	}, &answer)
	if hasCode(err, codeNamespaceNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the database %s, which records what the operator owns: %w", ledgerDatabase, err)
	}
	return answer.Cursor.Records, nil
}

// readRecord returns nil when nobody owns the object.
func (c *client) readRecord(ctx context.Context, kind, name string) (*record, error) {
	records, err := c.findRecords(ctx, bson.D{{Key: "_id", Value: recordID(kind, name)}})
	if err != nil || len(records) == 0 {
		return nil, err
	}
	return &records[0], nil
}

// planRecord decides whether a resource may manage an object, and returns the record it must have.
func planRecord(o object, current *record) (record, error) {
	want := record{
		ID: recordID(o.kind, o.name), Kind: o.kind, Name: o.name, ResourceID: o.resourceID, Origin: originCreated,
	}
	switch {
	case current != nil && current.ResourceID == o.resourceID:
		if o.exists {
			want.Origin = current.Origin
		}
		return want, nil
	case current != nil && o.previouslyOwned:
		return want, fmt.Errorf("%s %q is %w (ID %s)", o.kind, o.name, engine.ErrOwnershipLost, current.ResourceID)
	case !o.adopt && (o.exists || current != nil):
		return want, fmt.Errorf("%s %q %w", o.kind, o.name, engine.ErrAlreadyExists)
	case o.exists && current != nil:
		want.Origin = current.Origin
	case o.exists:
		want.Origin = originAdopted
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
	if current != nil && *current == want {
		return want, nil
	}
	taken := fmt.Errorf("%s %q %w, because another resource just took it", o.kind, o.name, engine.ErrAlreadyExists)
	if current == nil {
		_, err = c.write(ctx, "insert", bson.E{Key: "documents", Value: bson.A{want}})
		if hasCode(err, codeDuplicateKey) {
			return record{}, taken
		}
	} else {
		var changed int
		// Only from the owner that was read, in case another resource is doing the same.
		changed, err = c.write(ctx, "update", bson.E{Key: "updates", Value: bson.A{bson.D{
			{Key: "q", Value: bson.D{{Key: "_id", Value: want.ID}, {Key: "resourceId", Value: current.ResourceID}}},
			{Key: "u", Value: bson.D{{Key: "$set", Value: bson.D{
				{Key: "resourceId", Value: want.ResourceID}, {Key: "origin", Value: want.Origin},
			}}}},
		}}})
		if err == nil && changed == 0 {
			return record{}, taken
		}
	}
	if err != nil {
		return record{}, fmt.Errorf("recording the owner of %s %q: %w", o.kind, o.name, err)
	}
	return want, nil
}

// release forgets an object that a resource owns.
func (c *client) release(ctx context.Context, kind, name, resourceID string) error {
	_, err := c.write(ctx, "delete", bson.E{Key: "deletes", Value: bson.A{bson.D{
		{Key: "q", Value: bson.D{{Key: "_id", Value: recordID(kind, name)}, {Key: "resourceId", Value: resourceID}}},
		{Key: "limit", Value: 1},
	}}})
	if err != nil {
		return fmt.Errorf("releasing %s %q: %w", kind, name, err)
	}
	return nil
}

// write changes the ledger, and returns how many records matched.
func (c *client) write(ctx context.Context, command string, change bson.E) (int, error) {
	var answer struct {
		Matched int `bson:"n"`
	}
	err := c.run(ctx, ledgerDatabase, bson.D{{Key: command, Value: ledgerCollection}, change}, &answer)
	return answer.Matched, err
}
