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

// cosmosThroughput is how Cosmos DB describes the request units (RU/s) that a database provides.
type cosmosThroughput struct {
	Provisioned int64 `bson:"provisionedThroughput"`
	AutoScale   *struct {
		Max int64 `bson:"maxThroughput"`
	} `bson:"autoScaleSettings"`
}

func (t cosmosThroughput) matches(want engine.Throughput) bool {
	if t.AutoScale != nil {
		return want.AutoscaleMax > 0 && t.AutoScale.Max == want.AutoscaleMax
	}
	return want.Manual > 0 && t.Provisioned == want.Manual
}

// ensureCosmosDatabase creates a database, or changes its throughput, with commands that only exist on
// Cosmos DB. Without a wanted throughput, the current one is left alone.
func (c *client) ensureCosmosDatabase(ctx context.Context, name string, exists bool, want *engine.Throughput) error {
	if exists && want == nil {
		return nil
	}
	action := "CreateDatabase"
	var current cosmosThroughput
	if exists {
		if err := c.run(ctx, name, bson.D{{Key: "customAction", Value: "GetDatabase"}}, &current); err != nil {
			return fmt.Errorf("reading the throughput of the database: %w", err)
		}
		if current.matches(*want) {
			return nil
		}
		if current.Provisioned == 0 && current.AutoScale == nil {
			return fmt.Errorf("%w: the database was created without a throughput, and Cosmos DB does not allow adding one later",
				engine.ErrMismatch)
		}
		action = "UpdateDatabase"
	}
	command := bson.D{{Key: "customAction", Value: action}}
	switch {
	case want == nil:
	case want.AutoscaleMax > 0:
		command = append(command, bson.E{Key: "autoScaleSettings", Value: bson.D{{Key: "maxThroughput", Value: want.AutoscaleMax}}})
	default:
		command = append(command, bson.E{Key: "offerThroughput", Value: want.Manual})
	}
	err := c.run(ctx, name, command, nil)
	switch {
	case err == nil:
		return nil
	case !exists:
		return fmt.Errorf("creating database: %w", err)
	case (current.AutoScale != nil) != (want.AutoscaleMax > 0):
		return fmt.Errorf("%w: switching between manual throughput and autoscale may only be possible in the Azure portal: %w",
			engine.ErrMismatch, err)
	}
	return fmt.Errorf("changing the throughput of the database: %w", err)
}
