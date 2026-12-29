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

package postgresql

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

func TestTokenNeedsVerifiedTLS(t *testing.T) {
	for _, config := range []*tls.Config{nil, {InsecureSkipVerify: true}} {
		_, err := Engine{}.Inspect(t.Context(), engine.Config{
			Endpoints: []engine.Endpoint{{Host: "localhost"}}, TLS: config, Token: "token",
		})
		if !errors.Is(err, engine.ErrConnection) || !strings.Contains(err.Error(), "verified certificate") {
			t.Errorf("got error %v", err)
		}
	}
}

// TestCloudAccount runs on a server at AWS or Azure, with a token of its admin. See the documentation.
func TestCloudAccount(t *testing.T) {
	host := os.Getenv("TEST_CLOUD_POSTGRES_HOST")
	if host == "" {
		t.Skip("TEST_CLOUD_POSTGRES_HOST is not set")
	}
	cfg := engine.Config{
		Endpoints: []engine.Endpoint{{Host: host}}, TLS: &tls.Config{MinVersion: tls.VersionTLS12},
		Username: os.Getenv("TEST_CLOUD_POSTGRES_USERNAME"), Token: os.Getenv("TEST_CLOUD_POSTGRES_TOKEN"), MaintenanceDatabase: "postgres",
	}
	if file := os.Getenv("TEST_CLOUD_POSTGRES_CA"); file != "" {
		pem, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		cfg.TLS.RootCAs = x509.NewCertPool()
		cfg.TLS.RootCAs.AppendCertsFromPEM(pem)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	e := Engine{}
	info, err := e.Inspect(t.Context(), cfg)
	must(err)
	t.Logf("%+v", info)
	db := engine.Database{Name: "edotest", ResourceID: "edotest", OwnerRole: "edotest_owner"}
	user := engine.User{Name: "edotest", ResourceID: "edotest",
		Access: []engine.DatabaseAccess{{Database: db.Name, OwnerRole: db.OwnerRole, Level: engine.AccessOwner}}}
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		if _, err := e.DropUsers(ctx, cfg, user.ResourceID, ""); err != nil {
			t.Errorf("drop the user edotest yourself: %v", err)
		}
		if dropped, err := e.DropDatabase(ctx, cfg, db); err != nil || !dropped {
			t.Errorf("drop the database edotest yourself: %v", err)
		}
	})
	login := cfg
	login.Username, login.Password, login.Token = user.Name, rand.Text(), ""
	login.MaintenanceDatabase = db.Name
	for range 2 {
		_, err = e.EnsureDatabase(t.Context(), cfg, db)
		must(err)
		_, err = e.EnsureUser(t.Context(), cfg, user)
		must(err)
		must(e.SetCredentials(t.Context(), cfg, user.Name, engine.Credentials{Password: login.Password}))
		must(e.CheckLogin(t.Context(), login))
	}
	// An identity is optional. Its token is too, since only that identity can get one.
	if user.Identity = (engine.Identity{AWSIAM: os.Getenv("TEST_CLOUD_POSTGRES_AWS_IAM") != "", EntraObjectID: os.Getenv("TEST_CLOUD_POSTGRES_OBJECT_ID")}); user.Identity == (engine.Identity{}) {
		return
	}
	withIdentity := login
	withIdentity.Password, withIdentity.Token = "", os.Getenv("TEST_CLOUD_POSTGRES_USER_TOKEN")
	for range 2 {
		_, err = e.EnsureUser(t.Context(), cfg, user)
		must(err)
		must(e.SetCredentials(t.Context(), cfg, user.Name, engine.Credentials{Identity: &user.Identity}))
		if err := e.CheckLogin(t.Context(), login); !errors.Is(err, engine.ErrAuthentication) {
			t.Errorf("logging in with the previous password: %v", err)
		}
		if withIdentity.Token != "" {
			must(e.CheckLogin(t.Context(), withIdentity))
		}
	}
	user.Identity = engine.Identity{}
	_, err = e.EnsureUser(t.Context(), cfg, user)
	must(err)
	must(e.SetCredentials(t.Context(), cfg, user.Name, engine.Credentials{Password: login.Password}))
	must(e.CheckLogin(t.Context(), login))
}
