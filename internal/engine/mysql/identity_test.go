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
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/mysqlserver"
)

// azureProxy passes everything to a server, except for the statements that only Azure has. created counts
// the accounts that it made for identities.
type azureProxy struct {
	net.Listener
	server  string
	created atomic.Int32
}

func (p *azureProxy) run() {
	for {
		client, err := p.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = client.Close() }()
			server, err := net.Dial("tcp", p.server)
			if err != nil {
				return
			}
			defer func() { _ = server.Close() }()
			go func() { _, _ = io.Copy(client, server) }()
			for {
				header := make([]byte, 4)
				if _, err := io.ReadFull(client, header); err != nil {
					return
				}
				payload := make([]byte, int(header[0])|int(header[1])<<8|int(header[2])<<16)
				if _, err := io.ReadFull(client, payload); err != nil {
					return
				}
				if header[3] == 0 && len(payload) > 0 && payload[0] == 3 {
					payload = append([]byte{3}, p.translate(string(payload[1:]))...)
					header[0], header[1], header[2] = byte(len(payload)), byte(len(payload)>>8), byte(len(payload)>>16)
				}
				if _, err := server.Write(append(header, payload...)); err != nil {
					return
				}
			}
		}()
	}
}

func (p *azureProxy) translate(statement string) string {
	if setting, ok := strings.CutPrefix(statement, "SET aad_auth_validate_oids_in_tenant = "); ok {
		return "SET @validate = '" + setting + "'"
	}
	if account, ok := strings.CutPrefix(statement, "CREATE AADUSER "); ok {
		p.created.Add(1)
		name, id, _ := strings.Cut(account, " IDENTIFIED BY ")
		return "CREATE USER " + name + " IDENTIFIED WITH aad_auth AS " + id
	}
	return statement
}

func (f fixture) identify(cfg engine.Config, user engine.User) {
	f.Helper()
	_, err := f.EnsureUser(f.Context(), cfg, user)
	f.must(err)
	f.must(f.SetCredentials(f.Context(), cfg, user.Name, engine.Credentials{Identity: &user.Identity}))
}

// loginWithToken also makes sure that the user has its permissions.
func (f fixture) loginWithToken(user, table string) error {
	cfg := f.cfg
	cfg.Username, cfg.Password, cfg.Token = user, "", mysqlserver.Token
	c, err := f.connect(f.Context(), cfg)
	if err != nil {
		return err
	}
	defer c.close()
	_, err = c.ExecContext(f.Context(), "SELECT * FROM "+table)
	return err
}

func testAWSIAM(f fixture) {
	ctx := f.Context()
	f.database("iam")
	f.must(f.server.Exec(ctx, "CREATE TABLE iam.t (i INT)"))
	user := engine.User{Name: "ns-iam", ResourceID: "iam",
		Access: []engine.DatabaseAccess{{Database: "iam", Level: engine.AccessReadOnly}}}
	withIdentity := user
	withIdentity.AWSIAM = true
	const account = "COUNT(*) = 1 FROM mysql.user WHERE user = 'ns-iam' AND plugin = 'AWSAuthenticationPlugin' " +
		"AND authentication_string = 'RDS' AND ssl_type = 'ANY'"
	check := func() {
		f.Helper()
		f.must(f.loginWithToken(user.Name, "iam.t"))
		if !f.isTrue(account) {
			f.Error("the account is not as documented by AWS")
		}
		f.refused(f.login(user.Name, mysqlserver.Password, nil), "a password")
	}
	_, err := f.EnsureUser(ctx, f.cfg, withIdentity)
	f.must(err)
	f.refused(f.loginWithToken(user.Name, "iam.t"), "a user before it gets its credentials")
	f.identify(f.cfg, withIdentity)
	check()

	f.must(f.server.Exec(ctx, "ALTER USER `ns-iam` REQUIRE X509 ACCOUNT LOCK"))
	f.identify(f.cfg, withIdentity)
	check()

	f.user(user)
	f.must(f.login(user.Name, mysqlserver.Password, nil))
	f.refused(f.loginWithToken(user.Name, "iam.t"), "a token after the move to a password")
	f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: "second", KeepOldPassword: true}))
	f.identify(f.cfg, withIdentity)
	check()
	f.refused(f.login(user.Name, "second", nil), "the last password")
	if !f.MariaDB && f.isTrue("JSON_EXTRACT(user_attributes, '$.additional_password') IS NOT NULL FROM mysql.user WHERE user = 'ns-iam'") {
		f.Error("the account still has its old password")
	}
	// What is there now is no password to keep.
	f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Password: "third", KeepOldPassword: true}))
	f.must(f.login(user.Name, "third", nil))
	f.identify(f.cfg, withIdentity)

	certificate := f.issue(f.server.CA, user.Name)
	f.must(f.SetCredentials(ctx, f.cfg, user.Name, engine.Credentials{Certificate: certificate.Leaf}))
	f.must(f.login(user.Name, "", certificate))
	f.refused(f.loginWithToken(user.Name, "iam.t"), "a token after the move to a certificate")
}

func testEntraID(f fixture) {
	const first, second = "00112233-4455-6677-8899-aabbccddeeff", "10112233-4455-6677-8899-aabbccddeeff"
	if f.MariaDB {
		f.Skip("Azure has no MariaDB")
	}
	ctx := f.Context()
	f.database("entra")
	f.must(f.server.Exec(ctx, "CREATE TABLE entra.t (i INT)"))
	user := engine.User{Name: "ns-entra", ResourceID: "entra",
		Access: []engine.DatabaseAccess{{Database: "entra", Level: engine.AccessReadOnly}}}
	withIdentity := user
	withIdentity.EntraClientID = first
	f.user(user)
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "nowhere", ResourceID: "nowhere", Identity: withIdentity.Identity})
	if err == nil || !strings.Contains(err.Error(), "only a Microsoft Entra admin") {
		f.Errorf("got error %v", err)
	}

	listener, err := net.Listen("tcp", "localhost:0")
	f.must(err)
	proxy := &azureProxy{Listener: listener, server: net.JoinHostPort(f.server.Host, strconv.Itoa(int(f.server.Port)))}
	go proxy.run()
	f.Cleanup(func() { _ = listener.Close() })
	azure := f.cfg
	azure.Endpoints = []engine.Endpoint{{Host: "localhost", Port: int32(listener.Addr().(*net.TCPAddr).Port)}}
	azure.TLS, azure.Username = nil, mysqlserver.RootUser // the proxy reads the statements
	check := func(id string, created int32) {
		f.Helper()
		f.must(f.loginWithToken(user.Name, "entra.t"))
		f.refused(f.login(user.Name, mysqlserver.Password, nil), "a password")
		if !f.isTrue("COUNT(*) = 1 FROM mysql.user WHERE user = 'ns-entra' AND plugin = 'aad_auth' AND authentication_string = '" + id + "'") {
			f.Errorf("the account is not for %s", id)
		}
		if n := proxy.created.Load(); n != created {
			f.Errorf("created %d accounts, want %d", n, created)
		}
	}
	for range 2 {
		f.identify(azure, withIdentity)
		check(first, 1)
	}
	f.must(f.server.Exec(ctx, "ALTER USER `ns-entra` ACCOUNT LOCK"))
	f.identify(azure, withIdentity)
	check(first, 1)
	withIdentity.EntraClientID = second
	f.identify(azure, withIdentity)
	check(second, 2)
	f.must(f.server.Exec(ctx, "ALTER USER `ns-entra` IDENTIFIED WITH caching_sha2_password BY '"+mysqlserver.Password+"'"))
	f.identify(azure, withIdentity)
	check(second, 3)

	recorded := "COUNT(*) = 1 FROM " + ledgerTable + " WHERE kind = 'identity' AND name = 'ns-entra'"
	if !f.isTrue(recorded) {
		f.Error("the identity is not recorded")
	}
	f.must(f.server.Exec(ctx, "ALTER USER `ns-entra` COMMENT 'made for the identity'"))
	for range 2 {
		f.user(user)
		f.must(f.login(user.Name, mysqlserver.Password, nil))
		f.refused(f.loginWithToken(user.Name, "entra.t"), "a token after the move to a password")
	}
	if f.isTrue(recorded) {
		f.Error("the identity is still recorded")
	}
	if f.isTrue("COUNT(*) > 0 FROM information_schema.user_attributes WHERE user = 'ns-entra' AND attribute IS NOT NULL") {
		f.Error("the account was changed, which Azure may not allow, and not created again")
	}

	f.identify(azure, withIdentity)
	check(second, 4)
	_, err = f.DropUsers(ctx, f.cfg, user.ResourceID, "")
	f.must(err)
	if f.isTrue(recorded) {
		f.Error("the identity of a dropped user is still recorded")
	}
}

func TestAWSIAMNotTurnedOn(t *testing.T) {
	t.Parallel()
	server, err := mysqlserver.Start(t.Context(), images()[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Stop() })
	f := fixture{T: t, Engine: Engine{MariaDB: server.MariaDB}, server: server, cfg: engine.Config{
		Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}},
		TLS:       trust(server.CA), Username: mysqlserver.AdminUser, Password: mysqlserver.Password,
	}}
	iam := engine.Identity{AWSIAM: true}
	_, err = f.EnsureUser(t.Context(), f.cfg, engine.User{Name: "new", ResourceID: "new", Identity: iam})
	f.wantError(err, engine.ErrUnsupportedServer)
	if server.MariaDB {
		f.cfg.PasswordPlugin = pluginEd25519
	}
	f.user(engine.User{Name: "existing", ResourceID: "existing"})
	f.wantError(f.SetCredentials(t.Context(), f.cfg, "existing", engine.Credentials{Identity: &iam}), engine.ErrUnsupportedServer)
	f.must(f.login("existing", mysqlserver.Password, nil))
}
