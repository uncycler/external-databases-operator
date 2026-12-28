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

package redis

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
	"github.com/uncycler/external-databases-operator/test/redisserver"
)

const password = redisserver.Password

// images to test, from TEST_REDIS_IMAGES (separated by spaces). The defaults have certificates on both
// products, and an older version without.
func images() []string {
	if v := strings.Fields(os.Getenv("TEST_REDIS_IMAGES")); len(v) > 0 {
		return v
	}
	return []string{"redis:7.4", "redis:8.12", "valkey/valkey:9.2"}
}

type fixture struct {
	*testing.T
	Engine
	image  string
	server *redisserver.Server
	cfg    engine.Config
}

func TestServers(t *testing.T) {
	tests := []struct {
		name string
		run  func(fixture)
	}{
		{"Inspect", testInspect},
		{"Ownership", testOwnership},
		{"Presets", testPresets},
		{"AdminCommands", testAdminCommands},
		{"Drift", testDrift},
		{"Passwords", testPasswords},
		{"Certificates", testCertificates},
		{"OpenDefaultUser", testOpenDefaultUser},
		{"DropUsers", testDropUsers},
		{"SeveralNodes", testSeveralNodes},
	}
	for _, image := range images() {
		t.Run(image, func(t *testing.T) {
			t.Parallel()
			server, err := redisserver.Start(t.Context(), image)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Stop() })
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					test.run(fixture{T: t, Engine: Engine{Valkey: server.Valkey}, image: image, server: server, cfg: engine.Config{
						Endpoints: []engine.Endpoint{{Host: server.Host, Port: server.Port}}, TLS: trust(server.CA),
						Username: redisserver.AdminUser, Password: password, ClientCertificates: server.ClientCertificates,
					}})
				})
			}
		})
	}
}

func trust(ca *pgserver.CA, certificates ...tls.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	return &tls.Config{RootCAs: roots, Certificates: certificates, MinVersion: tls.VersionTLS12}
}

func (f fixture) must(err error) {
	f.Helper()
	if err != nil {
		f.Fatal(err)
	}
}

func (f fixture) wantError(err, want error) {
	f.Helper()
	if !errors.Is(err, want) {
		f.Fatalf("got error %v, want %v", err, want)
	}
}

func (f fixture) refused(err error, what string) {
	f.Helper()
	if err == nil {
		f.Fatalf("%s must be refused", what)
	}
}

func (f fixture) root(args ...string) string {
	f.Helper()
	answer, err := f.server.Do(f.Context(), args...)
	f.must(err)
	return answer
}

func (f fixture) issue(ca *pgserver.CA, name string) *tls.Certificate {
	f.Helper()
	certPEM, keyPEM, err := ca.Issue(name)
	f.must(err)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	f.must(err)
	return &pair
}

func (f fixture) loginConfig(user, password string, certificate *tls.Certificate) engine.Config {
	cfg := f.cfg
	cfg.Username, cfg.Password, cfg.TLS = user, password, trust(f.server.CA)
	if certificate != nil {
		cfg.TLS = trust(f.server.CA, *certificate)
	}
	return cfg
}

func (f fixture) login(user, password string, certificate *tls.Certificate) error {
	return f.CheckLogin(f.Context(), f.loginConfig(user, password, certificate))
}

// user creates a user that logs in with the test password.
func (f fixture) user(user engine.User) engine.UserState {
	f.Helper()
	state, err := f.EnsureUser(f.Context(), f.cfg, user)
	f.must(err)
	f.must(f.SetCredentials(f.Context(), f.cfg, user.Name, engine.Credentials{Password: password}))
	return state
}

// session logs in with the test password. The result runs a command.
func (f fixture) session(user string) func(command string) error {
	f.Helper()
	c, err := open(f.Context(), f.loginConfig(user, password, nil), f.cfg.Endpoints[0])
	f.must(err)
	f.Cleanup(c.close)
	return func(command string) error {
		_, err := c.do(strings.Fields(command)...)
		return err
	}
}

func testInspect(f fixture) {
	otherCA, err := pgserver.NewCA()
	f.must(err)
	for _, test := range []struct {
		name    string
		change  func(*engine.Config)
		wrong   bool
		want    error
		missing string
	}{
		{name: "password", change: func(*engine.Config) {}},
		{name: "wrong password", change: func(c *engine.Config) { c.Password = "x" }, want: engine.ErrAuthentication},
		{name: "unknown user", change: func(c *engine.Config) { c.Username = "nobody" }, want: engine.ErrAuthentication},
		{name: "untrusted server", change: func(c *engine.Config) { c.TLS = trust(otherCA) }, want: engine.ErrConnection},
		{name: "wrong host name", change: func(c *engine.Config) {
			c.Endpoints = []engine.Endpoint{{Host: "127.0.0.1", Port: f.server.Port}}
		}, want: engine.ErrConnection},
		{name: "certificate of an unknown CA", change: func(c *engine.Config) {
			c.Username, c.Password = redisserver.CertAdminUser, ""
			c.TLS = trust(f.server.CA, *f.issue(otherCA, redisserver.CertAdminUser))
		}, want: engine.ErrAuthentication},
		{name: "limited", change: func(c *engine.Config) { c.Username = redisserver.LimitedUser }, missing: "ACL SETUSER"},
		{name: "wrong product", change: func(*engine.Config) {}, wrong: true, want: engine.ErrUnsupportedServer},
	} {
		f.Run(test.name, func(t *testing.T) {
			cfg := f.cfg
			test.change(&cfg)
			info, err := Engine{Valkey: f.Valkey != test.wrong}.Inspect(t.Context(), cfg)
			if !errors.Is(err, test.want) {
				t.Fatalf("got error %v, want %v", err, test.want)
			}
			if err != nil {
				return
			}
			if info.Version == "" || info.OpenDefaultUser || info.UsersLostOnRestart ||
				(len(info.MissingPrivileges) > 0) != (test.missing != "") ||
				(test.missing != "" && !slices.Contains(info.MissingPrivileges, test.missing)) {
				t.Errorf("unexpected result: %+v", info)
			}
		})
	}
	cfg := f.loginConfig(redisserver.CertAdminUser, "", f.issue(f.server.CA, redisserver.CertAdminUser))
	_, err = f.Inspect(f.Context(), cfg)
	if f.server.ClientCertificates {
		f.must(err)
	} else {
		f.wantError(err, engine.ErrAuthentication)
	}
}

func testOwnership(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "ns-app", ResourceID: "a"}
	state, err := f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	if state.Adopted {
		f.Error("a new user must not count as adopted")
	}
	f.refused(f.login("ns-app", "x", nil), "logging in before the user has credentials")
	f.must(f.SetCredentials(ctx, f.cfg, "ns-app", engine.Credentials{Password: "first"}))
	f.must(f.login("ns-app", "first", nil))
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.login("ns-app", "first", nil)) // a check keeps the password

	other := engine.User{Name: "ns-app", ResourceID: "b"}
	_, err = f.EnsureUser(ctx, f.cfg, other)
	f.wantError(err, engine.ErrAlreadyExists)
	other.Adopt = true
	state, err = f.EnsureUser(ctx, f.cfg, other)
	f.must(err)
	if state.Adopted {
		f.Error("the operator created this user")
	}
	user.PreviouslyOwned, user.Adopt = true, true
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrOwnershipLost)

	f.root("ACL", "SETUSER", "plain", "on", ">x", "~*", "+@all", "-@admin")
	f.root("ACL", "SETUSER", "boss", "on", ">x", "+@all")
	_, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c"})
	f.wantError(err, engine.ErrAlreadyExists)
	for range 2 {
		state, err = f.EnsureUser(ctx, f.cfg, engine.User{Name: "plain", ResourceID: "c", Adopt: true})
		f.must(err)
		if !state.Adopted {
			f.Error("the user existed before")
		}
	}
	for _, name := range []string{redisserver.AdminUser, redisserver.RootUser, defaultUser, "boss"} {
		_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: name, ResourceID: "d", Adopt: true})
		f.wantError(err, engine.ErrNotAllowed)
	}
}

func testPresets(f fixture) {
	f.root("SET", "other:key", "1")
	f.root("SET", "shop:key", "1")
	all := []struct {
		command string
		level   engine.AccessLevel // the weakest that allows it
	}{
		{"PING", engine.AccessReadOnly},
		{"HELLO 2", engine.AccessReadOnly},
		{"GET shop:key", engine.AccessReadOnly},
		{"SCAN 0", engine.AccessReadOnly},
		{"MULTI", engine.AccessReadOnly},
		{"DISCARD", engine.AccessReadOnly},
		{"SUBSCRIBE shop:events", engine.AccessReadOnly},
		{"UNSUBSCRIBE shop:events", engine.AccessReadOnly},
		{"SET shop:key 1", engine.AccessReadWrite},
		{"PUBLISH shop:events x", engine.AccessReadWrite},
		{"EVAL return(1) 0", engine.AccessReadWrite},
		{"XADD shop:stream * a b", engine.AccessReadWrite},
		{"KEYS shop:*", engine.AccessOwner},
		{"SORT shop:list", engine.AccessOwner},
	}
	never := []string{
		"GET other:key", "SET other:key 1", "PUBLISH other:events x", "FLUSHALL", "FLUSHDB", "CONFIG GET *", "ACL LIST",
		"SHUTDOWN", "LATENCY RESET", "MONITOR", "CLIENT LIST", "REPLICAOF NO ONE", "MODULE LIST", "SAVE", "SWAPDB 0 1",
	}
	for level, name := range map[engine.AccessLevel]string{
		engine.AccessReadOnly: "reader", engine.AccessReadWrite: "writer", engine.AccessOwner: "owner",
	} {
		f.user(engine.User{Name: name, ResourceID: name, Redis: &engine.RedisAccess{
			Level: level, Keys: []string{"shop:*"}, Channels: []string{"shop:*"},
		}})
		run := f.session(name)
		for _, test := range all {
			if err := run(test.command); hasCode(err, "NOPERM") != (level < test.level) || (err != nil && level >= test.level) {
				f.Errorf("%s: %s: %v", name, test.command, err)
			}
		}
		for _, command := range never {
			if err := run(command); !hasCode(err, "NOPERM") {
				f.Errorf("%s: %s must be refused, got %v", name, command, err)
			}
		}
	}

	f.user(engine.User{Name: "nothing", ResourceID: "nothing"})
	if err := f.session("nothing")("GET shop:key"); !hasCode(err, "NOPERM") {
		f.Errorf("a user without permissions: %v", err)
	}
	f.user(engine.User{Name: "all", ResourceID: "all", Redis: &engine.RedisAccess{
		Level: engine.AccessReadWrite, Keys: []string{"a", "*", "b"}, Channels: []string{"a", "*"},
	}})
	f.must(f.session("all")("SET other:key 1"))
}

func testAdminCommands(f fixture) {
	f.user(engine.User{Name: "tuned", ResourceID: "tuned", Redis: &engine.RedisAccess{
		Level: engine.AccessReadWrite, Keys: []string{"shop:*"},
		Commands: []string{"-eval", "+info", "+config", "+acl", "+@admin", "+shutdown"},
	}})
	run := f.session("tuned")
	f.must(run("INFO server"))
	for _, command := range []string{"EVAL return(1) 0", "CONFIG GET *", "ACL LIST", "ACL SETUSER tuned +@all", "SHUTDOWN"} {
		if err := run(command); !hasCode(err, "NOPERM") {
			f.Errorf("%s must be refused, got %v", command, err)
		}
	}
	f.user(engine.User{Name: "viewer", ResourceID: "viewer", Redis: &engine.RedisAccess{
		Level: engine.AccessReadOnly, Keys: []string{"shop:*"}, Commands: []string{"+set"},
	}})
	if err := f.session("viewer")("SET shop:key 1"); !hasCode(err, "NOPERM") {
		f.Errorf("ReadOnly must not change keys, whatever is added: %v", err)
	}
	_, err := f.EnsureUser(f.Context(), f.cfg, engine.User{Name: "tuned", ResourceID: "tuned", Redis: &engine.RedisAccess{
		Level: engine.AccessReadWrite, Keys: []string{"shop:*"}, Commands: []string{"+nonsense"},
	}})
	f.refused(err, "an unknown command")
	f.must(run("SET shop:key 1")) // nothing was changed
}

func testDrift(f fixture) {
	ctx := f.Context()
	user := engine.User{Name: "drift", ResourceID: "drift", Redis: &engine.RedisAccess{
		Level: engine.AccessReadWrite, Keys: []string{"shop:*"}, Channels: []string{"shop:*"},
	}}
	f.user(user)
	describe := func() string { return f.root("ACL", "GETUSER", "drift") }
	before := describe()
	for _, change := range []string{
		"+@all", "allkeys", "~other:*", "&other:*", "nopass", "-get", "resetkeys", "(+@all ~*)", "clearselectors",
	} {
		f.root("ACL", "SETUSER", "drift", change)
		if describe() == before {
			f.Fatalf("%s had no effect", change)
		}
		if change == "clearselectors" {
			// Without its marker, the user belongs to nobody.
			_, err := f.EnsureUser(ctx, f.cfg, user)
			f.wantError(err, engine.ErrAlreadyExists)
			return
		}
		_, err := f.EnsureUser(ctx, f.cfg, user)
		f.must(err)
		f.must(f.SetCredentials(ctx, f.cfg, "drift", engine.Credentials{Password: password}))
		if after := describe(); after != before {
			f.Errorf("%s was not reverted: %s", change, after)
		}
	}
}

func testPasswords(f fixture) {
	ctx := f.Context()
	_, err := f.EnsureUser(ctx, f.cfg, engine.User{Name: "pw", ResourceID: "pw"})
	f.must(err)
	set := func(password string, keep bool) {
		f.Helper()
		f.must(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{Password: password, KeepOldPassword: keep}))
	}
	set("first", false)
	set("second", true)
	f.must(f.login("pw", "first", nil))
	f.must(f.login("pw", "second", nil))
	set("third", true)
	f.refused(f.login("pw", "first", nil), "the password before the previous one")
	f.must(f.login("pw", "second", nil))

	f.root("ACL", "SETUSER", "pw", ">added-by-hand")
	f.must(f.ForgetOldPassword(ctx, f.cfg, "pw", "third"))
	f.must(f.login("pw", "third", nil))
	for _, old := range []string{"second", "added-by-hand"} {
		f.refused(f.login("pw", old, nil), "a password that was forgotten")
	}
	set("fourth", false)
	f.refused(f.login("pw", "third", nil), "the previous password after a change that keeps none")
	f.refused(f.SetCredentials(ctx, f.cfg, "pw", engine.Credentials{}), "an empty password")

	f.root("ACL", "LOAD") // like a restart
	f.must(f.login("pw", "fourth", nil))
}

func testCertificates(f fixture) {
	ctx := f.Context()
	f.user(engine.User{Name: "ns-cert", ResourceID: "cert"})
	certificate := f.issue(f.server.CA, "ns-cert")
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cert", engine.Credentials{Certificate: certificate.Leaf}))
	f.refused(f.login("ns-cert", password, nil), "the previous password")
	if !f.server.ClientCertificates {
		// The server accepts the certificate, but does not look at the name.
		f.root("ACL", "SETUSER", defaultUser, "on", "nopass", "+@all")
		defer f.root("ACL", "SETUSER", defaultUser, "off", "resetpass", "-@all")
		err := f.login("ns-cert", "", certificate)
		f.wantError(err, engine.ErrAuthentication)
		if !strings.Contains(err.Error(), "Redis 8.6") {
			f.Errorf("the error does not explain what is needed: %v", err)
		}
		return
	}
	f.must(f.login("ns-cert", "", certificate))
	f.must(f.login("ns-cert", "", f.issue(f.server.NextCA, "ns-cert")))
	for what, login := range map[string]error{
		"no certificate":                  f.login("ns-cert", "", nil),
		"the certificate of another user": f.login("ns-cert", "", f.issue(f.server.CA, "ns-other")),
	} {
		f.refused(login, what)
	}

	f.root("ACL", "SETUSER", "ns-cert", "nopass")
	f.must(f.login("ns-cert", "anything", nil))
	f.must(f.SetCredentials(ctx, f.cfg, "ns-cert", engine.Credentials{Certificate: certificate.Leaf}))
	f.refused(f.login("ns-cert", "anything", nil), "any password after the user was repaired")
	f.must(f.login("ns-cert", "", certificate))

	f.root("ACL", "SETUSER", "ns-cert", "off")
	f.refused(f.login("ns-cert", "", certificate), "the certificate of a blocked user")
}

func testOpenDefaultUser(f fixture) {
	f.root("ACL", "SETUSER", defaultUser, "on", "nopass", "~*", "+@all")
	defer f.root("ACL", "SETUSER", defaultUser, "off", "resetpass", "resetkeys", "-@all")
	user := engine.User{Name: "late", ResourceID: "late"}

	cfg := f.cfg
	cfg.ClientCertificates = true
	_, err := f.Inspect(f.Context(), cfg)
	f.wantError(err, engine.ErrUnsupportedServer)
	_, err = f.EnsureUser(f.Context(), cfg, user)
	f.wantError(err, engine.ErrUnsupportedServer)

	cfg.ClientCertificates = false
	info, err := f.Inspect(f.Context(), cfg)
	f.must(err)
	if !info.OpenDefaultUser {
		f.Error("the open default user was not reported")
	}
	_, err = f.EnsureUser(f.Context(), cfg, user)
	f.must(err)

	cfg.ClientCertificates = true
	f.root("ACL", "SETUSER", defaultUser, "resetpass", ">secret")
	_, err = f.Inspect(f.Context(), cfg)
	f.must(err)
}

func testDropUsers(f fixture) {
	ctx := f.Context()
	access := &engine.RedisAccess{Level: engine.AccessReadWrite, Keys: []string{"stay:*"}}
	for _, name := range []string{"old", "new"} {
		f.user(engine.User{Name: name, ResourceID: "both", Redis: access})
	}
	f.user(engine.User{Name: "bystander", ResourceID: "both-of-us"})
	run := f.session("old")
	f.must(run("SET stay:key 1"))
	dropped, err := f.DropUsers(ctx, f.cfg, "both", "new")
	f.must(err)
	if !slices.Equal(dropped, []string{"old"}) {
		f.Errorf("dropped %q", dropped)
	}
	f.refused(run("PING"), "using a session of a dropped user")
	if got := f.root("GET", "stay:key"); got != "1" {
		f.Errorf("the key is gone: %q", got)
	}
	for _, want := range [][]string{{"new"}, nil} {
		dropped, err = f.DropUsers(ctx, f.cfg, "both", "")
		f.must(err)
		if !slices.Equal(dropped, want) {
			f.Errorf("dropped %q, want %q", dropped, want)
		}
	}
	f.root("ACL", "LOAD") // like a restart
	f.refused(f.login("new", password, nil), "a dropped user after a restart")
	f.must(f.login("bystander", password, nil))
}

func testSeveralNodes(f fixture) {
	ctx := f.Context()
	peer, err := f.server.StartPeer(ctx, f.image)
	f.must(err)
	f.Cleanup(func() { _ = peer.Stop() })
	single := f.cfg.Endpoints[0]
	other := engine.Endpoint{Host: peer.Host, Port: peer.Port}
	f.cfg.Endpoints = []engine.Endpoint{single, other}
	user := engine.User{Name: "multi", ResourceID: "multi"}
	f.user(user)
	f.must(f.login("multi", password, nil))

	// One node lost its users during the overlap of two passwords.
	f.must(f.SetCredentials(ctx, f.cfg, "multi", engine.Credentials{Password: "second", KeepOldPassword: true}))
	_, err = peer.Do(ctx, "ACL", "DELUSER", "multi")
	f.must(err)
	f.wantError(f.login("multi", "second", nil), engine.ErrAuthentication)
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.must(err)
	f.must(f.SetCredentials(ctx, f.cfg, "multi", engine.Credentials{Password: "second"}))
	f.must(f.login("multi", "second", nil))
	onFirst := f
	onFirst.cfg.Endpoints = []engine.Endpoint{single}
	f.must(onFirst.login("multi", password, nil)) // the other node was left alone

	// A node that is down is reported, and the others are still updated.
	f.must(peer.Stop())
	user.Redis = &engine.RedisAccess{Level: engine.AccessReadOnly, Keys: []string{"shop:*"}}
	_, err = f.EnsureUser(ctx, f.cfg, user)
	f.wantError(err, engine.ErrConnection)
	f.must(f.session("multi")("GET shop:key"))
	_, err = f.DropUsers(ctx, f.cfg, "multi", "")
	f.wantError(err, engine.ErrConnection)
	f.refused(onFirst.login("multi", password, nil), "a dropped user")
}

// Something that is not a Redis server must not confuse the client.
func TestInvalidAnswers(t *testing.T) {
	for _, answer := range []string{"HTTP/1.1 400 Bad Request\r\n", "\r\n", "$99999999999\r\n", "*x\r\n", "$5\r\nab", ""} {
		client, server := net.Pipe()
		go func() {
			_, _ = server.Read(make([]byte, 1024))
			_, _ = server.Write([]byte(answer))
			_ = server.Close()
		}()
		c := &conn{Conn: client, reader: bufio.NewReader(client)}
		if _, err := c.do("PING"); !errors.Is(err, engine.ErrConnection) {
			t.Errorf("%q: got error %v", answer, err)
		}
	}
}

func TestVersions(t *testing.T) {
	for _, test := range []struct {
		redis, valkey     string
		asRedis, asValkey bool
	}{
		{"7.4.12", "", true, false}, {"8.12.2", "", true, false}, {"6.2.24", "", false, false},
		{"7.2.4", "9.2.2", false, true},
	} {
		_, redisErr := Engine{}.checkVersion(test.redis, test.valkey)
		_, valkeyErr := Engine{Valkey: true}.checkVersion(test.redis, test.valkey)
		if (redisErr == nil) != test.asRedis || (valkeyErr == nil) != test.asValkey {
			t.Errorf("%+v: %v, %v", test, redisErr, valkeyErr)
		}
	}
}
