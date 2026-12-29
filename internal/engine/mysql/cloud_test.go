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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/uncycler/external-databases-operator/internal/engine"
	"github.com/uncycler/external-databases-operator/test/pgserver"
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
	host := os.Getenv("TEST_CLOUD_MYSQL_HOST")
	if host == "" {
		t.Skip("TEST_CLOUD_MYSQL_HOST is not set")
	}
	cfg := engine.Config{
		Endpoints: []engine.Endpoint{{Host: host}}, TLS: &tls.Config{MinVersion: tls.VersionTLS12},
		Username: os.Getenv("TEST_CLOUD_MYSQL_USERNAME"), Token: os.Getenv("TEST_CLOUD_MYSQL_TOKEN"),
	}
	if file := os.Getenv("TEST_CLOUD_MYSQL_CA"); file != "" {
		pem, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		cfg.TLS.RootCAs = x509.NewCertPool()
		cfg.TLS.RootCAs.AppendCertsFromPEM(pem)
	}
	if cfg.PasswordPlugin = ""; os.Getenv("TEST_CLOUD_MYSQL_MARIADB") != "" {
		cfg.PasswordPlugin = pluginNative
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	e := Engine{MariaDB: os.Getenv("TEST_CLOUD_MYSQL_MARIADB") != ""}
	info, err := e.Inspect(t.Context(), cfg)
	must(err)
	t.Logf("%+v", info)
	db := engine.Database{Name: "edotest", ResourceID: "edotest"}
	user := engine.User{Name: "edotest", ResourceID: "edotest",
		Access: []engine.DatabaseAccess{{Database: db.Name, Level: engine.AccessOwner}}}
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
	for range 2 {
		_, err = e.EnsureDatabase(t.Context(), cfg, db)
		must(err)
		_, err = e.EnsureUser(t.Context(), cfg, user)
		must(err)
		must(e.SetCredentials(t.Context(), cfg, user.Name, engine.Credentials{Password: login.Password}))
		must(e.CheckLogin(t.Context(), login))
	}
	// An identity is optional. Its token is too, since only that identity can get one.
	if user.Identity = (engine.Identity{AWSIAM: os.Getenv("TEST_CLOUD_MYSQL_AWS_IAM") != "", EntraClientID: os.Getenv("TEST_CLOUD_MYSQL_CLIENT_ID")}); user.Identity == (engine.Identity{}) {
		return
	}
	withIdentity := login
	withIdentity.Password, withIdentity.Token = "", os.Getenv("TEST_CLOUD_MYSQL_USER_TOKEN")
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

// askForClearText is a server that wants the password as it is, like those of AWS and Azure. It returns
// what the client sent.
func askForClearText(conn net.Conn, config *tls.Config) (string, error) {
	packet := func(c net.Conn, sequence byte, payload string) error {
		_, err := c.Write(append([]byte{byte(len(payload)), byte(len(payload) >> 8), 0, sequence}, payload...))
		return err
	}
	read := func(c net.Conn) (string, error) {
		header := make([]byte, 4)
		if _, err := io.ReadFull(c, header); err != nil {
			return "", err
		}
		payload := make([]byte, int(header[0])|int(header[1])<<8)
		_, err := io.ReadFull(c, payload)
		return string(payload), err
	}
	const plugin = "mysql_native_password\x00"
	// Protocol 4.1, TLS, secure connections and plugins.
	greeting := "\x0a8.4.0\x00" + "\x01\x00\x00\x00" + "12345678\x00" + "\x08\x8a" + "\x2d\x02\x00" + "\x08\x00" + "\x15" +
		strings.Repeat("\x00", 10) + "123456789012\x00" + plugin
	if err := packet(conn, 0, greeting); err != nil {
		return "", err
	}
	if _, err := read(conn); err != nil { // the request for TLS
		return "", err
	}
	secure := tls.Server(conn, config)
	if _, err := read(secure); err != nil { // the user, and a hash
		return "", err
	}
	if err := packet(secure, 3, "\xfemysql_clear_password\x00"); err != nil {
		return "", err
	}
	sent, err := read(secure)
	if err != nil {
		return "", err
	}
	return sent, packet(secure, 5, "\xff\x15\x04#28000Access denied")
}

func TestClearText(t *testing.T) {
	ca, err := pgserver.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.Issue("localhost")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.PEM)
	listener, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	login := func(password, token string) (string, error) {
		sent := make(chan string, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				sent <- err.Error()
				return
			}
			defer func() { _ = conn.Close() }()
			value, _ := askForClearText(conn, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
			sent <- value
		}()
		err := Engine{}.CheckLogin(t.Context(), engine.Config{
			Endpoints: []engine.Endpoint{{Host: "localhost", Port: int32(listener.Addr().(*net.TCPAddr).Port)}},
			TLS:       &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, Username: "operator", Password: password, Token: token,
		})
		return <-sent, err
	}
	token := strings.Repeat("token", 400)
	if sent, err := login("", token); sent != token+"\x00" || !errors.Is(err, engine.ErrAuthentication) {
		t.Errorf("the server got %q, and the client %v", sent, err)
	}
	if sent, err := login("password", ""); sent != "" || err == nil {
		t.Errorf("the server got %q, and the client %v", sent, err)
	}
}
