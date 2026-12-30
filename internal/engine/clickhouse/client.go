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
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort      = 8443
	defaultPlainPort = 8123
	// maxAnswer protects against a server that is something else than it claims.
	maxAnswer = 64 << 20
	// clusterTimeout is how long the nodes of a cluster get for one change, in seconds.
	clusterTimeout = "20"

	codeDatabaseExists   = 82
	codeUnknownUser      = 192
	codeWrongPassword    = 193
	codeRequiredPassword = 194
	codeAddressRefused   = 195
	codeEntityExists     = 493
	codeAccessDenied     = 497
	codeLoginFailed      = 516
	codeHasDependents    = 630
	codeNothingToKill    = 785
)

// serverError is an answer that says the request failed.
type serverError struct {
	// code is that of ClickHouse, or 0 when the answer has none.
	code   int
	status int
	reason string
}

func (e *serverError) Error() string {
	if e.code != 0 {
		return fmt.Sprintf("%s (code %d)", e.reason, e.code)
	}
	return fmt.Sprintf("%s (HTTP %d)", e.reason, e.status)
}

func hasCode(err error, codes ...int) bool {
	answer, ok := errors.AsType[*serverError](err)
	return ok && slices.Contains(codes, answer.code)
}

// client is a logged in user.
type client struct {
	http     *http.Client
	base     string
	username string
	password string
	version  string
	// cluster is empty when only one node is managed.
	cluster string
	// sharedUsers is set when the nodes share their users through ClickHouse Keeper.
	sharedUsers bool
	// writable lists the storages whose users can be changed.
	writable []string
	// privileges has the parts of each group of privileges.
	privileges map[string][]string
}

func (c *client) close() { c.http.CloseIdleConnections() }

// send runs a statement, and returns the answer.
func (c *client) send(ctx context.Context, statement string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base, strings.NewReader(statement))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	request.Header.Set("X-ClickHouse-User", c.username)
	if c.password != "" {
		request.Header.Set("X-ClickHouse-Key", c.password)
	} else {
		request.Header.Set("X-ClickHouse-SSL-Certificate-Auth", "on")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, networkError(err)
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return nil, networkError(err)
	}
	code, _ := strconv.Atoi(response.Header.Get("X-ClickHouse-Exception-Code"))
	if code != 0 || response.StatusCode != http.StatusOK {
		return nil, &serverError{code: code, status: response.StatusCode, reason: reason(answer, response.Status)}
	}
	return answer, nil
}

// reason shortens the message of the server, which repeats itself and its version.
func reason(answer []byte, status string) string {
	var wrapped struct{ Exception string }
	text := string(answer)
	if json.Unmarshal(answer, &wrapped) == nil {
		text = wrapped.Exception // when the statement asked for JSON
	}
	text, _, _ = strings.Cut(strings.TrimSpace(text), "\n")
	if !strings.HasPrefix(text, "Code: ") {
		return status // a page of a proxy, or nothing
	}
	if _, after, found := strings.Cut(text, "DB::Exception: "); found {
		text = after
	}
	text, _, _ = strings.Cut(text, " (version ")
	const longest = 600
	if len(text) > longest {
		text = strings.ToValidUTF8(text[:longest], "") + "..."
	}
	return text
}

func (c *client) exec(ctx context.Context, statement string) error {
	_, err := c.send(ctx, statement)
	return err
}

// rows runs a query, and decodes each row by the names of its columns.
func rows[T any](ctx context.Context, c *client, query string) ([]T, error) {
	answer, err := c.send(ctx, query+` FORMAT JSONEachRow`)
	if err != nil {
		return nil, err
	}
	var result []T
	decoder := json.NewDecoder(strings.NewReader(string(answer)))
	for {
		var row T
		err := decoder.Decode(&row)
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the server did not answer like ClickHouse: %w", engine.ErrUnsupportedServer, err)
		}
		result = append(result, row)
	}
}

// networkError classifies an error of the connection. With TLS 1.3, a refused client certificate only
// shows up as an alert sent by the server.
func networkError(err error) error {
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Op == "remote error" {
		return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	}
	if _, ok := errors.AsType[tls.AlertError](err); ok {
		return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	}
	return fmt.Errorf("%w: %w", engine.ErrConnection, err)
}

// login opens a session, and makes sure that the server took the client for the right user.
func login(ctx context.Context, cfg engine.Config, settings url.Values) (*client, error) {
	if len(cfg.Endpoints) != 1 {
		return nil, fmt.Errorf("%w: exactly one endpoint is needed, got %d", engine.ErrConnection, len(cfg.Endpoints))
	}
	endpoint := cfg.Endpoints[0]
	address := url.URL{Scheme: "http", Path: "/", RawQuery: settings.Encode()}
	port := cmp.Or(endpoint.Port, defaultPlainPort)
	// No proxy from the environment, since it would see everything when TLS is disabled.
	transport := &http.Transport{}
	if cfg.TLS != nil {
		address.Scheme = "https"
		port = cmp.Or(endpoint.Port, defaultPort)
		transport.TLSClientConfig = cfg.TLS.Clone()
	}
	address.Host = net.JoinHostPort(endpoint.Host, strconv.Itoa(int(port)))
	c := &client{
		http: &http.Client{
			Transport: transport,
			// A redirect could lead to another server, or away from TLS.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: address.String(), username: cfg.Username, password: cfg.Password,
	}
	if err := c.checkIdentity(ctx); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *client) checkIdentity(ctx context.Context) error {
	found, err := rows[struct{ User, Version string }](ctx, c, `SELECT currentUser() AS User, version() AS Version`)
	if answer, ok := errors.AsType[*serverError](err); ok {
		switch {
		case hasCode(err, codeLoginFailed, codeUnknownUser, codeWrongPassword, codeRequiredPassword, codeAddressRefused),
			answer.code == 0 && (answer.status == http.StatusUnauthorized || answer.status == http.StatusForbidden):
			return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
		case answer.code == 0 && answer.status < http.StatusInternalServerError:
			return fmt.Errorf("%w: it is not the HTTP interface of ClickHouse: %w", engine.ErrUnsupportedServer, err)
		}
		return fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	switch {
	case err != nil:
		return err
	case len(found) != 1:
		return fmt.Errorf("%w: the server did not answer like ClickHouse", engine.ErrUnsupportedServer)
	case found[0].User != c.username:
		return fmt.Errorf("%w: the server logged in user %q instead of %q", engine.ErrAuthentication, found[0].User, c.username)
	}
	c.version = found[0].Version
	return nil
}

// identifier quotes a name.
func identifier(name string) string {
	return "`" + strings.NewReplacer(`\`, `\\`, "`", "\\`").Replace(name) + "`"
}

// literal quotes a string.
func literal(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}
