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

package elasticsearch

import (
	"bytes"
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
	defaultPort = 9200
	// maxAnswer protects against a server that is something else than it claims.
	maxAnswer = 64 << 20

	pathSecurity = "/_security/"
)

// statusError is an answer that says the request failed.
type statusError struct {
	code   int
	reason string
}

func (e *statusError) Error() string { return fmt.Sprintf("%s (HTTP %d)", e.reason, e.code) }

func hasStatus(err error, codes ...int) bool {
	answer, ok := errors.AsType[*statusError](err)
	if !ok {
		return false
	}
	return slices.Contains(codes, answer.code)
}

// client is a logged in user.
type client struct {
	http     *http.Client
	base     string
	username string
	password string
}

func (c *client) close() { c.http.CloseIdleConnections() }

// do sends a request, and decodes the answer into result unless it is nil.
func (c *client) do(ctx context.Context, method, path string, body, result any) error {
	var content io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		content = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, content)
	if err != nil {
		return fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.password != "" {
		request.SetBasicAuth(c.username, c.password)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return networkError(err)
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return networkError(err)
	}
	if response.StatusCode >= http.StatusMultipleChoices {
		return &statusError{code: response.StatusCode, reason: reason(answer, response.Status)}
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(answer, result); err != nil {
		return fmt.Errorf("%w: the server did not answer like Elasticsearch: %w", engine.ErrUnsupportedServer, err)
	}
	return nil
}

// reason finds the explanation in an answer.
func reason(answer []byte, status string) string {
	var fields struct {
		Error struct {
			Reason string `json:"reason"`
		} `json:"error"`
	}
	_ = json.Unmarshal(answer, &fields)
	if fields.Error.Reason != "" {
		return fields.Error.Reason
	}
	return status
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

// connect logs in, and makes sure that the server took the client for the right user.
func connect(ctx context.Context, cfg engine.Config) (*client, error) {
	c, _, err := login(ctx, cfg)
	return c, err
}

// login also returns the roles of the user.
func login(ctx context.Context, cfg engine.Config) (*client, []string, error) {
	if len(cfg.Endpoints) != 1 {
		return nil, nil, fmt.Errorf("%w: exactly one endpoint is needed, got %d", engine.ErrConnection, len(cfg.Endpoints))
	}
	port := cfg.Endpoints[0].Port
	if port == 0 {
		port = defaultPort
	}
	address := url.URL{Scheme: "http", Host: net.JoinHostPort(cfg.Endpoints[0].Host, strconv.Itoa(int(port)))}
	// No proxy from the environment, since it would see everything when TLS is disabled.
	transport := &http.Transport{}
	if cfg.TLS != nil {
		address.Scheme = "https"
		transport.TLSClientConfig = cfg.TLS.Clone()
	}
	c := &client{
		http: &http.Client{
			Transport: transport,
			// A redirect could lead to another server, or away from TLS.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: address.String(), username: cfg.Username, password: cfg.Password,
	}
	roles, err := c.checkIdentity(ctx)
	if err != nil {
		c.close()
		return nil, nil, err
	}
	return c, roles, nil
}

func (c *client) checkIdentity(ctx context.Context) ([]string, error) {
	var identity struct {
		Name  string   `json:"username"`
		Roles []string `json:"roles"`
	}
	err := c.do(ctx, http.MethodGet, pathSecurity+"_authenticate", nil, &identity)
	switch {
	case hasStatus(err, http.StatusUnauthorized, http.StatusForbidden):
		return nil, fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
	case hasStatus(err, http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed):
		return nil, fmt.Errorf("%w: it is not Elasticsearch, or its security is off: %w", engine.ErrUnsupportedServer, err)
	case errors.As(err, new(*statusError)):
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	case err != nil:
		return nil, err
	case identity.Name != c.username:
		return nil, fmt.Errorf("%w: the server logged in user %q instead of %q",
			engine.ErrAuthentication, identity.Name, c.username)
	}
	return identity.Roles, nil
}

func object(kind, name string) string { return pathSecurity + kind + "/" + url.PathEscape(name) }

func words(kind string) string { return strings.ReplaceAll(kind, "_", " ") }

// get reads an object. It returns false when it does not exist.
func get[T any](ctx context.Context, c *client, kind, name string) (T, bool, error) {
	var none T
	found := map[string]T{}
	err := c.do(ctx, http.MethodGet, object(kind, name), nil, &found)
	if hasStatus(err, http.StatusNotFound) {
		return none, false, nil
	}
	if err != nil {
		return none, false, fmt.Errorf("reading %s %q: %w", words(kind), name, err)
	}
	result, ok := found[name]
	return result, ok, nil
}

// list reads all objects of a kind.
func list[T any](ctx context.Context, c *client, kind string) (map[string]T, error) {
	found := map[string]T{}
	err := c.do(ctx, http.MethodGet, pathSecurity+kind, nil, &found)
	if err != nil && !hasStatus(err, http.StatusNotFound) {
		return nil, fmt.Errorf("reading every %s: %w", words(kind), err)
	}
	return found, nil
}

func (c *client) put(ctx context.Context, kind, name string, body any) error {
	if err := c.do(ctx, http.MethodPut, object(kind, name), body, nil); err != nil {
		return fmt.Errorf("writing %s %q: %w", words(kind), name, err)
	}
	return nil
}

func (c *client) remove(ctx context.Context, kind, name string) error {
	err := c.do(ctx, http.MethodDelete, object(kind, name), nil, nil)
	if err != nil && !hasStatus(err, http.StatusNotFound) {
		return fmt.Errorf("removing %s %q: %w", words(kind), name, err)
	}
	return nil
}
