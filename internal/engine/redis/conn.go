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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	defaultPort = 6379
	defaultUser = "default"
	// maxReply protects against a server that is something else than it claims.
	maxReply = 64 << 20
)

// serverError is an error that the server answered with. It starts with a code, such as NOPERM.
type serverError string

func (e serverError) Error() string { return string(e) }

func hasCode(err error, codes ...string) bool {
	answer, ok := errors.AsType[serverError](err)
	if !ok {
		return false
	}
	code, _, _ := strings.Cut(string(answer), " ")
	return slices.Contains(codes, code)
}

// conn is a session on one node. It speaks RESP2, which every version understands.
type conn struct {
	net.Conn
	reader  *bufio.Reader
	address string
}

func (c *conn) close() { _ = c.Close() }

// do sends a command and returns the answer: a string, an int64, a []any, or nil.
func (c *conn) do(args ...string) (any, error) {
	var out strings.Builder
	fmt.Fprintf(&out, "*%d\r\n", len(args))
	for _, arg := range args {
		fmt.Fprintf(&out, "$%d\r\n%s\r\n", len(arg), arg)
	}
	if _, err := io.WriteString(c.Conn, out.String()); err != nil {
		return nil, networkError(err)
	}
	return c.read()
}

const aclCommand = "ACL"

// acl runs a subcommand of ACL.
func (c *conn) acl(args ...string) (any, error) {
	return c.do(append([]string{aclCommand}, args...)...)
}

// text is do for commands that answer with a string.
func (c *conn) text(args ...string) (string, error) {
	answer, err := c.do(args...)
	if err != nil {
		return "", err
	}
	text, ok := answer.(string)
	if !ok {
		return "", fmt.Errorf("unexpected answer to %s", args[0])
	}
	return text, nil
}

func (c *conn) read() (any, error) {
	line, err := c.reader.ReadString('\n')
	if err != nil {
		return nil, networkError(err)
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, fmt.Errorf("%w: invalid answer", engine.ErrConnection)
	}
	kind, rest := line[0], line[1:]
	switch kind {
	case '+':
		return rest, nil
	case '-':
		return nil, serverError(rest)
	case ':', '$', '*':
	default:
		return nil, fmt.Errorf("%w: the server does not speak the Redis protocol", engine.ErrConnection)
	}
	number, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || (kind != ':' && number > maxReply) {
		return nil, fmt.Errorf("%w: invalid answer", engine.ErrConnection)
	}
	switch {
	case kind == ':':
		return number, nil
	case number < 0:
		return nil, nil
	case kind == '$':
		text := make([]byte, number+2)
		if _, err := io.ReadFull(c.reader, text); err != nil {
			return nil, networkError(err)
		}
		return string(text[:number]), nil
	}
	var items []any
	for range number {
		item, err := c.read()
		if _, ok := errors.AsType[serverError](err); err != nil && !ok {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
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

// open logs in to a node, and makes sure that the server took the client for the right user.
func open(ctx context.Context, cfg engine.Config, endpoint engine.Endpoint) (*conn, error) {
	port := endpoint.Port
	if port == 0 {
		port = defaultPort
	}
	address := net.JoinHostPort(endpoint.Host, strconv.Itoa(int(port)))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", engine.ErrConnection, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	if cfg.TLS != nil {
		tlsConfig := cfg.TLS.Clone()
		tlsConfig.ServerName = endpoint.Host
		secure := tls.Client(raw, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, networkError(err)
		}
		raw = secure
	}
	c := &conn{Conn: raw, reader: bufio.NewReader(raw), address: address}
	if err := c.logIn(cfg); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *conn) logIn(cfg engine.Config) error {
	if cfg.Password != "" {
		if _, err := c.do("AUTH", cfg.Username, cfg.Password); err != nil {
			if hasCode(err, "WRONGPASS", "NOPERM", "ERR") {
				return fmt.Errorf("%w: %w", engine.ErrAuthentication, err)
			}
			return err
		}
	}
	// A server that does not know the user of a certificate says nothing, and continues with the
	// default user.
	name, err := c.text(aclCommand, "WHOAMI")
	switch {
	case hasCode(err, "NOAUTH"), err == nil && name != cfg.Username && cfg.Password == "":
		return fmt.Errorf("%w: the server ignored the name in the client certificate. This needs an enabled user %q, "+
			"tls-auth-clients-user set to CN, and Redis 8.6 or Valkey 9.0", engine.ErrAuthentication, cfg.Username)
	case hasCode(err, "NOPERM"):
		return fmt.Errorf("%w: cannot tell who is logged in: %w", engine.ErrAuthentication, err)
	case err != nil:
		return err
	case name != cfg.Username:
		return fmt.Errorf("%w: the server logged in user %q instead of %q", engine.ErrAuthentication, name, cfg.Username)
	}
	return nil
}
