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
	"crypto/sha1" //nolint:gosec // this is how mysql_native_password works
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"filippo.io/edwards25519"

	"github.com/uncycler/external-databases-operator/internal/engine"
)

const (
	pluginCachingSHA2 = "caching_sha2_password"
	pluginEd25519     = "ed25519"
	pluginNative      = "mysql_native_password"
	pluginSHA256      = "sha256_password"

	// pluginAWS is what Amazon RDS and Aurora have for tokens of AWS.
	pluginAWS         = "AWSAuthenticationPlugin"
	awsAuthentication = "RDS"
	awsIdentification = `IDENTIFIED WITH ` + pluginAWS + ` AS '` + awsAuthentication + `'`
)

// checkPasswordPlugin makes sure that a MariaDB server has the plugin for passwords. An empty plugin
// means that no user has a password.
func (c *conn) checkPasswordPlugin(ctx context.Context, plugin string) error {
	if !c.mariaDB || plugin == "" {
		return nil
	}
	var active bool
	if err := c.QueryRowContext(ctx, `SELECT COUNT(*) > 0 FROM information_schema.plugins
		WHERE plugin_type = 'AUTHENTICATION' AND plugin_status = 'ACTIVE' AND plugin_name = ?`, plugin,
	).Scan(&active); err != nil {
		return fmt.Errorf("reading authentication plugins: %w", err)
	}
	if !active {
		return fmt.Errorf("%w: the authentication plugin %s is not installed", engine.ErrUnsupportedServer, plugin)
	}
	return nil
}

// identification returns the clause that sets a password. The server only sees a hash, because it may
// log statements. An empty password lets the user in without one.
func (c *conn) identification(plugin, password string) (string, error) {
	if !c.mariaDB {
		hash := `''`
		if password != "" {
			salt, err := newSalt()
			if err != nil {
				return "", err
			}
			// In hexadecimal, because the salt can hold any character.
			hash = "0x" + hex.EncodeToString([]byte(cachingSHA2Hash(password, salt)))
		}
		return `IDENTIFIED WITH ` + pluginCachingSHA2 + ` AS ` + hash, nil
	}
	var hash string
	switch {
	case password == "":
		// Every MariaDB server has this plugin, and there is nothing to protect.
		plugin = pluginNative
	case plugin == pluginEd25519:
		var err error
		if hash, err = ed25519Hash(password); err != nil {
			return "", err
		}
	case plugin == pluginNative:
		hash = nativeHash(password)
	default:
		return "", fmt.Errorf("unknown password plugin %q", plugin)
	}
	return `IDENTIFIED VIA ` + plugin + ` USING ` + literal(hash), nil
}

func nativeHash(password string) string {
	first := sha1.Sum([]byte(password)) //nolint:gosec // see above
	second := sha1.Sum(first[:])        //nolint:gosec // see above
	return "*" + strings.ToUpper(hex.EncodeToString(second[:]))
}

// ed25519Hash returns the public key that MariaDB derives from a password. Unlike in the standard, the
// seed can have any length, so crypto/ed25519 cannot be used.
func ed25519Hash(password string) (string, error) {
	digest := sha512.Sum512([]byte(password))
	scalar, err := edwards25519.NewScalar().SetBytesWithClamping(digest[:32])
	if err != nil {
		return "", fmt.Errorf("hashing password: %w", err)
	}
	return base64.RawStdEncoding.EncodeToString(new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()), nil
}

const (
	cachingSHA2SaltLength = 20
	cachingSHA2Rounds     = 5000

	cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

func newSalt() ([]byte, error) {
	salt := make([]byte, cachingSHA2SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	for i := range salt {
		salt[i] = cryptAlphabet[salt[i]%64]
	}
	return salt, nil
}

// cachingSHA2Hash hashes a password the way caching_sha2_password stores it: SHA-256 crypt with 5000
// rounds and a salt of 20 bytes. See https://www.akkadia.org/drepper/SHA-crypt.txt for the steps.
func cachingSHA2Hash(password string, salt []byte) string {
	key := []byte(password)
	repeat := func(block []byte, length int) []byte {
		var out []byte
		for len(out) < length {
			out = append(out, block...)
		}
		return out[:length]
	}

	b := sha256.New()
	b.Write(key)
	b.Write(salt)
	b.Write(key)
	alternate := b.Sum(nil)

	a := sha256.New()
	a.Write(key)
	a.Write(salt)
	a.Write(repeat(alternate, len(key)))
	for n := len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(alternate)
		} else {
			a.Write(key)
		}
	}
	digest := a.Sum(nil)

	dp := sha256.New()
	for range key {
		dp.Write(key)
	}
	p := repeat(dp.Sum(nil), len(key))
	ds := sha256.New()
	for range 16 + int(digest[0]) {
		ds.Write(salt)
	}
	s := repeat(ds.Sum(nil), len(salt))

	for round := range cachingSHA2Rounds {
		c := sha256.New()
		if round&1 != 0 {
			c.Write(p)
		} else {
			c.Write(digest)
		}
		if round%3 != 0 {
			c.Write(s)
		}
		if round%7 != 0 {
			c.Write(p)
		}
		if round&1 != 0 {
			c.Write(digest)
		} else {
			c.Write(p)
		}
		digest = c.Sum(nil)
	}

	var out strings.Builder
	encode := func(b2, b1, b0 byte, n int) {
		for w := uint(b2)<<16 | uint(b1)<<8 | uint(b0); n > 0; n-- {
			out.WriteByte(cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	for x, y, z := 0, 10, 20; x != 30; x, y, z = z+1, x+1, y+1 {
		encode(digest[x], digest[y], digest[z], 4)
	}
	encode(0, digest[31], digest[30], 3)
	return fmt.Sprintf("$A$%03d$%s%s", cachingSHA2Rounds/1000, salt, out.String())
}
