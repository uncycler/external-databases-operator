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

// Package ca issues client certificates.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	validity = 10 * 365 * 24 * time.Hour
	// clockSkew accepts servers whose clock is a little behind.
	clockSkew = 5 * time.Minute
)

// Authority is a CA that can sign client certificates.
type Authority struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
	key         crypto.Signer
}

// New creates a self-signed authority.
func New(commonName string, now time.Time) (*Authority, error) {
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("creating CA: %w", err)
	}
	return Parse(encode("CERTIFICATE", der), keyPEM)
}

// Parse reads an authority. The certificate may be followed by those of its issuers.
func Parse(certPEM, keyPEM []byte) (*Authority, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if !pair.Leaf.IsCA {
		return nil, errors.New("the certificate is not a CA")
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("the key cannot sign")
	}
	return &Authority{Certificate: pair.Leaf, CertPEM: certPEM, KeyPEM: keyPEM, key: key}, nil
}

// Fingerprint identifies the authority, as "openssl x509 -fingerprint -sha256" does.
func (a *Authority) Fingerprint() string {
	sum := sha256.Sum256(a.Certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// NormalizeFingerprint accepts the notation of openssl, with capitals and colons.
func NormalizeFingerprint(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

// Issue returns a client certificate and its new private key. It never outlives the authority.
func (a *Authority) Issue(commonName string, lifetime time.Duration, now time.Time) (certPEM, keyPEM []byte, err error) {
	if !now.Before(a.Certificate.NotAfter) {
		return nil, nil, errors.New("the CA has expired")
	}
	key, keyPEM, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(lifetime)
	if notAfter.After(a.Certificate.NotAfter) {
		notAfter = a.Certificate.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		Subject:     pkix.Name{CommonName: commonName},
		NotBefore:   now.Add(-clockSkew),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, a.Certificate, key.Public(), a.key)
	if err != nil {
		return nil, nil, fmt.Errorf("issuing certificate: %w", err)
	}
	return encode("CERTIFICATE", der), keyPEM, nil
}

// RenewAt returns when to replace a certificate, which is after two thirds of its lifetime.
func RenewAt(cert *x509.Certificate) time.Time {
	issued := cert.NotBefore.Add(clockSkew)
	return issued.Add(cert.NotAfter.Sub(issued) * 2 / 3)
}

// Lifetime returns the lifetime that a certificate was issued with.
func Lifetime(cert *x509.Certificate) time.Duration {
	return cert.NotAfter.Sub(cert.NotBefore) - clockSkew
}

func newKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encoding key: %w", err)
	}
	return key, encode("PRIVATE KEY", der), nil
}

func encode(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

// attributeNames are the short names OpenSSL uses. Others are shown as numbers.
var attributeNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L",
	"2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
	"2.5.4.17": "postalCode", "2.5.4.42": "GN", "1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.1": "UID", "0.9.2342.19200300.100.1.25": "DC",
}

// OpenSSLName formats the subject or issuer of a certificate the way MySQL compares it, which is that of
// X509_NAME_oneline in OpenSSL 3, such as /O=Example/CN=app. Servers built with another library can format
// names that contain a slash, a plus sign or grouped parts differently, and then refuse the certificate.
func OpenSSLName(raw []byte) (string, error) {
	var name []asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &name); err != nil || len(rest) > 0 {
		return "", fmt.Errorf("invalid name in certificate: %w", err)
	}
	var out strings.Builder
	for _, set := range name {
		separator := "/"
		for rest := set.Bytes; len(rest) > 0; {
			var attribute struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			var err error
			if rest, err = asn1.Unmarshal(rest, &attribute); err != nil {
				return "", fmt.Errorf("invalid name in certificate: %w", err)
			}
			short, ok := attributeNames[attribute.Type.String()]
			if !ok {
				short = attribute.Type.String()
			}
			out.WriteString(separator + short + "=")
			separator = "+"
			for _, b := range attribute.Value.Bytes {
				switch {
				case b < ' ' || b > '~':
					fmt.Fprintf(&out, `\x%02X`, b)
				case b == '/' || b == '+':
					out.WriteString(`\` + string(b))
				default:
					out.WriteByte(b)
				}
			}
		}
	}
	return out.String(), nil
}
