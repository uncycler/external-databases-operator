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

package ca

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"
)

func TestIssue(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	authority, err := New("test", now)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(lifetime time.Duration, at time.Time) *x509.Certificate {
		t.Helper()
		certPEM, keyPEM, err := authority.Issue(pkix.Name{CommonName: "app"}, lifetime, at)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return pair.Leaf
	}

	cert := issue(90*time.Hour, now)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	verify := func(usage x509.ExtKeyUsage) error {
		_, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}})
		return err
	}
	if err := verify(x509.ExtKeyUsageClientAuth); err != nil {
		t.Errorf("not valid for clients: %v", err)
	}
	if verify(x509.ExtKeyUsageServerAuth) == nil {
		t.Error("a client certificate could be used to impersonate a server")
	}
	if cert.IsCA || cert.Subject.CommonName != "app" {
		t.Errorf("got CA = %t and name %q", cert.IsCA, cert.Subject.CommonName)
	}
	if got := RenewAt(cert); !got.Equal(now.Add(60 * time.Hour)) {
		t.Errorf("renewed after %s, want 60h", got.Sub(now))
	}
	if got := Lifetime(cert); got != 90*time.Hour {
		t.Errorf("got lifetime %s", got)
	}

	end := authority.Certificate.NotAfter
	if late := issue(90*time.Hour, end.Add(-time.Hour)); late.NotAfter.After(end) {
		t.Error("a certificate outlives its CA")
	}
	if _, _, err := authority.Issue(pkix.Name{CommonName: "app"}, time.Hour, end); err == nil {
		t.Error("an expired CA issued a certificate")
	}
}

func TestParse(t *testing.T) {
	now := time.Now()
	authority, err := New("test", now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := New("test", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(authority.CertPEM, other.KeyPEM); err == nil {
		t.Error("the key of another CA was accepted")
	}
	leaf, key, err := authority.Issue(pkix.Name{CommonName: "app"}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(leaf, key); err == nil {
		t.Error("a certificate that is not a CA was accepted")
	}
	if authority.Fingerprint() == other.Fingerprint() {
		t.Error("two CAs have the same fingerprint")
	}
	if got := NormalizeFingerprint("AB:cd:01"); got != "abcd01" {
		t.Errorf("got %q", got)
	}
	if len(authority.Fingerprint()) != 64 || strings.ToLower(authority.Fingerprint()) != authority.Fingerprint() {
		t.Errorf("got fingerprint %q", authority.Fingerprint())
	}
}

func TestOpenSSLName(t *testing.T) {
	raw, err := asn1.Marshal(pkix.Name{
		Country: []string{"FR"}, Organization: []string{`Exämple's / "Inc"`}, OrganizationalUnit: []string{"a", "b"},
		CommonName: `next \ C+A`,
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "x"}},
	}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	// Checked with: openssl x509 -noout -subject -nameopt compat
	want := `/C=FR/O=Ex\xC3\xA4mple's \/ "Inc"/OU=a+OU=b/CN=next \ C\+A/1.2.3=x`
	if got, err := OpenSSLName(raw); err != nil || got != want {
		t.Errorf("got %s, %v, want %s", got, err, want)
	}
	if _, err := OpenSSLName([]byte("x")); err == nil {
		t.Error("an invalid name must be refused")
	}
}
