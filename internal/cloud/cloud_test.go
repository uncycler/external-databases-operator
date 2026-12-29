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

package cloud

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

const rdsHost = "db.abc123.eu-west-3.rds.amazonaws.com"

// cleanEnvironment hides the credentials of whoever runs the tests.
func cleanEnvironment(t *testing.T) (dir string) {
	t.Helper()
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		if strings.HasPrefix(name, "AWS_") || strings.HasPrefix(name, "AZURE_") {
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	dir = t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "none"))
	return dir
}

func writeFile(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// awsService stands in for STS and for the agent of EKS Pod Identity.
func awsService(t *testing.T, calls *[]string) *httptest.Server {
	t.Helper()
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/credentials" {
			*calls = append(*calls, "agent "+r.Header.Get("Authorization"))
			_, _ = fmt.Fprintf(w, `{"AccessKeyId": "AGENT", "SecretAccessKey": "s", "Token": "session", "Expiration": %q}`, expiry)
			return
		}
		_ = r.ParseForm()
		action, role := r.Form.Get("Action"), r.Form.Get("RoleArn")
		_, signer, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
		signer, _, _ = strings.Cut(signer, "/")
		*calls = append(*calls, strings.Join(strings.Fields(action+" "+role+" "+r.Form.Get("WebIdentityToken")+" "+signer), " "))
		w.Header().Set("Content-Type", "text/xml")
		if strings.HasSuffix(role, "refused") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>Not you</Message></Error>`+
				`<RequestId>unique</RequestId></ErrorResponse>`)
			return
		}
		key := role[strings.LastIndex(role, "/")+1:]
		_, _ = fmt.Fprintf(w, `<%[1]sResponse><%[1]sResult><Credentials><AccessKeyId>%[2]s</AccessKeyId><SecretAccessKey>s</SecretAccessKey>`+
			`<SessionToken>session</SessionToken><Expiration>%[3]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`, action, key, expiry)
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	return server
}

func checkRDSToken(t *testing.T, token, key, region string) {
	t.Helper()
	u, err := url.Parse("https://" + token)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != rdsHost+":5432" || q.Get("Action") != "connect" || q.Get("DBUser") != "operator" ||
		!strings.HasPrefix(q.Get("X-Amz-Credential"), key+"/") || !strings.Contains(q.Get("X-Amz-Credential"), "/"+region+"/rds-db/") ||
		q.Get("X-Amz-Expires") != "900" {
		t.Errorf("unexpected token %s", token)
	}
}

func TestRDSWithIRSA(t *testing.T) {
	dir := cleanEnvironment(t)
	var calls []string
	awsService(t, &calls)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/own")
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", writeFile(t, dir, "service-account"))
	t.Setenv("AWS_REGION", "eu-west-1")

	tokens := &Tokens{}
	request := RDSRequest{Host: rdsHost, Port: 5432, Username: "operator"}
	for range 2 { // the second time without asking again
		token, err := tokens.RDS(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		checkRDSToken(t, token, "own", "eu-west-3")
	}
	request.RoleARN = "arn:aws:iam::210987654321:role/other"
	token, err := tokens.RDS(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	checkRDSToken(t, token, "other", "eu-west-3")
	own := "AssumeRoleWithWebIdentity arn:aws:iam::123456789012:role/own service-account"
	want := []string{own, own, "AssumeRole arn:aws:iam::210987654321:role/other own"}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Errorf("got calls %q, want %q", calls, want)
	}

	request.RoleARN = "arn:aws:iam::210987654321:role/refused"
	_, err = tokens.RDS(t.Context(), request)
	if err == nil || !strings.Contains(err.Error(), "AccessDenied: Not you") || strings.Contains(err.Error(), "unique") {
		t.Errorf("got error %v", err)
	}
}

func TestRDSWithPodIdentity(t *testing.T) {
	dir := cleanEnvironment(t)
	var calls []string
	server := awsService(t, &calls)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", server.URL+"/v1/credentials")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", writeFile(t, dir, "service-account"))
	token, err := (&Tokens{}).RDS(t.Context(), RDSRequest{Host: rdsHost, Port: 5432, Username: "operator", Region: "eu-north-1"})
	if err != nil {
		t.Fatal(err)
	}
	checkRDSToken(t, token, "AGENT", "eu-north-1")
	if fmt.Sprint(calls) != "[agent service-account]" {
		t.Errorf("got calls %q", calls)
	}
}

func TestRDSWithoutIdentity(t *testing.T) {
	cleanEnvironment(t)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the identity of the node was requested: %s", r.URL)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer node.Close()
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", node.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := (&Tokens{}).RDS(ctx, RDSRequest{Host: rdsHost, Port: 5432, Username: "operator"})
	if err == nil || !strings.Contains(err.Error(), "no AWS identity") {
		t.Errorf("got error %v", err)
	}
	_, err = (&Tokens{}).RDS(ctx, RDSRequest{Host: "db.example.com", Port: 5432, Username: "operator"})
	if err == nil || !strings.Contains(err.Error(), "awsIAM.region") {
		t.Errorf("got error %v", err)
	}
}

func TestRDSRegion(t *testing.T) {
	for host, want := range map[string]string{
		rdsHost: "eu-west-3",
		"DB.cluster-ro-abc.us-gov-west-1.RDS.amazonaws.com": "us-gov-west-1",
		"db.proxy-abc.eusc-de-east-1.rds.amazonaws.eu":      "eusc-de-east-1",
		"db.abc.rds.cn-north-1.amazonaws.com.cn":            "cn-north-1",
		"db.abc.eu-west-3.rds.amazonaws.com.example.com":    "",
		"localhost": "",
	} {
		if got := rdsRegion(host); got != want {
			t.Errorf("%s: got %q, want %q", host, got, want)
		}
	}
}

func TestEntra(t *testing.T) {
	dir := cleanEnvironment(t)
	var requests []url.Values
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, "/token") {
			base := "https://" + r.Host + "/tenant"
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			})
			return
		}
		_ = r.ParseForm()
		requests = append(requests, r.Form)
		if r.Form.Get("client_id") == "refused" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error": "invalid_client", "error_description": "AADSTS700213: No match. Trace ID: unique"}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token": "token-%d", "expires_in": 3600, "token_type": "Bearer"}`, len(requests))
	}))
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
	t.Setenv("AZURE_AUTHORITY_HOST", server.URL)
	t.Setenv("AZURE_TENANT_ID", "tenant")
	t.Setenv("AZURE_CLIENT_ID", "own")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", writeFile(t, dir, "service-account"))
	tokens := &Tokens{azureOptions: azidentity.WorkloadIdentityCredentialOptions{
		ClientOptions: azcore.ClientOptions{Transport: client}, DisableInstanceDiscovery: true,
	}}
	get := func(service Service, host, clientID, want string) {
		t.Helper()
		token, err := tokens.Entra(t.Context(), EntraRequest{service, host, clientID})
		if err != nil || token != want {
			t.Errorf("got %q and error %v, want %q", token, err, want)
		}
	}
	get(AzureOpenSource, "pg.postgres.database.azure.com", "", "token-1")
	get(AzureOpenSource, "other.mysql.database.azure.com", "", "token-1")
	get(AzureSQL, "sql.database.windows.net", "", "token-2")
	get(AzureSQL, "sql.database.windows.net", "other", "token-3")
	for i, want := range []string{
		"own https://ossrdbms-aad.database.windows.net/.default", "own https://database.windows.net/.default",
		"other https://database.windows.net/.default",
	} {
		got := requests[i]
		if scope, _, _ := strings.Cut(got.Get("scope"), " "); got.Get("client_id")+" "+scope != want {
			t.Errorf("request %d: %v", i, got)
		}
		if got.Get("client_assertion") != "service-account" {
			t.Errorf("request %d does not have the token of the ServiceAccount: %v", i, got)
		}
	}

	_, err := tokens.Entra(t.Context(), EntraRequest{AzureSQL, "sql.database.windows.net", "refused"})
	if err == nil || !strings.HasSuffix(err.Error(), "AADSTS700213: No match.") {
		t.Errorf("got error %v", err)
	}
	// Any of these could keep the token, and use it on real servers.
	before := len(requests)
	for _, host := range []string{
		"evil.example.com", "pg.postgres.database.azure.com.example.com", "sql.database.windows.net", "evilpostgres.database.azure.com",
	} {
		if token, err := tokens.Entra(t.Context(), EntraRequest{AzureOpenSource, host, ""}); err == nil || token != "" {
			t.Errorf("got a token for %s", host)
		}
	}
	if len(requests) != before {
		t.Error("a token was requested for another host")
	}
}

func TestEntraWithoutIdentity(t *testing.T) {
	cleanEnvironment(t)
	_, err := (&Tokens{}).Entra(t.Context(), EntraRequest{AzureSQL, "sql.database.windows.net", ""})
	if err == nil || !strings.Contains(err.Error(), "no Azure workload identity") {
		t.Errorf("got error %v", err)
	}
}
