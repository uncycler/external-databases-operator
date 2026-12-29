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

// Package cloud gets short-lived tokens for the operator's own identity at a cloud provider, which
// databases accept instead of a password.
package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/feature/rds/auth"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

const sessionName = "external-databases-operator"

// RDSRequest describes the login that a token is for. AWS makes it useless for any other.
type RDSRequest struct {
	Host     string
	Port     int32
	Username string
	// Region is found in the host name when it is empty.
	Region string
	// RoleARN is a role to assume first. The operator uses its own when it is empty.
	RoleARN string
}

// Service is a kind of database at Azure.
type Service int

const (
	// AzureOpenSource is Azure Database for PostgreSQL or MySQL.
	AzureOpenSource Service = iota
	// AzureSQL is Azure SQL Database or Azure SQL Managed Instance.
	AzureSQL
)

// EntraRequest describes the server that a token is for. Entra ID makes it valid for every server of the
// same kind, so it must never reach any other.
type EntraRequest struct {
	Service Service
	Host    string
	// ClientID of the identity. Defaults to that of the operator's ServiceAccount.
	ClientID string
}

type awsKey struct{ region, roleARN string }

// Tokens gets tokens, and remembers the credentials that it needs for that. The zero value is ready.
type Tokens struct {
	mu    sync.Mutex
	aws   map[awsKey]aws.CredentialsProvider
	azure map[string]azcore.TokenCredential

	// azureOptions is only set in tests.
	azureOptions azidentity.WorkloadIdentityCredentialOptions
}

// RDS returns a token for a server on Amazon RDS or Aurora. It is valid for 15 minutes.
func (t *Tokens) RDS(ctx context.Context, request RDSRequest) (string, error) {
	region := request.Region
	if region == "" {
		if region = rdsRegion(request.Host); region == "" {
			return "", fmt.Errorf("%s is not the name of an endpoint of Amazon RDS, so awsIAM.region must be set", request.Host)
		}
	}
	credentials, err := t.awsCredentials(ctx, awsKey{region, request.RoleARN})
	if err != nil {
		return "", err
	}
	if _, err := credentials.Retrieve(ctx); err != nil {
		return "", fmt.Errorf("getting credentials from AWS: %w", awsError(err))
	}
	endpoint := net.JoinHostPort(request.Host, strconv.Itoa(int(request.Port)))
	token, err := auth.BuildAuthToken(ctx, endpoint, region, request.Username, credentials)
	if err != nil {
		return "", fmt.Errorf("signing a token: %w", err)
	}
	return token, nil
}

var rdsHosts = []*regexp.Regexp{
	regexp.MustCompile(`\.([a-z0-9-]+)\.rds\.amazonaws\.[a-z]+$`),
	regexp.MustCompile(`\.rds\.([a-z0-9-]+)\.amazonaws\.com\.cn$`),
}

// rdsRegion returns nothing for a host that is not at Amazon RDS.
func rdsRegion(host string) string {
	for _, pattern := range rdsHosts {
		if m := pattern.FindStringSubmatch(strings.ToLower(host)); m != nil {
			return m[1]
		}
	}
	return ""
}

func (t *Tokens) awsCredentials(ctx context.Context, key awsKey) (aws.CredentialsProvider, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if found := t.aws[key]; found != nil {
		return found, nil
	}
	cache := func(o *aws.CredentialsCacheOptions) {
		// A token does not outlive the credentials that signed it.
		o.ExpiryWindow = 5 * time.Minute
	}
	cfg, err := config.LoadDefaultConfig(ctx,
		// STS is called where the cluster is, which is the region that AWS_REGION names.
		config.WithDefaultRegion(key.region),
		// The identity of the node belongs to everything that runs there. Using it by accident would hide
		// that the operator has none of its own.
		config.WithEC2IMDSClientEnableState(imds.ClientDisabled),
		config.WithCredentialsCacheOptions(cache),
	)
	if err != nil {
		return nil, fmt.Errorf("reading the AWS configuration: %w", err)
	}
	provider := cfg.Credentials
	if key.roleARN != "" {
		provider = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), key.roleARN,
			func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = sessionName }), cache)
	}
	if t.aws == nil {
		t.aws = map[awsKey]aws.CredentialsProvider{}
	}
	t.aws[key] = provider
	return provider, nil
}

// awsError leaves out the ID of the request, which would make every message different.
func awsError(err error) error {
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
		return fmt.Errorf("%s: %s", apiErr.ErrorCode(), apiErr.ErrorMessage())
	}
	if os.Getenv("AWS_ROLE_ARN") == "" && os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI") == "" {
		return errors.New("the pod of the operator has no AWS identity, from IRSA or EKS Pod Identity")
	}
	return err
}

// azureClouds lists the domains of servers, and the scope of the tokens that they accept.
var azureClouds = map[Service]map[string]string{
	AzureOpenSource: {
		".postgres.database.azure.com":         "https://ossrdbms-aad.database.windows.net/.default",
		".mysql.database.azure.com":            "https://ossrdbms-aad.database.windows.net/.default",
		".postgres.database.usgovcloudapi.net": "https://ossrdbms-aad.database.usgovcloudapi.net/.default",
		".mysql.database.usgovcloudapi.net":    "https://ossrdbms-aad.database.usgovcloudapi.net/.default",
		".postgres.database.chinacloudapi.cn":  "https://ossrdbms-aad.database.chinacloudapi.cn/.default",
		".mysql.database.chinacloudapi.cn":     "https://ossrdbms-aad.database.chinacloudapi.cn/.default",
	},
	AzureSQL: {
		".database.windows.net":       "https://database.windows.net/.default",
		".database.usgovcloudapi.net": "https://database.usgovcloudapi.net/.default",
		".database.chinacloudapi.cn":  "https://database.chinacloudapi.cn/.default",
	},
}

// Entra returns a token of Microsoft Entra ID for a server at Azure.
func (t *Tokens) Entra(ctx context.Context, request EntraRequest) (string, error) {
	scope := azureScope(request.Service, request.Host)
	if scope == "" {
		return "", fmt.Errorf("%s is not the name of such a server at Azure, and the token of the operator must not reach any other",
			request.Host)
	}
	credential, err := t.azureCredential(request.ClientID)
	if err != nil {
		return "", fmt.Errorf("the pod of the operator has no Azure workload identity: %w", err)
	}
	token, err := credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	if err != nil {
		return "", fmt.Errorf("getting a token from Entra ID: %w", entraError(err))
	}
	return token.Token, nil
}

func azureScope(service Service, host string) string {
	for domain, scope := range azureClouds[service] {
		if strings.HasSuffix(strings.ToLower(host), domain) {
			return scope
		}
	}
	return ""
}

func (t *Tokens) azureCredential(clientID string) (azcore.TokenCredential, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if found := t.azure[clientID]; found != nil {
		return found, nil
	}
	options := t.azureOptions
	options.ClientID = clientID
	credential, err := azidentity.NewWorkloadIdentityCredential(&options)
	if err != nil {
		return nil, err
	}
	if t.azure == nil {
		t.azure = map[string]azcore.TokenCredential{}
	}
	t.azure[clientID] = credential
	return credential, nil
}

// entraError keeps the explanation of Entra ID, without the details of the request, which would make
// every message different.
func entraError(err error) error {
	failed, ok := errors.AsType[*azidentity.AuthenticationFailedError](err)
	if !ok || failed.RawResponse == nil || failed.RawResponse.Body == nil {
		return err
	}
	body, readErr := io.ReadAll(io.LimitReader(failed.RawResponse.Body, 1<<16))
	var response struct {
		Description string `json:"error_description"`
	}
	if readErr != nil || json.Unmarshal(body, &response) != nil || response.Description == "" {
		return err
	}
	text, _, _ := strings.Cut(response.Description, "Trace ID:")
	return errors.New(strings.TrimSpace(text))
}
