package types

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthBearerTokenCredType_Metadata(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()
	metadata := ct.Metadata()

	assert.Equal(t, credential.TypeOAuthBearerToken, metadata.Name)
	assert.Equal(t, credential.CategoryOAuth, metadata.Category)
	assert.Contains(t, metadata.Description, "OAuth2 bearer token")
	assert.Equal(t, 1*time.Hour, metadata.DefaultTTL)
}

func TestOAuthBearerTokenCredType_ValidateConfig(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	tests := []struct {
		name       string
		config     map[string]string
		sourceType string
		wantErr    bool
		errMsg     string
	}{
		{
			name:       "oauth2 source - empty config (scope optional)",
			config:     map[string]string{},
			sourceType: credential.SourceTypeOAuth2,
			wantErr:    false,
		},
		{
			name:       "oauth2 source - with scope",
			config:     map[string]string{"scope": "read write"},
			sourceType: credential.SourceTypeOAuth2,
			wantErr:    false,
		},
		{
			name:       "unsupported source type - local",
			config:     map[string]string{},
			sourceType: credential.SourceTypeLocal,
			wantErr:    true,
			errMsg:     "require an oauth2, vault, ibm, token_exchange, anthropic, openai, or warden_assertion source",
		},
		{
			name:       "unsupported source type - aws",
			config:     map[string]string{},
			sourceType: credential.SourceTypeAWS,
			wantErr:    true,
			errMsg:     "require an oauth2, vault, ibm, token_exchange, anthropic, openai, or warden_assertion source",
		},
		{
			name:       "unsupported source type - static apikey",
			config:     map[string]string{},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    true,
			errMsg:     "require an oauth2, vault, ibm, token_exchange, anthropic, openai, or warden_assertion source",
		},
		{
			name:       "token_exchange source - agent_identity subject",
			config:     map[string]string{credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity},
			sourceType: credential.SourceTypeTokenExchange,
			wantErr:    false,
		},
		{
			name:       "token_exchange source - user_identity subject",
			config:     map[string]string{credential.ConfigSubjectTokenSource: credential.SourceUserIdentity, "audience": "https://api.example.com"},
			sourceType: credential.SourceTypeTokenExchange,
			wantErr:    false,
		},
		{
			name:       "token_exchange source - missing subject source",
			config:     map[string]string{"audience": "https://api.example.com"},
			sourceType: credential.SourceTypeTokenExchange,
			wantErr:    true,
			errMsg:     "is required for a token_exchange source",
		},
		{
			name:       "token_exchange source - subject source none",
			config:     map[string]string{credential.ConfigSubjectTokenSource: credential.SourceNone},
			sourceType: credential.SourceTypeTokenExchange,
			wantErr:    true,
			errMsg:     "is required for a token_exchange source",
		},
		{
			name: "anthropic source - full target",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
				"workspace_id":                      "wrkspc_01ExampleWorkspace",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    false,
		},
		{
			name: "anthropic source - workspace is optional",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    false,
		},
		{
			name: "anthropic source - missing subject source",
			config: map[string]string{
				"federation_rule_id": "fdrl_01ExampleRule",
				"service_account_id": "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "is required for an anthropic source: set it to 'warden_identity'",
		},
		{
			name: "anthropic source - subject source none",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceNone,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "is required for an anthropic source",
		},
		{
			// The federation rules trust Warden's issuer; forwarding the agent's own
			// token would present an identity no such rule accepts.
			name: "anthropic source - agent_identity subject refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "must be 'warden_identity' or 'warden_entity' for an anthropic source",
		},
		{
			name: "anthropic source - missing federation rule",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "'federation_rule_id' is required for an anthropic source",
		},
		{
			name: "anthropic source - missing service account",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "'service_account_id' is required for an anthropic source",
		},
		{
			// An id pasted into the wrong field is the mistake the prefix check exists for.
			name: "anthropic source - service account id in the rule field",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "svac_01ExampleAccount",
				"service_account_id":                "svac_01ExampleAccount",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     `'federation_rule_id' must be an Anthropic id starting with "fdrl_"`,
		},
		{
			name: "anthropic source - bare prefix is not an id",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     `'service_account_id' must be an Anthropic id starting with "svac_"`,
		},
		{
			name: "anthropic source - malformed workspace",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
				"workspace_id":                      "default",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     `'workspace_id' must be an Anthropic id starting with "wrkspc_"`,
		},
		{
			// The driver reads the organization from the source only, so a spec
			// value would be silently ignored.
			name: "anthropic source - organization on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
				"organization_id":                   "00000000-0000-0000-0000-000000000000",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "'organization_id' belongs on the anthropic source",
		},
		{
			// The source's key, which reads as though it set the assertion audience.
			name: "anthropic source - audience on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
				"audience":                          "https://warden.example.com/anthropic",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    true,
			errMsg:     "overrides with 'assertion_audience'",
		},
		{
			// The key that does override it is accepted.
			name: "anthropic source - assertion_audience on the spec accepted",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"federation_rule_id":                "fdrl_01ExampleRule",
				"service_account_id":                "svac_01ExampleAccount",
				credential.ConfigAssertionAudience:  "https://warden.example.com/anthropic",
			},
			sourceType: credential.SourceTypeAnthropic,
			wantErr:    false,
		},
		{
			name: "openai source - minimal target",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    false,
		},
		{
			// The key that overrides the source's audience is accepted.
			name: "openai source - assertion_audience on the spec accepted",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				credential.ConfigAssertionAudience:  "https://warden.example.com/openai",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    false,
		},
		{
			name:       "openai source - missing subject source",
			config:     map[string]string{"service_account_id": "example-service-account"},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "is required for an openai source: set it to 'warden_identity'",
		},
		{
			name: "openai source - subject source none",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceNone,
				"service_account_id":                "example-service-account",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "is required for an openai source",
		},
		{
			// The identity provider trusts Warden's issuer; forwarding the agent's own
			// token would present an identity it does not trust.
			name: "openai source - agent_identity subject refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceAgentIdentity,
				"service_account_id":                "example-service-account",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "must be 'warden_identity' or 'warden_entity' for an openai source",
		},
		{
			name:       "openai source - missing service account",
			config:     map[string]string{credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "'service_account_id' is required for an openai source",
		},
		{
			// The driver reads the identity provider from the source only, so a spec
			// value would be silently ignored.
			name: "openai source - identity provider on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				"identity_provider_id":              "example-identity-provider",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "'identity_provider_id' belongs on the openai source",
		},
		{
			name: "openai source - audience on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				"audience":                          "https://warden.example.com/openai",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "overrides with 'assertion_audience'",
		},
		{
			// The bearer branch sends no org/project header, so these would do nothing.
			name: "openai source - organization on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				"organization_id":                   "org-example",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "'organization_id' is not read on an openai spec",
		},
		{
			name: "openai source - project on the spec refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				"project_id":                        "proj_example",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "'project_id' is not read on an openai spec",
		},
		{
			name: "openai source - anthropic key refused",
			config: map[string]string{
				credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
				"service_account_id":                "example-service-account",
				"federation_rule_id":                "fdrl_01ExampleRule",
			},
			sourceType: credential.SourceTypeOpenAI,
			wantErr:    true,
			errMsg:     "'federation_rule_id' is an anthropic key",
		},
	}

	// warden_assertion: a valid spec, then one key changed at a time.
	for _, tc := range []struct {
		name, key, value string
		errMsg           string // empty => accepted
	}{
		{name: "minimal"},
		{name: "entity subject", key: credential.ConfigSubjectTokenSource, value: credential.SourceWardenEntity},
		{name: "resource claim", key: credential.ConfigAssertionResource, value: "billing"},
		{name: "actor none", key: credential.ConfigActorTokenSource, value: credential.SourceNone},
		{name: "no subject", key: credential.ConfigSubjectTokenSource, value: "",
			errMsg: "'subject_token_source' is required for a warden_assertion source: set it to 'warden_identity' or 'warden_entity'"},
		{name: "subject none", key: credential.ConfigSubjectTokenSource, value: credential.SourceNone,
			errMsg: `got "none": the upstream is handed a JWT Warden signs, never the caller's own token`},
		{name: "agent's own token", key: credential.ConfigSubjectTokenSource, value: credential.SourceAgentIdentity,
			errMsg: `got "agent_identity": the upstream is handed a JWT Warden signs, never the caller's own token`},
		{name: "user's own token", key: credential.ConfigSubjectTokenSource, value: credential.SourceUserIdentity,
			errMsg: `got "user_identity"`},
		{name: "no audience", key: credential.ConfigAssertionAudience, value: "",
			errMsg: "'assertion_audience' is required for a warden_assertion source"},
		{name: "user claims", key: credential.ConfigAssertionUserClaims, value: "sub",
			errMsg: "'assertion_user_claims' is not available for a warden_assertion source: the JWT names the agent"},
		{name: "actor", key: credential.ConfigActorTokenSource, value: credential.SourceWardenIdentity,
			errMsg: "'actor_token_source' is not available for a warden_assertion source"},
		{name: "secret_spec", key: credential.ConfigSecretSpec, value: "x",
			errMsg: "'secret_spec' is not available for a warden_assertion source"},
		{name: "audience", key: "audience", value: "x",
			errMsg: "'audience' is not read on a warden_assertion spec: set 'assertion_audience'"},
		{name: "resources", key: "resources", value: "https://api.example.com",
			errMsg: "'resources' is not read on a warden_assertion spec"},
		{name: "scope", key: "scope", value: "read",
			errMsg: "'scope' is not read on a warden_assertion spec"},
		{name: "scopes", key: "scopes", value: "read",
			errMsg: "'scopes' is not read on a warden_assertion spec"},
		{name: "metadata claims", key: credential.ConfigAssertionMetadataClaims, value: "team"},
		{name: "ttl", key: credential.ConfigAssertionTTL, value: "2m"},
		{name: "algorithm", key: credential.ConfigAssertionAlgorithm, value: "ES256"},
		{name: "a cleared key", key: "client_secret", value: ""},
		{name: "a secret", key: "client_secret", value: "x",
			errMsg: "a warden_assertion spec does not read client_secret: it takes subject_token_source,"},
		{name: "another flow", key: "auth_method", value: "authorization_code",
			errMsg: "a warden_assertion spec does not read auth_method"},
		{name: "a key of no source", key: "assertion_audiences", value: "x",
			errMsg: "a warden_assertion spec does not read assertion_audiences"},
	} {
		config := map[string]string{
			credential.ConfigSubjectTokenSource: credential.SourceWardenIdentity,
			credential.ConfigAssertionAudience:  "https://billing.example.com",
		}
		if tc.key != "" {
			config[tc.key] = tc.value
		}
		tests = append(tests, struct {
			name       string
			config     map[string]string
			sourceType string
			wantErr    bool
			errMsg     string
		}{"warden_assertion source - " + tc.name, config, credential.SourceTypeWardenAssertion, tc.errMsg != "", tc.errMsg})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ct.ValidateConfig(credential.NewConfig(tt.config), tt.sourceType)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestOAuthBearerTokenCredType_Parse(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	tests := []struct {
		name     string
		rawData  map[string]interface{}
		leaseTTL time.Duration
		leaseID  string
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid api_key field",
			rawData: map[string]interface{}{
				"api_key": "eyJhbGciOiJSUzI1NiJ9.test-token",
			},
			leaseTTL: 1 * time.Hour,
			leaseID:  "",
			wantErr:  false,
		},
		{
			name: "valid access_token alternative field",
			rawData: map[string]interface{}{
				"access_token": "eyJhbGciOiJSUzI1NiJ9.test-token",
			},
			leaseTTL: 30 * time.Minute,
			leaseID:  "",
			wantErr:  false,
		},
		{
			name: "valid with optional fields",
			rawData: map[string]interface{}{
				"api_key":    "test-token",
				"scope":      "read write",
				"token_type": "Bearer",
			},
			leaseTTL: 1 * time.Hour,
			leaseID:  "",
			wantErr:  false,
		},
		{
			name:     "missing token",
			rawData:  map[string]interface{}{},
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  true,
			errMsg:   "missing or invalid api_key",
		},
		{
			name: "empty token",
			rawData: map[string]interface{}{
				"api_key": "",
			},
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  true,
			errMsg:   "missing or invalid api_key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cred, err := ct.Parse(tt.rawData, nil, tt.leaseTTL, tt.leaseID)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				require.NoError(t, err)
				assert.NotNil(t, cred)
				assert.Equal(t, credential.TypeOAuthBearerToken, cred.Type)
				assert.Equal(t, credential.CategoryOAuth, cred.Category)
				assert.Equal(t, tt.leaseTTL, cred.LeaseTTL)
				assert.NotEmpty(t, cred.Data["api_key"])
				// OAuth tokens are not revocable
				assert.False(t, cred.Revocable)
			}
		})
	}
}

func TestOAuthBearerTokenCredType_Parse_OptionalFields(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	rawData := map[string]interface{}{
		"api_key":    "test-token",
		"scope":      "read write",
		"token_type": "Bearer",
	}

	cred, err := ct.Parse(rawData, nil, 1*time.Hour, "")
	require.NoError(t, err)

	assert.Equal(t, "test-token", cred.Data["api_key"])
	assert.Equal(t, "read write", cred.Data["scope"])
	assert.Equal(t, "Bearer", cred.Data["token_type"])
}

func TestOAuthBearerTokenCredType_Validate(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	tests := []struct {
		name    string
		cred    *credential.Credential
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid credential",
			cred: &credential.Credential{
				Type: credential.TypeOAuthBearerToken,
				Data: map[string]string{
					"api_key": "test-token",
				},
			},
			wantErr: false,
		},
		{
			name: "wrong type",
			cred: &credential.Credential{
				Type: credential.TypeAPIKey,
				Data: map[string]string{
					"api_key": "test-token",
				},
			},
			wantErr: true,
			errMsg:  "expected type oauth_bearer_token",
		},
		{
			name: "missing api_key",
			cred: &credential.Credential{
				Type: credential.TypeOAuthBearerToken,
				Data: map[string]string{},
			},
			wantErr: true,
			errMsg:  "missing api_key",
		},
		{
			name: "empty api_key",
			cred: &credential.Credential{
				Type: credential.TypeOAuthBearerToken,
				Data: map[string]string{
					"api_key": "",
				},
			},
			wantErr: true,
			errMsg:  "missing api_key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ct.Validate(tt.cred)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestOAuthBearerTokenCredType_RequiresSpecRotation(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()
	assert.False(t, ct.RequiresSpecRotation())
}

// A spec's private_key is parsed in full at write time: an authorization_code spec is
// not test-minted, so anything the driver could not sign with would otherwise first
// fail at connect.
func TestValidateRSAPrivateKeyPEM(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	certTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certDER, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &rsaKey.PublicKey, rsaKey)
	require.NoError(t, err)

	encode := func(typ string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	cases := []struct {
		name   string
		value  string
		errMsg string
	}{
		{"unset", "", ""},
		{"PKCS8 RSA", encode("PRIVATE KEY", pkcs8), ""},
		{"PKCS1 RSA", encode("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), ""},
		{"not PEM", "not-a-pem", "must be a PEM-encoded RSA private key"},
		{"a certificate", encode("CERTIFICATE", certDER), "is not a private key"},
		{"an EC key", encode("PRIVATE KEY", ecDER), "must be an RSA key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRSAPrivateKeyPEM(tc.value)
			if tc.errMsg == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errMsg)
		})
	}
}

func TestOAuthBearerTokenCredType_SensitiveConfigFields(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()
	assert.ElementsMatch(t,
		[]string{"client_secret", "private_key", "refresh_token", "access_token"},
		ct.SensitiveConfigFields(),
	)
}

func TestOAuthBearerTokenCredType_ConnectGating(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	// client_credentials (default) is not connect-gated.
	assert.False(t, ct.RequiresConnect(credential.NewConfig(map[string]string{})))
	assert.False(t, ct.RequiresConnect(credential.NewConfig(map[string]string{"auth_method": "client_credentials"})))

	// authorization_code is connect-gated.
	ac := map[string]string{"auth_method": "authorization_code"}
	assert.True(t, ct.RequiresConnect(credential.NewConfig(ac)))
	assert.False(t, ct.IsConnected(credential.NewConfig(ac))) // no token sealed yet

	// Connected once a refresh token or static access token is sealed.
	assert.True(t, ct.IsConnected(credential.NewConfig(map[string]string{"auth_method": "authorization_code", "refresh_token": "rt"})))
	assert.True(t, ct.IsConnected(credential.NewConfig(map[string]string{"auth_method": "authorization_code", "access_token": "at"})))
}

func TestOAuthBearerTokenCredType_FieldSchemas(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()
	schemas := ct.FieldSchemas()

	assert.Contains(t, schemas, "api_key")
	assert.True(t, schemas["api_key"].Sensitive)
	assert.NotEmpty(t, schemas["api_key"].Description)

	assert.Contains(t, schemas, "scope")
	assert.False(t, schemas["scope"].Sensitive)

	assert.Contains(t, schemas, "token_type")
	assert.False(t, schemas["token_type"].Sensitive)
}

// TestOAuthBearerTokenCredType_SystemManagedFields pins the sealed keys against
// the schema that documents them. The declaration is a plain slice and the
// enforcement it drives is elsewhere, so nothing else would notice a fifth
// sealed field being added to ConfigSchema and left off this list — it would
// simply ship operator-settable.
func TestOAuthBearerTokenCredType_SystemManagedFields(t *testing.T) {
	ct := NewOAuthBearerTokenCredType()

	managed := make(map[string]bool)
	for _, f := range ct.SystemManagedConfigFields() {
		managed[f] = true
	}

	assert.Equal(t, map[string]bool{
		"refresh_token":            true,
		"access_token":             true,
		"refresh_token_expires_at": true,
		"access_token_expires_at":  true,
	}, managed)

	// Every field whose description calls itself sealed must be in the list.
	for _, field := range ct.ConfigSchema() {
		if strings.Contains(field.Description(), "not operator-set") {
			assert.True(t, managed[field.FieldName()],
				"%q is documented as sealed but is not declared system-managed", field.FieldName())
		}
	}
}
