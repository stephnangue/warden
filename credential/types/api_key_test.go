package types

import (
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyCredType_Metadata(t *testing.T) {
	ct := NewAPIKeyCredType()
	metadata := ct.Metadata()

	assert.Equal(t, credential.TypeAPIKey, metadata.Name)
	assert.Equal(t, credential.CategoryAPI, metadata.Category)
	assert.Contains(t, metadata.Description, "API key")
	assert.Equal(t, time.Duration(0), metadata.DefaultTTL)
}

// TestAPIKeyCredType_ValidateConfig_AWSSource covers an API key sourced from AWS
// Secrets Manager: the key comes from the fetched secret, so the spec validates the
// fetch config (secret_id, role_arn for keyless) instead of requiring an api_key field.
func TestAPIKeyCredType_ValidateConfig_AWSSource(t *testing.T) {
	ct := NewAPIKeyCredType()

	tests := []struct {
		name    string
		config  map[string]string
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid static secrets_manager",
			config:  map[string]string{"mint_method": "secrets_manager", "secret_id": "prod/app/openai"},
			wantErr: false,
		},
		{
			name:    "missing secret_id",
			config:  map[string]string{"mint_method": "secrets_manager"},
			wantErr: true,
			errMsg:  "secret_id",
		},
		{
			name:    "wrong mint_method for aws source",
			config:  map[string]string{"mint_method": "sts_assume_role"},
			wantErr: true,
			errMsg:  "secrets_manager",
		},
		{
			name:    "keyless requires role_arn",
			config:  map[string]string{"mint_method": "secrets_manager", "secret_id": "prod/app/openai", "subject_token_source": "warden_identity"},
			wantErr: true,
			errMsg:  "role_arn",
		},
		{
			name:    "keyless valid with role_arn",
			config:  map[string]string{"mint_method": "secrets_manager", "secret_id": "prod/app/openai", "subject_token_source": "warden_identity", "role_arn": "arn:aws:iam::1:role/x"},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ct.ValidateConfig(credential.NewConfig(tt.config), credential.SourceTypeAWS)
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

func TestAPIKeyCredType_ValidateConfig(t *testing.T) {
	ct := NewAPIKeyCredType()

	tests := []struct {
		name       string
		config     map[string]string
		sourceType string
		wantErr    bool
		errMsg     string
	}{
		// --- apikey source ---
		{
			name: "apikey source - valid config",
			config: map[string]string{
				"api_key": "sk-xxxxxxxxxxxxxxxxxxxx",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    false,
		},
		{
			name: "apikey source - with organization_id",
			config: map[string]string{
				"api_key":         "sk-xxxxxxxxxxxxxxxxxxxx",
				"organization_id": "org-123",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    false,
		},
		{
			name: "apikey source - with organization_id and project_id",
			config: map[string]string{
				"api_key":         "sk-xxxxxxxxxxxxxxxxxxxx",
				"organization_id": "org-123",
				"project_id":      "proj-456",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    false,
		},
		{
			name:       "apikey source - missing api_key",
			config:     map[string]string{},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    true,
			errMsg:     "api_key",
		},
		// --- Local source ---
		{
			name: "local source - valid config",
			config: map[string]string{
				"api_key": "sk-xxxxxxxxxxxxxxxxxxxx",
			},
			sourceType: credential.SourceTypeLocal,
			wantErr:    false,
		},
		{
			name: "local source - with optional fields",
			config: map[string]string{
				"api_key":         "sk-xxxxxxxxxxxxxxxxxxxx",
				"organization_id": "org-123",
			},
			sourceType: credential.SourceTypeLocal,
			wantErr:    false,
		},
		{
			name:       "local source - missing api_key",
			config:     map[string]string{},
			sourceType: credential.SourceTypeLocal,
			wantErr:    true,
			errMsg:     "api_key",
		},
		{
			name: "local source - empty api_key",
			config: map[string]string{
				"api_key": "",
			},
			sourceType: credential.SourceTypeLocal,
			wantErr:    true,
			errMsg:     "api_key",
		},
		// --- Sources that create the key upstream ---
		//
		// These carry no api_key in the spec: the driver creates a fresh key at
		// the upstream on every mint. Their absence from the allowlist made all
		// three drivers unreachable, since nothing else accepts their source.
		{
			name:       "elastic source - no api_key required",
			config:     map[string]string{},
			sourceType: credential.SourceTypeElastic,
			wantErr:    false,
		},
		{
			name: "elastic source - full mint config",
			config: map[string]string{
				"key_name":         "ingest-writer",
				"expiration":       "30d",
				"role_descriptors": `{"reader":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}`,
			},
			sourceType: credential.SourceTypeElastic,
			wantErr:    false,
		},
		{
			name:       "elastic source - empty expiration is refused",
			config:     map[string]string{"expiration": ""},
			sourceType: credential.SourceTypeElastic,
			wantErr:    true,
			errMsg:     "must not be empty",
		},
		{
			name:       "elastic source - Go duration notation is refused",
			config:     map[string]string{"expiration": "1h30m"},
			sourceType: credential.SourceTypeElastic,
			wantErr:    true,
			errMsg:     "not an Elasticsearch time value",
		},
		{
			name:       "elastic source - malformed role_descriptors",
			config:     map[string]string{"role_descriptors": "{not json"},
			sourceType: credential.SourceTypeElastic,
			wantErr:    true,
			errMsg:     "role_descriptors",
		},
		{
			// elastic chains at the source, not the spec: the fetched key
			// authenticates the source's own Security API calls. "not supported"
			// would be false, so the message says where it belongs.
			name:       "elastic source - spec-level secret_spec points at the source",
			config:     map[string]string{credential.ConfigSecretSpec: "es-cluster-key"},
			sourceType: credential.SourceTypeElastic,
			wantErr:    true,
			errMsg:     "set secret_spec on the source",
		},
		{
			name:       "grafana source - no api_key required",
			config:     map[string]string{"service_account_id": "42"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    false,
		},
		{
			name: "grafana source - full mint config",
			config: map[string]string{
				"service_account_id": "42",
				"token_expiry":       "30m",
				"name_prefix":        "warden-team-a-",
			},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    false,
		},
		{
			// The sweep reclaims only names carrying the default prefix, so a
			// prefix outside it mints tokens nothing ever removes.
			name:       "grafana source - a name_prefix outside the swept namespace is refused",
			config:     map[string]string{"service_account_id": "42", "name_prefix": "acme-"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "must start with",
		},
		{
			// The id may come from the source instead, which this method cannot
			// see — so presence is the store's check, shape is this one's.
			name:       "grafana source - a silent spec is fine here",
			config:     map[string]string{},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    false,
		},
		{
			name:       "grafana source - non-numeric service_account_id",
			config:     map[string]string{"service_account_id": "my-account"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "positive integer",
		},
		{
			// Warden mints on an account the operator provisioned, and that
			// account's role is the credential's privilege. Removing the field from
			// the schema would only make it unrecognised — and therefore masked on
			// read — so it is refused by name.
			name:       "grafana source - role is refused with guidance",
			config:     map[string]string{"service_account_id": "42", "role": "Admin"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "'role' is not settable",
		},
		{
			name:       "grafana source - org_id is refused with guidance",
			config:     map[string]string{"service_account_id": "42", "org_id": "1"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "'org_id' is not settable",
		},
		{
			// GetDuration swallows a parse error and hands back the default, so an
			// unchecked "60" mints a 1h token while the spec says otherwise.
			name:       "grafana source - unitless token_expiry is refused",
			config:     map[string]string{"service_account_id": "42", "token_expiry": "60"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "is not a duration",
		},
		{
			// Grafana reads secondsToLive=0 as "never expires".
			name:       "grafana source - zero token_expiry is refused",
			config:     map[string]string{"service_account_id": "42", "token_expiry": "0s"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "must be at least 1s",
		},
		{
			name:       "grafana source - sub-second token_expiry is refused",
			config:     map[string]string{"service_account_id": "42", "token_expiry": "500ms"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "must be at least 1s",
		},
		{
			name:       "grafana source - empty token_expiry is refused",
			config:     map[string]string{"service_account_id": "42", "token_expiry": ""},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "must not be empty",
		},
		{
			// grafana chains at the source, not the spec: the fetched token
			// authenticates the source's own service-account calls.
			name:       "grafana source - spec-level secret_spec points at the source",
			config:     map[string]string{credential.ConfigSecretSpec: "grafana-admin-token"},
			sourceType: credential.SourceTypeGrafana,
			wantErr:    true,
			errMsg:     "set secret_spec on the source",
		},
		// --- Unsupported source types ---
		{
			name: "unsupported source type - github",
			config: map[string]string{
				"api_key": "sk-test",
			},
			sourceType: "github",
			wantErr:    true,
			errMsg:     "require an apikey, local, vault, aws, elastic, or grafana source",
		},
		{
			// The honeycomb source driver was removed: its keys are served from a
			// vault through an apikey source instead. A spec still naming it must be
			// refused here rather than reaching a driver that no longer registers.
			name:       "unsupported source type - honeycomb",
			config:     map[string]string{"key_type": "ingest"},
			sourceType: "honeycomb",
			wantErr:    true,
			errMsg:     "require an apikey, local, vault, aws, elastic, or grafana source",
		},
		// --- Vault source ---
		{
			name: "vault source - valid static_apikey config",
			config: map[string]string{
				"mint_method": "static_apikey",
				"kv2_mount":   "secret",
				"secret_path": "apikeys/my-service",
			},
			sourceType: credential.SourceTypeVault,
			wantErr:    false,
		},
		{
			name: "vault source - missing mint_method",
			config: map[string]string{
				"kv2_mount":   "secret",
				"secret_path": "apikeys/my-service",
			},
			sourceType: credential.SourceTypeVault,
			wantErr:    true,
			errMsg:     "'mint_method' must be 'static_apikey'",
		},
		{
			name: "vault source - missing kv2_mount",
			config: map[string]string{
				"mint_method": "static_apikey",
				"secret_path": "apikeys/my-service",
			},
			sourceType: credential.SourceTypeVault,
			wantErr:    true,
			errMsg:     "'kv2_mount' is required",
		},
		{
			name: "vault source - missing secret_path",
			config: map[string]string{
				"mint_method": "static_apikey",
				"kv2_mount":   "secret",
			},
			sourceType: credential.SourceTypeVault,
			wantErr:    true,
			errMsg:     "'secret_path' is required",
		},
		// --- Credential chaining (secret_spec) ---
		{
			name: "apikey source - chained (secret_spec, no api_key)",
			config: map[string]string{
				"secret_spec":  "openai-key-in-vault",
				"secret_field": "api_key",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    false,
		},
		{
			name: "apikey source - chained without secret_field (single-key auto-detect)",
			config: map[string]string{
				"secret_spec": "openai-key-in-vault",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    false,
		},
		{
			name: "apikey source - api_key and secret_spec are mutually exclusive",
			config: map[string]string{
				"api_key":     "sk-inline",
				"secret_spec": "openai-key-in-vault",
			},
			sourceType: credential.SourceTypeAPIKey,
			wantErr:    true,
			errMsg:     "mutually exclusive",
		},
		{
			name: "local source - secret_spec not supported",
			config: map[string]string{
				"secret_spec": "openai-key-in-vault",
			},
			sourceType: credential.SourceTypeLocal,
			wantErr:    true,
			errMsg:     "not supported with a local source",
		},
		{
			name: "vault source - secret_spec not supported",
			config: map[string]string{
				"mint_method": "static_apikey",
				"kv2_mount":   "secret",
				"secret_path": "apikeys/my-service",
				"secret_spec": "openai-key-in-vault",
			},
			sourceType: credential.SourceTypeVault,
			wantErr:    true,
			errMsg:     "not supported with a hvault source",
		},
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

func TestAPIKeyCredType_Parse(t *testing.T) {
	ct := NewAPIKeyCredType()

	tests := []struct {
		name     string
		rawData  map[string]interface{}
		metadata map[string]interface{}
		leaseTTL time.Duration
		leaseID  string
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid api_key",
			rawData: map[string]interface{}{
				"api_key": "sk-xxxxxxxxxxxxxxxxxxxx",
			},
			metadata: nil,
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  false,
		},
		{
			name: "valid api_key with optional fields",
			rawData: map[string]interface{}{
				"api_key":         "sk-xxxxxxxxxxxxxxxxxxxx",
				"key_id":          "key-123",
				"key_name":        "production-key",
				"organization_id": "org-456",
			},
			metadata: nil,
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  false,
		},
		{
			name:     "missing api_key",
			rawData:  map[string]interface{}{},
			metadata: map[string]interface{}{},
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  true,
			errMsg:   "missing or invalid api_key",
		},
		{
			name: "empty api_key",
			rawData: map[string]interface{}{
				"api_key": "",
			},
			metadata: nil,
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  true,
			errMsg:   "missing or invalid api_key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cred, err := ct.Parse(tt.rawData, tt.metadata, tt.leaseTTL, tt.leaseID)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				require.NoError(t, err)
				assert.NotNil(t, cred)
				assert.Equal(t, credential.TypeAPIKey, cred.Type)
				assert.Equal(t, credential.CategoryAPI, cred.Category)
				assert.Equal(t, tt.leaseTTL, cred.LeaseTTL)
				assert.Equal(t, tt.leaseID, cred.LeaseID)
				assert.NotEmpty(t, cred.Data["api_key"])
				// Static keys are never revocable
				assert.False(t, cred.Revocable)
			}
		})
	}
}

// TestAPIKeyCredType_Parse_CarriesOnlyTheKey pins that this type owns exactly one
// field. Adjuncts reach a credential through operator-declared carriage, applied
// by the parser after Parse — not through a list here, which could only ever hold
// the fields anticipated when the type was written.
//
// The inversion is the point: these same names used to be copied, and a
// reinstated OptionalFields list would make this test fail rather than silently
// reintroduce the ceiling that left provider extractors unreachable.
func TestAPIKeyCredType_Parse_CarriesOnlyTheKey(t *testing.T) {
	ct := NewAPIKeyCredType()

	rawData := map[string]interface{}{
		"api_key":         "sk-xxxxxxxxxxxxxxxxxxxx",
		"key_id":          "key-123",
		"key_name":        "production-key",
		"organization_id": "org-456",
		"project_id":      "proj-789",
	}

	cred, err := ct.Parse(rawData, nil, 0, "")
	require.NoError(t, err)

	assert.Equal(t, "sk-xxxxxxxxxxxxxxxxxxxx", cred.Data["api_key"])
	assert.Len(t, cred.Data, 1, "Parse must carry api_key and nothing else: %v", cred.Data)
}

func TestAPIKeyCredType_Validate(t *testing.T) {
	ct := NewAPIKeyCredType()

	tests := []struct {
		name    string
		cred    *credential.Credential
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid credential",
			cred: &credential.Credential{
				Type: credential.TypeAPIKey,
				Data: map[string]string{
					"api_key": "sk-xxxxxxxxxxxxxxxxxxxx",
				},
			},
			wantErr: false,
		},
		{
			name: "wrong type",
			cred: &credential.Credential{
				Type: credential.TypeVaultToken,
				Data: map[string]string{
					"api_key": "sk-xxxxxxxxxxxxxxxxxxxx",
				},
			},
			wantErr: true,
			errMsg:  "expected type api_key",
		},
		{
			name: "missing api_key",
			cred: &credential.Credential{
				Type: credential.TypeAPIKey,
				Data: map[string]string{},
			},
			wantErr: true,
			errMsg:  "missing api_key",
		},
		{
			name: "empty api_key",
			cred: &credential.Credential{
				Type: credential.TypeAPIKey,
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

func TestAPIKeyCredType_RequiresSpecRotation(t *testing.T) {
	ct := NewAPIKeyCredType()
	assert.False(t, ct.RequiresSpecRotation())
}

func TestAPIKeyCredType_SensitiveConfigFields(t *testing.T) {
	ct := NewAPIKeyCredType()
	fields := ct.SensitiveConfigFields()
	assert.Len(t, fields, 2)
	assert.Contains(t, fields, "api_key")
	// A second secret, so it must be named: masking is the one thing an operator
	// cannot be asked to declare, since forgetting would print the key.
	assert.Contains(t, fields, "application_key")
}

// TestAPIKeyCredType_SensitiveConfigFieldsFor covers the three outcomes of
// config-aware masking, which a fixed list cannot express.
func TestAPIKeyCredType_SensitiveConfigFieldsFor(t *testing.T) {
	ct := NewAPIKeyCredType()

	fields := ct.SensitiveConfigFieldsFor(credential.NewConfig(map[string]string{
		"api_key":         "sk-xxxx",
		"application_key": "app-xxxx",
		"organization_id": "org-1",
		"workspace_id":    "wrkspc_01JwQvzr7rXLA5AGx3HKfFUJ",
		"mint_method":     "static_apikey",
		"secret_path":     "apikeys/thing",
		"totally_unknown": "could be anything",
	}))

	// Known secrets.
	assert.Contains(t, fields, "api_key")
	assert.Contains(t, fields, "application_key")

	// Declared adjuncts: readable, because the type knows what they are. The
	// workspace is the one an operator most needs to read back, since it decides
	// where a spec's spend lands.
	assert.NotContains(t, fields, "organization_id")
	assert.NotContains(t, fields, "workspace_id")

	// Mint locators: readable, because masking where a credential comes from
	// hides useful information and protects nothing.
	assert.NotContains(t, fields, "mint_method")
	assert.NotContains(t, fields, "secret_path")

	// Undeclared: the type cannot vouch for it, so it fails safe.
	assert.Contains(t, fields, "totally_unknown")
}

// DeclaredConfigFields states the rule SensitiveConfigFieldsFor applies: a
// config holding every declared key masks only the fixed secrets among them,
// and adds each key it does not declare. A "__" key is not declared.
func TestAPIKeyCredType_DeclaredConfigFields(t *testing.T) {
	ct := NewAPIKeyCredType()
	declared := ct.DeclaredConfigFields()
	assert.Contains(t, declared, "workspace_id", "a schema field")
	assert.Contains(t, declared, "secret_path", "a reserved name")
	assert.Contains(t, declared, "api_key", "a secret is declared too; SensitiveConfigFields masks it")
	assert.NotContains(t, declared, "__whatever")

	config := map[string]string{"totally_unknown": "x", "__whatever": "x"}
	for _, key := range declared {
		config[key] = "x"
	}
	assert.ElementsMatch(t,
		append(ct.SensitiveConfigFields(), "totally_unknown", "__whatever"),
		ct.SensitiveConfigFieldsFor(credential.NewConfig(config)))
}

// TestAPIKeyCredType_SensitiveConfigFieldsFor_AssertionProfileReadable pins why
// assertion_profile has to be in reservedSpecConfigKeys, which is not bookkeeping:
// an api_key spec masks every key it does not recognise, so without the reserved
// entry an operator reading back a spec would find the profile name redacted — a
// claim-shape selector, not a secret.
func TestAPIKeyCredType_SensitiveConfigFieldsFor_AssertionProfileReadable(t *testing.T) {
	ct := NewAPIKeyCredType()

	fields := ct.SensitiveConfigFieldsFor(credential.NewConfig(map[string]string{
		"api_key":                         "sk-xxxx",
		"mint_method":                     "static_apikey",
		credential.ConfigAssertionProfile: credential.DefaultAssertionProfileName,
		credential.ConfigAssertionTTL:     "2m",
	}))

	assert.Contains(t, fields, "api_key", "the actual secret still masks")
	assert.NotContains(t, fields, credential.ConfigAssertionProfile,
		"assertion_profile is a claim-shape selector and must read back in the clear")
	assert.NotContains(t, fields, credential.ConfigAssertionTTL,
		"assertion_ttl is a lifetime request and must read back in the clear")
}

// TestAPIKeyCredType_SensitiveConfigFieldsFor_UnderscorePrefixIsNotTrusted pins
// the one exemption that must not apply here.
//
// The "__" namespace belongs to the mint pipeline, and carriage treats it as
// reserved for exactly that reason. Spec config is different: nothing rejects a
// key called "__whatever", so trusting the prefix would leave the single shape of
// unknown key that reads back in the clear.
func TestAPIKeyCredType_SensitiveConfigFieldsFor_UnderscorePrefixIsNotTrusted(t *testing.T) {
	ct := NewAPIKeyCredType()
	fields := ct.SensitiveConfigFieldsFor(credential.NewConfig(map[string]string{
		"api_key":          "sk-xxxx",
		"__adjunct_fields": "organization_id",
		"__anything":       "could be a secret",
	}))
	assert.Contains(t, fields, "__adjunct_fields")
	assert.Contains(t, fields, "__anything")
}

func TestAPIKeyCredType_FieldSchemas(t *testing.T) {
	ct := NewAPIKeyCredType()
	schemas := ct.FieldSchemas()

	assert.Contains(t, schemas, "api_key")
	assert.True(t, schemas["api_key"].Sensitive)
	assert.NotEmpty(t, schemas["api_key"].Description)

	// The adjuncts are no longer type-owned data fields, so they have no schema
	// here — they are declared in ConfigSchema, which is what documents them and
	// keeps them readable on a spec read.
	assert.Len(t, schemas, 1)
}

// TestAPIKeyCredType_KnownAdjunctFieldsAreDeclared keeps the two lists in step.
// A name in KnownAdjunctFields but not in ConfigSchema would be rejected as
// undeclared when set, yet masked as unknown when read — a field the type both
// insists on and refuses to recognise.
func TestAPIKeyCredType_KnownAdjunctFieldsAreDeclared(t *testing.T) {
	ct := NewAPIKeyCredType()

	declared := make(map[string]bool)
	for _, v := range ct.ConfigSchema() {
		declared[v.FieldName()] = true
	}

	for _, field := range ct.KnownAdjunctFields() {
		assert.True(t, declared[field], "adjunct %q must be declared in ConfigSchema", field)
	}
}

// A mint parameter reads back in the clear only because it is declared. Left out
// of the schema, grafana's token_expiry was displayed to an operator as a secret.
func TestAPIKeyCredType_SensitiveConfigFieldsFor_GrafanaMintParams(t *testing.T) {
	ct := NewAPIKeyCredType()

	fields := ct.SensitiveConfigFieldsFor(credential.NewConfig(map[string]string{
		"service_account_id": "42",
		"name_prefix":        "warden-team-a-",
		"token_expiry":       "1h",
	}))

	for _, key := range []string{"service_account_id", "name_prefix", "token_expiry"} {
		assert.NotContains(t, fields, key, "%s shapes the mint and is not a secret", key)
	}
}

func TestValidateGrafanaTokenExpiry(t *testing.T) {
	for _, v := range []string{"1s", "30m", "1h", "24h", "90s500ms"} {
		t.Run("valid/"+v, func(t *testing.T) {
			assert.NoError(t, validateGrafanaTokenExpiry(v))
		})
	}
	// "" is the key present and empty, "60" is the unitless trap GetDuration would
	// swallow, and anything under a second becomes a token Grafana never expires.
	for _, v := range []string{"", "60", "1hour", "0s", "0", "500ms", "-1h"} {
		t.Run("invalid/"+v, func(t *testing.T) {
			assert.Error(t, validateGrafanaTokenExpiry(v))
		})
	}
}

func TestValidateGrafanaServiceAccountID(t *testing.T) {
	for _, v := range []string{"1", "42", "999999"} {
		assert.NoError(t, validateGrafanaServiceAccountID(v), "id %q", v)
	}
	for _, v := range []string{"", "0", "-1", "abc", "4.2", "../42"} {
		assert.Error(t, validateGrafanaServiceAccountID(v), "id %q must be refused", v)
	}
}

func TestValidateElasticTimeValue(t *testing.T) {
	valid := []string{"1h", "24h", "30d", "90m", "45s", "500ms", "1000micros", "5nanos"}
	for _, v := range valid {
		t.Run("valid/"+v, func(t *testing.T) {
			assert.NoError(t, validateElasticTimeValue(v))
		})
	}

	// The Go-notation values are the point of having a parser of our own:
	// time.ParseDuration accepts the last three and rejects "30d", which is the
	// value the driver documentation leads with.
	invalid := []string{"", "30", "d", "1.5h", "-1h", "1h30m", "30 days", "forever", "0h"}
	for _, v := range invalid {
		t.Run("invalid/"+v, func(t *testing.T) {
			assert.Error(t, validateElasticTimeValue(v))
		})
	}
}
