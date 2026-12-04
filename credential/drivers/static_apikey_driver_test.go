package drivers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Factory Tests
// =============================================================================

func TestStaticAPIKeyDriverFactory_Type(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}
	assert.Equal(t, credential.SourceTypeAPIKey, f.Type())
}

func TestStaticAPIKeyDriverFactory_SensitiveConfigFields(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}
	assert.Empty(t, f.SensitiveConfigFields(), "no secret is stored on the source, and ca_data is public")
}

func TestStaticAPIKeyDriverFactory_InferCredentialType(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}
	ct, err := f.InferCredentialType(credential.NewConfig(map[string]string{}))
	require.NoError(t, err)
	assert.Equal(t, credential.TypeAPIKey, ct)
}

func TestStaticAPIKeyDriverFactory_ValidateConfig(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}

	tests := []struct {
		name    string
		config  credential.Config
		wantErr bool
		errMsg  string
	}{
		{
			name:    "valid empty config",
			config:  credential.NewConfig(map[string]string{}),
			wantErr: false,
		},
		{
			name:    "valid with api_url",
			config:  credential.NewConfig(map[string]string{"api_url": "https://api.openai.com"}),
			wantErr: false,
		},
		{
			name: "valid with all optional fields",
			config: credential.NewConfig(map[string]string{
				"api_url":           "https://api.anthropic.com",
				"verify_endpoint":   "/v1/models",
				"verify_method":     "GET",
				"auth_header_type":  "custom_header",
				"auth_header_name":  "x-api-key",
				"extra_headers":     "anthropic-version:2023-06-01",
				"credential_fields": "organization_id",
				"display_name":      "Anthropic",
			}),
			wantErr: false,
		},
		{
			name:    "invalid api_url - http scheme",
			config:  credential.NewConfig(map[string]string{"api_url": "http://example.com"}),
			wantErr: true,
			errMsg:  "must use https://",
		},
		{
			name:    "invalid api_url - no host",
			config:  credential.NewConfig(map[string]string{"api_url": "https://"}),
			wantErr: true,
			errMsg:  "must include a host",
		},
		{
			name:    "invalid verify_method",
			config:  credential.NewConfig(map[string]string{"verify_method": "DELETE"}),
			wantErr: true,
			errMsg:  "verify_method must be GET or POST",
		},
		{
			name:    "invalid auth_header_type",
			config:  credential.NewConfig(map[string]string{"auth_header_type": "basic"}),
			wantErr: true,
			errMsg:  "auth_header_type must be one of",
		},
		{
			name:    "custom_header without auth_header_name",
			config:  credential.NewConfig(map[string]string{"auth_header_type": "custom_header"}),
			wantErr: true,
			errMsg:  "auth_header_name is required",
		},
		{
			name: "custom_header with auth_header_name",
			config: credential.NewConfig(map[string]string{
				"auth_header_type": "custom_header",
				"auth_header_name": "x-api-key",
			}),
			wantErr: false,
		},
		{
			name:    "invalid extra_headers format",
			config:  credential.NewConfig(map[string]string{"extra_headers": "no-colon"}),
			wantErr: true,
			errMsg:  "expected key:value format",
		},
		{
			name:    "valid extra_headers",
			config:  credential.NewConfig(map[string]string{"extra_headers": "anthropic-version:2023-06-01,x-custom:value"}),
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := f.ValidateConfig(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestStaticAPIKeyDriverFactory_Create(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}
	log, _ := logger.NewGatedLogger(nil, logger.GatedWriterConfig{})
	driver, err := f.Create(credential.NewConfig(map[string]string{"api_url": "https://api.openai.com"}), log)
	require.NoError(t, err)
	require.NotNil(t, driver)
	assert.Equal(t, credential.SourceTypeAPIKey, driver.Type())
}

// =============================================================================
// Driver Tests
// =============================================================================

func createTestAPIKeyDriver(t *testing.T, config map[string]string) *StaticAPIKeyDriver {
	t.Helper()
	f := &StaticAPIKeyDriverFactory{}
	log, _ := logger.NewGatedLogger(nil, logger.GatedWriterConfig{})
	driver, err := f.Create(credential.NewConfig(config), log)
	require.NoError(t, err)
	return driver.(*StaticAPIKeyDriver)
}

func TestStaticAPIKeyDriver_Type(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	assert.Equal(t, credential.SourceTypeAPIKey, d.Type())
}

func TestStaticAPIKeyDriver_Cleanup(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	assert.NoError(t, d.Cleanup(context.Background()))
}

func TestStaticAPIKeyDriver_Revoke_NoOp(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	assert.NoError(t, d.Revoke(context.Background(), "any-lease-id"))
	assert.NoError(t, d.Revoke(context.Background(), ""))
}

func TestStaticAPIKeyDriver_NotRotatable(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	var sd credential.SourceDriver = d
	_, ok := sd.(credential.Rotatable)
	assert.False(t, ok, "StaticAPIKeyDriver should not implement credential.Rotatable")
}

func TestStaticAPIKeyDriver_MintCredential(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	spec := &credential.CredSpec{
		Name:   "test",
		Type:   credential.TypeAPIKey,
		Config: credential.NewConfig(map[string]string{"api_key": "sk-test-key-123"}),
	}
	rawData, _, ttl, leaseID, err := d.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "sk-test-key-123", rawData["api_key"])
	assert.Equal(t, time.Duration(0), ttl)
	assert.Empty(t, leaseID)
}

func TestStaticAPIKeyDriver_MintCredential_EmptyKey(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"display_name": "OpenAI"})
	spec := &credential.CredSpec{
		Name:   "test",
		Type:   credential.TypeAPIKey,
		Config: credential.NewConfig(map[string]string{"api_key": ""}),
	}
	_, _, _, _, err := d.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OpenAI API key")
}

func TestStaticAPIKeyDriver_MintCredential_DisplayName(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{}),
	}
	_, _, _, _, err := d.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "API Key") // default display name
}

func TestStaticAPIKeyDriver_GetAPIURL(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"api_url": "https://api.openai.com"})
	assert.Equal(t, "https://api.openai.com", d.getAPIURL())
}

func TestStaticAPIKeyDriver_GetAPIURL_TrailingSlash(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"api_url": "https://api.openai.com/"})
	assert.Equal(t, "https://api.openai.com", d.getAPIURL())
}

func TestStaticAPIKeyDriver_GetAPIURL_Empty(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	assert.Equal(t, "", d.getAPIURL())
}

// =============================================================================
// Credential Fields Tests
// =============================================================================

func TestStaticAPIKeyDriver_MintCredential_CredentialFields(t *testing.T) {
	t.Run("copies configured metadata fields", func(t *testing.T) {
		d := createTestAPIKeyDriver(t, map[string]string{
			"credential_fields": "organization_id,project_id",
		})
		spec := &credential.CredSpec{
			Name: "test",
			Config: credential.NewConfig(map[string]string{
				"api_key":         "sk-test",
				"organization_id": "org-456",
				"project_id":      "proj-789",
			}),
		}
		rawData, _, _, _, err := d.MintCredential(context.Background(), spec)
		require.NoError(t, err)
		assert.Equal(t, "org-456", rawData["organization_id"])
		assert.Equal(t, "proj-789", rawData["project_id"])
	})

	t.Run("skips empty metadata fields", func(t *testing.T) {
		d := createTestAPIKeyDriver(t, map[string]string{
			"credential_fields": "organization_id",
		})
		spec := &credential.CredSpec{
			Name:   "test",
			Config: credential.NewConfig(map[string]string{"api_key": "sk-test"}),
		}
		rawData, _, _, _, err := d.MintCredential(context.Background(), spec)
		require.NoError(t, err)
		assert.Nil(t, rawData["organization_id"])
	})

	t.Run("no metadata when not configured", func(t *testing.T) {
		d := createTestAPIKeyDriver(t, map[string]string{})
		spec := &credential.CredSpec{
			Name: "test",
			Config: credential.NewConfig(map[string]string{
				"api_key":         "sk-test",
				"organization_id": "org-123",
			}),
		}
		rawData, _, _, _, err := d.MintCredential(context.Background(), spec)
		require.NoError(t, err)
		assert.Nil(t, rawData["organization_id"])
	})
}

// =============================================================================
// Chained Secret (MintFromSecret) Tests
// =============================================================================

func TestStaticAPIKeyDriver_ImplementsChainedSecretMinter(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	var sd credential.SourceDriver = d
	_, ok := sd.(credential.ChainedSecretMinter)
	assert.True(t, ok, "StaticAPIKeyDriver should implement credential.ChainedSecretMinter")
}

func TestStaticAPIKeyDriver_MintFromSecret(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	spec := &credential.CredSpec{
		Name:   "test",
		Type:   credential.TypeAPIKey,
		Config: credential.NewConfig(map[string]string{"secret_spec": "openai-key-in-vault", "secret_field": "api_key"}),
	}
	material := credential.SecretMaterial{
		Data:  map[string]string{"api_key": "sk-chained-key"},
		Field: "api_key",
	}
	rawData, _, ttl, leaseID, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-chained-key", rawData["api_key"])
	assert.Equal(t, time.Duration(0), ttl)
	assert.Empty(t, leaseID)
}

func TestStaticAPIKeyDriver_MintFromSecret_AutoDetectSingleKey(t *testing.T) {
	// No secret_field resolved (Field == ""): fall back to the conventional "api_key" key.
	d := createTestAPIKeyDriver(t, map[string]string{})
	spec := &credential.CredSpec{Name: "test", Config: credential.NewConfig(map[string]string{"secret_spec": "ref"})}
	material := credential.SecretMaterial{Data: map[string]string{"api_key": "sk-fallback"}, Field: ""}
	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-fallback", rawData["api_key"])
}

func TestStaticAPIKeyDriver_MintFromSecret_CredentialFields(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "organization_id"})
	spec := &credential.CredSpec{
		Name: "test",
		Config: credential.NewConfig(map[string]string{
			"secret_spec":     "ref",
			"secret_field":    "api_key",
			"organization_id": "org-999",
		}),
	}
	material := credential.SecretMaterial{Data: map[string]string{"api_key": "sk-x"}, Field: "api_key"}
	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-x", rawData["api_key"])
	assert.Equal(t, "org-999", rawData["organization_id"])
	assert.Equal(t, "organization_id", rawData[credential.RawAdjunctFieldsKey],
		"the driver must name what it resolved, or the parser cannot tell a credential field from a payload key")
}

// TestStaticAPIKeyDriver_MintFromSecret_AdjunctFromMaterial covers the keyless
// shape: a multi-field credential living entirely in one fetched secret, with
// nothing in the spec. Before, MintFromSecret took the selected value and
// discarded the rest of the payload, so the second field was unreachable.
func TestStaticAPIKeyDriver_MintFromSecret_AdjunctFromMaterial(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "application_key"})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"secret_spec": "ref"}),
	}
	material := credential.SecretMaterial{Data: map[string]string{
		"api_key":         "sk-from-vault",
		"application_key": "app-from-vault",
		"owner":           "not-declared",
	}}

	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-from-vault", rawData["api_key"])
	assert.Equal(t, "app-from-vault", rawData["application_key"])
	assert.NotContains(t, rawData, "owner", "an undeclared payload field is not credential material")
	assert.Equal(t, "application_key", rawData[credential.RawAdjunctFieldsKey])
}

// The fetched payload wins over spec config, which is what lets one declaration
// serve both a keyless spec and one that pins a value inline.
func TestStaticAPIKeyDriver_MintFromSecret_MaterialBeatsSpecConfig(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "application_key"})
	spec := &credential.CredSpec{
		Name: "test",
		Config: credential.NewConfig(map[string]string{
			"secret_spec":     "ref",
			"application_key": "app-from-spec",
		}),
	}
	material := credential.SecretMaterial{Data: map[string]string{
		"api_key":         "sk-from-vault",
		"application_key": "app-from-vault",
	}}

	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "app-from-vault", rawData["application_key"])
}

// The mixed shape: secrets from the vault, a non-secret adjunct inline. The
// declared field is absent from the payload, so it falls back to spec config.
func TestStaticAPIKeyDriver_MintFromSecret_AdjunctFallsBackToSpecConfig(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "email"})
	spec := &credential.CredSpec{
		Name: "test",
		Config: credential.NewConfig(map[string]string{
			"secret_spec": "ref",
			"email":       "svc@corp.com",
		}),
	}
	material := credential.SecretMaterial{Data: map[string]string{"api_key": "sk-from-vault"}}

	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-from-vault", rawData["api_key"])
	assert.Equal(t, "svc@corp.com", rawData["email"])
}

// TestStaticAPIKeyDriver_MintFromSecret_DeclaredAPIKeyCannotClobberSelection is
// the reason the loop skips a field rawData already holds.
//
// api_key is not a reserved name — an operator may declare it — and on the chained
// path the payload can hold an api_key alongside whatever secret_field selected.
// Copying it would silently mint a different secret than the spec asked for, and
// the parser's own overwrite guard cannot see it: the damage is done before Parse.
func TestStaticAPIKeyDriver_MintFromSecret_DeclaredAPIKeyCannotClobberSelection(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "api_key"})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"secret_spec": "ref", "secret_field": "prod_key"}),
	}
	material := credential.SecretMaterial{
		Data:  map[string]string{"prod_key": "sk-selected", "api_key": "sk-other"},
		Field: "prod_key",
	}

	rawData, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.NoError(t, err)
	assert.Equal(t, "sk-selected", rawData["api_key"], "secret_field's selection must survive the declaration")
}

// A source whose credential_fields names a mint locator is rejected at write.
// The driver skips it at mint too, so a source stored before that check cannot
// move a locator into credential data.
// TestStaticAPIKeyDriverFactory_RejectsFormerKeyName keeps a rename from being a
// silent narrowing.
//
// optional_metadata was this key's former name. Ignoring it as an unknown key
// would leave the source declaring nothing, its specs minting without the fields
// they set, and the providers reading those fields taking their fallback branch —
// which looks like a working mount. The write fails instead.
func TestStaticAPIKeyDriverFactory_RejectsFormerKeyName(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}

	err := f.ValidateConfig(credential.NewConfig(map[string]string{"optional_metadata": "organization_id"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential_fields", "the error must name the key to use instead")

	assert.NoError(t, f.ValidateConfig(credential.NewConfig(map[string]string{"credential_fields": "organization_id"})))
}

func TestStaticAPIKeyDriver_ValidateConfig_RejectsReservedCredentialFields(t *testing.T) {
	f := &StaticAPIKeyDriverFactory{}

	for _, name := range []string{"secret_path", "mint_method", "secret_spec", "json_key_map", "__adjunct_fields"} {
		err := f.ValidateConfig(credential.NewConfig(map[string]string{"credential_fields": name}))
		assert.ErrorContains(t, err, "credential_fields cannot name", "name %q", name)
	}

	assert.NoError(t, f.ValidateConfig(credential.NewConfig(map[string]string{"credential_fields": "organization_id,email"})))
}

func TestStaticAPIKeyDriver_MintCredential_SkipsReservedCredentialFields(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"credential_fields": "secret_path"})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-x", "secret_path": "apikeys/prod"}),
	}

	rawData, _, _, _, err := d.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.NotContains(t, rawData, "secret_path")
	assert.NotContains(t, rawData, credential.RawAdjunctFieldsKey, "nothing carried, so nothing declared")
}

func TestStaticAPIKeyDriver_MintFromSecret_EmptyField(t *testing.T) {
	// secret_field resolved but empty/absent → fail loudly, do NOT fall back.
	d := createTestAPIKeyDriver(t, map[string]string{"display_name": "OpenAI"})
	spec := &credential.CredSpec{Name: "test", Config: credential.NewConfig(map[string]string{"secret_spec": "ref", "secret_field": "api_key"})}
	material := credential.SecretMaterial{Data: map[string]string{"other": "x"}, Field: "api_key"}
	_, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `secret_field "api_key"`)
}

func TestStaticAPIKeyDriver_MintFromSecret_NoKey(t *testing.T) {
	// No field resolved and no conventional "api_key" key present.
	d := createTestAPIKeyDriver(t, map[string]string{"display_name": "OpenAI"})
	spec := &credential.CredSpec{Name: "test", Config: credential.NewConfig(map[string]string{"secret_spec": "ref"})}
	material := credential.SecretMaterial{Data: map[string]string{"token": "x"}, Field: ""}
	_, _, _, _, err := d.MintFromSecret(context.Background(), spec, material)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no API key in fetched secret material")
}

func TestStaticAPIKeyDriver_MintCredential_ChainedFailsClosed(t *testing.T) {
	t.Run("spec-level secret_spec", func(t *testing.T) {
		d := createTestAPIKeyDriver(t, map[string]string{})
		spec := &credential.CredSpec{Name: "test", Config: credential.NewConfig(map[string]string{"secret_spec": "ref"})}
		_, _, _, _, err := d.MintCredential(context.Background(), spec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential chaining")
	})

	t.Run("source-level secret_spec", func(t *testing.T) {
		d := createTestAPIKeyDriver(t, map[string]string{"secret_spec": "ref"})
		spec := &credential.CredSpec{Name: "test", Config: credential.NewConfig(map[string]string{})}
		_, _, _, _, err := d.MintCredential(context.Background(), spec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "credential chaining")
	})
}

// =============================================================================
// VerifySpec Tests
// =============================================================================

func TestStaticAPIKeyDriver_VerifySpec_Bearer(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/v1/models", r.URL.Path)
		assert.Equal(t, "Bearer sk-valid-key", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	d := &StaticAPIKeyDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeAPIKey,
			Config: credential.NewConfig(map[string]string{
				"api_url":         server.URL,
				"verify_endpoint": "/v1/models",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-valid-key"}),
	}
	err := d.VerifySpec(context.Background(), spec)
	assert.NoError(t, err)
}

func TestStaticAPIKeyDriver_VerifySpec_CustomHeader(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/v1/models", r.URL.Path)
		assert.Equal(t, "sk-valid-key", r.Header.Get("x-api-key"))
		assert.Equal(t, "2023-06-01", r.Header.Get("anthropic-version"))
		assert.Empty(t, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := &StaticAPIKeyDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeAPIKey,
			Config: credential.NewConfig(map[string]string{
				"api_url":          server.URL,
				"verify_endpoint":  "/v1/models",
				"auth_header_type": "custom_header",
				"auth_header_name": "x-api-key",
				"extra_headers":    "anthropic-version:2023-06-01",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-valid-key"}),
	}
	err := d.VerifySpec(context.Background(), spec)
	assert.NoError(t, err)
}

func TestStaticAPIKeyDriver_VerifySpec_PostMethod(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/auth.test", r.URL.Path)
		assert.Equal(t, "Bearer sk-valid-key", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := &StaticAPIKeyDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeAPIKey,
			Config: credential.NewConfig(map[string]string{
				"api_url":         server.URL,
				"verify_endpoint": "/auth.test",
				"verify_method":   "POST",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-valid-key"}),
	}
	err := d.VerifySpec(context.Background(), spec)
	assert.NoError(t, err)
}

func TestStaticAPIKeyDriver_VerifySpec_NoVerifyEndpoint(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-test"}),
	}
	err := d.VerifySpec(context.Background(), spec)
	assert.NoError(t, err) // skips verification
}

func TestStaticAPIKeyDriver_VerifySpec_InvalidKey(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"invalid_auth"}`))
	}))
	defer server.Close()

	d := &StaticAPIKeyDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeAPIKey,
			Config: credential.NewConfig(map[string]string{
				"api_url":         server.URL,
				"verify_endpoint": "/v1/models",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": "sk-invalid"}),
	}
	err := d.VerifySpec(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verification failed")
}

func TestStaticAPIKeyDriver_VerifySpec_EmptyKey(t *testing.T) {
	d := createTestAPIKeyDriver(t, map[string]string{"display_name": "OpenAI"})
	spec := &credential.CredSpec{
		Name:   "test",
		Config: credential.NewConfig(map[string]string{"api_key": ""}),
	}
	err := d.VerifySpec(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "OpenAI API key")
}

// =============================================================================
// BuildAuthHeaders Tests
// =============================================================================

func TestBuildAPIKeyAuthHeaders(t *testing.T) {
	tests := []struct {
		name          string
		config        credential.Config
		apiKey        string
		expectHeader  string
		expectValue   string
		noAuthzHeader bool
	}{
		{
			name:         "default bearer",
			config:       credential.NewConfig(map[string]string{}),
			apiKey:       "sk-123",
			expectHeader: "Authorization",
			expectValue:  "Bearer sk-123",
		},
		{
			name:         "explicit bearer",
			config:       credential.NewConfig(map[string]string{"auth_header_type": "bearer"}),
			apiKey:       "sk-123",
			expectHeader: "Authorization",
			expectValue:  "Bearer sk-123",
		},
		{
			name:         "token type",
			config:       credential.NewConfig(map[string]string{"auth_header_type": "token"}),
			apiKey:       "sk-123",
			expectHeader: "Authorization",
			expectValue:  "Token sk-123",
		},
		{
			name:          "custom header",
			config:        credential.NewConfig(map[string]string{"auth_header_type": "custom_header", "auth_header_name": "x-api-key"}),
			apiKey:        "sk-123",
			expectHeader:  "x-api-key",
			expectValue:   "sk-123",
			noAuthzHeader: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := buildAPIKeyAuthHeaders(tt.config, tt.apiKey)
			assert.Equal(t, tt.expectValue, headers[tt.expectHeader])
			assert.Equal(t, "application/json", headers["Accept"])
			if tt.noAuthzHeader {
				_, hasAuth := headers["Authorization"]
				assert.False(t, hasAuth)
			}
		})
	}
}

func TestBuildAPIKeyAuthHeaders_ExtraHeaders(t *testing.T) {
	config := map[string]string{
		"auth_header_type": "custom_header",
		"auth_header_name": "x-api-key",
		"extra_headers":    "anthropic-version:2023-06-01,x-custom:value",
	}
	headers := buildAPIKeyAuthHeaders(credential.NewConfig(config), "sk-test")
	assert.Equal(t, "sk-test", headers["x-api-key"])
	assert.Equal(t, "2023-06-01", headers["anthropic-version"])
	assert.Equal(t, "value", headers["x-custom"])
}

// =============================================================================
// ParseExtraHeaders Tests
// =============================================================================

func TestParseExtraHeaders(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    map[string]string
		wantErr bool
	}{
		{
			name: "single pair",
			raw:  "anthropic-version:2023-06-01",
			want: map[string]string{"anthropic-version": "2023-06-01"},
		},
		{
			name: "multiple pairs",
			raw:  "key1:val1,key2:val2",
			want: map[string]string{"key1": "val1", "key2": "val2"},
		},
		{
			name: "with spaces",
			raw:  " key1 : val1 , key2 : val2 ",
			want: map[string]string{"key1": "val1", "key2": "val2"},
		},
		{
			name:    "invalid format",
			raw:     "no-colon",
			wantErr: true,
		},
		{
			name: "empty string",
			raw:  "",
			want: map[string]string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseExtraHeaders(tt.raw)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// =============================================================================
// URL Validator Test
// =============================================================================

func TestValidateAPIKeyURL(t *testing.T) {
	tests := []struct {
		url     string
		wantErr bool
		errMsg  string
	}{
		{"https://api.example.com", false, ""},
		{"https://custom.example.com", false, ""},
		{"http://api.example.com", true, "must use https://"},
		{"ftp://api.example.com", true, "must use https://"},
		{"https://", true, "must include a host"},
		{"not-a-url", true, "must use https://"},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			err := validateAPIKeyURL(tt.url, false)
			if tt.wantErr {
				require.Error(t, err)

				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestValidateAPIKeyURL_TLSSkipVerify(t *testing.T) {
	// HTTP allowed when tlsSkipVerify is true
	require.NoError(t, validateAPIKeyURL("http://api.local", true))
	// HTTPS still works
	require.NoError(t, validateAPIKeyURL("https://api.local", true))
	// FTP still rejected
	require.Error(t, validateAPIKeyURL("ftp://api.local", true))
}
