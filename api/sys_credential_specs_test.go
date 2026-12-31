package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSys_CreateCredentialSpec(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/cred/specs/my-spec" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"name":"my-spec","type":"kv","source":"my-src","message":"created","config":{"key":"val"},"min_ttl":300,"max_ttl":3600,"rotation_period":1800}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().CreateCredentialSpec("my-spec", &CreateCredentialSpecInput{
		Type:           "kv",
		Source:         "my-src",
		Config:         map[string]string{"key": "val"},
		MinTTL:         5 * time.Minute,
		MaxTTL:         time.Hour,
		RotationPeriod: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateCredentialSpec failed: %v", err)
	}
	if out.Name != "my-spec" {
		t.Errorf("expected name my-spec, got %s", out.Name)
	}
	if out.Type != "kv" {
		t.Errorf("expected type kv, got %s", out.Type)
	}
	if out.Source != "my-src" {
		t.Errorf("expected source my-src, got %s", out.Source)
	}
	if out.MinTTL != 5*time.Minute {
		t.Errorf("expected min_ttl 5m, got %v", out.MinTTL)
	}
	if out.MaxTTL != time.Hour {
		t.Errorf("expected max_ttl 1h, got %v", out.MaxTTL)
	}
	if out.RotationPeriod != 30*time.Minute {
		t.Errorf("expected rotation_period 30m, got %v", out.RotationPeriod)
	}
}

func TestSys_CreateCredentialSpec_NilInput(t *testing.T) {
	config := DefaultConfig()
	config.Address = "http://127.0.0.1:1"
	client, _ := NewClient(config)

	_, err := client.Sys().CreateCredentialSpec("test", nil)
	if err == nil {
		t.Fatal("expected error for nil input")
	}
}

func TestSys_GetCredentialSpec(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"name":"my-spec","type":"kv","source":"my-src","config":{"key":"val"},"min_ttl":60,"max_ttl":120,"rotation_period":300,"rotation_managed":["client_secret"],"trust":{"issuer":"https://warden.example.com","role_prefix":"root/"}}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().GetCredentialSpec("my-spec")
	if err != nil {
		t.Fatalf("GetCredentialSpec failed: %v", err)
	}
	if len(out.Trust) != 2 || out.Trust["issuer"] != "https://warden.example.com" || out.Trust["role_prefix"] != "root/" {
		t.Errorf("unexpected trust: %v", out.Trust)
	}
	if out.Name != "my-spec" {
		t.Errorf("expected my-spec, got %s", out.Name)
	}
	if out.MinTTL != time.Minute {
		t.Errorf("expected 1m, got %v", out.MinTTL)
	}
	if out.MaxTTL != 2*time.Minute {
		t.Errorf("expected 2m, got %v", out.MaxTTL)
	}
	if out.RotationPeriod != 5*time.Minute {
		t.Errorf("expected 5m, got %v", out.RotationPeriod)
	}
	if len(out.RotationManaged) != 1 || out.RotationManaged[0] != "client_secret" {
		t.Errorf("unexpected rotation_managed: %v", out.RotationManaged)
	}
}

func TestSys_ListCredentialSpecs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("warden-list") != "true" {
			t.Error("expected warden-list=true")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"specs":[{"name":"s1","type":"kv","source":"src1","min_ttl":60,"max_ttl":120},{"name":"s2","type":"db","source":"src2","config":{"db":"pg"},"min_ttl":30,"max_ttl":60,"rotation_period":600,"rotation_managed":["client_secret"]}]}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	specs, err := client.Sys().ListCredentialSpecs()
	if err != nil {
		t.Fatalf("ListCredentialSpecs failed: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 specs, got %d", len(specs))
	}
	if specs[0].Name != "s1" {
		t.Errorf("expected s1, got %s", specs[0].Name)
	}
	if specs[1].Config["db"] != "pg" {
		t.Errorf("unexpected config: %v", specs[1].Config)
	}
	if specs[1].RotationPeriod != 10*time.Minute {
		t.Errorf("expected 10m, got %v", specs[1].RotationPeriod)
	}
	if specs[0].RotationManaged != nil {
		t.Errorf("expected no rotation_managed, got %v", specs[0].RotationManaged)
	}
	if len(specs[1].RotationManaged) != 1 || specs[1].RotationManaged[0] != "client_secret" {
		t.Errorf("unexpected rotation_managed: %v", specs[1].RotationManaged)
	}
}

func TestSys_ListCredentialSpecs_Empty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	specs, err := client.Sys().ListCredentialSpecs()
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
	if len(specs) != 0 {
		t.Errorf("expected empty, got %d", len(specs))
	}
}

func TestSys_UpdateCredentialSpec(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"name":"my-spec","message":"updated"}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	minTTL := 2 * time.Minute
	maxTTL := 10 * time.Minute
	rp := 5 * time.Minute
	out, err := client.Sys().UpdateCredentialSpec("my-spec", &UpdateCredentialSpecInput{
		Config:         map[string]string{"key": "new"},
		MinTTL:         &minTTL,
		MaxTTL:         &maxTTL,
		RotationPeriod: &rp,
	})
	if err != nil {
		t.Fatalf("UpdateCredentialSpec failed: %v", err)
	}
	if out.Name != "my-spec" {
		t.Errorf("expected my-spec, got %s", out.Name)
	}
	if out.Message != "updated" {
		t.Errorf("unexpected message: %s", out.Message)
	}
}

// TestSys_CredentialSpecWarnings pins that non-fatal server warnings — e.g. an
// assertion_ttl the issuer will cap at mint — reach the typed outputs of both create
// and update, and that a response without them decodes to nil.
func TestSys_CredentialSpecWarnings(t *testing.T) {
	const warning = "assertion_ttl 2h0m0s exceeds the issuer's assertion_ttl 5m0s"
	body := `{"data":{"name":"my-spec","message":"ok","warnings":["` + warning + `"]}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(body))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	created, err := client.Sys().CreateCredentialSpec("my-spec", &CreateCredentialSpecInput{Type: "kv", Source: "my-src"})
	if err != nil {
		t.Fatalf("CreateCredentialSpec failed: %v", err)
	}
	if len(created.Warnings) != 1 || created.Warnings[0] != warning {
		t.Errorf("create: expected [%q], got %q", warning, created.Warnings)
	}

	updated, err := client.Sys().UpdateCredentialSpec("my-spec", &UpdateCredentialSpecInput{})
	if err != nil {
		t.Fatalf("UpdateCredentialSpec failed: %v", err)
	}
	if len(updated.Warnings) != 1 || updated.Warnings[0] != warning {
		t.Errorf("update: expected [%q], got %q", warning, updated.Warnings)
	}

	body = `{"data":{"name":"my-spec","message":"ok"}}`
	clean, err := client.Sys().CreateCredentialSpec("my-spec", &CreateCredentialSpecInput{Type: "kv", Source: "my-src"})
	if err != nil {
		t.Fatalf("CreateCredentialSpec failed: %v", err)
	}
	if clean.Warnings != nil {
		t.Errorf("a response without warnings must decode to nil, got %q", clean.Warnings)
	}
}

func TestSys_UpdateCredentialSpec_NilInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"name":"my-spec","message":"ok"}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	_, err := client.Sys().UpdateCredentialSpec("my-spec", nil)
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
}

func TestSys_DeleteCredentialSpec(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/cred/specs/my-spec" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	err := client.Sys().DeleteCredentialSpec("my-spec")
	if err != nil {
		t.Fatalf("DeleteCredentialSpec failed: %v", err)
	}
}

// A type read decodes the masking rule, and Masks applies it: a sensitive key
// first, then, when undeclared keys are sensitive, every key not declared.
func TestSys_GetCredentialTypes(t *testing.T) {
	client, rec := newRoleServer(t, http.StatusOK, `{"data":{
		"type":"api_key",
		"sensitive_fields":["api_key","application_key"],
		"undeclared_fields_sensitive":true,
		"declared_fields":["api_key","application_key","organization_id","secret_path"]
	},"warnings":["w1"]}`)

	info, err := client.Sys().GetCredentialSpecType("api_key")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, rec.method)
	assert.Equal(t, "/v1/sys/cred/spec-types/api_key", rec.path)
	assert.Equal(t, &CredentialTypeInfo{
		Type:                      "api_key",
		SensitiveFields:           []string{"api_key", "application_key"},
		UndeclaredFieldsSensitive: true,
		DeclaredFields:            []string{"api_key", "application_key", "organization_id", "secret_path"},
		Warnings:                  []string{"w1"},
	}, info)
	assert.True(t, info.Masks("api_key"), "sensitive, though declared")
	assert.False(t, info.Masks("organization_id"))
	assert.False(t, info.Masks("secret_path"))
	assert.True(t, info.Masks("totally_unknown"))

	client, rec = newRoleServer(t, http.StatusOK, `{"data":{
		"type":"hvault",
		"sensitive_fields":["secret_id","token"],
		"undeclared_fields_sensitive":false,
		"declared_fields":[]
	}}`)
	info, err = client.Sys().GetCredentialSourceType("hvault")
	require.NoError(t, err)
	assert.Equal(t, "/v1/sys/cred/source-types/hvault", rec.path)
	assert.True(t, info.Masks("token"))
	assert.False(t, info.Masks("vault_address"))
	assert.False(t, info.Masks("totally_unknown"))

	client, _ = newRoleServer(t, http.StatusNotFound, `{"errors":["credential spec type \"nope\" not found"]}`)
	_, err = client.Sys().GetCredentialSpecType("nope")
	var respErr *ResponseError
	require.ErrorAs(t, err, &respErr)
	assert.Equal(t, http.StatusNotFound, respErr.StatusCode)
}

func TestSys_ListCredentialTypes(t *testing.T) {
	for _, tc := range []struct {
		kind string
		list func(*Sys) ([]string, error)
	}{
		{"source-types", (*Sys).ListCredentialSourceTypes},
		{"spec-types", (*Sys).ListCredentialSpecTypes},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			client, rec := newRoleServer(t, http.StatusOK, `{"data":{"keys":["a","b"]}}`)
			keys, err := tc.list(client.Sys())
			require.NoError(t, err)
			assert.Equal(t, http.MethodGet, rec.method)
			assert.Equal(t, "/v1/sys/cred/"+tc.kind, rec.path)
			assert.Equal(t, "true", rec.query.Get("warden-list"))
			assert.Equal(t, []string{"a", "b"}, keys)

			client, _ = newRoleServer(t, http.StatusOK, `{"data":{}}`)
			keys, err = tc.list(client.Sys())
			require.NoError(t, err)
			assert.Equal(t, []string{}, keys)
		})
	}
}
