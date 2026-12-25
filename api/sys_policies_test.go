package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSys_PutPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/policies/cbp/my-policy" {
			t.Errorf("expected path /v1/sys/policies/cbp/my-policy, got %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}

	err = client.Sys().PutPolicy("my-policy", `path "secret/*" { capabilities = ["read"] }`)
	if err != nil {
		t.Fatalf("PutPolicy failed: %v", err)
	}
}

// WritePolicy sends cas and cas_required only when they are set, and returns
// the warnings of the response's data and its own; PutPolicy sends the policy
// alone. A refused check-and-set is an error.
func TestSys_WritePolicy(t *testing.T) {
	bodies := make(chan map[string]any, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		dec := json.NewDecoder(r.Body)
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		bodies <- body
		if r.URL.Path == "/v1/sys/policies/cbp/taken" {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["check-and-set parameter set to -1 on existing entry"]}`))
			return
		}
		if r.URL.Path != "/v1/sys/policies/mcp/p" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"data":{"name":"p","warnings":["names a built-in policy"]},"warnings":["Endpoint ignored these unrecognized parameters: [x]"]}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, err := NewClient(config)
	require.NoError(t, err)
	ctx := context.Background()

	cas := -1
	out, err := client.Sys().WritePolicy(ctx, PolicyTypeMCP, "p", &PolicyInput{Policy: "doc", CAS: &cas, CASRequired: true})
	require.NoError(t, err)
	assert.Equal(t, "p", out.Name)
	assert.ElementsMatch(t, []string{"names a built-in policy", "Endpoint ignored these unrecognized parameters: [x]"}, out.Warnings)
	assert.Equal(t, map[string]any{"policy": "doc", "cas": json.Number("-1"), "cas_required": true}, <-bodies)

	// 0 and a version are sent as they are: 0 is a value, not unset.
	for _, version := range []int{0, 7} {
		_, err = client.Sys().WritePolicy(ctx, PolicyTypeMCP, "p", &PolicyInput{Policy: "doc", CAS: &version})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"policy": "doc", "cas": json.Number(strconv.Itoa(version))}, <-bodies)
	}

	_, err = client.Sys().WritePolicy(ctx, PolicyTypeMCP, "p", &PolicyInput{Policy: "doc"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"policy": "doc"}, <-bodies, "neither cas nor cas_required when unset")

	require.NoError(t, client.Sys().PutPolicyOfType(PolicyTypeMCP, "p", "doc"))
	assert.Equal(t, map[string]any{"policy": "doc"}, <-bodies)

	_, err = client.Sys().WritePolicy(ctx, PolicyTypeCBP, "taken", &PolicyInput{Policy: "doc", CAS: &cas})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "check-and-set")
	<-bodies

	_, err = client.Sys().WritePolicy(ctx, PolicyTypeCBP, "p", nil)
	require.Error(t, err, "nil input")
}

func TestSys_GetPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/policies/cbp/my-policy" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"name":"my-policy","policy":"path \"secret/*\" { capabilities = [\"read\"] }","data_version":3,"cas_required":true,"warnings":["deprecated"]}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	out, err := client.Sys().GetPolicy("my-policy")
	if err != nil {
		t.Fatalf("GetPolicy failed: %v", err)
	}
	if out.Name != "my-policy" {
		t.Errorf("expected name my-policy, got %s", out.Name)
	}
	if out.Policy == "" {
		t.Error("expected non-empty policy")
	}
	if out.DataVersion != 3 || !out.CASRequired {
		t.Errorf("expected data_version 3 and cas_required, got %d and %v", out.DataVersion, out.CASRequired)
	}
	if len(out.Warnings) != 1 || out.Warnings[0] != "deprecated" {
		t.Errorf("expected the response's warnings, got %q", out.Warnings)
	}
}

func TestSys_GetPolicy_EmptyData(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	_, err := client.Sys().GetPolicy("missing")
	if err == nil {
		t.Fatal("expected error for empty data")
	}
}

func TestSys_ListPolicies(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.URL.Query().Get("warden-list") != "true" {
			t.Error("expected warden-list=true query param")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{"keys":["default","my-policy"]}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	keys, err := client.Sys().ListPolicies()
	if err != nil {
		t.Fatalf("ListPolicies failed: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 keys, got %d", len(keys))
	}
	if keys[0] != "default" || keys[1] != "my-policy" {
		t.Errorf("unexpected keys: %v", keys)
	}
}

func TestSys_ListPolicies_NoKeys(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":{}}`))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	keys, err := client.Sys().ListPolicies()
	if err != nil {
		t.Fatalf("ListPolicies failed: %v", err)
	}
	if len(keys) != 0 {
		t.Errorf("expected empty keys, got %v", keys)
	}
}

func TestSys_DeletePolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		if r.URL.Path != "/v1/sys/policies/cbp/my-policy" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Address = server.URL
	client, _ := NewClient(config)

	err := client.Sys().DeletePolicy("my-policy")
	if err != nil {
		t.Fatalf("DeletePolicy failed: %v", err)
	}
}
