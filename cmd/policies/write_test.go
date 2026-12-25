package policies

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

// A policy write prints the server's warnings on stderr, and the structured
// output keeps them.
func TestWrite_PrintsWarnings(t *testing.T) {
	const builtin = `policy "warden-discovery" is a built-in policy`
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sys/policies/cbp/my-policy" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("write body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"name":"my-policy","warnings":["` + `policy \"warden-discovery\" is a built-in policy` + `"]}}`))
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	file := filepath.Join(t.TempDir(), "policy.hcl")
	doc := `path "sys/health" { capabilities = ["read"] }`
	require.NoError(t, os.WriteFile(file, []byte(doc), 0o600))

	require.NoError(t, runWrite(WriteCmd, []string{"my-policy", file}))
	assert.Equal(t, map[string]any{"policy": doc}, body)
	assert.Equal(t, "warning: "+builtin+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")
	assert.Contains(t, stdout.String(), `"written": true`)
}

// A policy read's structured output carries the version a check-and-set write
// names, and whether one is required.
func TestRead_JSONCarriesDataVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"name":"my-policy","policy":"doc","data_version":3,"cas_required":true}}`))
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	require.NoError(t, runRead(ReadCmd, []string{"my-policy"}))
	var out map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), stdout.String())
	assert.Equal(t, float64(3), out["data_version"])
	assert.Equal(t, true, out["cas_required"])
	assert.NotContains(t, out, "warnings")
}

// A policy read prints the server's warnings on stderr, apart from the policy,
// and the structured output keeps them.
func TestRead_PrintsWarnings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"name":"my-policy","policy":"doc","data_version":1,"warnings":["deprecated","write this"]}}`))
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	require.NoError(t, runRead(ReadCmd, []string{"my-policy"}))
	assert.Equal(t, "warning: deprecated\nwarning: write this\n", stderr.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), stdout.String())
	assert.Equal(t, []any{"deprecated", "write this"}, out["warnings"])
}
