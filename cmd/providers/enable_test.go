package providers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

const (
	enableWarning = `Endpoint ignored these unrecognized parameters: [bogus]`
	readWarning   = `provider ci/ holds config keys it no longer reads`
)

// fakeSysProviders answers an enable at ci/ with the new mount's accessor and
// a warning, and a read of ci/ with a warning.
func fakeSysProviders(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/sys/providers/ci" && r.URL.Path != "/v1/sys/providers/ci/" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"data":{"type":"vault","path":"ci/","accessor":"vault_ci","config":{}},` +
				`"warnings":["` + readWarning + `"]}`))
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["type"] != "vault" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["type is required"]}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"accessor":"vault_ci","path":"ci/","message":"Successfully mounted vault provider at ci/"},` +
			`"warnings":["` + enableWarning + `"]}`))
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
	return stdout, stderr
}

func decode(t *testing.T, stdout *bytes.Buffer) map[string]any {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "stdout: %s", stdout.String())
	return out
}

// An enable prints the new mount's accessor and the server's warnings, typed
// or -json; a payload that leaves out "type" sends TYPE.
func TestEnable_PrintsAccessorAndWarnings(t *testing.T) {
	t.Cleanup(func() { enablePath, enableJSON = "", "" })
	for _, payload := range []string{"", `{"type": "vault", "bogus": true}`, `{"bogus": true}`} {
		stdout, stderr := fakeSysProviders(t)
		enablePath, enableJSON = "ci", payload
		require.NoError(t, runEnable(nil, []string{"vault"}))
		assert.Equal(t, "warning: "+enableWarning+"\n", stderr.String(), "payload %q", payload)
		out := decode(t, stdout)
		assert.Equal(t, "vault_ci", out["accessor"], "payload %q", payload)
		assert.Equal(t, []any{enableWarning}, out["warnings"], "payload %q", payload)
	}
}

// A read prints the server's warnings, as warden auth read does.
func TestRead_PrintsWarnings(t *testing.T) {
	stdout, stderr := fakeSysProviders(t)
	require.NoError(t, runRead(nil, []string{"ci/"}))
	assert.Equal(t, "warning: "+readWarning+"\n", stderr.String())
	assert.Equal(t, []any{readWarning}, decode(t, stdout)["warnings"], "the structured output keeps them")
}
