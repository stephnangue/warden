package audit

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

const enableWarning = `Endpoint ignored these unrecognized parameters: [bogus]`

// fakeSysAudit answers an enable at ci/ with the new device's accessor and a
// warning.
func fakeSysAudit(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/v1/sys/audit/ci" && r.URL.Path != "/v1/sys/audit/ci/" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["type"] != "file" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["type is required"]}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"data":{"accessor":"audit_file_ci","path":"ci/","message":"Successfully enabled file audit device at ci/"},` +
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

// An enable prints the new device's accessor and the server's warnings, typed
// or -json; a payload that leaves out "type" sends TYPE.
func TestEnable_PrintsAccessorAndWarnings(t *testing.T) {
	t.Cleanup(func() { enablePath, enableJSON = "", "" })
	for _, payload := range []string{"", `{"type": "file", "bogus": true}`, `{"bogus": true}`} {
		stdout, stderr := fakeSysAudit(t)
		enablePath, enableJSON = "ci", payload
		require.NoError(t, runEnable(EnableCmd, []string{"file"}))
		assert.Equal(t, "warning: "+enableWarning+"\n", stderr.String(), "payload %q", payload)
		var out map[string]any
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "stdout: %s", stdout.String())
		assert.Equal(t, "audit_file_ci", out["accessor"], "payload %q", payload)
		assert.Equal(t, []any{enableWarning}, out["warnings"], "payload %q", payload)
	}
}
