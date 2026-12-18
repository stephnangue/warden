package audit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	return fakeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
}

// fakeServer points the CLI at a server answering with handler, printing
// JSON into the returned stdout and stderr.
func fakeServer(t *testing.T, handler http.HandlerFunc) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(handler)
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

// hash sends the device the value read from stdin, less the newline echo
// adds, and prints the hash it answers. No value, or one too long to be a
// salted one, is refused before anything is sent.
func TestHash_ReadsTheValueFromStdin(t *testing.T) {
	var sent []any
	stdout, _ := fakeServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.TrimSuffix(r.URL.Path, "/") != "/v1/sys/audit-hash/trail" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		sent = append(sent, body["input"])
		_, _ = w.Write([]byte(`{"data":{"hash":"hmac-sha256:5d8a2f0e7c14"}}`))
	})
	t.Cleanup(func() { HashCmd.SetIn(nil) })

	for _, in := range []string{"eyJ.signed.jwt", "eyJ.signed.jwt\n", "eyJ.signed.jwt\r\n"} {
		stdout.Reset()
		HashCmd.SetIn(strings.NewReader(in))
		require.NoError(t, runHash(HashCmd, []string{"trail/"}), "input %q", in)
		var out map[string]any
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "stdout: %s", stdout.String())
		assert.Equal(t, "hmac-sha256:5d8a2f0e7c14", out["hash"])
	}
	assert.Equal(t, []any{"eyJ.signed.jwt", "eyJ.signed.jwt", "eyJ.signed.jwt"}, sent)

	HashCmd.SetIn(strings.NewReader("\n"))
	assert.ErrorIs(t, runHash(HashCmd, []string{"trail/"}), helpers.ErrUsage)
	HashCmd.SetIn(strings.NewReader(strings.Repeat("x", maxHashInput+1)))
	assert.ErrorContains(t, runHash(HashCmd, []string{"trail/"}), "over")
	assert.Len(t, sent, 3, "nothing is sent for a refused value")
}
