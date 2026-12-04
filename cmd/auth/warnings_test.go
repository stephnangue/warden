package auth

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
	leftoverWarning = `auth mount "jwt/" holds 2 role(s) of a removed format`
	disableWarning  = `1 group(s) have a rule whose mount selector names auth/jwt/`
	enableWarning   = `Endpoint ignored these unrecognized parameters: [bogus]`
)

// fakeSysAuth answers sys/auth listings and reads with a warning, as a server
// with leftover role storage does, and an enable at ci/ with the new mount's
// accessor and a warning.
func fakeSysAuth(t *testing.T) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/sys/auth/ci/", "/v1/sys/auth/ci":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["type"] != "jwt" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["type is required"]}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"accessor":"auth_jwt_ci","path":"ci/","message":"Successfully mounted jwt auth method at ci/"},` +
				`"warnings":["` + enableWarning + `"]}`))
		case "/v1/sys/auth":
			_, _ = w.Write([]byte(`{"data":{"mounts":{"jwt/":{"type":"jwt","accessor":"auth_jwt_1","description":"","config":{}}},` +
				`"warnings":["` + `auth mount \"jwt/\" holds 2 role(s) of a removed format` + `"]}}`))
		case "/v1/sys/auth/jwt/", "/v1/sys/auth/jwt":
			if r.Method == http.MethodDelete {
				_, _ = w.Write([]byte(`{"data":{"message":"Successfully unmounted jwt/","warnings":["` + disableWarning + `"]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"type":"jwt","path":"jwt/","accessor":"auth_jwt_1","description":"","config":{},` +
				`"warnings":["` + `auth mount \"jwt/\" holds 2 role(s) of a removed format` + `"]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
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

func TestList_PrintsWarnings(t *testing.T) {
	stdout, stderr := fakeSysAuth(t)
	require.NoError(t, runList(nil, nil))
	assert.Equal(t, "warning: "+leftoverWarning+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"jwt/"`)
	assert.NotContains(t, stdout.String(), "warning", "stdout stays the listing")
}

func TestDisable_PrintsWarnings(t *testing.T) {
	stdout, stderr := fakeSysAuth(t)
	require.NoError(t, runDisable(nil, []string{"jwt/"}))
	assert.Equal(t, "warning: "+disableWarning+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")
	assert.Contains(t, stdout.String(), `"disabled": true`)
}

// -force asks the server to disable a mount with claimed native identities.
func TestDisable_Force(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"message":"Successfully unmounted jwt/"}}`))
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	helpers.SetOutputWriter(&bytes.Buffer{})
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
		disableForce = false
	})

	require.NoError(t, runDisable(nil, []string{"jwt/"}))
	assert.Empty(t, query, "no force unless asked")
	disableForce = true
	require.NoError(t, runDisable(nil, []string{"jwt/"}))
	assert.Equal(t, "force=true", query)
}

// warden auth tune sends the description, typed or as -json, and prints the
// server's warnings on stderr. A bare tune sends no description, which leaves
// it as it is.
func TestTune_SendsDescriptionAndPrintsWarnings(t *testing.T) {
	const ignored = "Endpoint ignored these unrecognized parameters: [type]"
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sys/auth/jwt/tune" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("tune body: %v", err)
		}
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"path":"jwt/","description":"Workloads"},"warnings":["` + ignored + `"]}`))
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
	description := TuneCmd.Flags().Lookup("description")
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
		description.Changed = false
		tuneDescription, tuneJSON = "", ""
	})

	require.NoError(t, TuneCmd.Flags().Set("description", "Workloads"))
	require.NoError(t, runTune(TuneCmd, []string{"jwt"}))
	assert.Equal(t, map[string]any{"description": "Workloads"}, bodies[0])
	assert.Equal(t, "warning: "+ignored+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")

	description.Changed = false
	stderr.Reset()
	tuneJSON = `{"description": "Workloads", "type": "jwt"}`
	require.NoError(t, runTune(TuneCmd, []string{"jwt/"}))
	assert.Equal(t, map[string]any{"description": "Workloads", "type": "jwt"}, bodies[1])
	assert.Equal(t, "warning: "+ignored+"\n", stderr.String())

	tuneJSON = ""
	require.NoError(t, runTune(TuneCmd, []string{"jwt/"}))
	assert.Empty(t, bodies[2], "a bare tune sends no description")
}

func TestRead_PrintsWarnings(t *testing.T) {
	stdout, stderr := fakeSysAuth(t)
	require.NoError(t, runRead(nil, []string{"jwt/"}))
	assert.Equal(t, "warning: "+leftoverWarning+"\n", stderr.String())
	assert.Contains(t, stdout.String(), `"warnings"`, "the structured output keeps them")
}

// An enable prints the new mount's accessor and the server's warnings, typed
// or -json; a payload that leaves out "type" sends TYPE.
func TestEnable_PrintsAccessorAndWarnings(t *testing.T) {
	t.Cleanup(func() { enablePath, enableJSON = "", "" })
	for _, payload := range []string{"", `{"type": "jwt", "bogus": true}`, `{"bogus": true}`} {
		stdout, stderr := fakeSysAuth(t)
		enablePath, enableJSON = "ci", payload
		require.NoError(t, runEnable(nil, []string{"jwt"}))
		assert.Equal(t, "warning: "+enableWarning+"\n", stderr.String(), "payload %q", payload)
		var out map[string]any
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &out), "stdout: %s", stdout.String())
		assert.Equal(t, "auth_jwt_ci", out["accessor"], "payload %q", payload)
		assert.Equal(t, []any{enableWarning}, out["warnings"], "payload %q", payload)
	}
}
