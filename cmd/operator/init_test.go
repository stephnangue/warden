package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

// setupInitTest spins up an httptest server that returns the given /v1/sys/init
// response body, installs a real api.Client pointed at it via the helpers test
// hook, captures stdout/stderr, and resets every piece of package-level state
// in cleanup so tests stay independent.
func setupInitTest(t *testing.T, respBody string) (*bytes.Buffer, *bytes.Buffer) {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(respBody))
	}))

	cfg := api.DefaultConfig()
	cfg.Address = server.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient: %v", err)
	}
	helpers.SetTestClient(client)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)

	origShares, origThreshold := secretShares, secretThreshold
	secretShares, secretThreshold = 5, 3

	t.Cleanup(func() {
		server.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.SetFields("")
		helpers.ResetWriters()
		secretShares, secretThreshold = origShares, origThreshold
	})

	return stdout, stderr
}

func TestInit_JSONOutput(t *testing.T) {
	body := `{"data":{"root_token":"hvs.root123","keys":["k1","k2","k3"],"keys_base64":["a2V5MQ==","a2V5Mg==","a2V5Mw=="]}}`
	stdout, stderr := setupInitTest(t, body)
	helpers.SetOutputFormat("json")

	if err := run(nil, nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}

	if stderr.Len() != 0 {
		t.Errorf("expected empty stderr in JSON mode; got %q", stderr.String())
	}

	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout.String())
	}

	for _, k := range []string{"unseal_keys", "unseal_keys_base64", "recovery_keys", "recovery_keys_base64", "root_token"} {
		if _, ok := got[k]; !ok {
			t.Errorf("JSON output missing field %q", k)
		}
	}

	if got["root_token"] != "hvs.root123" {
		t.Errorf("root_token = %v; want hvs.root123", got["root_token"])
	}

	unseal, ok := got["unseal_keys"].([]any)
	if !ok || len(unseal) != 3 {
		t.Errorf("unseal_keys = %v; want 3-element slice", got["unseal_keys"])
	}

	// Stable schema: recovery_keys must be [] (not null) even when the server
	// omits the field — Shamir-mode bootstraps have no recovery keys.
	recovery, ok := got["recovery_keys"].([]any)
	if !ok {
		t.Errorf("recovery_keys = %v (%T); want empty []any", got["recovery_keys"], got["recovery_keys"])
	} else if len(recovery) != 0 {
		t.Errorf("recovery_keys = %v; want empty slice", recovery)
	}

	if strings.Contains(stdout.String(), "WARDEN INITIALIZATION COMPLETE") {
		t.Errorf("JSON output contains banner text; got %q", stdout.String())
	}
	if _, ok := got["warnings"]; ok {
		t.Errorf("JSON output has warnings the server didn't give: %v", got["warnings"])
	}
}

// The server's warning (manual init is deprecated) goes to stderr and stays
// in the JSON output; the token is still printed.
func TestInit_Warnings(t *testing.T) {
	body := `{"root_token":"hvs.root123","keys":["k1"],"warnings":["manual init is deprecated"]}`
	stdout, stderr := setupInitTest(t, body)
	helpers.SetOutputFormat("json")

	if err := run(nil, nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}
	if got := stderr.String(); got != "warning: manual init is deprecated\n" {
		t.Errorf("stderr = %q", got)
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout.String())
	}
	if got["root_token"] != "hvs.root123" {
		t.Errorf("root_token = %v; want hvs.root123", got["root_token"])
	}
	if w, _ := got["warnings"].([]any); len(w) != 1 || w[0] != "manual init is deprecated" {
		t.Errorf("warnings = %v; want the server's one", got["warnings"])
	}
}

// Table-mode banner output is intentionally not asserted here: the existing
// helpers.PrintTable pipeline writes directly to os.Stdout rather than through
// helpers.SetOutputWriter, so the captured buffer never sees it. The banner
// text is unchanged verbatim from pre-change behavior — see the diff on
// cmd/operator/init.go — and the JSON tests below cover the new code path.

func TestInit_AutoUnsealJSON(t *testing.T) {
	body := `{"data":{"root_token":"hvs.x","recovery_keys":["r1","r2"],"recovery_keys_base64":["cjE=","cjI="]}}`
	stdout, _ := setupInitTest(t, body)
	helpers.SetOutputFormat("json")

	if err := run(nil, nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	unseal, _ := got["unseal_keys"].([]any)
	if len(unseal) != 0 {
		t.Errorf("auto-unseal: unseal_keys = %v; want empty", unseal)
	}
	recovery, ok := got["recovery_keys"].([]any)
	if !ok || len(recovery) != 2 {
		t.Errorf("auto-unseal: recovery_keys = %v; want 2-element slice", got["recovery_keys"])
	}
}

func TestInit_FieldsProjection(t *testing.T) {
	body := `{"data":{"root_token":"hvs.proj","keys":["k1"],"keys_base64":["b1"]}}`
	stdout, _ := setupInitTest(t, body)
	helpers.SetOutputFormat("json")
	helpers.SetFields("root_token")

	if err := run(nil, nil); err != nil {
		t.Fatalf("run() error: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(got) != 1 {
		t.Errorf("--fields root_token: got %d keys; want 1\n%v", len(got), got)
	}
	if got["root_token"] != "hvs.proj" {
		t.Errorf("root_token = %v; want hvs.proj", got["root_token"])
	}
}

// setupRootTokenTest is setupInitTest for the root-token commands: the server
// answers GET sys/root-token with exists and PUT sys/root-token/revoke with
// revokeStatus and revokeBody, and counts the revocations it receives.
func setupRootTokenTest(t *testing.T, exists bool, revokeStatus int, revokeBody string) (*bytes.Buffer, *bytes.Buffer, *int) {
	t.Helper()
	revokes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/root-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"exists": exists}})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/sys/root-token/revoke":
			revokes++
			w.WriteHeader(revokeStatus)
			_, _ = w.Write([]byte(revokeBody))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	cfg := api.DefaultConfig()
	cfg.Address = server.URL
	client, err := api.NewClient(cfg)
	if err != nil {
		t.Fatalf("api.NewClient: %v", err)
	}
	helpers.SetTestClient(client)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(stderr)
	helpers.SetOutputFormat("json")
	t.Setenv(api.EnvWardenToken, "")

	t.Cleanup(func() {
		server.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.SetFields("")
		helpers.ResetWriters()
		revokeRootTokenForce = false
	})
	return stdout, stderr, &revokes
}

func TestRootToken_Status(t *testing.T) {
	for _, exists := range []bool{true, false} {
		stdout, _, _ := setupRootTokenTest(t, exists, 0, "")
		if err := runRootTokenStatus(nil, nil); err != nil {
			t.Fatalf("status: %v", err)
		}
		var got map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout.String())
		}
		if got["exists"] != exists {
			t.Errorf("exists = %v; want %t", got["exists"], exists)
		}
	}
}

func TestRootToken_RevokeForce(t *testing.T) {
	stdout, _, revokes := setupRootTokenTest(t, true, http.StatusOK, `{"data":{"revoked":1}}`)
	revokeRootTokenForce = true
	if err := runRootTokenRevoke(nil, nil); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if *revokes != 1 {
		t.Errorf("revocations sent = %d; want 1", *revokes)
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout: %s", err, stdout.String())
	}
	if got["revoked"] != float64(1) {
		t.Errorf("revoked = %v; want 1", got["revoked"])
	}
}

// Without -force, a revocation that can't be confirmed (stdin is no terminal
// under go test) is a usage error, and nothing is sent.
func TestRootToken_RevokeNeedsConfirmation(t *testing.T) {
	_, _, revokes := setupRootTokenTest(t, true, http.StatusOK, `{"data":{"revoked":1}}`)
	err := runRootTokenRevoke(nil, nil)
	if !errors.Is(err, helpers.ErrUsage) {
		t.Fatalf("err = %v; want a usage error", err)
	}
	if !strings.Contains(err.Error(), "-force") {
		t.Errorf("err = %v; want it to name -force", err)
	}
	if *revokes != 0 {
		t.Errorf("revocations sent = %d; want 0", *revokes)
	}
}

// A 409 says how to call revoke with a role that may: sign in, and first
// unset WARDEN_TOKEN when it is set.
func TestRootToken_RevokeRefusedHint(t *testing.T) {
	body := `{"errors":["revoke the root token signed in with warden-admin or warden-root, which proves another way in works"]}`
	for _, tc := range []struct {
		name, token string
		unset       bool
	}{
		{"session", "", false},
		{"WARDEN_TOKEN", "wds.root", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stderr, _ := setupRootTokenTest(t, true, http.StatusConflict, body)
			t.Setenv(api.EnvWardenToken, tc.token)
			revokeRootTokenForce = true

			err := runRootTokenRevoke(nil, nil)
			if err == nil {
				t.Fatal("revoke succeeded; want the 409")
			}
			if exit := helpers.RenderError(err); exit != helpers.ExitConflict {
				t.Errorf("exit = %d; want %d", exit, helpers.ExitConflict)
			}
			var env struct {
				Error helpers.WardenError `json:"error"`
			}
			if err := json.Unmarshal(stderr.Bytes(), &env); err != nil {
				t.Fatalf("stderr is not a JSON error: %v\nstderr: %s", err, stderr.String())
			}
			if !strings.Contains(env.Error.Hint, "-role=warden-admin") {
				t.Errorf("hint = %q; want it to name -role=warden-admin", env.Error.Hint)
			}
			if got := strings.Contains(env.Error.Hint, "unset WARDEN_TOKEN"); got != tc.unset {
				t.Errorf("hint = %q; mentions unset WARDEN_TOKEN = %t, want %t", env.Error.Hint, got, tc.unset)
			}
		})
	}
}
