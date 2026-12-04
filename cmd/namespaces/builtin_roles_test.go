package namespaces

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeNamespaces records every request and answers body. stderr is what the
// command wrote there.
type fakeNamespaces struct {
	mu     sync.Mutex
	method string
	path   string
	sent   map[string]any
	body   string
	stderr *bytes.Buffer
}

func setupFake(t *testing.T, body string) (*fakeNamespaces, *bytes.Buffer) {
	t.Helper()
	f := &fakeNamespaces{body: body, stderr: &bytes.Buffer{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.method, f.path, f.sent = r.Method, r.URL.Path, nil
		if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
			_ = json.Unmarshal(raw, &f.sent)
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(f.body))
	}))
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	helpers.SetOutputFormat("json")
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(f.stderr)
	t.Cleanup(func() {
		srv.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
		createMetadata, createJSON, createEnableBuiltinRoles = nil, "", false
		updateMetadata, updateJSON, updateEnableBuiltinRoles = nil, "", false
	})
	return f, stdout
}

func freshCreate() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().StringToStringVar(&createMetadata, "metadata", nil, "")
	cmd.Flags().StringVarP(&createJSON, "json", "j", "", "")
	cmd.Flags().BoolVar(&createEnableBuiltinRoles, "enable-builtin-roles", false, "")
	return cmd
}

func freshUpdate() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().StringToStringVar(&updateMetadata, "metadata", nil, "")
	cmd.Flags().StringVarP(&updateJSON, "json", "j", "", "")
	cmd.Flags().BoolVar(&updateEnableBuiltinRoles, "enable-builtin-roles", false, "")
	return cmd
}

func decode(t *testing.T, out *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(out.Bytes(), &m), "stdout: %s", out.String())
	return m
}

func TestCreate_EnableBuiltinRoles(t *testing.T) {
	f, stdout := setupFake(t, `{"data":{"id":"a1","path":"acme/","enable_builtin_roles":true}}`)
	cmd := freshCreate()
	require.NoError(t, cmd.Flags().Set("enable-builtin-roles", "true"))

	require.NoError(t, runCreate(cmd, []string{"acme"}))
	assert.Equal(t, http.MethodPost, f.method)
	assert.Equal(t, "/v1/sys/namespaces/acme", f.path)
	assert.Equal(t, true, f.sent["enable_builtin_roles"])
	assert.Equal(t, true, decode(t, stdout)["enable_builtin_roles"])
}

func TestCreate_WithoutTheFlagSendsNothing(t *testing.T) {
	f, _ := setupFake(t, `{"data":{"id":"a1","path":"acme/"}}`)
	require.NoError(t, runCreate(freshCreate(), []string{"acme"}))
	assert.NotContains(t, f.sent, "enable_builtin_roles")
}

func TestCreate_FlagRefusedWithJSON(t *testing.T) {
	setupFake(t, `{"data":{}}`)
	cmd := freshCreate()
	require.NoError(t, cmd.Flags().Set("enable-builtin-roles", "true"))
	createJSON = `{"enable_builtin_roles": true}`
	assert.Error(t, runCreate(cmd, []string{"acme"}))
}

// An update naming only the setting sends only the setting, so the
// namespace's metadata is left as it is; =false is sent, not dropped.
func TestUpdate_EnableBuiltinRolesOnly(t *testing.T) {
	for _, v := range []bool{true, false} {
		f, stdout := setupFake(t, `{"data":{"id":"a1","path":"acme/","enable_builtin_roles":`+map[bool]string{true: "true", false: "false"}[v]+`}}`)
		cmd := freshUpdate()
		require.NoError(t, cmd.Flags().Set("enable-builtin-roles", map[bool]string{true: "true", false: "false"}[v]))

		require.NoError(t, runUpdate(cmd, []string{"acme"}))
		assert.Equal(t, http.MethodPut, f.method)
		assert.Equal(t, map[string]any{"enable_builtin_roles": v}, f.sent)
		assert.Equal(t, v, decode(t, stdout)["enable_builtin_roles"])
	}
}

func TestUpdate_NeedsAFlag(t *testing.T) {
	setupFake(t, `{"data":{}}`)
	err := runUpdate(freshUpdate(), []string{"acme"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "-metadata or -enable-builtin-roles is required")
}

// The server's warnings go to stderr and stay in the structured output: on
// create and update, typed or -json, and on read. A response without any
// prints none.
func TestNamespaceCommands_PrintWarnings(t *testing.T) {
	const warning = "Endpoint ignored these unrecognized parameters: [metadata]"
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"create", func() error { return runCreate(freshCreate(), []string{"acme"}) }},
		{"create -json", func() error {
			cmd := freshCreate()
			createJSON = `{"metadata": {"env": "prod"}}`
			return runCreate(cmd, []string{"acme"})
		}},
		{"update", func() error {
			cmd := freshUpdate()
			if err := cmd.Flags().Set("enable-builtin-roles", "true"); err != nil {
				return err
			}
			return runUpdate(cmd, []string{"acme"})
		}},
		{"update -json", func() error {
			cmd := freshUpdate()
			updateJSON = `{"metadata": {"env": "prod"}}`
			return runUpdate(cmd, []string{"acme"})
		}},
		{"read", func() error { return runRead(nil, []string{"acme"}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, stdout := setupFake(t, `{"data":{"id":"a1","path":"acme/"},"warnings":["`+warning+`"]}`)
			require.NoError(t, tc.run())
			assert.Equal(t, "warning: "+warning+"\n", f.stderr.String())
			assert.Equal(t, []any{warning}, decode(t, stdout)["warnings"])
		})
	}

	f, stdout := setupFake(t, `{"data":{"id":"a1","path":"acme/"}}`)
	require.NoError(t, runRead(nil, []string{"acme"}))
	assert.Empty(t, f.stderr.String())
	assert.NotContains(t, decode(t, stdout), "warnings")
}

// A delete renders the server's status and message, and its warnings on
// stderr.
func TestDelete_RendersStatusAndMessage(t *testing.T) {
	deleteForce = true
	t.Cleanup(func() { deleteForce = false })
	const message = "Deleting namespace acme: the deletion runs in the background"
	f, stdout := setupFake(t, `{"data":{"status":"in_progress","message":"`+message+`"},"warnings":["w"]}`)

	require.NoError(t, runDelete(nil, []string{"acme"}))
	assert.Equal(t, http.MethodDelete, f.method)
	assert.Equal(t, "/v1/sys/namespaces/acme", f.path)
	assert.Equal(t, map[string]any{
		"path":     "acme",
		"deleted":  true,
		"status":   "in_progress",
		"message":  message,
		"warnings": []any{"w"},
	}, decode(t, stdout))
	assert.Equal(t, "warning: w\n", f.stderr.String())
}
