package policies

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

// A refused write shows the server's whole answer, one path to a line, and
// reports nothing written.
func TestWrite_ShowsRefusal(t *testing.T) {
	const refusal = "policy \"my-policy\" was not written: write <mount>/gateway/... instead.\n  path \"a/role/+/gateway*\": write path \"a/gateway*\"\n  path \"b/role/+/gateway*\": write path \"b/gateway*\""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{refusal}})
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.ResetWriters()
	})

	file := filepath.Join(t.TempDir(), "policy.hcl")
	require.NoError(t, os.WriteFile(file, []byte(roleFormCBP), 0o600))
	require.ErrorContains(t, runWrite(WriteCmd, []string{"my-policy", file}), refusal)
	assert.Empty(t, stdout.String())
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

// checkServer serves policies, by type and name, as sys/policies does, records
// the requests, and makes the client use it. A policy whose body is "gone" is
// listed and not found.
func checkServer(t *testing.T, policies map[string]map[string]string) *[]string {
	t.Helper()
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		pType, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/sys/policies/"), "/")
		if name == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": slices.Sorted(maps.Keys(policies[pType]))}})
			return
		}
		body := policies[pType][name]
		if body == "gone" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":["policy not found"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"name": name, "policy": body}})
	}))
	t.Cleanup(srv.Close)
	cfg := api.DefaultConfig()
	cfg.Address = srv.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	client.SetMaxRetries(0)
	helpers.SetTestClient(client)
	t.Cleanup(func() { helpers.SetTestClient(nil) })
	return &requests
}

// runCheckJSON runs the check with flags and files, and returns its records.
func runCheckJSON(t *testing.T, args ...string) ([]map[string]any, error) {
	t.Helper()
	stdout := &bytes.Buffer{}
	helpers.SetOutputFormat("json")
	helpers.SetOutputWriter(stdout)
	cmd := &cobra.Command{Use: "check", RunE: runCheck, SilenceUsage: true, SilenceErrors: true}
	addTypeFlag(cmd)
	cmd.SetArgs(args)
	t.Cleanup(func() {
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
		policyType = api.PolicyTypeCBP
	})
	err := cmd.Execute()
	var items []map[string]any
	if stdout.Len() > 0 {
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &items), stdout.String())
	}
	return items, err
}

const (
	roleFormCBP  = `path "github/role/release-bot/gateway*" { capabilities = ["read"] }`
	shortFormCBP = `path "github/gateway*" { capabilities = ["read"] }`
	roleFormMCP  = "path \"bank/role/+/gateway*\" {\n  tools { allowed = [\"x\"] }\n}\n"
)

// With no file the check reads every policy of both types, only reads, and
// fails as invalid input when one holds the role form.
func TestCheck_Server(t *testing.T) {
	requests := checkServer(t, map[string]map[string]string{
		"cbp": {"a-short": shortFormCBP, "b-role": roleFormCBP, "c-gone": "gone"},
		"mcp": {"tools": roleFormMCP},
	})

	items, err := runCheckJSON(t)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	assert.EqualError(t, err, "found 2 paths or conditions in the role form, in 2 policies: invalid input")
	require.Len(t, items, 2)
	assert.Equal(t, map[string]any{
		"policy": "b-role", "type": "cbp", "path": "github/role/release-bot/gateway*", "found": "role_form", "deprecated": true,
		"write": "github/gateway*", "role": "release-bot",
		"message": `path "github/role/release-bot/gateway*": write path "github/gateway*" in a policy only role release-bot carries, or with condition = "agent.role == 'release-bot'"`,
	}, items[0])
	assert.Equal(t, map[string]any{
		"policy": "tools", "type": "mcp", "path": "bank/role/+/gateway*", "found": "role_form", "deprecated": true,
		"write": "bank/gateway*", "message": `path "bank/role/+/gateway*": write path "bank/gateway*"`,
	}, items[1])
	for _, r := range *requests {
		assert.True(t, strings.HasPrefix(r, "GET ") || strings.HasPrefix(r, "LIST "), r)
	}

	// -type narrows it to one type.
	*requests = nil
	items, err = runCheckJSON(t, "--type", "mcp")
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	require.Len(t, items, 1)
	assert.Equal(t, "tools", items[0]["policy"])
	for _, r := range *requests {
		assert.Contains(t, r, "/policies/mcp")
	}
}

// Nothing to rewrite is no error, and an empty list.
func TestCheck_NothingFound(t *testing.T) {
	checkServer(t, map[string]map[string]string{"cbp": {"a": shortFormCBP}})
	items, err := runCheckJSON(t)
	require.NoError(t, err)
	assert.Equal(t, []map[string]any{}, items)

	// What is only to be read again is listed, and is no error either.
	checkServer(t, map[string]map[string]string{"cbp": {"a": `path "github/+/+/gateway/*" { capabilities = ["read"] }`}})
	items, err = runCheckJSON(t)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "unclear", items[0]["found"])
	assert.Equal(t, false, items[0]["deprecated"])
}

// With files the check calls no server, and -type says what they hold.
func TestCheck_Files(t *testing.T) {
	requests := checkServer(t, nil)
	dir := t.TempDir()
	file := func(name, body string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return path
	}
	short, role, tools, bad := file("short.hcl", shortFormCBP), file("role.hcl", roleFormCBP), file("tools.hcl", roleFormMCP), file("bad.hcl", "path {")

	items, err := runCheckJSON(t, short)
	require.NoError(t, err)
	assert.Empty(t, items)

	items, err = runCheckJSON(t, short, role)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	require.Len(t, items, 1)
	assert.Equal(t, role, items[0]["policy"])

	items, err = runCheckJSON(t, "--type", "mcp", tools)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	require.Len(t, items, 1)
	assert.Equal(t, "mcp", items[0]["type"])

	// One that can't be parsed is listed, and the others still are.
	items, err = runCheckJSON(t, bad, role)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	assert.EqualError(t, err, "found 1 path or condition in the role form, in 1 policy, and 1 policy that can't be parsed: invalid input")
	require.Len(t, items, 2)
	assert.Equal(t, "not_parsed", items[0]["found"])
	assert.Equal(t, "role_form", items[1]["found"])

	_, err = runCheckJSON(t, filepath.Join(dir, "missing.hcl"))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = runCheckJSON(t, "--type", "acl", short)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)

	assert.Empty(t, *requests)
}

// The table form: one block per policy with something to say, then what is
// deprecated and what is not.
func TestCheck_Table(t *testing.T) {
	check := func(name, body string) checkedPolicy {
		return checkPolicy(policyText{name: name, policyType: "cbp", body: body})
	}
	out := &bytes.Buffer{}
	bad := check("c", "path {")
	require.Error(t, bad.err)
	printChecked(out, []checkedPolicy{check("a", shortFormCBP), check("b", `path "github/role/+/gateway*" { capabilities = ["read"] }`), bad})
	assert.Equal(t, `b (cbp)
  path "github/role/+/gateway*": write path "github/gateway*"

c (cbp)
  can't be parsed: `+bad.err.Error()+`

Note: the policy path <mount>/role/<role>/gateway/... is deprecated and stops working in v0.25.0; write <mount>/gateway/... instead. The URL /v1/<mount>/role/<role>/gateway/... is not deprecated
Rewrite only once every node runs v0.24.0 or later: on an earlier version <mount>/gateway/... does not cover the URL with a role
`, out.String())

	out.Reset()
	printChecked(out, []checkedPolicy{check("a", shortFormCBP), check("b", shortFormCBP)})
	assert.Equal(t, "Nothing to rewrite in 2 policies\n", out.String())
}

// -type git reaches the git policies of the API, and the check reads a git file
// as one. Another type is refused, and the answer names the three.
func TestGitType(t *testing.T) {
	const doc = "path \"github/gateway/acme/*\" {\n  branch \"agent/*\" {\n    allowed = [\"create\"]\n  }\n}\n"
	requests := checkServer(t, map[string]map[string]string{"git": {"agent-push": doc}})
	t.Cleanup(func() { policyType = api.PolicyTypeCBP; helpers.ResetWriters() })
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetErrorWriter(&bytes.Buffer{})

	file := filepath.Join(t.TempDir(), "agent-push.hcl")
	require.NoError(t, os.WriteFile(file, []byte(doc), 0o600))
	policyType = "git"
	require.NoError(t, runWrite(WriteCmd, []string{"agent-push", file}))
	require.NoError(t, runRead(ReadCmd, []string{"agent-push"}))
	assert.Contains(t, stdout.String(), "github/gateway/acme/*")
	assert.Equal(t, 2, strings.Count(stdout.String(), `"type": "git"`), stdout.String())
	assert.Equal(t, []string{"POST /v1/sys/policies/git/agent-push", "GET /v1/sys/policies/git/agent-push"}, *requests)

	// Unless asked for, the check lists none: an earlier server has no such type.
	*requests = nil
	policyType = api.PolicyTypeCBP
	_, err := runCheckJSON(t)
	require.NoError(t, err)
	for _, r := range *requests {
		assert.NotContains(t, r, "/policies/git")
	}
	items, err := runCheckJSON(t, "--type", "git", file)
	require.NoError(t, err)
	assert.Empty(t, items)
	require.NoError(t, os.WriteFile(file, []byte(strings.Replace(doc, "github/", "github/role/x/", 1)), 0o600))
	items, err = runCheckJSON(t, "--type", "git", file)
	require.ErrorIs(t, err, helpers.ErrInvalidInput)
	require.Len(t, items, 1)
	assert.Equal(t, "git", items[0]["type"])
	assert.Equal(t, "github/gateway/acme/*", items[0]["write"])

	policyType = "acl"
	_, err = resolvePolicyType()
	assert.EqualError(t, err, `invalid policy type "acl", want "cbp", "mcp" or "git": invalid input`)
}
