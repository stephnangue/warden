package source

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// warden cred source list -o json carries rotation_managed for a source that
// has it, and leaves it out for one that hasn't.
func TestRunList_JSONCarriesRotationManaged(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"sources":[` +
			`{"name":"local","type":"local"},` +
			`{"name":"aws-prod","type":"aws","rotation_managed":["access_key_id","secret_access_key"]}]}}`))
	}))
	cfg := api.DefaultConfig()
	cfg.Address = server.URL
	client, err := api.NewClient(cfg)
	require.NoError(t, err)
	helpers.SetTestClient(client)
	stdout := &bytes.Buffer{}
	helpers.SetOutputWriter(stdout)
	helpers.SetOutputFormat("json")
	t.Cleanup(func() {
		server.Close()
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})

	require.NoError(t, runList(ListCmd, nil))
	var items []map[string]any
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &items), stdout.String())
	require.Len(t, items, 2)
	assert.NotContains(t, items[0], "rotation_managed")
	assert.Equal(t, []any{"access_key_id", "secret_access_key"}, items[1]["rotation_managed"])
}
