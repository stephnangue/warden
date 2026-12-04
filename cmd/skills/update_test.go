package skills

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

// fakeSkills records the body of each request and answers an update of the
// skill "deploy".
type fakeSkills struct {
	mu   sync.Mutex
	sent map[string]any
}

func (f *fakeSkills) lastSent() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent
}

func setupFakeSkills(t *testing.T) *fakeSkills {
	t.Helper()
	f := &fakeSkills{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.sent = nil
		_ = json.Unmarshal(raw, &f.sent)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"name":"deploy","version":2}}`))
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
	helpers.SetErrorWriter(&bytes.Buffer{})
	t.Cleanup(func() {
		helpers.SetTestClient(nil)
		helpers.SetOutputFormat("")
		helpers.ResetWriters()
	})
	return f
}

// freshUpdate returns a command with UpdateCmd's flags, none of them given
// yet, bound to the same variables.
func freshUpdate() *cobra.Command {
	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&updateDescription, "description", "", "")
	cmd.Flags().StringVar(&updateCategory, "category", "", "")
	cmd.Flags().StringSliceVar(&updateRequires, "requires", nil, "")
	cmd.Flags().StringVar(&updateUpstream, "upstream", "", "")
	cmd.Flags().StringVar(&updateProvider, "provider", "", "")
	cmd.Flags().StringVar(&updateBodyFile, "body-file", "", "")
	cmd.Flags().StringVarP(&updateJSON, "json", "j", "", "")
	return cmd
}

// A flag given empty is sent empty, so it clears the field; a flag not given
// is not sent.
func TestUpdate_SendsGivenFlagsEvenEmpty(t *testing.T) {
	for _, tc := range []struct {
		flags map[string]string
		want  map[string]any
	}{
		{map[string]string{"upstream": ""}, map[string]any{"upstream": ""}},
		{map[string]string{"provider": "", "requires": ""}, map[string]any{"provider": "", "requires": []any{}}},
		{map[string]string{"description": "ours"}, map[string]any{"description": "ours"}},
	} {
		f := setupFakeSkills(t)
		cmd := freshUpdate()
		for name, value := range tc.flags {
			require.NoError(t, cmd.Flags().Set(name, value))
		}
		require.NoError(t, runUpdate(cmd, []string{"deploy"}))
		assert.Equal(t, tc.want, f.lastSent(), "flags %v", tc.flags)
	}
}

// With no flag given there is nothing to update.
func TestUpdate_NeedsAField(t *testing.T) {
	setupFakeSkills(t)
	err := runUpdate(freshUpdate(), []string{"deploy"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no fields to update")
}

// A typed flag beside -json is refused, an empty one too: it would otherwise
// be dropped without a word.
func TestUpdate_EmptyFlagRefusedWithJSON(t *testing.T) {
	f := setupFakeSkills(t)
	cmd := freshUpdate()
	require.NoError(t, cmd.Flags().Set("upstream", ""))
	require.NoError(t, cmd.Flags().Set("json", `{"description": "ours"}`))
	err := runUpdate(cmd, []string{"deploy"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "-upstream")
	assert.Nil(t, f.lastSent(), "nothing sent")
}
