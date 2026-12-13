package credential

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
)

// The KV client's helpers answer a path that holds no secret with a sentinel
// that carries no status. It is read as the 404 the server answered, however it is
// wrapped, so a missing secret is a refusal rather than a server error.
func TestUpstreamStatus_VaultSecretNotFound(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"bare", vaultapi.ErrSecretNotFound},
		{"as the KV helper returns it", fmt.Errorf("%w: at secret/data/app", vaultapi.ErrSecretNotFound)},
		{"wrapped by the driver", fmt.Errorf("failed to read KV secret: %w",
			fmt.Errorf("%w: at secret/data/app", vaultapi.ErrSecretNotFound))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, ok := UpstreamStatus(tc.err)
			assert.True(t, ok)
			assert.Equal(t, http.StatusNotFound, status)
		})
	}

	t.Run("an unrelated error carries no status", func(t *testing.T) {
		_, ok := UpstreamStatus(errors.New("secret not found"))
		assert.False(t, ok, "only the sentinel itself is recognised, not its text")
	})
}
