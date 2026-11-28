package postgresql

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// WARDEN_PG_CONNECTION_URL overrides the config's connection_url, which the
// server has already resolved when it was a reference.
func TestConnectionURL_EnvOverridesField(t *testing.T) {
	conf := map[string]string{"connection_url": "postgres://field/db"}
	assert.Equal(t, "postgres://field/db", connectionURL(conf))

	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://env/db")
	assert.Equal(t, "postgres://env/db", connectionURL(conf))
}
