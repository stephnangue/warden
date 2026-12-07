package postgresql

import (
	"errors"
	"testing"

	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// WARDEN_PG_CONNECTION_URL overrides the config's connection_url, which the
// server has already resolved when it was a reference.
func TestConnectionURL_EnvOverridesField(t *testing.T) {
	conf := map[string]string{"connection_url": "postgres://field/db"}
	assert.Equal(t, "postgres://field/db", connectionURL(conf))

	t.Setenv("WARDEN_PG_CONNECTION_URL", "postgres://env/db")
	assert.Equal(t, "postgres://env/db", connectionURL(conf))
}

// ha_enabled takes any boolean the other settings take, and is off when it
// isn't set. A value that isn't one is refused before any connection.
func TestParseHAEnabled(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, "True": true, "1": true} {
		got, err := parseHAEnabled(map[string]string{"ha_enabled": raw})
		require.NoError(t, err, "%q", raw)
		assert.Equal(t, want, got, "%q", raw)
	}
	got, err := parseHAEnabled(nil)
	require.NoError(t, err)
	assert.False(t, got)

	_, err = NewPostgreSQLBackend(map[string]string{"ha_enabled": "yes please"}, hclog.NewNullLogger())
	require.ErrorContains(t, err, "failed to parse value for `ha_enabled`")
}

// brokenRows yields keys, then fails.
type brokenRows struct {
	keys []string
	err  error
}

func (r *brokenRows) Next() bool { return len(r.keys) > 0 }

func (r *brokenRows) Scan(dest ...any) error {
	*dest[0].(*string), r.keys = r.keys[0], r.keys[1:]
	return nil
}

func (r *brokenRows) Err() error { return r.err }

// A list that fails partway is an error, not the keys read so far.
func TestScanKeys_FailurePartway(t *testing.T) {
	keys, err := scanKeys(&brokenRows{keys: []string{"a", "b"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, keys)

	lost := errors.New("connection lost")
	keys, err = scanKeys(&brokenRows{keys: []string{"a", "b"}, err: lost})
	require.ErrorIs(t, err, lost)
	assert.Nil(t, keys)
}

// The tables' names come from table and ha_table, and the constraints' and
// the index's from their table's, so two backends whose tables share a schema
// don't clash. haTable names the HA table only when ha_table doesn't, with a
// warning. A name holding a double quote stays one identifier.
func TestResolveSchemaNames(t *testing.T) {
	for _, tc := range []struct {
		name    string
		conf    map[string]string
		want    schemaNames
		warning bool
	}{
		{
			name: "defaults",
			conf: map[string]string{},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"warden_ha_locks"`, haTableConstraint: `"warden_ha_locks_pkey"`},
		},
		{
			name: "table and ha_table",
			conf: map[string]string{"table": "a_kv", "ha_table": "a_ha"},
			want: schemaNames{table: `"a_kv"`, tableConstraint: `"a_kv_pkey"`, index: `"a_kv_idx"`,
				haTable: `"a_ha"`, haTableConstraint: `"a_ha_pkey"`},
		},
		{
			name: "haTable alone",
			conf: map[string]string{"haTable": "legacy_ha"},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"legacy_ha"`, haTableConstraint: `"legacy_ha_pkey"`},
			warning: true,
		},
		{
			name: "ha_table wins over haTable",
			conf: map[string]string{"ha_table": "a_ha", "haTable": "legacy_ha"},
			want: schemaNames{table: `"warden_kv_store"`, tableConstraint: `"warden_kv_store_pkey"`, index: `"warden_kv_store_idx"`,
				haTable: `"a_ha"`, haTableConstraint: `"a_ha_pkey"`},
		},
		{
			name: "a double quote",
			conf: map[string]string{"table": `kv"x`},
			want: schemaNames{table: `"kv""x"`, tableConstraint: `"kv""x_pkey"`, index: `"kv""x_idx"`,
				haTable: `"warden_ha_locks"`, haTableConstraint: `"warden_ha_locks_pkey"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, warning := resolveSchemaNames(tc.conf)
			assert.Equal(t, tc.want, got)
			if tc.warning {
				assert.Contains(t, warning, "name it with ha_table")
			} else {
				assert.Empty(t, warning)
			}
		})
	}
}
