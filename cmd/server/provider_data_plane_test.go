package server

import (
	"context"
	"io"
	"testing"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stephnangue/warden/logger"
	wardenlogical "github.com/stephnangue/warden/logical"
)

// streamSamples are concrete paths for each streaming-path shape a provider
// declares. "role/*" is the router's prefix for role/<name>/gateway[/...]: the
// backend matches the full pattern itself.
var streamSamples = map[string][]string{
	"gateway":   {"gateway"},
	"gateway/*": {"gateway/x", "gateway/x/y"},
	"role/*":    {"role/r/gateway", "role/r/gateway/x"},
}

// Every registered provider names its own data plane: it is a
// TransparentModeProvider, so core can ask IsTransparentPath, and every
// streaming path it declares is one IsTransparentPath reports. Core's
// request.data_plane, and the refusal of built-in operator roles there, rest
// on this; a provider that broke it would leave a gateway open to them.
func TestProviders_DeclareTheirDataPlane(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{
		Underlying:   io.Discard,
		InitialState: logger.GateOpen,
	})

	for typ, factory := range providers {
		t.Run(typ, func(t *testing.T) {
			b, err := factory(context.Background(), &wardenlogical.BackendConfig{
				StorageView: &sdklogical.InmemStorage{},
				Logger:      log,
			})
			require.NoError(t, err)
			tmp, ok := b.(wardenlogical.TransparentModeProvider)
			require.True(t, ok, "%s is not a TransparentModeProvider: core cannot tell its data plane", typ)

			paths := b.SpecialPaths()
			if paths == nil {
				return // streams nothing: an access backend's data plane is IsTransparentPath alone
			}
			for _, p := range paths.Stream {
				samples, known := streamSamples[p]
				require.True(t, known, "%s streams %q, a shape this test has no sample for: add one", typ, p)
				for _, sample := range samples {
					assert.True(t, tmp.IsTransparentPath(sample), "%s streams %q but %q is off its declared data plane", typ, p, sample)
				}
			}
		})
	}
}

// Every provider with a gateway tells the router which gateway paths it routes:
// both with a role in them, or neither. The aws provider alone routes neither.
// One that could not be asked would have its role paths read as no gateway
// path.
func TestProviders_GatewayRoleRoute(t *testing.T) {
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{
		Underlying:   io.Discard,
		InitialState: logger.GateOpen,
	})

	var noRoleRoute []string
	for typ, factory := range providers {
		b, err := factory(context.Background(), &wardenlogical.BackendConfig{
			StorageView: &sdklogical.InmemStorage{},
			Logger:      log,
		})
		require.NoError(t, err, typ)
		if paths := b.SpecialPaths(); paths == nil || len(paths.Stream) == 0 {
			continue // streams nothing: an access backend
		}
		router, ok := b.(interface{ RoutesStreamingPath(string) bool })
		require.True(t, ok, "%s streams, but can't say which paths it routes", typ)
		for _, path := range []string{"gateway", "gateway/x"} {
			assert.True(t, router.RoutesStreamingPath(path), "%s does not route %s", typ, path)
		}
		bare, api := router.RoutesStreamingPath("role/r/gateway"), router.RoutesStreamingPath("role/r/gateway/x")
		assert.Equal(t, bare, api, "%s routes one gateway path with a role and not the other", typ)
		if !bare {
			noRoleRoute = append(noRoleRoute, typ)
		}
	}
	assert.Equal(t, []string{"aws"}, noRoleRoute)
}
