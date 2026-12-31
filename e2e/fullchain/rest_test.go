//go:build e2e

package fullchain

import (
	"strings"
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// rest is the generic escape hatch: where every other provider compiles its
// credential shape in, this one takes it from mount config. That inverts what a
// row here proves — not that the provider knows GitHub's scheme or Datadog's
// header names, but that an operator's configuration is what actually reaches
// the upstream.
//
// Its extractor is also the only one assembled per request rather than per
// mount for a reason other than the path, which is why the config values are
// deliberately unusual: a default-shaped row would pass whether or not the
// configuration was consulted at all.

const restToken = "fc-rest-not-a-real-token"

var restEnv = h.ProviderEnv{
	Mount:    "fc-rest",
	Type:     "rest",
	URLKey:   "base_url",
	CredType: "api_key",
	ExtraConfig: map[string]any{
		// None of these are defaults. The default would put "Bearer <token>" in
		// Authorization, which is also what several other providers do — so a
		// row using it could not tell "configuration honoured" from "provider
		// happened to behave that way".
		"token_header": "X-Custom-Auth",
		"token_prefix": "Token ",
		"headers":      map[string]any{"X-Tenant": "fc-e2e-tenant"},
	},
	CredConfig: map[string]string{"api_key": restToken},
}

const restSignedAudience = "https://forge.example.com/warden"

// restSignedEnv injects the JWT Warden signs for the agent as it is, for an
// upstream that verifies it. The rest mount keeps its default header.
var restSignedEnv = h.ProviderEnv{
	Mount:      "fc-rest-signed",
	Type:       "rest",
	URLKey:     "base_url",
	CredType:   "oauth_bearer_token",
	SourceType: "warden_assertion",
	CredConfig: map[string]string{
		"subject_token_source": "warden_identity",
		"assertion_audience":   restSignedAudience,
	},
}

// TestREST_SignedJWTReachesTheUpstream verifies what the upstream received
// against the published keys, for this spec's audience and this agent's role,
// and that the next request carries the same JWT.
func TestREST_SignedJWTReachesTheUpstream(t *testing.T) {
	ensureEnv(t)

	// One certificate for both requests: another would be another agent token.
	opts := h.ChainOpts{
		AgentCertPEM: agentCert(t),
		Bearer:       h.FullChainUserJWT(t),
		Role:         restSignedEnv.CertRole(),
	}
	send := func(calls int) string {
		t.Helper()
		status, body, _ := h.ChainRequest(t, leaderPort, restSignedEnv, opts)
		h.AssertChain(t, upstream, status, body, h.ChainWant{Status: 200, Absent: h.AlwaysAbsent(), UpstreamCalls: calls})
		token, ok := strings.CutPrefix(upstream.Last(t).Header.Get("Authorization"), "Bearer ")
		if !ok || token == opts.Bearer {
			t.Fatal("the upstream did not receive a bearer token of Warden's")
		}
		return token
	}

	first := send(1)
	claims := h.VerifyAssertion(t, leaderPort, first)
	if claims["aud"] != restSignedAudience {
		t.Errorf("aud = %v, want %q", claims["aud"], restSignedAudience)
	}
	if want := h.AssertedRole(t, claims, restSignedEnv.CertRole()); claims["warden_role"] != want {
		t.Errorf("warden_role = %v, want %q", claims["warden_role"], want)
	}
	if send(2) != first {
		t.Error("the second request carried another JWT, want the cached one")
	}
}

// TestREST_ConfiguredHeaderAndPrefixAreHonoured checks the three parts of the
// contract together: the token lands in the configured header, under the
// configured prefix, alongside the configured static headers — and Authorization,
// where the default would have put it, stays empty.
func TestREST_ConfiguredHeaderAndPrefixAreHonoured(t *testing.T) {
	ensureEnv(t)

	status, body, _ := h.ChainRequest(t, leaderPort, restEnv, h.ChainOpts{
		AgentCertPEM: agentCert(t),
		Bearer:       h.FullChainUserJWT(t),
		Role:         restEnv.CertRole(),
		// Both configured headers are also sent by the caller. The mount's
		// values must replace them, not merge or lose to them — a static header
		// a caller can overwrite is worth less than no static header, since it
		// reads as enforced while being caller-controlled.
		Headers: map[string]string{
			"X-Tenant":      "attacker-tenant",
			"X-Custom-Auth": "Token attacker-supplied",
		},
	})

	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status: 200,
		Injected: map[string]string{
			"X-Custom-Auth": "Token " + restToken,
			"X-Tenant":      "fc-e2e-tenant",
		},
		// Authorization is where the default would have put the credential, and
		// where the caller's own arrived. Empty here means the configuration was
		// honoured and the inbound credential was dropped rather than passed on.
		Absent:        h.AlwaysAbsent("Authorization"),
		UpstreamCalls: 1,
	})
}
