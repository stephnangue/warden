//go:build e2e

package fullchain

import (
	"strings"
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// newrelic is the inverted channel order: the native Api-Key header is consulted
// *before* X-Warden-Token. It is also the one provider whose inbound agent
// channel and outbound credential header share a name, which makes it the
// sharpest leak test in the suite — and the reason the cross-cutting
// Authorization row uses it as its carrier.

// No vendor prefix — see the note in openai_test.go.
const newrelicKey = "fc-newrelic-not-a-real-key"

var newrelicEnv = h.ProviderEnv{
	Mount:      "fc-newrelic",
	Type:       "newrelic",
	URLKey:     "newrelic_url",
	CredType:   "api_key",
	CredConfig: map[string]string{"api_key": newrelicKey},
}

// TestNewRelic_ClientApiKeyNeverReachesUpstream sends a caller-supplied value in
// the very header the credential extractor writes to. Forwarding rather than
// replacing it would send the caller's value upstream under the mount's
// identity.
func TestNewRelic_ClientApiKeyNeverReachesUpstream(t *testing.T) {
	ensureEnv(t)

	status, body, _ := h.ChainRequest(t, leaderPort, newrelicEnv, h.ChainOpts{
		AgentCertPEM: agentCert(t),
		Bearer:       h.FullChainUserJWT(t),
		Role:         newrelicEnv.CertRole(),
		Headers:      map[string]string{"Api-Key": "attacker-supplied-not-a-real-key"},
	})

	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Api-Key": newrelicKey},
		Absent:        h.AlwaysAbsent(),
		UpstreamCalls: 1,
	})
}

// TestNewRelic_TicketOutranksNativeChannel pins that an operator's ticket on
// X-Warden-Token is the caller even here, where the extractor reads Api-Key
// *before* X-Warden-Token (TestExtractTokens pins that order). Core admits a
// ticket before any extractor runs, so the order applies only to the
// credentials the extractor reads. Its mirror is
// TestAnthropic_TicketOutranksNativeChannel, whose extractor reads
// X-Warden-Token first: the outcome is the same.
//
// Neither credential can produce a successful request, which is why the
// failure shape is the observable:
//
//	the ticket wins     → it holds a role with no credential spec → 400
//	the Api-Key JWT wins → it is refused the role                  → 403
//
// No Bearer is sent — with one, the ambiguity gate would reject the request
// before either was looked at.
func TestNewRelic_TicketOutranksNativeChannel(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, newrelicEnv)

	status, body, _ := h.ChainRequest(t, leaderPort, newrelicEnv, h.ChainOpts{
		WardenToken: h.OperatorTicket(t, leaderPort, newrelicEnv),
		Role:        newrelicEnv.TicketRole(),
		Headers:     map[string]string{"Api-Key": h.GetDefaultJWT(t)},
	})

	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        400,
		UpstreamCalls: 0,
	})
	if !strings.Contains(string(body), "credential spec") {
		t.Errorf("want the ticket to win and the mint to fail for a missing credential spec, got: %s", body)
	}
}

// TestNewRelic_NativeChannelCarriesAgentAndLeavesUserSlotOpen is the row
// newrelic is in this suite for. The agent arrives in Api-Key and, unlike
// X-Warden-Token, that header does not close the user slot — so both principals
// resolve from headers alone.
//
// The same request is the strongest form of the leak test above: here the header
// really does arrive carrying a Warden agent token, not a decoy.
func TestNewRelic_NativeChannelCarriesAgentAndLeavesUserSlotOpen(t *testing.T) {
	ensureEnv(t)
	useJWTAgentLeg(t, newrelicEnv)

	probe := h.ProbePath("newrelic-native-channel")
	status, body, _ := h.ChainRequest(t, leaderPort, newrelicEnv, h.ChainOpts{
		Bearer:  h.FullChainUserJWT(t),
		Role:    newrelicEnv.JWTAgentRole(),
		Headers: map[string]string{"Api-Key": h.GetDefaultJWT(t)},
		Path:    probe,
	})

	h.AssertChain(t, upstream, status, body, h.ChainWant{
		Status:        200,
		Injected:      map[string]string{"Api-Key": newrelicKey},
		Absent:        h.AlwaysAbsent("Authorization"),
		UpstreamCalls: 1,
	})
	h.AssertAuditUser(t, leaderPort, probe, h.FullChainUserSubject)
}
