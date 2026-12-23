//go:build e2e

// Package oidc_signer exercises the OIDC issuer's external signer (remote signing):
// the private signing key lives in Vault transit and never leaves it. The harness
// enables the issuer (e2e/setup.sh step 9j); this suite proves the keys it
// provisioned are in transit and non-exportable, that re-applying the config
// regenerates nothing, and that an HA promotion serves the same JWKS without moving
// any key material (the promoted node just points at the same transit keys).
package oidc_signer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stephnangue/warden/audit"
	h "github.com/stephnangue/warden/e2e/helpers"
)

const (
	vaultAddr  = "http://127.0.0.1:8200"
	vaultToken = "e2e-vault-root-token"
)

// jwksActiveKids fetches the issuer JWKS from a node origin and returns the active
// (first-listed) kid per algorithm.
func jwksActiveKids(t *testing.T, port int) map[string]string {
	t.Helper()
	status, body := h.DoRequest(t, "GET", h.NodeURL(port)+"/oidc/jwks", nil, "")
	if status != 200 {
		t.Fatalf("GET /oidc/jwks on :%d = %d: %s", port, status, body)
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("parse jwks: %v (%s)", err, body)
	}
	kids := map[string]string{}
	for _, k := range doc.Keys {
		if k.Use != "sig" {
			t.Errorf("jwk %s has use=%q, want sig", k.Kid, k.Use)
		}
		// JWKS lists active, then next, then retired per alg; keep the active (first).
		if _, ok := kids[k.Alg]; !ok {
			kids[k.Alg] = k.Kid
		}
	}
	return kids
}

// waitForIssuerReady polls the JWKS until both supported algorithms are published.
func waitForIssuerReady(t *testing.T, port int) map[string]string {
	t.Helper()
	for attempt := 0; attempt < 30; attempt++ {
		kids := jwksActiveKids(t, port)
		if kids["RS256"] != "" && kids["ES256"] != "" {
			return kids
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("issuer never became ready on :%d", port)
	return nil
}

func TestOIDCSigner_RemoteTransit_And_HAPromotion(t *testing.T) {
	leader := h.GetLeaderPort(t)

	// 1. Re-apply the enable the harness already performed (e2e/setup.sh step 9j).
	//    issuer_url is deliberately absent: a config write is a partial update, so
	//    the harness value survives for every other suite, and validation runs on
	//    the merged config rather than the request. The stored keyset is complete,
	//    so nothing is regenerated — the kids captured below are the ones setup
	//    provisioned. Re-applying is the point: it proves an operator re-enable
	//    leaves key material alone, which step 3 then depends on.
	body := `{"enabled":true,"key_rotation_period":0}`
	if status, resp := h.APIRequest(t, "POST", "sys/oidc-issuer/config", leader, body); status != 200 {
		t.Fatalf("re-apply issuer config = %d: %s", status, resp)
	}
	kids := waitForIssuerReady(t, leader)

	// 2. Prove remote signing: the transit keys exist and are NON-EXPORTABLE. If the
	//    issuer were using local in-process keys, these transit keys would not exist.
	for _, alg := range []string{"rs256", "es256"} {
		name := "warden-oidc-" + alg
		st, kb := h.DoRequest(t, "GET", vaultAddr+"/v1/transit/keys/"+name,
			map[string]string{"X-Vault-Token": vaultToken}, "")
		if st != 200 {
			t.Fatalf("transit key %s missing (status %d): %s — remote signing not in use", name, st, kb)
		}
		if h.JSONBool(t, kb, "data.exportable") {
			t.Errorf("transit key %s is exportable; the issuer key must never be extractable", name)
		}
		// Transit must refuse to export the signing key material.
		if est, _ := h.DoRequest(t, "GET", vaultAddr+"/v1/transit/export/signing-key/"+name,
			map[string]string{"X-Vault-Token": vaultToken}, ""); est == 200 {
			t.Errorf("transit allowed exporting %s; the key must be non-exportable", name)
		}
	}

	// 3. HA: kill the active node. A standby promotes and serves the SAME JWKS kids,
	//    proving promotion needs NO key material — the new leader reconstructs the
	//    handles from storage and points at the same transit keys.
	leaderNode := h.NodeNumberForPort(leader)
	h.KillNode(t, leaderNode, "TERM")
	t.Cleanup(func() { h.RestartNode(t, leaderNode) })

	newLeader := h.WaitForLeader(t, 30, time.Second)
	if newLeader == 0 || newLeader == leader {
		t.Fatalf("no new leader after killing :%d (got :%d)", leader, newLeader)
	}

	promoted := waitForIssuerReady(t, newLeader)
	if promoted["RS256"] != kids["RS256"] || promoted["ES256"] != kids["ES256"] {
		t.Fatalf("JWKS kids changed across promotion: before=%v after=%v (key material must not move)", kids, promoted)
	}
}

// gcsAccessToken is the token the stand-in token endpoint issues for every grant.
const gcsAccessToken = "e2e-gcs-token-not-real"

// serveGrantEndpoint stands in for Google's token endpoint: it answers each
// JWT-bearer grant with gcsAccessToken, and keeps the grants it received.
func serveGrantEndpoint(t *testing.T) (grants func() []string, tokenURL string) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		seen = append(seen, r.Form.Get("assertion"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, gcsAccessToken)
	}))
	t.Cleanup(srv.Close)
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}, srv.URL + "/token"
}

// serviceAccountKey is a service-account key for email, a new RSA key, whose grants
// go to tokenURL.
func serviceAccountKey(t *testing.T, email, tokenURL string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate the service-account key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encode the service-account key: %v", err)
	}
	doc, err := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "e2e-project", "private_key_id": "e2e-key-1",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": email, "client_id": "1", "token_uri": tokenURL,
	})
	if err != nil {
		t.Fatalf("encode the service-account key document: %v", err)
	}
	return string(doc)
}

// grantEntry is the assertion entry of a grant, and the node whose log holds it.
type grantEntry struct {
	node  int
	entry audit.LogEntry
}

// awaitGrantEntries waits until each of grants has an assertion entry of its own on
// some node, matched by token_hmac, and returns the entries with those hashes. A
// grant has no jti, so two signed within the same second are the same bytes: a hash
// needs as many entries as grants that have it. email is the service account, which
// every entry of its grants names as iss.
func awaitGrantEntries(t *testing.T, port int, email string, grants []string) []grantEntry {
	t.Helper()
	want := map[string]int{}
	for _, grant := range grants {
		want[h.AuditHash(t, port, "default", grant)]++
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		byHash := map[string][]grantEntry{}
		for _, p := range h.NodePorts {
			node := h.NodeNumberForPort(p)
			hmacs := h.AuditTokenHMACs(t, node, email)
			for _, e := range h.ReadAuditEntries(t, node, email) {
				if e.Assertion != nil && hmacs[e.Assertion.ID] != "" {
					hash := hmacs[e.Assertion.ID]
					byHash[hash] = append(byHash[hash], grantEntry{node: node, entry: e})
				}
			}
		}
		var found []grantEntry
		missing := 0
		for hash, n := range want {
			missing += max(n-len(byHash[hash]), 0)
			found = append(found, byHash[hash]...)
		}
		if missing == 0 {
			return found
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of the %d grants the token endpoint received have no assertion entry of their own on any node",
				missing, len(grants))
		}
	}
}

// checkGrant fails unless a is the entry of a grant the key for email signed for
// tokenURL, under trigger.
func checkGrant(t *testing.T, a *audit.Assertion, email, tokenURL, trigger string) {
	t.Helper()
	if a.Kind != "grant" || a.Trigger != trigger || a.Signer.Backend != "local" || a.Iss != email ||
		!slices.Equal(a.Aud, audit.Audience{tokenURL}) {
		t.Errorf("grant entry has kind %q, trigger %q, signer %+v, iss %q, aud %q; want a grant %s signed locally for %s, under trigger %q",
			a.Kind, a.Trigger, a.Signer, a.Iss, a.Aud, email, tokenURL, trigger)
	}
}

// TestOIDCSigner_GCSPublisherGrantsAreAudited: the GCS publisher obtains its token
// with a JWT its service-account key signs, and each such JWT the token endpoint
// receives has an assertion entry, found by its token_hmac. A config write's grants
// carry the write's request. After a step-down, the node that takes over publishes
// with no request: its grant's entry, under trigger publish, is in that node's own
// log, so the grant was signed once the node's audit devices had loaded. The
// publisher is removed afterwards, leaving the issuer as the harness set it.
func TestOIDCSigner_GCSPublisherGrantsAreAudited(t *testing.T) {
	h.WaitForCluster(t, 30, 2*time.Second)
	leader := h.GetLeaderPort(t)

	grants, tokenURL := serveGrantEndpoint(t)
	gcs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.Header.Get("Authorization") != "Bearer "+gcsAccessToken {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(gcs.Close)

	email := fmt.Sprintf("e2e-publisher-%d@e2e-project.iam.gserviceaccount.com", time.Now().UnixNano())
	config, err := json.Marshal(map[string]any{"publisher": map[string]string{
		"type": "gcs", "bucket": "e2e-jwks", "endpoint": gcs.URL,
		"credentials_json": serviceAccountKey(t, email, tokenURL),
	}})
	if err != nil {
		t.Fatalf("encode the publisher config: %v", err)
	}
	// Removed before the stand-ins close: a publisher left pointing at them would fail
	// every later config write's publish.
	t.Cleanup(func() {
		port := h.WaitForLeader(t, 30, time.Second)
		if status, resp := h.APIRequest(t, "POST", "sys/oidc-issuer/config", port, `{"publisher":{"type":"none"}}`); status != 200 {
			t.Errorf("remove the publisher (status %d): %s", status, resp)
		}
	})
	if status, resp := h.APIRequest(t, "POST", "sys/oidc-issuer/config", leader, string(config)); status != 200 {
		t.Fatalf("configure the GCS publisher (status %d): %s", status, resp)
	}

	written := grants()
	if len(written) == 0 {
		t.Fatal("the config write published without a token grant")
	}
	var writeID string
	for _, g := range awaitGrantEntries(t, leader, email, written) {
		switch req := g.entry.Request; {
		case req == nil || !strings.HasSuffix(req.Path, "oidc-issuer/config"):
			t.Errorf("a grant the config write signed has an entry for request %+v, want the write", req)
		case writeID == "":
			writeID = req.ID
		case req.ID != writeID:
			t.Errorf("the write's grants name requests %s and %s, want the one write", writeID, req.ID)
		}
		if g.node != h.NodeNumberForPort(leader) {
			t.Errorf("a grant the config write signed is in node %d's log, want the leader's, node %d", g.node, h.NodeNumberForPort(leader))
		}
		checkGrant(t, g.entry.Assertion, email, tokenURL, "")
	}

	// The node that takes over publishes on promotion, with no request.
	h.StepDown(t, leader)
	time.Sleep(5 * time.Second)
	h.WaitForCluster(t, 15, 2*time.Second)
	promoted := h.GetLeaderPort(t)

	published := grants()[len(written):]
	for deadline := time.Now().Add(30 * time.Second); len(published) == 0 && time.Now().Before(deadline); published = grants()[len(written):] {
		time.Sleep(500 * time.Millisecond)
	}
	if len(published) == 0 {
		t.Fatal("the node that took over published without a token grant")
	}
	for _, g := range awaitGrantEntries(t, promoted, email, published) {
		if g.entry.Request != nil {
			t.Errorf("a grant signed on promotion has an entry for request %s, want none", g.entry.Request.ID)
		}
		if g.node != h.NodeNumberForPort(promoted) {
			t.Errorf("a grant signed on promotion is in node %d's log, want the promoted node's, node %d", g.node, h.NodeNumberForPort(promoted))
		}
		checkGrant(t, g.entry.Assertion, email, tokenURL, "publish")
	}
}

// TestOIDCSigner_FailedPublishIsRetried: a config write whose publish fails says so,
// and the active node goes on trying, with no other write: the receiver has the
// issuer's documents once it is back. The issuer's read shows the failure, then the
// publish. The publisher is removed afterwards, leaving the issuer as the harness
// set it.
func TestOIDCSigner_FailedPublishIsRetried(t *testing.T) {
	h.WaitForCluster(t, 30, 2*time.Second)
	leader := h.GetLeaderPort(t)

	var mu sync.Mutex
	down, received := true, map[string][]byte{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		received[r.URL.Path] = body
	}))
	t.Cleanup(receiver.Close)
	t.Cleanup(func() {
		port := h.WaitForLeader(t, 30, time.Second)
		if status, resp := h.APIRequest(t, "POST", "sys/oidc-issuer/config", port, `{"publisher":{"type":"none"}}`); status != 200 {
			t.Errorf("remove the publisher (status %d): %s", status, resp)
		}
	})

	publication := func() map[string]any {
		t.Helper()
		status, resp := h.APIRequest(t, "GET", "sys/oidc-issuer/config", leader, "")
		if status != 200 {
			t.Fatalf("read the issuer (status %d): %s", status, resp)
		}
		out, _ := h.JSONPath(h.ParseJSON(t, resp), "data.publication").(map[string]any)
		return out
	}

	config := fmt.Sprintf(`{"publisher":{"type":"http_put","base_url":%q,"auth_value":"Bearer e2e"}}`, receiver.URL)
	status, resp := h.APIRequest(t, "POST", "sys/oidc-issuer/config", leader, config)
	if status != 400 || !strings.Contains(string(resp), "publishing failed") {
		t.Fatalf("a config write that can't publish: %d: %s", status, resp)
	}
	if got := publication(); got["last_error"] == nil || got["last_published_at"] != nil {
		t.Errorf("the read after a failed publish shows %v", got)
	}

	mu.Lock()
	down = false
	mu.Unlock()
	for deadline := time.Now().Add(30 * time.Second); publication()["last_published_at"] == nil; time.Sleep(500 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the documents aren't published in 30s: %v", publication())
		}
	}
	if got := publication(); got["last_error"] != nil {
		t.Errorf("the read after a publish still shows %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	kid := jwksActiveKids(t, leader)["RS256"]
	if jwks := string(received["/oidc/jwks"]); kid == "" || !strings.Contains(jwks, kid) {
		t.Errorf("the receiver has no JWKS with the active key %q: %v", kid, slices.Collect(maps.Keys(received)))
	}
}
