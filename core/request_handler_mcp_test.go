// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeBackend is the minimal logical.Backend stub used to drive
// extractMCPDescriptor without spinning up a full mount. It implements
// MCPPolicyEnforced when enforced is non-nil so we can probe both
// branches of the type assertion.
type fakeBackend struct {
	logical.Backend
	enforced *fakeMCPHook
}

type fakeMCPHook struct {
	enforce bool
	cap     int64
}

// mcpBackend wraps fakeBackend with the marker interface — used when a
// test wants the type assertion to succeed.
type mcpBackend struct {
	fakeBackend
}

func (b *mcpBackend) ShouldEnforceMCPPolicy(req *logical.Request) (bool, int64) {
	if b.enforced == nil {
		return false, 0
	}
	return b.enforced.enforce, b.enforced.cap
}

func newReq(t *testing.T, body string) *logical.Request {
	t.Helper()
	httpReq, err := http.NewRequest(http.MethodPost, "/v1/mcp/gateway/", strings.NewReader(body))
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	return &logical.Request{
		HTTPRequest: httpReq,
	}
}

// Non-MCP backend: type assertion fails, descriptor stays nil.
func TestExtractMCPDescriptor_NotMCPBackend(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	c.extractMCPDescriptor(context.Background(), req, &fakeBackend{})
	if req.MCPDescriptor != nil {
		t.Fatalf("descriptor = %+v, want nil for non-MCP backend", req.MCPDescriptor)
	}
}

// MCP backend opts out per-request: descriptor is the empty sentinel
// (non-nil, no Calls, no ParseErr). decideMCP uses this to distinguish
// "backend declined for this request shape" from "no MCP-aware backend
// at all", which lets MCP Streamable HTTP's GET/DELETE share the URL
// with the POST that an MCP policy gates.
func TestExtractMCPDescriptor_OptsOutPerRequest(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: false}
	c.extractMCPDescriptor(context.Background(), req, b)
	if req.MCPDescriptor == nil {
		t.Fatalf("descriptor = nil, want empty sentinel for opted-out request")
	}
	if req.MCPDescriptor.Calls != nil || req.MCPDescriptor.ParseErr != nil {
		t.Fatalf("descriptor = %+v, want empty sentinel (Calls nil, ParseErr nil) for opted-out request", req.MCPDescriptor)
	}
}

// MCP backend opts in with valid JSON-RPC: descriptor populated.
func TestExtractMCPDescriptor_ValidSingle(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search_repos","arguments":{"q":"foo"}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil {
		t.Fatal("descriptor is nil, want populated")
	}
	if desc.ParseErr != nil {
		t.Fatalf("ParseErr = %v, want nil", desc.ParseErr)
	}
	if len(desc.Calls) != 1 {
		t.Fatalf("Calls len = %d, want 1", len(desc.Calls))
	}
	if desc.Calls[0].Method != "tools/call" {
		t.Errorf("Method = %q, want tools/call", desc.Calls[0].Method)
	}
	if desc.Calls[0].Name != "search_repos" {
		t.Errorf("Name = %q, want search_repos", desc.Calls[0].Name)
	}
	if desc.Calls[0].BatchIndex != 0 {
		t.Errorf("BatchIndex = %d, want 0", desc.Calls[0].BatchIndex)
	}
	arg, ok := desc.Calls[0].MatchArgs["q"]
	if !ok {
		t.Fatalf("MatchArgs missing q: %v", desc.Calls[0].MatchArgs)
	}
	if arg.Kind != logical.ParamString || arg.Str != "foo" {
		t.Errorf("q arg = %+v, want String/foo", arg)
	}
}

// Batch: BatchIndex stamped per element.
func TestExtractMCPDescriptor_Batch(t *testing.T) {
	c := &Core{}
	req := newReq(t, `[
		{"jsonrpc":"2.0","method":"tools/list"},
		{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}
	]`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr != nil {
		t.Fatalf("descriptor = %+v, ParseErr should be nil", desc)
	}
	if len(desc.Calls) != 2 {
		t.Fatalf("Calls len = %d, want 2", len(desc.Calls))
	}
	if desc.Calls[0].BatchIndex != 0 || desc.Calls[1].BatchIndex != 1 {
		t.Errorf("BatchIndex = [%d, %d], want [0, 1]", desc.Calls[0].BatchIndex, desc.Calls[1].BatchIndex)
	}
}

// Oversized body: cap+1 bytes triggers oversized_body.
func TestExtractMCPDescriptor_OversizedBody(t *testing.T) {
	c := &Core{}
	body := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x","arguments":{"big":"` +
		strings.Repeat("A", 256) + `"}}}`
	req := newReq(t, body)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: int64(len(body) - 1)}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindOversizedBody {
		t.Errorf("ParseErr.Kind = %q, want oversized_body", desc.ParseErr.Kind)
	}
}

// Malformed JSON-RPC: descriptor.ParseErr.Kind = malformed_jsonrpc.
func TestExtractMCPDescriptor_MalformedBody(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{not json`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindMalformedJSONRPC {
		t.Errorf("ParseErr.Kind = %q, want malformed_jsonrpc", desc.ParseErr.Kind)
	}
}

// Duplicate key: descriptor.ParseErr.Kind = duplicate_key.
func TestExtractMCPDescriptor_DuplicateKey(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/list","method":"tools/call"}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindDuplicateKey {
		t.Errorf("ParseErr.Kind = %q, want duplicate_key", desc.ParseErr.Kind)
	}
}

// After extraction, the body must still be readable for the downstream
// proxy and must yield the original bytes byte-for-byte. Load-bearing
// for the streaming-branch claim that the extractor restores the body.
func TestExtractMCPDescriptor_BodyByteIdentity(t *testing.T) {
	c := &Core{}
	original := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x","arguments":{"a":1}}}`
	req := newReq(t, original)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	if req.HTTPRequest.Body == nil {
		t.Fatal("Body is nil after extraction")
	}
	got, err := io.ReadAll(req.HTTPRequest.Body)
	if err != nil {
		t.Fatalf("read restored body: %v", err)
	}
	if !bytes.Equal(got, []byte(original)) {
		t.Errorf("restored body differs from original\nwant: %q\ngot:  %q", original, string(got))
	}
}

// Cap fallback: cap=0 from the hook falls back to framework default.
// A small body fits under the default and parses successfully.
func TestExtractMCPDescriptor_CapZeroFallsBack(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 0}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr != nil {
		t.Fatalf("descriptor = %+v, want successful parse", desc)
	}
}

// Empty body when enforce=true: malformed_jsonrpc.
func TestExtractMCPDescriptor_EmptyBody(t *testing.T) {
	c := &Core{}
	req := newReq(t, ``)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindMalformedJSONRPC {
		t.Errorf("ParseErr.Kind = %q, want malformed_jsonrpc", desc.ParseErr.Kind)
	}
}

// nil req and nil backend are no-ops (the handler guards before
// calling; defense in depth).
func TestExtractMCPDescriptor_NilGuards(t *testing.T) {
	c := &Core{}
	c.extractMCPDescriptor(context.Background(), nil, &mcpBackend{})
	req := newReq(t, `{}`)
	c.extractMCPDescriptor(context.Background(), req, nil)
	if req.MCPDescriptor != nil {
		t.Errorf("descriptor should stay nil when backend is nil")
	}
}

// Body sized exactly to cap parses successfully (not oversized) and
// the restored body bytes are byte-identical to the original. Pins
// the off-by-one boundary between the cap+1 read and the > cap check.
func TestExtractMCPDescriptor_ExactCapBoundary(t *testing.T) {
	c := &Core{}
	body := `{"jsonrpc":"2.0","method":"tools/list"}`
	req := newReq(t, body)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: int64(len(body))}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr != nil {
		t.Fatalf("descriptor = %+v, want successful parse at exact cap", desc)
	}
	got, err := io.ReadAll(req.HTTPRequest.Body)
	if err != nil {
		t.Fatalf("read restored body: %v", err)
	}
	if !bytes.Equal(got, []byte(body)) {
		t.Errorf("restored body differs at exact-cap boundary")
	}
}

// enforce=true with HTTPRequest.Body=nil yields malformed_jsonrpc. The
// handler shouldn't reach this state in production, but defensive nil-
// safety matters for testability + future code paths.
func TestExtractMCPDescriptor_NilHTTPBody(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"tools/list"}`)
	req.HTTPRequest.Body = nil
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindMalformedJSONRPC {
		t.Errorf("ParseErr.Kind = %q, want malformed_jsonrpc", desc.ParseErr.Kind)
	}
}

// A body reader that returns an I/O error mid-read populates ParseErr
// with malformed_jsonrpc.
func TestExtractMCPDescriptor_BodyReadError(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{}`)
	req.HTTPRequest.Body = io.NopCloser(&errReader{err: errFakeRead})
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}
	c.extractMCPDescriptor(context.Background(), req, b)
	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr == nil {
		t.Fatalf("descriptor = %+v, want ParseErr", desc)
	}
	if desc.ParseErr.Kind != logical.MCPParseKindMalformedJSONRPC {
		t.Errorf("ParseErr.Kind = %q, want malformed_jsonrpc", desc.ParseErr.Kind)
	}
}

// errReader always errors on Read.
type errReader struct{ err error }

func (r *errReader) Read([]byte) (int, error) { return 0, r.err }

var errFakeRead = &fakeErr{msg: "synthetic read failure"}

type fakeErr struct{ msg string }

func (e *fakeErr) Error() string { return e.msg }

// classifyParam table for each JSON kind.
func TestClassifyParam(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantKnd logical.ParamKind
		wantStr string
	}{
		{"string", `"hello"`, logical.ParamString, "hello"},
		{"empty string", `""`, logical.ParamString, ""},
		{"number int", `42`, logical.ParamNumber, "42"},
		{"number float", `3.14`, logical.ParamNumber, "3.14"},
		{"number large", `12345678901234567890`, logical.ParamNumber, "12345678901234567890"},
		{"bool true", `true`, logical.ParamBool, "true"},
		{"bool false", `false`, logical.ParamBool, "false"},
		{"null", `null`, logical.ParamNull, ""},
		{"object", `{"x":1}`, logical.ParamObject, ""},
		{"array", `[1,2,3]`, logical.ParamArray, ""},
		{"whitespace then object", "  \n\t {}", logical.ParamObject, ""},
		{"empty", ``, logical.ParamMissing, ""},
		{"whitespace only", "   \t\n", logical.ParamMissing, ""},
		{"capital True (invalid JSON, fail-safe)", `True`, logical.ParamMissing, ""},
		{"capital Null", `Null`, logical.ParamMissing, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyParam(json.RawMessage(tc.raw))
			if got.Kind != tc.wantKnd {
				t.Errorf("Kind = %d, want %d", got.Kind, tc.wantKnd)
			}
			if got.Str != tc.wantStr {
				t.Errorf("Str = %q, want %q", got.Str, tc.wantStr)
			}
		})
	}
}

// classifyArgs preserves nil vs empty-map distinction so the matcher
// can later distinguish "no arguments field" from "arguments: {}".
func TestClassifyArgs_NilVsEmpty(t *testing.T) {
	if classifyArgs(nil) != nil {
		t.Error("classifyArgs(nil) != nil")
	}
	got := classifyArgs(map[string]json.RawMessage{})
	if got == nil {
		t.Error("classifyArgs(empty) returned nil, want empty map")
	}
	if len(got) != 0 {
		t.Errorf("classifyArgs(empty) len = %d, want 0", len(got))
	}
}

// The extractor is mirrored by a test-local helper in policy_mcp_eval_test.go,
// so a field the production mapping forgets can still look gated in every
// evaluator test. This asserts the production path itself, and it matters most
// for URIs: dropping them yields nil, which is the legitimate
// list-changed-only shape and therefore ALLOWS — a silent fail-open, unlike
// Name, whose loss denies at the name gate.
func TestExtractMCPDescriptor_CarriesSubscriptionURIs(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"subscriptions/listen","id":1,"params":{"notifications":{"resourceSubscriptions":["repo://a","repo://b"]}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc == nil || desc.ParseErr != nil {
		t.Fatalf("descriptor = %+v, want populated with no ParseErr", desc)
	}
	if len(desc.Calls) != 1 {
		t.Fatalf("Calls len = %d, want 1", len(desc.Calls))
	}
	got := desc.Calls[0].URIs
	if len(got) != 2 || got[0] != "repo://a" || got[1] != "repo://b" {
		t.Errorf("URIs = %v, want [repo://a repo://b]", got)
	}
}

// A listen naming no resource must reach the evaluator as nil, not as an
// empty-but-present slice — that is the shape the gate reads as
// "list-changed only, method gate decides".
func TestExtractMCPDescriptor_ListenWithoutSubscriptions(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","method":"subscriptions/listen","id":1,"params":{"notifications":{"toolsListChanged":true}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	if got := req.MCPDescriptor.Calls[0].URIs; got != nil {
		t.Errorf("URIs = %v, want nil", got)
	}
}

// =============================================================================
// Modern-era batch rejection
// =============================================================================

func batchReq(t *testing.T, version string) *logical.Request {
	t.Helper()
	req := newReq(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"x"}}]`)
	if version != "" {
		req.HTTPRequest.Header.Set(mcpProtocolVersionHeader, version)
	}
	return req
}

// Batching left the spec in 2025-06-18, so a client announcing a revision
// that postdates its removal while sending one is contradicting itself.
func TestExtractMCPDescriptor_ModernBatchRejected(t *testing.T) {
	c := &Core{}
	req := batchReq(t, "2026-07-28")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc.ParseErr == nil {
		t.Fatal("ParseErr = nil, want a batch refusal")
	}
	if desc.ParseErr.Kind != logical.MCPParseKindBatchUnsupported {
		t.Errorf("Kind = %q, want %q", desc.ParseErr.Kind, logical.MCPParseKindBatchUnsupported)
	}
	if desc.Calls != nil {
		t.Error("Calls must be unspecified when ParseErr is set")
	}
}

// The fail-open branch that keeps dual-era support working, and the one that
// most needs a test that fails when it is taken wrongly: a legacy client's
// batch must still be accepted and every element policy-checked.
func TestExtractMCPDescriptor_LegacyBatchStillAccepted(t *testing.T) {
	for _, version := range []string{"", "2025-11-25", "2025-06-18"} {
		t.Run("version="+version, func(t *testing.T) {
			c := &Core{}
			req := batchReq(t, version)
			b := &mcpBackend{}
			b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

			c.extractMCPDescriptor(context.Background(), req, b)

			desc := req.MCPDescriptor
			if desc.ParseErr != nil {
				t.Fatalf("ParseErr = %v, want nil — legacy batches must keep working", desc.ParseErr)
			}
			if len(desc.Calls) != 2 {
				t.Fatalf("Calls len = %d, want 2 — every element must be policy-checked", len(desc.Calls))
			}
			if !desc.IsBatch {
				t.Error("IsBatch = false, want true")
			}
		})
	}
}

// A one-element array is a batch that looks like a single call in Calls
// alone. Tracking the outer shape is the only way to tell them apart.
func TestExtractMCPDescriptor_SingleElementBatchIsStillABatch(t *testing.T) {
	c := &Core{}
	req := newReq(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`)
	req.HTTPRequest.Header.Set(mcpProtocolVersionHeader, "2026-07-28")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	if req.MCPDescriptor.ParseErr == nil {
		t.Fatal("a one-element batch must be refused like any other batch")
	}
}

// A version Warden cannot place is not read as modern, matching how the
// header validator treats it — guessing "latest" would refuse legacy traffic.
func TestExtractMCPDescriptor_UnparseableVersionKeepsBatches(t *testing.T) {
	c := &Core{}
	req := batchReq(t, "latest")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	if req.MCPDescriptor.ParseErr != nil {
		t.Fatalf("ParseErr = %v, want nil", req.MCPDescriptor.ParseErr)
	}
}

// =============================================================================
// clientInfo
// =============================================================================

func TestExtractMCPDescriptor_CarriesClientInfo(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy","_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.1.0"}}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc.ClientInfoName != "claude-code" || desc.ClientInfoVersion != "2.1.0" {
		t.Errorf("client info = %q/%q, want claude-code/2.1.0", desc.ClientInfoName, desc.ClientInfoVersion)
	}
}

// The value is self-reported and unverified, so it must not be able to break
// the log it lands in.
func TestExtractMCPDescriptor_ClientInfoIsBounded(t *testing.T) {
	long := strings.Repeat("a", 500)
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_meta":{"io.modelcontextprotocol/clientInfo":{"name":"`+long+`","version":"1.0\ninjected: line"}}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if len(desc.ClientInfoName) > maxClientInfoField {
		t.Errorf("name length = %d, want <= %d", len(desc.ClientInfoName), maxClientInfoField)
	}
	if strings.ContainsAny(desc.ClientInfoVersion, "\n\r") {
		t.Errorf("version = %q still carries control characters", desc.ClientInfoVersion)
	}
}

// Decoration must never cost a working call: a shape that will not decode
// records nothing and the request proceeds.
func TestExtractMCPDescriptor_MalformedClientInfoIsNotAnError(t *testing.T) {
	c := &Core{}
	req := newReq(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_meta":{"io.modelcontextprotocol/clientInfo":"not-an-object"}}}`)
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc.ParseErr != nil {
		t.Fatalf("ParseErr = %v, want nil", desc.ParseErr)
	}
	if desc.ClientInfoName != "" {
		t.Errorf("ClientInfoName = %q, want empty", desc.ClientInfoName)
	}
}

// The header is not the only place a client can announce its era. The header
// validator skips batches — it has no single method to compare against — so
// reading only the header here would leave one combination through: declare
// modernity in params._meta, send two elements, and be neither refused as a
// batch nor caught as a mismatch.
func TestExtractMCPDescriptor_MetaDeclaredModernBatchRejected(t *testing.T) {
	const elem = `{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`

	c := &Core{}
	// No transport version header at all — the shape that used to slip past.
	req := newReq(t, "["+fmt.Sprintf(elem, 1)+","+fmt.Sprintf(elem, 2)+"]")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc.ParseErr == nil {
		t.Fatal("ParseErr = nil, want a batch refusal")
	}
	if desc.ParseErr.Kind != logical.MCPParseKindBatchUnsupported {
		t.Errorf("Kind = %q, want %q", desc.ParseErr.Kind, logical.MCPParseKindBatchUnsupported)
	}
}

// A legacy body declaring a legacy revision in _meta is still a legacy
// batch — the era test must read the declared value, not merely its presence.
func TestExtractMCPDescriptor_MetaDeclaredLegacyBatchAccepted(t *testing.T) {
	const elem = `{"jsonrpc":"2.0","id":%d,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25"}}}`

	c := &Core{}
	req := newReq(t, "["+fmt.Sprintf(elem, 1)+","+fmt.Sprintf(elem, 2)+"]")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	if req.MCPDescriptor.ParseErr != nil {
		t.Fatalf("ParseErr = %v, want nil", req.MCPDescriptor.ParseErr)
	}
}

// The refusal this PR introduces must still attribute the client: the one
// that sent a body Warden rejected is exactly the one an operator wants
// named.
func TestExtractMCPDescriptor_BatchRefusalStillCarriesClientInfo(t *testing.T) {
	c := &Core{}
	req := newReq(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.1.0"}}}},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	req.HTTPRequest.Header.Set(mcpProtocolVersionHeader, "2026-07-28")
	b := &mcpBackend{}
	b.enforced = &fakeMCPHook{enforce: true, cap: 1 << 20}

	c.extractMCPDescriptor(context.Background(), req, b)

	desc := req.MCPDescriptor
	if desc.ParseErr == nil {
		t.Fatal("expected the batch to be refused")
	}
	if desc.ClientInfoName != "claude-code" {
		t.Errorf("ClientInfoName = %q, want claude-code — a refused request still names its client", desc.ClientInfoName)
	}
}

// pushingBackend takes every POST for a git push.
type pushingBackend struct {
	logical.Backend
	canonical func(string) (string, string, bool)
}

func (b *pushingBackend) GitPush(r *http.Request) (func(string) (string, string, bool), bool) {
	return b.canonical, r.Method == http.MethodPost
}

// gitPushBody is a push as git sends it, without its pack: an update given as
// "<action> <ref>", an option as "-o <option>". No item is the push git sends
// before a large one.
func gitPushBody(items ...string) string {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	zero, id := strings.Repeat("0", 40), strings.Repeat("a", 40)
	ids := map[string]string{"create": zero + " " + id, "update": id + " " + id, "delete": id + " " + zero}
	var updates, options strings.Builder
	caps := "\x00 report-status side-band-64k push-options agent=git/2.50.1"
	for _, item := range items {
		verb, rest, _ := strings.Cut(item, " ")
		if verb == "-o" {
			options.WriteString(pkt(rest))
			continue
		}
		updates.WriteString(pkt(ids[verb] + " " + rest + caps))
		caps = ""
	}
	if updates.Len() == 0 {
		return "0000"
	}
	return updates.String() + "0000" + options.String() + "0000"
}

func gzipped(t testing.TB, s string) string {
	t.Helper()
	var b strings.Builder
	w := gzip.NewWriter(&b)
	_, err := io.WriteString(w, s)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return b.String()
}

func TestExtractGitPush(t *testing.T) {
	const pack = "PACK\x00\x00\x00\x02 and the rest"
	request := func(method string, body io.Reader) *logical.Request {
		r, err := http.NewRequest(method, "/v1/github/gateway/acme/app.git/git-receive-pack", body)
		require.NoError(t, err)
		return &logical.Request{HTTPRequest: r}
	}

	t.Run("a push: its head is read, and its body is whole again", func(t *testing.T) {
		// One byte at a time, both ways: the head and the pack meet anywhere.
		body := gitPushBody("create refs/heads/a", "delete refs/tags/v1", "-o ci.variable=A=1") + pack
		req := request(http.MethodPost, iotest.OneByteReader(strings.NewReader(body)))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Nil(t, req.GitPush.ParseErr)
		require.Len(t, req.GitPush.Updates, 2)
		assert.Equal(t, logical.GitRefActionDelete, req.GitPush.Updates[1].Action)
		assert.Equal(t, []logical.GitPushOption{{Name: "ci.variable", Value: "A=1", Known: true}}, req.GitPush.Options)
		assert.True(t, gitPushMovesRefs(req))

		got, err := io.ReadAll(iotest.OneByteReader(req.HTTPRequest.Body))
		require.NoError(t, err)
		assert.Equal(t, body, string(got))
	})
	t.Run("the backend names the options", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a", "-o x=1")))
		require.NoError(t, extractGitPush(req, &pushingBackend{canonical: func(string) (string, string, bool) { return "main-name", "v", true }}))
		assert.Equal(t, []logical.GitPushOption{{Name: "main-name", Value: "v", Known: true}}, req.GitPush.Options)
	})
	t.Run("the push before a large one moves nothing", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader("0000"))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.NotNil(t, req.GitPush)
		assert.False(t, gitPushMovesRefs(req))
	})
	t.Run("a gzipped push is judged and forwarded as what it holds", func(t *testing.T) {
		body := gitPushBody("create refs/heads/a", "-o ci.skip") + strings.Repeat(pack, 10_000)
		for name, encoding := range map[string]string{"as JGit sends it": "gzip", "in capitals": "GZIP"} {
			sent := &closeCounter{Reader: iotest.OneByteReader(strings.NewReader(gzipped(t, body)))}
			req := request(http.MethodPost, sent)
			r := req.HTTPRequest
			r.ContentLength = 1234
			r.Header.Set("Content-Encoding", encoding)
			r.Header.Set("Content-Length", "1234")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.Nil(t, req.GitPush.ParseErr, name)
			require.Len(t, req.GitPush.Updates, 1)
			assert.Equal(t, "refs/heads/a", req.GitPush.Updates[0].Ref)
			assert.Len(t, req.GitPush.Options, 1)
			assert.False(t, req.GitPush.Unsized, "it came with a length")

			assert.Empty(t, r.Header, "nothing says that it was encoded")
			assert.EqualValues(t, -1, r.ContentLength)
			got, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.True(t, body == string(got), name)
			require.NoError(t, r.Body.Close())
			assert.Equal(t, 1, sent.closed)
		}
	})
	t.Run("a gzipped push of what gzip makes no smaller", func(t *testing.T) {
		noise := make([]byte, 4<<20)
		_, _ = rand.NewChaCha8([32]byte{}).Read(noise)
		body := gitPushBody("create refs/heads/a") + string(noise)
		req := request(http.MethodPost, strings.NewReader(gzipped(t, body)))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Nil(t, req.GitPush.ParseErr)
		got, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.True(t, body == string(got))
	})
	t.Run("a gzipped push that moves nothing", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gzipped(t, "0000")))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.False(t, gitPushMovesRefs(req))
	})
	t.Run("a gzip that can't be read is no push to judge", func(t *testing.T) {
		whole := gzipped(t, gitPushBody("create refs/heads/a"))
		for name, body := range map[string]string{"not a gzip": gitPushBody("create refs/heads/a"), "corrupt": whole[:12] + "\xff\xff\xff\xff" + whole[16:]} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			err := extractGitPush(req, &pushingBackend{})
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err), name)
			assert.Nil(t, req.GitPush, name)
		}
		for name, body := range map[string]string{"empty": "", "cut in the head": whole[:len(whole)/2]} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "malformed_push", req.GitPush.ParseErr.Kind, name)
		}
	})
	t.Run("what follows bytes that are no gzip is not read as one", func(t *testing.T) {
		junk := strings.Repeat("x", 4096) // what one read takes
		req := request(http.MethodPost, strings.NewReader(junk+gzipped(t, gitPushBody("create refs/heads/a"))))
		gunzipPush(req.HTTPRequest)
		for range 2 {
			got, err := io.ReadAll(req.HTTPRequest.Body)
			assert.ErrorIs(t, err, gzip.ErrHeader)
			assert.Empty(t, got)
		}
	})
	// The error ends the request to the host, which must not take what it got for
	// a whole push.
	t.Run("a gzip that goes wrong after the head", func(t *testing.T) {
		whole := gzipped(t, gitPushBody("create refs/heads/a")+strings.Repeat(pack, 10_000))
		blocks := strings.Repeat("\x00\x00\x00\xff\xff", 1<<20) // stored, of no bytes
		for name, body := range map[string]string{
			"cut":                 whole[:len(whole)-9],
			"a wrong checksum":    whole[:len(whole)-8] + "\x00\x00\x00\x00" + whole[len(whole)-4:],
			"followed by more":    whole + "more bytes",
			"then holds nothing":  whole + "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + blocks,
			"a header, then more": whole + "\x1f\x8b\x08",
		} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.Nil(t, req.GitPush.ParseErr, name)
			for range 2 {
				_, err := io.Copy(io.Discard, req.HTTPRequest.Body)
				assert.Error(t, err, name)
			}
		}
	})
	t.Run("two gzips, one after the other, are one push", func(t *testing.T) {
		head, rest := gitPushBody("create refs/heads/a"), strings.Repeat(pack, 100)
		req := request(http.MethodPost, strings.NewReader(gzipped(t, head[:20])+gzipped(t, head[20:]+rest)))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Len(t, req.GitPush.Updates, 1)
		got, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, head+rest, string(got))
	})
	t.Run("a gzip that holds too much, or nothing for too long", func(t *testing.T) {
		items := make([]string, 12_000)
		for i := range items {
			items[i] = fmt.Sprintf("create refs/heads/%06d", i)
		}
		// Stored blocks of no bytes: a valid gzip that goes on without a byte of push.
		const header, emptyBlock = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", "\x00\x00\x00\xff\xff"
		for name, body := range map[string]string{
			"too much": gzipped(t, gitPushBody(items...)),
			"nothing":  header + strings.Repeat(emptyBlock, 1<<20),
		} {
			sent := strings.NewReader(body)
			req := request(http.MethodPost, sent)
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "push_head_too_large", req.GitPush.ParseErr.Kind, name)
			if name == "nothing" {
				assert.Equal(t, gzipAhead, len(body)-sent.Len())
			}
		}
	})
	t.Run("what is left of a gzipped push is thrown away as it was sent", func(t *testing.T) {
		sent := strings.NewReader(gzipped(t, gitPushBody("create refs/heads/a")+strings.Repeat("0", 64<<20)))
		size := sent.Len()
		req := request(http.MethodPost, sent)
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		n, err := io.Copy(io.Discard, req.HTTPRequest.Body.(logical.EncodedBody).Encoded())
		require.NoError(t, err)
		assert.Zero(t, sent.Len())
		assert.LessOrEqual(t, n, int64(size))
	})
	t.Run("a push that was not gzipped is thrown away whole", func(t *testing.T) {
		body := gitPushBody("create refs/heads/a") + pack
		req := request(http.MethodPost, strings.NewReader(body))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		got, err := io.ReadAll(req.HTTPRequest.Body.(logical.EncodedBody).Encoded())
		require.NoError(t, err)
		assert.Equal(t, body, string(got))
	})
	t.Run("a push with no length", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a")))
		req.HTTPRequest.ContentLength = -1
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.True(t, req.GitPush.Unsized)
	})
	t.Run("refused as it stands", func(t *testing.T) {
		for name, encodings := range map[string][]string{"none named": {""}, "another": {"deflate"}, "two": {"gzip, gzip"}, "two headers": {"gzip", "gzip"}} {
			req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a")))
			req.HTTPRequest.Header["Content-Encoding"] = encodings
			require.NoError(t, extractGitPush(req, &pushingBackend{}))
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "encoded_body", req.GitPush.ParseErr.Kind, name)
			assert.True(t, gitPushMovesRefs(req), name)
		}
		bodyless := request(http.MethodPost, nil)
		bodyless.HTTPRequest.Body = nil
		big := request(http.MethodPost, strings.NewReader(strings.Repeat("ffffx", 1<<19)))
		require.NoError(t, extractGitPush(bodyless, &pushingBackend{}))
		require.NotNil(t, bodyless.GitPush.ParseErr)
		assert.Equal(t, "malformed_push", bodyless.GitPush.ParseErr.Kind)
		assert.True(t, gitPushMovesRefs(bodyless))
		require.NoError(t, extractGitPush(big, &pushingBackend{}))
		assert.NotNil(t, big.GitPush.ParseErr)
	})
	t.Run("a head over the limit", func(t *testing.T) {
		items := make([]string, 12_000)
		for i := range items {
			items[i] = fmt.Sprintf("create refs/heads/%06d", i)
		}
		req := request(http.MethodPost, strings.NewReader(gitPushBody(items...)))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.Equal(t, "push_head_too_large", req.GitPush.ParseErr.Kind)
	})
	t.Run("a client that goes away is no push to judge", func(t *testing.T) {
		req := request(http.MethodPost, iotest.ErrReader(errors.New("i/o timeout")))
		err := extractGitPush(req, &pushingBackend{})
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		assert.Nil(t, req.GitPush)
	})
	t.Run("not a push", func(t *testing.T) {
		req := request(http.MethodGet, strings.NewReader("0000"))
		body := req.HTTPRequest.Body
		for name, backend := range map[string]logical.Backend{"another request": &pushingBackend{}, "another backend": &fakeBackend{}} {
			require.NoError(t, extractGitPush(req, backend), name)
			assert.Nil(t, req.GitPush, name)
			assert.Equal(t, body, req.HTTPRequest.Body, name)
			assert.False(t, gitPushMovesRefs(req), name)
			assert.Zero(t, testing.AllocsPerRun(100, func() { _ = extractGitPush(req, backend) }), name)
		}
		assert.NoError(t, extractGitPush(&logical.Request{}, &pushingBackend{}))
	})
}

type closeCounter struct {
	io.Reader
	closed int
}

func (c *closeCounter) Close() error { c.closed++; return nil }

func TestPushBody(t *testing.T) {
	rest := &closeCounter{Reader: strings.NewReader("pack")}
	body := &pushBody{head: []byte("head"), rest: rest}
	buf := make([]byte, 3)
	for _, want := range []string{"hea", "d", "pac", "k"} {
		n, err := body.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, want, string(buf[:n]))
	}
	assert.Nil(t, body.head, "the head is let go once it is read")
	_, err := body.Read(buf)
	assert.ErrorIs(t, err, io.EOF)
	require.NoError(t, body.Close())
	assert.Equal(t, 1, rest.closed)
}

func BenchmarkExtractGitPush(b *testing.B) {
	for _, bc := range []struct{ name, method, body, encoding string }{
		{"not a push", http.MethodGet, "", ""},
		{"one update", http.MethodPost, gitPushBody("create refs/heads/agent/fix"), ""},
		{"one update, gzipped", http.MethodPost, gzipped(b, gitPushBody("create refs/heads/agent/fix")), "gzip"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			reader := strings.NewReader("")
			r := httptest.NewRequest(bc.method, "/v1/github/gateway/acme/app.git/git-receive-pack", nil)
			body := io.NopCloser(reader)
			req, backend, encoding := &logical.Request{HTTPRequest: r}, &pushingBackend{}, []string{bc.encoding}
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(bc.body)
				r.Body = body
				if bc.encoding != "" {
					r.Header["Content-Encoding"] = encoding
				}
				if err := extractGitPush(req, backend); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
