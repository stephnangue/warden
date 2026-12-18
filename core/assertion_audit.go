package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/stephnangue/warden/audit"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
)

var _ credential.AssertionRecorder = (*Core)(nil)

// errNoAuditDeviceEnabled refuses an assertion entry when every registered
// device is disabled: none of them took it.
var errNoAuditDeviceEnabled = errors.New("no audit device is enabled")

// RecordAssertion implements credential.AssertionRecorder: it logs the entry of
// a signed JWT to the audit devices. The entry carries the request and the
// auth of the request that started the signing, from that request's own
// entry, or for a JWT signed with no request the trigger that signed it. An
// entry with neither is refused: its signer was wired to neither.
func (c *Core) RecordAssertion(ctx context.Context, a *credential.SignedAssertion) (string, error) {
	assertion, err := buildAuditAssertion(a, opaque.Reveal(a.Claims))
	if err != nil {
		return "", err
	}
	entry := &audit.LogEntry{
		Type:      string(audit.EntryTypeAssertion),
		Timestamp: time.Now().UTC(),
		Assertion: assertion,
	}

	// The request's entry was logged before anything was signed for it, and
	// is never written after: its request and auth are shared, not copied.
	switch origin := a.Origin.(type) {
	case nil:
		if a.Trigger == "" {
			return assertion.ID, errors.New("an assertion is signed for neither a request nor a trigger")
		}
		// With no request to say where, the entry names the namespace itself:
		// one source name can be in use in several.
		if ns, err := namespace.FromContext(ctx); err == nil && ns != nil {
			assertion.NamespaceID = ns.ID
		}
	case *audit.LogEntry:
		if origin == nil || origin.Request == nil {
			return assertion.ID, errors.New("an assertion's request has no audit entry")
		}
		entry.Request, entry.Auth = origin.Request, origin.Auth
	default:
		return assertion.ID, fmt.Errorf("an assertion's request is a %T, not an audit entry", a.Origin)
	}

	ok, err := c.auditManager.LogAssertion(ctx, entry)
	if err == nil && !ok {
		err = errNoAuditDeviceEnabled
	}
	return assertion.ID, err
}

// buildAuditAssertion describes a for its audit entry. The claims a field of
// the entry holds go there, when they have the type a JWT gives them; every
// other claim goes into its flattened claims, which every device salts. Its
// id is its jti, or one made for it when it has none.
func buildAuditAssertion(a *credential.SignedAssertion, claims map[string]any) (*audit.Assertion, error) {
	out := &audit.Assertion{
		Kind:       string(a.Kind),
		SpecName:   a.SpecName,
		SourceName: a.SourceName,
		Slot:       a.Slot,
		Profile:    a.Profile,
		Trigger:    a.Trigger,
		Signer: audit.Signer{
			Backend:   a.Signer.Backend,
			Namespace: a.Signer.Namespace,
			Mount:     a.Signer.Mount,
			Key:       a.Signer.Key,
			Version:   a.Signer.Version,
		},
		Alg:     a.Alg,
		Kid:     a.Kid,
		X5tS256: a.X5tS256,
		Typ:     a.Typ,
		SubOf:   a.SubOf,
		ActOf:   a.ActOf,
		Token:   a.JWT,
	}

	rest := map[string]any{}
	for k, v := range claims {
		// The act chain last: an agent's role is lifted from it only when the
		// top level names none.
		if k == "act" || takeClaim(out, k, v) {
			continue
		}
		rest[k] = v
	}
	if act, ok := claims["act"]; ok {
		if left, taken := takeAct(out, act); !taken {
			rest["act"] = act
		} else if left != nil {
			rest["act"] = left
		}
	}
	out.Claims = flattenClaims(rest)

	out.ID = out.JTI
	if out.ID == "" {
		id, err := randomJTI()
		if err != nil {
			return nil, fmt.Errorf("assertion id: %w", err)
		}
		out.ID = id
	}
	return out, nil
}

// takeClaim sets the field of out that holds the claim k, and reports whether
// one does. A claim of another type than a JWT gives it is not taken, so that
// it is kept, salted, among the claims.
func takeClaim(out *audit.Assertion, k string, v any) bool {
	switch k {
	case "iss":
		return takeString(&out.Iss, v)
	case "sub":
		return takeString(&out.Sub, v)
	case "jti":
		return takeString(&out.JTI, v)
	case "warden_role":
		return takeString(&out.WardenRole, v)
	case "warden_resource":
		return takeString(&out.WardenResource, v)
	case "aud":
		return takeAudience(&out.Aud, v)
	case "iat":
		return takeNumericDate(&out.Iat, v)
	case "nbf":
		return takeNumericDate(&out.Nbf, v)
	case "exp":
		return takeNumericDate(&out.Exp, v)
	}
	return false
}

func takeString(dst *string, v any) bool {
	s, ok := v.(string)
	if ok {
		*dst = s
	}
	return ok
}

// takeAudience takes an aud claim: a string, or a list of them.
func takeAudience(dst *audit.Audience, v any) bool {
	switch v := v.(type) {
	case string:
		*dst = audit.Audience{v}
		return true
	case []string:
		*dst = append(audit.Audience(nil), v...)
		return true
	case []any:
		aud := make(audit.Audience, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return false
			}
			aud = append(aud, s)
		}
		*dst = aud
		return true
	}
	return false
}

// takeNumericDate takes a time claim: whole seconds since the epoch.
func takeNumericDate(dst *int64, v any) bool {
	switch v := v.(type) {
	case int64:
		*dst = v
	case int:
		*dst = int64(v)
	case float64:
		if v != math.Trunc(v) || v < math.MinInt64 || v >= math.MaxInt64 {
			return false
		}
		*dst = int64(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return false
		}
		*dst = n
	default:
		return false
	}
	return true
}

// takeAct takes an act chain into out.Act, outermost actor first: each
// layer's sub and iss, and the role of the agent when the top level named
// none. It returns what it did not take, nested as the chain nests it, or nil
// when it took everything. It reports false, taking nothing, for an act that
// is not an object.
func takeAct(out *audit.Assertion, v any) (map[string]any, bool) {
	layer, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	var left []map[string]any
	for layer != nil {
		actor := audit.ActorRef{}
		var next map[string]any
		rest := map[string]any{}
		for k, e := range layer {
			switch k {
			case "sub":
				if takeString(&actor.Subject, e) {
					continue
				}
			case "iss":
				if takeString(&actor.Issuer, e) {
					continue
				}
			case "warden_role":
				if s, ok := e.(string); ok && out.WardenRole == "" {
					out.WardenRole = s
					continue
				}
			case "act":
				if m, ok := e.(map[string]any); ok {
					next = m
					continue
				}
			}
			rest[k] = e
		}
		out.Act = append(out.Act, actor)
		left = append(left, rest)
		layer = next
	}

	// What is left of each layer nests under the act of the layer before it.
	var inner map[string]any
	for i := len(left) - 1; i >= 0; i-- {
		if inner != nil {
			left[i]["act"] = inner
		}
		inner = nil
		if len(left[i]) > 0 {
			inner = left[i]
		}
	}
	return inner, true
}

// flatClaim is one key of a flattened claim and its text.
type flatClaim struct{ key, text string }

// flattenClaims flattens claims to text under dotted keys: the members of an
// object, of any map keyed by strings, below its key; anything else as its
// text (claimText). A claim whose keys collide, with each other or with
// another claim's, is written whole under its own key instead. Which claims
// collide does not depend on the order of the maps, so neither does the
// result. Nil when there is no claim.
func flattenClaims(claims map[string]any) map[string]string {
	if len(claims) == 0 {
		return nil
	}
	flat := make(map[string][]flatClaim, len(claims))
	for name, v := range claims {
		flat[name] = flattenClaim(nil, name, v)
	}

	// A claim written whole can still collide with a key of another, which
	// then goes whole too. Each round adds a claim, so this ends; claims
	// written whole never collide with each other, their names being distinct.
	whole := map[string]bool{}
	for grew := true; grew; {
		writers := make(map[string]int, len(flat))
		for name, kvs := range flat {
			if whole[name] {
				writers[name]++
				continue
			}
			for _, kv := range kvs {
				writers[kv.key]++
			}
		}
		grew = false
		for name, kvs := range flat {
			if whole[name] {
				continue
			}
			for _, kv := range kvs {
				if writers[kv.key] > 1 {
					whole[name], grew = true, true
					break
				}
			}
		}
	}

	out := make(map[string]string, len(flat))
	for name, kvs := range flat {
		if whole[name] {
			out[name] = claimText(claims[name])
			continue
		}
		for _, kv := range kvs {
			out[kv.key] = kv.text
		}
	}
	return out
}

// flattenClaim appends v, flattened under key, to kvs: a non-empty map's
// members below key, anything else as its text.
func flattenClaim(kvs []flatClaim, key string, v any) []flatClaim {
	m, ok := stringKeyed(v)
	if !ok || len(m) == 0 {
		return append(kvs, flatClaim{key, claimText(v)})
	}
	for k, e := range m {
		kvs = flattenClaim(kvs, key+"."+k, e)
	}
	return kvs
}

// stringKeyed returns the members of v when v is a map keyed by strings,
// whatever the type of its values: a profile may render an object as any such
// map (the AWS session tags are a map of string lists).
func stringKeyed(v any) (map[string]any, bool) {
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Map || rv.Type().Key().Kind() != reflect.String {
		return nil, false
	}
	m := make(map[string]any, rv.Len())
	for it := rv.MapRange(); it.Next(); {
		m[it.Key().String()] = it.Value().Interface()
	}
	return m, true
}

// claimText is the text a claim is salted as, which hashing the same text
// finds: a string as itself, a number as its decimal text, a boolean as true
// or false, and anything else (an array, an object, null) as compact JSON
// with sorted keys and no HTML escaping.
func claimText(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	}
	return claimJSON(v)
}

// claimJSON is v as compact JSON, with the keys of its objects sorted and no
// HTML escaping. A signed claim always encodes: it was encoded to be signed.
func claimJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimSuffix(b.String(), "\n")
}
