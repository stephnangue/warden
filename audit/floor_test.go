package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/logical"
)

// theFloor is what every device salts: the secrets Warden issues, and the
// claims of the JWTs it signs.
var theFloor = []string{"response.credential.data", "assertion.claims"}

// floorAnd is the floor followed by paths.
func floorAnd(paths ...string) []string {
	return append(slices.Clone(theFloor), paths...)
}

// An operator's salt_fields adds to the default, never replaces it: listing
// one path, an empty list or null all leave the credential data and the
// claims of signed JWTs salted.
func TestMapToFileDeviceConfig_SaltFloor(t *testing.T) {
	for _, tc := range []struct {
		name string
		salt any
		want []string
	}{
		{"absent", nil, floorAnd()},
		{"null", "null", floorAnd()},
		{"empty", []any{}, floorAnd()},
		{"one path", []any{"auth.token_id"}, floorAnd("auth.token_id")},
		{"the floor again", []any{"assertion.claims", "response.credential.data", "auth.token_id", "auth.token_id"}, floorAnd("auth.token_id")},
		// A path below another is kept: a value is salted once whatever
		// reaches it, and what looks like a path below another may be a key
		// of its own.
		{"a key under the floor", []any{"response.credential.data.secret_key"}, floorAnd("response.credential.data.secret_key")},
		{"a claim under the floor", []any{"assertion.claims.warden_metadata.team"}, floorAnd("assertion.claims.warden_metadata.team")},
		{"a key, then its parent", []any{"auth.policy_results.condition.inputs.agent.metadata.env", "auth.policy_results.condition.inputs"}, floorAnd("auth.policy_results.condition.inputs.agent.metadata.env", "auth.policy_results.condition.inputs")},
		{"empty strings dropped", []any{"", "auth.principal_id"}, floorAnd("auth.principal_id")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]any{}
			switch tc.salt {
			case nil:
			case "null":
				data["salt_fields"] = nil
			default:
				data["salt_fields"] = tc.salt
			}
			conf, err := mapToFileDeviceConfig(data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(conf.SaltFields, tc.want) {
				t.Errorf("salt fields = %q, want %q", conf.SaltFields, tc.want)
			}
		})
	}
}

// The floor is never appended to in place: two devices created from the same
// defaults keep their own lists.
func TestMapToFileDeviceConfig_FloorNotShared(t *testing.T) {
	a, err := mapToFileDeviceConfig(map[string]any{"salt_fields": []any{"auth.token_id"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := mapToFileDeviceConfig(map[string]any{"salt_fields": []any{"auth.principal_id"}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(theFloor); a.SaltFields[n] != "auth.token_id" || b.SaltFields[n] != "auth.principal_id" {
		t.Fatalf("devices share a salt list: %q, %q", a.SaltFields, b.SaltFields)
	}
	if !reflect.DeepEqual(defaultSaltFields, theFloor) {
		t.Fatalf("the floor was written: %q", defaultSaltFields)
	}
}

// Omit paths are kept as given, each once; nothing is omitted by default.
func TestMapToFileDeviceConfig_OmitFields(t *testing.T) {
	conf, err := mapToFileDeviceConfig(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if len(conf.OmitFields) != 0 {
		t.Errorf("default omit fields = %q, want none", conf.OmitFields)
	}
	conf, err = mapToFileDeviceConfig(map[string]any{"omit_fields": []any{"auth.groups", "auth.groups", "request.client_ip"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"auth.groups", "request.client_ip"}; !reflect.DeepEqual(conf.OmitFields, want) {
		t.Errorf("omit fields = %q, want %q", conf.OmitFields, want)
	}
}

// secretEntry carries a distinct sentinel in every field a salt path names.
func secretEntry() *LogEntry {
	return &LogEntry{
		Timestamp: time.Now(),
		Auth: &Auth{
			TokenID:       "S-TOKEN-ID",
			TokenAccessor: "S-ACCESSOR",
			PrincipalID:   "S-PRINCIPAL",
			AliasName:     "S-ALIAS",
			CreatedByIP:   "S-CREATED-IP",
			PolicyResults: &PolicyResults{
				Allowed:          true,
				GrantingPolicies: []string{"S-POLICY"},
				DenyingPolicy:    "S-DENYING-POLICY",
				Condition:        &logical.ConditionResult{Decision: "allow", Inputs: map[string]string{"agent.metadata.env": "S-INPUT"}},
			},
		},
		Request: &Request{ID: "req-1", ClientIP: "S-CLIENT-IP"},
		Response: &Response{
			StatusCode: 200,
			Credential: &Credential{
				CredentialID: "S-CRED-ID",
				LeaseID:      "S-LEASE",
				TokenID:      "S-CRED-TOKEN",
				Data:         map[string]string{"secret_key": "S-CRED-DATA"},
				Metadata:     map[string]string{"email": "S-CRED-META"},
			},
			AuthResult: &AuthResult{PrincipalID: "S-AUTH-RESULT"},
		},
		Assertion: &Assertion{
			ID:     "jti-1",
			Kind:   string(credential.AssertionKindIdentity),
			Alg:    "RS256",
			Sub:    "S-ASSERTION-SUB",
			Act:    []ActorRef{{Subject: "S-ASSERTION-ACT"}},
			Claims: map[string]string{"warden_metadata.team": "S-CLAIM"},
			Token:  opaque.New("S-SIGNED-JWT"),
		},
	}
}

// everySaltPath is every salt path the format accepts, one per field of
// secretEntry.
var everySaltPath = []string{
	"auth.token_id", "auth.token_accessor", "auth.principal_id", "auth.alias_name", "auth.created_by_ip",
	"auth.policy_results.granting_policies", "auth.policy_results.condition.inputs",
	"auth.policy_results.denying_policy",
	"request.client_ip",
	"response.credential.credential_id", "response.credential.lease_id", "response.credential.token_id",
	"response.credential.metadata",
	"response.auth_result.principal_id",
	"assertion.sub", "assertion.act",
}

// formatBoth formats entry as a request, as a response and as an assertion
// with format.
func formatBoth(t *testing.T, format *JSONFormat, entry *LogEntry) string {
	t.Helper()
	req, err := format.FormatRequest(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := format.FormatResponse(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := format.FormatAssertion(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	return string(req) + string(resp) + string(assertion)
}

// A custom salt_fields still salts the credential data a device would have
// salted by default; before the floor, it was written in clear.
func TestJSONFormatFor_CustomSaltKeepsFloor(t *testing.T) {
	conf, err := mapToFileDeviceConfig(map[string]any{"hmac_key": "k", "salt_fields": []any{"auth.token_id"}})
	if err != nil {
		t.Fatal(err)
	}
	format, warnings := jsonFormatFor(conf)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", warnings)
	}
	out := formatBoth(t, format, secretEntry())
	for _, secret := range []string{"S-CRED-DATA", "S-TOKEN-ID", "S-CLAIM", "S-SIGNED-JWT"} {
		if strings.Contains(out, secret) {
			t.Errorf("%s written in clear: %s", secret, out)
		}
	}
	if !strings.Contains(out, "hmac-sha256:") {
		t.Error("nothing was salted")
	}
}

// Without an HMAC key a device cannot salt: every salt path, the floor
// included, is omitted instead, and the change is reported. Each salt path
// has an omit counterpart, or its value would be written in clear here.
func TestJSONFormatFor_NoKeyOmitsSaltFields(t *testing.T) {
	salt := make([]any, 0, len(everySaltPath))
	for _, p := range everySaltPath {
		salt = append(salt, p)
	}
	conf, err := mapToFileDeviceConfig(map[string]any{"salt_fields": salt})
	if err != nil {
		t.Fatal(err)
	}
	format, warnings := jsonFormatFor(conf)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no hmac_key") {
		t.Fatalf("warnings = %q, want the no-key fallback", warnings)
	}
	out := formatBoth(t, format, secretEntry())
	if strings.Contains(out, "S-") {
		t.Errorf("a value meant to be salted was written: %s", out)
	}
	if !strings.Contains(out, `"req-1"`) {
		t.Errorf("fields not listed were dropped too: %s", out)
	}
}

// The keys of a condition's inputs are dotted, so one can be the start of
// another: agent and agent.metadata.env are two inputs, as a condition that
// reads the whole of agent.metadata and one value in it has. Listing both
// hides both. The longer one used to be taken for a path below the shorter,
// dropped from the list, and written in clear, with a key and without.
func TestJSONFormatFor_InputKeyThatStartsWithAnother(t *testing.T) {
	const inputs = "auth.policy_results.condition.inputs."
	for _, tc := range []struct {
		name   string
		config map[string]any
	}{
		{"salted", map[string]any{"hmac_key": "k"}},
		{"omitted for want of a key", map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.config["salt_fields"] = []any{inputs + "agent.metadata", inputs + "agent.metadata.env"}
			conf, err := mapToFileDeviceConfig(tc.config)
			if err != nil {
				t.Fatal(err)
			}
			format, _ := jsonFormatFor(conf)
			entry := secretEntry()
			entry.Auth.PolicyResults.Condition.Inputs = map[string]string{
				"agent.metadata":     "S-WHOLE-METADATA",
				"agent.metadata.env": "S-ONE-VALUE",
				"request.path":       "visible",
			}
			out := formatBoth(t, format, entry)
			if strings.Contains(out, "S-WHOLE-METADATA") || strings.Contains(out, "S-ONE-VALUE") {
				t.Errorf("an input listed to be hidden was written: %s", out)
			}
			if !strings.Contains(out, "visible") {
				t.Errorf("an input not listed was hidden too: %s", out)
			}
		})
	}
}

// The single-key salt path for condition inputs is omitted as a key.
func TestJSONFormatFor_NoKeyOmitsOneConditionInput(t *testing.T) {
	conf, err := mapToFileDeviceConfig(map[string]any{"salt_fields": []any{"auth.policy_results.condition.inputs.agent.metadata.env"}})
	if err != nil {
		t.Fatal(err)
	}
	format, _ := jsonFormatFor(conf)
	entry := secretEntry()
	entry.Auth.PolicyResults.Condition.Inputs["request.path"] = "visible"
	out := formatBoth(t, format, entry)
	if strings.Contains(out, "S-INPUT") || !strings.Contains(out, "visible") {
		t.Errorf("want only agent.metadata.env omitted: %s", out)
	}
}

// A signed JWT is never written in clear, whatever a device's paths say: a
// device with a key writes its hash, the one audit-hash computes, and one
// without a key writes nothing of it. No salt path, omit path or salt function
// of a caller's changes that, and nothing else that prints an entry prints the
// JWT either.
func TestAssertionToken_NeverInClear(t *testing.T) {
	ctx := context.Background()
	const jwt = "eyJhbGciOiJSUzI1NiJ9.S-NEVER-IN-CLEAR.c2ln"
	entry := gatewayAssertionEntry()
	entry.Assertion.Token = opaque.New(jwt)
	hash, _ := NewHMACer(goldenKey).Salt(ctx, jwt)

	var out strings.Builder
	for _, key := range []string{goldenKey, ""} {
		for _, salt := range [][]string{nil, acceptedSaltPaths, {"assertion.token_hmac"}} {
			for _, omit := range [][]string{nil, {"assertion.claims"}, {"assertion.token_hmac"}, {"assertion"}} {
				config := map[string]any{"salt_fields": salt, "omit_fields": omit}
				if key != "" {
					config["hmac_key"] = key
				}
				conf, err := mapToFileDeviceConfig(config)
				if err != nil {
					t.Fatal(err)
				}
				format, _ := jsonFormatFor(conf)
				line, err := format.FormatAssertion(ctx, entry)
				if err != nil {
					t.Fatal(err)
				}
				out.Write(line)

				omitted := slices.Contains(omit, "assertion") || slices.Contains(omit, "assertion.token_hmac")
				if got, want := strings.Contains(string(line), hash), key != "" && !omitted; got != want {
					t.Errorf("key %v, salt %q, omit %q: hash written %v, want %v: %s", key != "", salt, omit, got, want, line)
				}
			}
		}
	}

	// Formats the factory never builds: with no way to salt, and with a salt
	// function of the caller's, which is never handed the JWT.
	var handed []string
	saltFn := func(_ context.Context, v string) (string, error) {
		handed = append(handed, v)
		return "salted", nil
	}
	for _, format := range []*JSONFormat{
		NewJSONFormat(),
		NewJSONFormat(WithSaltFunc(saltFn), WithSaltFields(acceptedSaltPaths)),
	} {
		line, err := format.FormatAssertion(ctx, entry)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(line)
	}
	if slices.Contains(handed, jwt) {
		t.Error("a salt function was handed the JWT")
	}

	// Everything else that prints an entry.
	fmt.Fprintf(&out, "%v %+v %#v %v %+v %#v %s", entry, entry, entry, *entry.Assertion, *entry.Assertion, *entry.Assertion, entry.Assertion.Token)
	b, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(b)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("entry", "entry", entry, "assertion", *entry.Assertion)
	slog.New(slog.NewTextHandler(&out, nil)).Info("entry", "assertion", *entry.Assertion)

	if strings.Contains(out.String(), "S-NEVER-IN-CLEAR") {
		t.Errorf("the JWT was written in clear:\n%s", out.String())
	}
}
