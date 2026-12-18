package opaque

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

const secret = "eyJhbGciOiJSUzI1NiJ9.SECRET-PAYLOAD.SECRET-SIGNATURE"

// holder carries a Value the ways a caller's own types do: exported, not
// exported, and behind a pointer.
type holder struct {
	Exported Value[string]
	hidden   Value[string]
	Pointer  *Value[string]
	Claims   Value[map[string]any]
	Name     string
}

func newHolder(name string) holder {
	v := New(secret)
	return holder{
		Exported: v,
		hidden:   v,
		Pointer:  &v,
		Claims:   New(map[string]any{"sub": secret}),
		Name:     name,
	}
}

// recordingT is a testify TestingT that keeps what a failed assertion
// reports.
type recordingT struct{ out strings.Builder }

func (r *recordingT) Errorf(format string, args ...any) { fmt.Fprintf(&r.out, format, args...) }

// Nothing that formats, marshals, logs or dumps a value prints what it holds:
// not the value itself, a struct holding it in a field of either kind, or a
// pointer to one.
func TestValue_NeverPrinted(t *testing.T) {
	h := newHolder("a")
	var out bytes.Buffer

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T %v"} {
		fmt.Fprintf(&out, verb+"\n", h.Exported)
		fmt.Fprintf(&out, verb+"\n", h)
		fmt.Fprintf(&out, verb+"\n", &h)
		fmt.Fprintf(&out, verb+"\n", h.Claims)
	}
	fmt.Fprintln(&out, h.Exported.String(), h.Exported.GoString())

	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(b)
	text, err := h.Exported.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	out.Write(text)

	log := slog.New(slog.NewJSONHandler(&out, nil))
	log.Info("signed", "jwt", h.Exported, "holder", h, "claims", h.Claims)
	log = slog.New(slog.NewTextHandler(&out, nil))
	log.Info("signed", "jwt", h.Exported, "holder", h)

	// testify dumps both sides of a failed comparison with methods disabled,
	// reading every field by reflection.
	var rt recordingT
	assert.Equal(&rt, newHolder("a"), newHolder("b"))
	assert.Equal(&rt, h.Exported, New("other"))
	if rt.out.Len() == 0 {
		t.Fatal("the comparisons did not fail, so nothing was dumped")
	}
	out.WriteString(rt.out.String())

	if s := out.String(); strings.Contains(s, "SECRET") {
		t.Errorf("a value was printed:\n%s", s)
	}
	if !strings.Contains(out.String(), Placeholder) {
		t.Error("the placeholder was not written")
	}
}

// Reveal returns what New was given; the zero Value holds the zero value.
func TestValue_Reveal(t *testing.T) {
	v := New(secret)
	if got := Reveal(v); got != secret {
		t.Errorf("Reveal = %q, want %q", got, secret)
	}
	if v.IsZero() {
		t.Error("a Value New made is zero")
	}

	var zero Value[string]
	if !zero.IsZero() || Reveal(zero) != "" {
		t.Errorf("zero Value: IsZero %v, Reveal %q", zero.IsZero(), Reveal(zero))
	}
	if m := Reveal(Value[map[string]any]{}); m != nil {
		t.Errorf("zero map Value revealed %v", m)
	}
}
