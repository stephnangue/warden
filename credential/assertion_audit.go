package credential

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	metrics "github.com/hashicorp/go-metrics/compat"

	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
)

// AssertionKind is what a JWT Warden signs is for.
type AssertionKind string

const (
	// AssertionKindIdentity is an identity assertion: the issuer's statement of
	// who a principal is, presented to an upstream that federates with Warden.
	AssertionKindIdentity AssertionKind = "identity"
	// AssertionKindGrant is a JWT that is itself the authorization grant
	// (RFC 7523 section 2.1), signed for a service account.
	AssertionKindGrant AssertionKind = "grant"
	// AssertionKindClient is a client assertion: a JWT by which Warden
	// authenticates as an OAuth client (RFC 7523 section 2.2), or as an app.
	AssertionKindClient AssertionKind = "client"
)

// The triggers of a JWT signed with no request: what signed it. A signer that
// signs with no request names its trigger with WithAssertionTrigger.
const (
	TriggerRotation    = "rotation"
	TriggerRevocation  = "revocation"
	TriggerPublish     = "publish"
	TriggerDriverBuild = "driver_build"
	TriggerBackground  = "background"
)

// The fields of a request's audit entry that a signed JWT's subject can
// repeat, named as a device's salt and omit paths name them. An audit device
// hides the subject wherever it hides the field: left in clear beside the
// field salted, it would undo the salting.
const (
	// RepeatsPrincipal: the subject is the agent's native identity, whose
	// principal the entry holds under auth.principal_id.
	RepeatsPrincipal = "auth.principal_id"
	// RepeatsEntity: the subject is the agent's entity of record.
	RepeatsEntity = "auth.entity_id"
	// RepeatsUser: the subject is the user the agent acts for.
	RepeatsUser = "auth.user"
	// RepeatsMetadata is followed by a credential metadata key: the subject is
	// the user a driver records under that key.
	RepeatsMetadata = "response.credential.metadata."
)

// SignerLocal is the signer backend of a JWT signed with a key Warden holds
// itself.
const SignerLocal = "local"

// SignerRef names the key that signed a JWT as the signer names it, so that the
// signer's own record of its signatures can be matched with Warden's: a
// transit namespace, mount, key and version, a cloud KMS key and version, a
// service account and the id of its key. A key Warden holds itself names its
// backend alone, SignerLocal.
type SignerRef struct {
	Backend   string
	Namespace string
	Mount     string
	Key       string
	Version   string
}

// SignedAssertion is a JWT just signed, described for its audit entry. The JWT
// and its claims are opaque: nothing that prints a SignedAssertion prints them.
// A signer builds one for each JWT and hands it to AssertionGate.Release, which
// hands the JWT back once its entry is recorded.
type SignedAssertion struct {
	Kind AssertionKind

	// SpecName and SourceName are the credential spec and source the JWT is
	// signed for, when it is signed for one.
	SpecName   string
	SourceName string

	// Slot is the token-exchange slot an identity assertion fills ("subject"
	// or "actor"), or "credential" when it is exchanged for nothing and is itself
	// the credential, and Profile the assertion profile that shaped its claims.
	Slot    string
	Profile string

	// Signer is the key that signed.
	Signer SignerRef

	// The JOSE header, as it was signed.
	Alg     string
	Kid     string
	Typ     string
	X5tS256 string

	// SubOf and ActOf name the field of the request's audit entry that the
	// sub claim and the first actor of the act claim repeat: RepeatsPrincipal
	// and the others, or empty when they repeat none.
	SubOf string
	ActOf string

	// JWT is the compact JWT, and Claims its claim set. Claims are read only.
	JWT    opaque.Value[string]
	Claims opaque.Value[map[string]any]

	// Trigger and Origin are Release's to set, from what the context carries: the
	// request that started the signing, or with none what signed instead.
	Trigger string
	Origin  any
}

// ErrAssertionNotRecorded is returned instead of a JWT whose audit entry no
// device took, unless it was signed with no request: the JWT is not sent, as a
// request no device records is not served.
var ErrAssertionNotRecorded = errors.New("no audit device recorded the signed JWT")

// AssertionRecorder hands a signed JWT's entry to the audit devices. It returns
// the id the entry names the JWT by, and an error when no device took it. It
// refuses an entry that names neither the request the JWT was signed for nor
// what signed it with none.
type AssertionRecorder interface {
	RecordAssertion(ctx context.Context, a *SignedAssertion) (id string, err error)
}

// unrecordedMetric counts the JWTs signed with no request and sent although no
// audit device took their entry, labelled with what signed them.
var unrecordedMetric = []string{"audit", "assertion", "unrecorded"}

// AssertionGate stands between a signer and what it signed: Release hands a
// JWT back once its audit entry is recorded. Every signer holds one, given it
// where the signer is built.
type AssertionGate struct {
	rec AssertionRecorder
	log *logger.GatedLogger

	// countUnrecorded counts a JWT sent unrecorded; tests replace it.
	countUnrecorded func(trigger string)
}

// NewAssertionGate returns a gate that records through rec and reports to log
// the JWTs it sends unrecorded.
func NewAssertionGate(rec AssertionRecorder, log *logger.GatedLogger) *AssertionGate {
	return &AssertionGate{
		rec: rec,
		log: log,
		countUnrecorded: func(trigger string) {
			metrics.IncrCounterWithLabels(unrecordedMetric, 1, []metrics.Label{{Name: "trigger", Value: trigger}})
		},
	}
}

// Release records a's entry, then returns the JWT. ctx says whose JWT it is:
// the request WithAssertionOrigin attached, or, with none, the trigger
// WithAssertionTrigger named. A JWT whose signer names no spec is recorded as
// signed for the spec of the scope ctx carries, and the id of a JWT it returns
// is noted on that scope.
//
// A JWT is returned only if a device took its entry; otherwise Release returns
// ErrAssertionNotRecorded and no JWT. The one exception is a JWT signed with no
// request, under a named trigger: there is no requester to refuse, and
// refusing would only stop Warden's own upkeep (revocations, rotations,
// publishing keys) while the audit devices are down. Release then returns it
// all the same, warns that it was sent unrecorded and counts it. Sending
// unrecorded is opted into, never assumed: a JWT whose context carries
// neither a request nor a trigger is refused unless recorded.
//
// A nil gate records nothing and returns no JWT: a signer nobody wired to the
// audit devices fails loudly.
func (g *AssertionGate) Release(ctx context.Context, a *SignedAssertion) (string, error) {
	if g == nil || g.rec == nil {
		return "", fmt.Errorf("%w: the signer is not wired to the audit devices", ErrAssertionNotRecorded)
	}

	a.Origin = AssertionOrigin(ctx)
	a.Trigger = ""
	if a.Origin == nil {
		a.Trigger = AssertionTrigger(ctx)
	}
	if a.SpecName == "" {
		a.SpecName = AssertionScopeFrom(ctx).Spec()
	}

	id, err := g.rec.RecordAssertion(ctx, a)
	if err != nil {
		if a.Origin != nil || a.Trigger == "" {
			return "", fmt.Errorf("%w: %w", ErrAssertionNotRecorded, err)
		}
		if g.log != nil {
			g.log.Warn("a JWT signed with no request was sent although no audit device recorded it",
				logger.String("trigger", a.Trigger),
				logger.String("source", a.SourceName),
				logger.String("assertion_id", id),
				logger.Err(err),
			)
		}
		g.countUnrecorded(a.Trigger)
	}
	// An entry that could not be built has no id to name.
	if id != "" {
		NoteAssertions(ctx, id)
	}
	return opaque.Reveal(a.JWT), nil
}

// BoundGate is a gate bound to the source a driver is built for: a driver that
// signs JWTs is handed one where it is built, and releases every JWT it signs
// through it, recorded as signed for that source. Whose JWT it is comes from
// the context of each signing, as for the gate itself.
type BoundGate struct {
	gate   *AssertionGate
	source string
	ns     *namespace.Namespace
}

// Bind returns a gate that records every JWT released through it as signed
// for source, which lives in ns. A nil gate binds to a nil BoundGate, which
// releases nothing.
func (g *AssertionGate) Bind(source string, ns *namespace.Namespace) *BoundGate {
	if g == nil {
		return nil
	}
	return &BoundGate{gate: g, source: source, ns: ns}
}

// Release is AssertionGate.Release, for a JWT signed for the bound source
// unless a names another. A signing whose context carries no namespace, such
// as a driver's check that takes no context, is signed in the source's. A nil
// BoundGate records nothing and returns no JWT: a driver built without a gate
// fails loudly.
func (b *BoundGate) Release(ctx context.Context, a *SignedAssertion) (string, error) {
	if b == nil {
		return "", fmt.Errorf("%w: the driver was built without a gate to the audit devices", ErrAssertionNotRecorded)
	}
	if a.SourceName == "" {
		a.SourceName = b.source
	}
	if b.ns != nil {
		if ns, err := namespace.FromContext(ctx); err != nil || ns == nil {
			ctx = namespace.ContextWithNamespace(ctx, b.ns)
		}
	}
	return b.gate.Release(ctx, a)
}

// assertionOriginKey is the context key of the request a JWT is signed for.
type assertionOriginKey struct{}

// WithAssertionOrigin returns ctx carrying origin, the request whose audit
// entry the entries of the JWTs signed under ctx repeat: what it is is the
// recorder's business. A nil origin returns ctx as it is.
func WithAssertionOrigin(ctx context.Context, origin any) context.Context {
	if origin == nil {
		return ctx
	}
	return context.WithValue(ctx, assertionOriginKey{}, origin)
}

// AssertionOrigin returns the request ctx carries, or nil when JWTs signed under
// ctx are signed for none.
func AssertionOrigin(ctx context.Context) any {
	return ctx.Value(assertionOriginKey{})
}

// withoutAssertionOrigin returns ctx carrying no request, whatever it carried:
// for work that started under a request but is not done for it.
func withoutAssertionOrigin(ctx context.Context) context.Context {
	if AssertionOrigin(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, assertionOriginKey{}, nil)
}

// assertionTriggerKey is the context key of what signs JWTs with no request.
type assertionTriggerKey struct{}

// WithAssertionTrigger returns ctx naming trigger (TriggerRotation and the
// others) as what signs the JWTs signed under ctx with no request, so that a
// JWT whose entry no device takes is sent all the same. The request ctx
// carries, if any, takes precedence. An empty trigger returns ctx as it is.
func WithAssertionTrigger(ctx context.Context, trigger string) context.Context {
	if trigger == "" {
		return ctx
	}
	return context.WithValue(ctx, assertionTriggerKey{}, trigger)
}

// AssertionTrigger returns the trigger ctx names, or "" when it names none.
func AssertionTrigger(ctx context.Context) string {
	t, _ := ctx.Value(assertionTriggerKey{}).(string)
	return t
}

// SigningClass names, for the key of a flight whose work may sign, the callers
// that may share it: those whose ctx carries a request, for whom signing fails
// closed, or those whose ctx carries none, for whom it is best effort. The work
// signs for the caller that starts it, so a caller joining a flight of the other
// class would get an answer its own signing would not have given it: background
// work refused for a request's audit, or a request served a token obtained with
// a JWT sent unrecorded.
func SigningClass(ctx context.Context) string {
	if AssertionOrigin(ctx) != nil {
		return "request"
	}
	return "background"
}

// AssertionScope collects the ids of the JWTs signed to obtain one result, a
// credential or a chained secret, in the order the work used them. Release notes
// each JWT it hands out on the scope its context carries.
//
// A scope is written only by the call chain that opened it. A result that
// crosses a flight or a cache carries its ids with it, and whoever reads the
// result notes them on its own scope: a flight's goroutine never writes into
// the scope of a request that joined it.
type AssertionScope struct {
	// spec is the credential spec the result is for, "" when it is for none.
	// Set when the scope is opened and only read after.
	spec string

	mu  sync.Mutex
	ids []string
}

// assertionScopeKey is the context key of the scope signed JWTs are noted on.
type assertionScopeKey struct{}

// WithAssertionScope returns ctx carrying a new scope for a result of spec, ""
// for a result of no spec. The JWTs signed under ctx are noted on it in place
// of any scope ctx carried before, and are recorded as signed for spec when
// their signer does not name one: a driver whose client is shared by every
// spec of its source signs without knowing which spec it signs for.
func WithAssertionScope(ctx context.Context, spec string) (context.Context, *AssertionScope) {
	s := &AssertionScope{spec: spec}
	return context.WithValue(ctx, assertionScopeKey{}, s), s
}

// WithChildScope returns ctx carrying a new scope for work a flight shares
// among its callers: it is for the spec of the scope ctx carries, "" with
// none, and holds none of its ids. The flight's work signs under it and
// returns its IDs with its result, for each caller to note on its own scope.
func WithChildScope(ctx context.Context) (context.Context, *AssertionScope) {
	return WithAssertionScope(ctx, AssertionScopeFrom(ctx).Spec())
}

// AssertionScopeFrom returns the scope ctx carries, or nil. A unit of work that
// is retried within the call chain that opened the scope marks and rewinds it.
func AssertionScopeFrom(ctx context.Context) *AssertionScope {
	s, _ := ctx.Value(assertionScopeKey{}).(*AssertionScope)
	return s
}

// Spec returns the credential spec the scope's result is for, "" for none or
// a nil scope.
func (s *AssertionScope) Spec() string {
	if s == nil {
		return ""
	}
	return s.spec
}

// NoteAssertions notes ids on the scope ctx carries. With no scope, they are
// noted nowhere: nothing collects what is signed there.
func NoteAssertions(ctx context.Context, ids ...string) {
	if len(ids) == 0 {
		return
	}
	s := AssertionScopeFrom(ctx)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ids = append(s.ids, ids...)
	s.mu.Unlock()
}

// IDs returns the ids noted so far, nil for none. The slice is the caller's: a
// later note or Rewind leaves it as it is.
func (s *AssertionScope) IDs() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ids) == 0 {
		return nil
	}
	return slices.Clone(s.ids)
}

// Mark returns how many ids the scope holds, for Rewind. A nil scope holds none.
func (s *AssertionScope) Mark() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ids)
}

// Rewind forgets the ids noted since mark. A unit of work that is retried
// takes a mark before its first attempt and rewinds to it before each retry:
// what an attempt signed obtained nothing the result holds.
func (s *AssertionScope) Rewind(mark int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if mark >= 0 && mark < len(s.ids) {
		s.ids = s.ids[:mark]
	}
}
