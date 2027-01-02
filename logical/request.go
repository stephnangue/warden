package logical

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"

	"github.com/stephnangue/warden/credential"
)

// Operation is an enum that is used to specify the type
// of request being made
type Operation string

const (
	// The operations below are called per path
	CreateOperation Operation = "create"
	ReadOperation   Operation = "read"
	UpdateOperation Operation = "update"
	PatchOperation  Operation = "patch"
	DeleteOperation Operation = "delete"
	ListOperation   Operation = "list"
	ScanOperation   Operation = "scan"

	HelpOperation        Operation = "help"
	ResolveRoleOperation Operation = "resolve-role"
	HeaderOperation      Operation = "header"

	// The operations below are called globally, the path is less relevant.
	RevokeOperation   Operation = "revoke"
	RenewOperation    Operation = "renew"
	RollbackOperation Operation = "rollback"
)

// Request is a struct that stores the some parameters and context of a request
// being made to Warden. It is used to abstract the details of the higher level
// request protocol from the handlers.
type Request struct {
	// Operation is the requested operation type
	Operation Operation `json:"operation" structs:"operation" mapstructure:"operation"`

	// Request data is an opaque map that must have string keys.
	Data map[string]any `json:"map" structs:"data" mapstructure:"data"`

	// Path is the full path of the request
	Path string `json:"path" structs:"path" mapstructure:"path"`

	// MountPoint is provided so that a logical backend can generate
	// paths relative to itself. The `Path` is effectively the client
	// request path with the MountPoint trimmed off.
	MountPoint string `json:"mount_point" structs:"mount_point" mapstructure:"mount_point"`

	// MountType is provided so that a logical backend can make decisions
	// based on the specific mount type (e.g., if a mount type has different
	// aliases, generating different defaults depending on the alias)
	MountType string `json:"mount_type" structs:"mount_type" mapstructure:"mount_type"`

	MountClass string `json:"mount_class" structs:"mount_class" mapstructure:"mount_class"`

	// DataPlane is true when the request is on a provider's data plane: a
	// streaming gateway path, or a path the provider authenticates implicitly
	// (IsTransparentPath, an access backend's access/ paths among them),
	// whether or not the provider has an auto_auth_path. False on every
	// control path, on help requests and on every non-provider mount. Set
	// before CheckToken, so policy conditions read it as request.data_plane.
	DataPlane bool `json:"data_plane" structs:"data_plane" mapstructure:"data_plane"`

	// MountAccessor is provided so that identities returned by the authentication
	// backends can be tied to the mount it belongs to.
	MountAccessor string `json:"mount_accessor" structs:"mount_accessor" mapstructure:"mount_accessor"`

	// HTTPRequest, if set, can be used to access fields from the HTTP request
	// that generated this logical.Request object, such as the request body.
	HTTPRequest *http.Request `json:"-"`

	// ResponseWriter if set can be used to stream a response value to the http
	// request that generated this logical.Request object.
	ResponseWriter http.ResponseWriter `json:"-"`

	// Credential (for providers)
	Credential *credential.Credential

	// Authentication
	ClientToken string
	// ClientTokenAccessor is provided to the core so that the it can get
	// logged as part of request audit logging.
	ClientTokenAccessor string

	// logged as part of request audit logging.
	ClientTokenID string

	tokenEntry *TokenEntry

	// User is the secondary, per-request principal — the human on whose behalf the
	// agent acts — resolved by secondary transparent authentication from a second
	// request header when the provider/namespace configures user_auth_path. It is
	// IDENTITY-ONLY: it never authorizes the request (the primary/agent token entry
	// alone does that) and is never SetTokenEntry'd. It scopes per-user credential
	// chaining: the assertion's user level, the per-user credential-cache
	// dimension, and audit attribution. Nil when the feature is unconfigured, which
	// keeps the request byte-identical to before.
	User *UserPrincipal `json:"-"`

	// TokenMetadata carries the authenticating token's verified, login-derived
	// Metadata into policy evaluation so token_metadata conditions can match
	// against it. Set from the token entry at the policy-check seam; never
	// compiled into the cached CBP, so a CBP shared across tokens with the
	// same policy set is still matched against each token's own metadata.
	//
	// Shared with the token entry it came from, which may share it further (a
	// cached token's metadata, or a membership rendered for every request of
	// one credential): read only.
	TokenMetadata map[string]string

	// roleGrant is the role this request runs under when its token takes its
	// role per request (an admission token), and hasRoleGrant says whether it
	// is set. Held by value, so resolving a grant allocates nothing; read it
	// through RoleGrant.
	roleGrant    RoleGrant
	hasRoleGrant bool

	// gatewayPath is how routing read the path of a streaming request. Held by
	// value and set once, before any credential is looked at; read it through
	// GatewayPath.
	gatewayPath GatewayPath

	// Discovery records how a request on an identity path was admitted
	// without a service token: the mounts that admitted the credential, how
	// many roles their groups grant it, or that it ran anonymously. For the
	// audit only; never disclosed to the caller. Nil on every other request.
	Discovery *DiscoveryAdmission `json:"-"`

	// SponsoredBy names the group a request on a sponsor path acted through
	// ("group:<name>"): the entity's sponsor, or for an accept (and a read by
	// one of its members) the pending handover. Set by the sponsor handlers on
	// success only; for the audit. Empty on every other request.
	SponsoredBy string `json:"-"`

	// RequestedRole is the role a transparent or ticket-admitted request asks
	// for (X-Warden-Role, the role/<name>/ segment, ?role=, the provider's
	// default_role), set by core alongside Transparent or TicketAdmitted and
	// never from client input directly. Empty when the request named none, or
	// is neither.
	RequestedRole string `json:"-"`

	// Request metadata
	ClientIP  string
	RequestID string

	// ReceivedAt is when the HTTP layer built the request, before its body
	// was read. A DPoP proof's freshness is measured from it, so a slow upload
	// does not age a proof that was fresh when the request arrived. Zero on a
	// request core builds itself.
	ReceivedAt time.Time `json:"-"`

	// ProofID identifies the DPoP proof a bound ticket's request carried (a
	// truncated hash of its jti), for the audit. Empty on every other request.
	ProofID string `json:"-"`

	// ProofOfPossession is whether the credential that authenticated this
	// request proved, on this request, that its holder has the credential's
	// key: a bound ticket's DPoP proof, or the TLS handshake of a client
	// certificate. Only core sets it, once the credential has authenticated.
	ProofOfPossession bool `json:"-"`

	// body is the request body as core buffered it, and hasBody says whether
	// it did; read through BufferedBody.
	body    []byte
	hasBody bool

	// Whether the request is unauthenticated, as in, had no client token
	// attached. Useful in some situations where the client token is not made
	// accessible.
	Unauthenticated bool `json:"unauthenticated" structs:"unauthenticated" mapstructure:"unauthenticated"`

	// Streamed indicates this is a streaming request where the backend should
	// write directly to ResponseWriter rather than returning a Response.
	// Set by core routing when the path matches a streaming path.
	Streamed bool `json:"-"`

	// Transparent indicates this request came through transparent mode
	// (JWT-based implicit authentication). Credentials for transparent
	// requests are cache-only, not persisted to storage.
	Transparent bool `json:"-"`

	// TicketAdmitted indicates core admitted the ticket token this request
	// presents, on this request: its seal was checked, so the request may ask
	// for a role (RequestedRole) as a transparent one does. Only core's ticket
	// hook sets it; it says nothing about transparent mode.
	TicketAdmitted bool `json:"-"`

	// Internal marks a request core builds and routes in process, never one
	// that arrived over HTTP. Paths that hand back in-process values (an auth
	// mount's introspect/admit returns a *Admission) refuse a request without
	// it. Only core sets it, on requests it routes itself; the HTTP layer
	// never does, and it is not decoded from JSON.
	Internal bool `json:"-"`

	// Replace makes an auth method's config write start from an empty config
	// rather than the stored one, so a field the write leaves out takes the
	// method's own default, as on a fresh mount. Only core sets it, on the
	// writes the bootstrap block makes; no HTTP input does, and it is not
	// decoded from JSON.
	Replace bool `json:"-"`

	// StreamUnauthenticated marks this streaming request for upstream
	// pass-through without Warden authentication. Set by core when a
	// TransparentModeProvider's IsUnauthenticatedPath returns true —
	// either path-only (the static UnauthenticatedPaths list, e.g. Vault
	// PKI certificate PEM files) or request-aware (a provider hook that
	// inspects headers, e.g. Git smart-HTTP's first probe with no
	// Authorization header). Works regardless of whether transparent
	// mode is enabled.
	//
	// When true the core skips CheckToken, audit emission, credential
	// minting, and implicit auth. The streaming handler still runs but
	// receives req.Credential == nil, so handlers that previously assumed
	// a credential is always present must guard accordingly (see e.g.
	// the httpproxy gateway handler's StreamUnauthenticated guard).
	StreamUnauthenticated bool `json:"-"`

	// AuditPath is the normalized path used for audit logging. For streaming requests,
	// this is the path relative to the mount point (e.g., "role/operator/gateway/v1/...")
	// without the mount prefix. This field is set once before routing and remains
	// unchanged, ensuring consistent path logging between request and response audit entries.
	AuditPath string `json:"-"`

	// UpstreamURL is the target URL for proxied streaming requests (for audit logging).
	// Set by streaming handlers before forwarding the request to the upstream service.
	UpstreamURL string `json:"-"`

	// Interrupted says that the backend started a streamed response and could not
	// finish it. Core sets it; the HTTP layer then ends the response as an
	// interrupted one, so the client does not take a short body for a whole one.
	Interrupted bool `json:"-"`

	// OpenEnded marks a request whose response has no end of its own, such as a
	// stream of notifications. The time limit its backend sets is how that
	// response ends, so passing it does not interrupt the response. The backend
	// sets it, and leaves the context with that limit on HTTPRequest.
	OpenEnded bool `json:"-"`

	// MCPDescriptor is populated by the core handler when the routed
	// backend opts into MCPPolicyEnforced and accepts the request for
	// MCP body-based policy enforcement. Nil for all other requests.
	// Read-only after extraction; the audit layer treats it as a
	// deep-copy field via MCPRequestDescriptor.Clone.
	MCPDescriptor *MCPRequestDescriptor `json:"-"`

	// GitPush is what the head of a git push says. Core sets it when the routed
	// backend takes the request for a push (GitPushEnforced); nil for any other
	// request. From then on only its Decision is written, by policy.
	GitPush *GitPushDescriptor `json:"-"`

	// MCPListFilter is set by the policy layer when an allowed MCP list
	// request (tools/list, resources/list, prompts/list, skills/list,
	// resources/directory/read) should have its response filtered to the
	// items the caller may actually use. Nil for every other request; a
	// gateway that sees nil streams the response through verbatim. See
	// MCPListFilter.
	MCPListFilter *MCPListFilter `json:"-"`

	// MCPListFilters is MCPListFilter for an in-process MCP server
	// (MCPInProcessServer): one filter per list method the body calls, keyed
	// by the lowercased method, so every list call of a batch is filtered.
	// Nil when no list call needs filtering.
	MCPListFilters map[string]*MCPListFilter `json:"-"`
}

func (r *Request) TokenEntry() *TokenEntry {
	return r.tokenEntry
}

func (r *Request) SetTokenEntry(te *TokenEntry) {
	r.tokenEntry = te
}

// BufferedBody returns the request body core buffered whole, and whether it
// did. The slice is the one the body is replayed from: read only.
func (r *Request) BufferedBody() ([]byte, bool) {
	return r.body, r.hasBody
}

// SetBufferedBody records b as the request body core buffered whole. Core
// calls it from the one place it buffers a body.
func (r *Request) SetBufferedBody(b []byte) {
	r.body, r.hasBody = b, true
}

// RoleGrant returns the role grant core resolved for this request, or nil when
// none is set: the request's token carries its role itself, or no token was
// checked. The grant lives inside r, so the pointer is valid as long as r is,
// and it is r's goroutine's to read.
func (r *Request) RoleGrant() *RoleGrant {
	if r == nil || !r.hasRoleGrant {
		return nil
	}
	return &r.roleGrant
}

// SetRoleGrant stores g as the request's role grant and returns it in place.
// Core calls it, and ClearRoleGrant, from one place: where it resolves the
// grant. Neither allocates.
func (r *Request) SetRoleGrant(g RoleGrant) *RoleGrant {
	r.roleGrant, r.hasRoleGrant = g, true
	return &r.roleGrant
}

// ClearRoleGrant removes the request's role grant.
func (r *Request) ClearRoleGrant() {
	r.roleGrant, r.hasRoleGrant = RoleGrant{}, false
}

// GatewayShape is how routing read a streaming request's path.
type GatewayShape uint8

const (
	// GatewayShapeUnset is a path routing has not read: every request that is
	// not a streaming one, and no streaming request policy is asked about.
	GatewayShapeUnset GatewayShape = iota
	// GatewayShapeOther is a streaming path that is no gateway path, or one
	// with a role on a mount whose backend routes none.
	GatewayShapeOther
	// GatewayShapeShort is <mount>/gateway or <mount>/gateway/<api>.
	GatewayShapeShort
	// GatewayShapeRole is <mount>/role/<role>/gateway or
	// <mount>/role/<role>/gateway/<api>.
	GatewayShapeRole
)

// GatewayPath is how routing read a streaming request's path, and what the
// mount serving it says about paths with a role. Head, Role and Tail are slices
// of the request's Path as it was routed, and empty unless Shape is
// GatewayShapeShort or GatewayShapeRole.
type GatewayPath struct {
	Shape GatewayShape

	// RoleRoute is whether the mount's backend routes role/<role>/gateway and
	// role/<role>/gateway/<api>.
	RoleRoute bool

	// GatewayNamed is whether a segment of the mount's path, or of its
	// namespace's, starts with "gateway".
	GatewayNamed bool

	// Head is what precedes the role segments, or the gateway segment of a path
	// with no role: the mount's path, with its slash. Role is the role segment
	// as sent, which is not the role granted: that is RoleGrant's. Tail is the
	// path from its gateway segment on.
	Head, Role, Tail string
}

// GatewayPath returns how routing read the request's path. It lives inside r:
// read only, on r's goroutine.
func (r *Request) GatewayPath() *GatewayPath { return &r.gatewayPath }

// SetGatewayPath records how routing read the request's path. Core calls it
// from one place: where it routes a streaming request. It allocates nothing.
func (r *Request) SetGatewayPath(p GatewayPath) { r.gatewayPath = p }

// UserPrincipal is a request's secondary (user) principal: a first-class Warden
// TokenEntry resolved from a second request header via the existing auth methods,
// exactly as the primary/agent credential is. It carries both the validated token
// entry — the source of the user's identity and login-derived metadata — and the
// raw user credential, which the token-exchange driver forwards verbatim as an
// RFC 8693 subject_token. It is identity-only: it is never the request's primary
// principal and never authorizes the request on its own.
type UserPrincipal struct {
	// TokenEntry is the validated user token entry — the source of the user's
	// identity and its login-derived Metadata.
	TokenEntry *TokenEntry

	// RawToken is the raw user credential as presented in the request header,
	// retained so the token-exchange driver can forward it as an RFC 8693
	// subject_token. It is a bearer secret: kept off audit serialization and
	// stripped from every upstream-forwarding header list.
	RawToken string
}

// IsControlParameter reports whether the request parameter name is one Warden
// read itself, before the endpoint saw the request: warden-list and
// warden-help, which turn a GET into a list or a help request, and a role=
// that core took as the role of a ticket or transparent request. An endpoint
// that doesn't declare it hasn't ignored it. A role= core didn't take is the
// endpoint's to ignore, and to report: on a path that declares roles, it is a
// misspelling. The parameter stays in the request's data, where policy
// conditions and the audit read it.
func (r *Request) IsControlParameter(name string) bool {
	switch name {
	case "warden-list", "warden-help":
		return true
	case "role":
		role, _ := r.Data["role"].(string)
		return (r.TicketAdmitted || r.Transparent) && role != "" && role == r.RequestedRole
	}
	return false
}

// BodyMediaType returns the media type of a Content-Type value: lowercased, with
// its parameters dropped, and "" for an absent header. Media types are
// case-insensitive (RFC 9110 §8.3.1). It is the media type mime.ParseMediaType
// returns, computed without parsing the parameters, so a malformed parameter
// cannot turn a JSON body into one policy never sees, and a lowercase value
// costs no allocation.
func BodyMediaType(contentType string) string {
	base, _, _ := strings.Cut(contentType, ";")
	return strings.TrimSpace(strings.ToLower(base))
}

// IsJSONMediaType reports whether a gateway request body labelled mediaType is
// parsed as JSON for policy. That is any spelling an upstream may decode as JSON, so
// a caller cannot relabel a body to slip it past a condition: application/json,
// text/json, any structured-syntax +json type (RFC 6839, e.g.
// application/vnd.api+json or application/merge-patch+json), and an absent type,
// which core has always read as JSON. A body that then fails to parse is refused.
//
// Core parses bodies by this rule; a provider that must refuse what policy cannot
// read uses the same one, so the two never disagree.
func IsJSONMediaType(mediaType string) bool {
	return mediaType == "" ||
		mediaType == "application/json" ||
		mediaType == "text/json" ||
		strings.HasSuffix(mediaType, "+json")
}

// IsMediaTypeLabel reports whether a Content-Type value is ASCII and one RFC 9110
// media type: type/subtype, both tokens, then parameters each a token=token or
// token="quoted string". BodyMediaType reads only the part before ';', lowercased
// and trimmed, while an upstream sees the value as sent; a value this refuses — a
// list ("…form-urlencoded; a=b, application/json"), a byte lowercasing folds into
// ASCII or trimming drops — is one the two could read apart. Allocates nothing.
func IsMediaTypeLabel(label string) bool {
	for i := 0; i < len(label); i++ {
		if label[i] >= utf8.RuneSelf {
			return false
		}
	}
	base, params, _ := strings.Cut(label, ";")
	typ, sub, ok := strings.Cut(strings.TrimSpace(base), "/")
	return ok && tokenPrefix(typ) == len(typ) && typ != "" &&
		tokenPrefix(sub) == len(sub) && sub != "" && isMediaTypeParams(params)
}

// isMediaTypeParams reports whether s, what follows a media type's first ';', is
// RFC 9110 parameters: *( OWS ";" OWS [ token "=" ( token / quoted-string ) ] ),
// empty ones allowed as the grammar allows them. Spaces around '=', which the
// grammar forbids but mime.ParseMediaType accepts, are accepted: they leave
// nothing to read two ways.
func isMediaTypeParams(s string) bool {
	for {
		s = strings.Trim(s, " \t")
		if s == "" {
			return true
		}
		if s[0] == ';' {
			s = s[1:]
			continue
		}
		name := tokenPrefix(s)
		if name == 0 {
			return false
		}
		s = strings.TrimLeft(s[name:], " \t")
		if s == "" || s[0] != '=' {
			return false
		}
		s = strings.TrimLeft(s[1:], " \t")
		var value int
		if s != "" && s[0] == '"' {
			value = quotedStringPrefix(s)
		} else {
			value = tokenPrefix(s)
		}
		if value == 0 {
			return false
		}
		s = strings.TrimLeft(s[value:], " \t")
		if s != "" && s[0] != ';' {
			return false
		}
	}
}

// tokenPrefix returns how many leading bytes of s are RFC 9110 token characters.
func tokenPrefix(s string) int {
	i := 0
	for i < len(s) && httpguts.IsTokenRune(rune(s[i])) {
		i++
	}
	return i
}

// quotedStringPrefix returns the length of the RFC 9110 quoted-string s opens with,
// or 0 when it does not close. s is ASCII.
func quotedStringPrefix(s string) int {
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			return i + 1
		case c == '\\':
			// quoted-pair: a backslash and one HTAB, SP or visible character.
			i++
			if i == len(s) || (s[i] != '\t' && (s[i] < 0x20 || s[i] == 0x7f)) {
				return 0
			}
		case c != '\t' && (c < 0x20 || c == 0x7f):
			return 0
		}
	}
	return 0
}
