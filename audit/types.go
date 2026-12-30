package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// LogEntry represents a single audit log entry
type LogEntry struct {
	Type      string    `json:"type"` // "request", "response" or "assertion"
	Timestamp time.Time `json:"timestamp"`

	// Request information. Null on an assertion entry for a JWT signed with
	// no request, its Assertion.Trigger saying why it was.
	Request *Request `json:"request"`

	// Response information (only for response entries)
	Response *Response `json:"response,omitempty"`

	// Authentication context
	Auth *Auth `json:"auth,omitempty"`

	// Assertion is the JWT an assertion entry records; nil on every other
	// entry.
	Assertion *Assertion `json:"assertion,omitempty"`

	// Error from the operation (if any)
	Error string `json:"error,omitempty"`
}

// Request contains audit information about the request
type Request struct {
	// Identifiers
	ID        string `json:"id"`        // Request ID
	Operation string `json:"operation"` // create, read, update, delete, list, stream

	// Path information
	Path       string `json:"path"`                  // Full request path
	MountPoint string `json:"mount_point,omitempty"` // Mount point prefix
	MountType  string `json:"mount_type,omitempty"`  // Backend type (vault, aws, jwt)
	MountClass string `json:"mount_class,omitempty"` // provider, auth, system, audit

	// HTTP details. Headers and the body are not fields of the entry: they
	// carry the caller's credentials, and after routing the credentials minted
	// for the upstream. A policy condition still records the values it read
	// from the body, under auth.policy_results.condition.inputs.
	Method   string `json:"method"` // GET, POST, PUT, DELETE
	ClientIP string `json:"client_ip"`

	// Namespace context
	NamespaceID   string `json:"namespace_id,omitempty"`
	NamespacePath string `json:"namespace_path,omitempty"`

	// Flags
	Unauthenticated bool `json:"unauthenticated,omitempty"`
	Streamed        bool `json:"streamed,omitempty"`
	Transparent     bool `json:"transparent,omitempty"`
}

// Response contains audit information about the response
type Response struct {
	// HTTP response. Headers and the body are not fields of the entry, as for
	// the request: a login's body holds the token it issued.
	StatusCode    int    `json:"status_code"`
	StatusMessage string `json:"status_message,omitempty"`

	// Mount context (from response)
	MountClass string `json:"mount_class,omitempty"`

	// Flags
	Streamed bool `json:"streamed,omitempty"`

	// Warnings
	Warnings []string `json:"warnings,omitempty"`

	// Credential issued (if any) - for provider requests
	Credential *Credential `json:"credential,omitempty"`

	// Auth result (for login responses)
	AuthResult *AuthResult `json:"auth_result,omitempty"`

	// UpstreamURL is the target URL for proxied streaming requests
	UpstreamURL string `json:"upstream_url,omitempty"`
}

// Auth contains authentication context for the request
type Auth struct {
	// Token information (hash-based ID, safe to log)
	TokenID       string `json:"token_id,omitempty"`
	TokenAccessor string `json:"token_accessor,omitempty"`
	TokenType     string `json:"token_type,omitempty"`

	// Principal/Identity
	PrincipalID string `json:"principal_id,omitempty"`
	RoleName    string `json:"role_name,omitempty"`

	// MountAccessor is the accessor of the auth mount that admitted the
	// credential; empty for a token no mount issued (root).
	MountAccessor string `json:"mount_accessor,omitempty"`

	// AliasName is the native identity the credential presented, as the
	// admitting mount derived it (its alias_name_source). Salted like
	// PrincipalID; omittable.
	AliasName string `json:"alias_name,omitempty"`

	// EntityKind is the kind of entity the admitting mount admits (agent or
	// human).
	EntityKind string `json:"entity_kind,omitempty"`

	// RoleGrantedBy names the group that granted RoleName ("group:<name>")
	// when the token takes its role per request; empty for a token that
	// carries its role itself.
	RoleGrantedBy string `json:"role_granted_by,omitempty"`

	// RoleGroupType is the type of the group RoleGrantedBy names: "virtual"
	// for an unclaimed caller, "static" for a claimed one, never "virtual"
	// when the caller is claimed. Set with RoleGrantedBy.
	RoleGroupType string `json:"role_group_type,omitempty"`

	// RoleDeniedReason says why no role was granted (e.g. "not assumable");
	// set only on a refused grant, so at most one of it and RoleGrantedBy is.
	RoleDeniedReason string `json:"role_denied_reason,omitempty"`

	// Groups are the caller's groups, sorted, when the token takes its role
	// per request. Operator-chosen names, not salted.
	Groups []string `json:"groups,omitempty"`

	// SponsoredBy names the sponsor group a request on a sponsor path acted
	// through ("group:<name>"): the entity's sponsor, or the pending handover
	// a member accepted. Set on success only.
	SponsoredBy string `json:"sponsored_by,omitempty"`

	// EntityID, EntityName and GovernedBy describe the entity of record that
	// claims the caller's native identity, when one does: its ID, its name and
	// what governs it ("" when ungoverned).
	EntityID   string `json:"entity_id,omitempty"`
	EntityName string `json:"entity_name,omitempty"`
	GovernedBy string `json:"governed_by,omitempty"`

	// IdentityStatus is what unknown_aliases=deny refuses the caller for
	// ("unclaimed", "no native identity", "entity not governed", "entity
	// suspended", "entity retired"), recorded in every mode; empty when its
	// identity is accounted for. Under observe nothing is refused for it, so
	// a status without a RoleDeniedReason is what deny would refuse.
	IdentityStatus string `json:"identity_status,omitempty"`

	// Policies
	Policies      []string       `json:"policies,omitempty"`
	PolicyResults *PolicyResults `json:"policy_results,omitempty"`

	// Token lifecycle
	TokenTTL  int64 `json:"token_ttl,omitempty"`  // Seconds remaining
	ExpiresAt int64 `json:"expires_at,omitempty"` // Unix timestamp

	// AuthTime is when the person behind the credential last authenticated
	// to its identity provider (Unix timestamp), when the credential records
	// it (a ticket does).
	AuthTime int64 `json:"auth_time,omitempty"`

	// DPoPJKT is the thumbprint of the key a ticket is bound to, and ProofID
	// identifies the proof of it the request carried (a truncated hash of its
	// jti). Warden keeps no record of proofs, so a repeated ProofID is how a
	// replayed one shows; the CLI signs every attempt afresh. Both empty for
	// a bearer credential.
	DPoPJKT string `json:"dpop_jkt,omitempty"`
	ProofID string `json:"proof_id,omitempty"`

	// Namespace binding
	NamespaceID   string `json:"namespace_id,omitempty"`
	NamespacePath string `json:"namespace_path,omitempty"`

	// Creation context
	CreatedByIP string `json:"created_by_ip,omitempty"`

	// Actor chain — the verified RFC 8693 "act" delegation chain from the
	// authenticated token (the JWT "act" claim per RFC 8693 §4.1). Like every
	// field at this level, it describes the AGENT; the user token's own chain is
	// User.Actors.
	Actors []ActorRef `json:"actors,omitempty"`

	// User is the secondary (user) principal the agent acted for, captured by
	// secondary transparent authentication. Present only when a user credential
	// was resolved for the request; nil otherwise. Identity only — the raw user
	// credential is never logged.
	User *UserAttribution `json:"user,omitempty"`

	// Discovery is how a request on a discovery endpoint was admitted without
	// a service token; nil on every other request.
	Discovery *DiscoveryAuth `json:"discovery,omitempty"`
}

// DiscoveryAuth records how a discovery request was admitted: the auth
// mounts that admitted the presented credential and the roles granted there,
// or that it ran anonymously.
type DiscoveryAuth struct {
	AdmittedBy   []AdmittedMount `json:"admitted_by,omitempty"`
	RolesGranted int             `json:"roles_granted"`
	Anonymous    bool            `json:"anonymous,omitempty"`
	// CredentialUnverified: an anonymous request presented a credential that
	// was neither checked nor used.
	CredentialUnverified bool `json:"credential_unverified,omitempty"`
}

// AdmittedMount is one auth mount that admitted a discovery credential.
type AdmittedMount struct {
	Mount       string `json:"mount"`
	PrincipalID string `json:"principal_id,omitempty"`
	// AliasName is the native identity the credential presented there,
	// salted like PrincipalID.
	AliasName string `json:"alias_name,omitempty"`

	// EntityID is the entity of record that claims that native identity in
	// the namespace; empty when none does.
	EntityID string `json:"entity_id,omitempty"`
}

// UserAttribution records the secondary (user) principal in an audit entry so a
// per-user credential mint is attributable to the human it was performed for. It
// carries identity only — the raw user credential is never logged.
type UserAttribution struct {
	// Subject is the user's raw principal (their auth-method subject, e.g. the
	// JWT sub) — the same value a default-profile delegation assertion carries as
	// its top-level sub.
	Subject string `json:"subject,omitempty"`
	// MountAccessor is the accessor of the auth mount that verified the user.
	// Subject is only unique there: the same one at two mounts can be two people.
	MountAccessor string `json:"mount_accessor,omitempty"`
	// TokenID is the user token's hash-based ID (safe to log).
	TokenID string `json:"token_id,omitempty"`
	// NamespaceID is the user token's namespace.
	NamespaceID string `json:"namespace_id,omitempty"`
	// NamespacePath is the user token's namespace path, as the agent's
	// Auth.NamespacePath records the agent's: the stored path, so empty (and
	// omitted) for the root namespace. A delegation assertion's warden_namespace
	// carries the same path, rendered "root" for the root namespace.
	NamespacePath string `json:"namespace_path,omitempty"`
	// Actors is the user token's OWN verified RFC 8693 "act" chain, outermost
	// first — who handled the user's token before the agent presented it. A
	// delegation assertion nests it under the agent as prior actors. Distinct from
	// Auth.Actors, which is the agent token's chain.
	Actors []ActorRef `json:"actors,omitempty"`
}

// ActorRef identifies one party in an RFC 8693 "act" delegation chain. Every actor
// is cryptographically attested by an IdP (the JWT "act" claim), so there is no
// unverified variant.
type ActorRef struct {
	Subject string `json:"subject"`
	// Issuer is the act layer's "iss", recorded only when the inbound layer carried
	// one — the context Subject is interpreted in.
	Issuer string `json:"issuer,omitempty"`
}

// PolicyPathFormRole is the one value of PolicyResults.PolicyPathForm.
const PolicyPathFormRole = "role"

// PolicyResults captures which policies granted access
type PolicyResults struct {
	Allowed          bool     `json:"allowed"`
	GrantingPolicies []string `json:"granting_policies,omitempty"`

	// DenyingPolicy names the policy whose deny stanza refused the request. Empty
	// when none did: a grant whose condition failed denied nothing, and
	// Condition records that. With DenyingPolicy set, a Condition that denied
	// without error means the deny rule's condition held.
	DenyingPolicy string `json:"denying_policy,omitempty"`

	// PolicyPathForm is PolicyPathFormRole when policy decided a gateway request
	// on <mount>/role/<role>/gateway/<api>: it was allowed there and not on
	// <mount>/gateway/<api>, or a deny stanza or an MCP denied list refused it
	// there alone. Policy paths in that form are deprecated: the policies named
	// beside it are those to write again. Empty for any other request.
	PolicyPathForm string `json:"policy_path_form,omitempty"`

	// MCPDecision carries the decision an MCP-shaped request reached,
	// populated on both outcomes: a contract was consulted and allowed or
	// denied the call, or no contract was in scope at all and the request
	// was refused with no_mcp_policy. The absence case is the one worth
	// recording loudest — it is an operator misconfiguration, not a caller
	// overstepping.
	//
	// nil for everything else: every non-MCP provider, and the body-less
	// verbs an MCP mount serves alongside its JSON-RPC POSTs. The field is
	// omitempty so those records stay byte-identical to today's output.
	MCPDecision *logical.MCPDecision `json:"mcp_decision,omitempty"`

	// MCPClient carries the client's self-description, taken from the
	// request body's _meta. It sits beside MCPDecision rather than on it
	// because it decided nothing: it is unverified, unauthenticated and
	// trivially forged, useful for telling one agent build from another in
	// a log and for nothing else. Never gate on it.
	MCPClient *MCPClientInfo `json:"mcp_client,omitempty"`

	// GitDecision is what the git policies answered to a git push, allowed or
	// refused. nil for any other request, and for a push they did not judge.
	GitDecision *logical.GitDecision `json:"git_decision,omitempty"`

	// GitPush is what a git push asked for, recorded even when the push was
	// refused before policy was asked. nil for any other request, for a push with
	// no update, and for one that could not be read.
	GitPush *GitPush `json:"git_push,omitempty"`

	// Condition carries the path-level CEL condition decision when a condition
	// was evaluated for a non-MCP request (the MCP per-call condition is
	// recorded on MCPDecision.Condition instead). nil when none applied.
	Condition *logical.ConditionResult `json:"condition,omitempty"`
}

// GitPush is what a git push asked for: the refs it moves and the names of its
// options.
type GitPush struct {
	// Updates are the first of the push's updates, in its order. UpdatesTotal is
	// how many it has when they are not all here, and 0 otherwise.
	Updates      []GitRefUpdate `json:"updates,omitempty"`
	UpdatesTotal int            `json:"updates_total,omitempty"`

	// PushOptions are the names of the first of its options, never a value: one
	// can hold a secret. PushOptionsTotal is as UpdatesTotal.
	PushOptions      []string `json:"push_options,omitempty"`
	PushOptionsTotal int      `json:"push_options_total,omitempty"`

	// Signed says that the updates came in a push certificate. Warden does not
	// check its signature.
	Signed bool `json:"signed"`
}

// GitRefUpdate is one update of a push, and what the git policies answered to
// it. An update they allowed did not happen if the push was refused.
type GitRefUpdate struct {
	Ref    string `json:"ref"`
	Action string `json:"action"`
	Old    string `json:"old"`
	New    string `json:"new"`

	// Decision is "allow" or "deny", and empty when no git policy judged the
	// push. MatchedRule and PolicyName are the rule that decided, empty when none
	// matched.
	Decision    string `json:"decision,omitempty"`
	MatchedRule string `json:"matched_rule,omitempty"`
	PolicyName  string `json:"policy_name,omitempty"`
}

// MCPClientInfo is a client's self-reported identity. Control characters are
// stripped and each field length-capped at extraction, so a caller cannot
// use it to inject line breaks into an audit record or to grow one without
// bound.
type MCPClientInfo struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// AuthResult contains authentication result from login operations. A login
// admits a credential and carries no role and no credential spec: the role a
// request runs under is recorded on that request's Auth.
type AuthResult struct {
	TokenType   string   `json:"token_type"`
	PrincipalID string   `json:"principal_id"`
	Policies    []string `json:"policies"`
	TokenTTL    int64    `json:"token_ttl"` // Seconds
}

// Credential contains audit information about a credential that was issued
type Credential struct {
	// Identity
	CredentialID string `json:"credential_id"` // UUID

	// Type information
	Type     string `json:"type"`               // aws_access_keys, vault_token, github_token
	Category string `json:"category,omitempty"` // database, cloud_iam, oauth, etc.

	// Lifecycle
	LeaseTTL int64  `json:"lease_ttl,omitempty"` // Seconds (0 for static)
	LeaseID  string `json:"lease_id,omitempty"`  // For revocation tracking
	TokenID  string `json:"token_id"`            // Session token this is bound to

	// Source information
	SourceName string `json:"source_name,omitempty"`
	SourceType string `json:"source_type,omitempty"` // local, hvault, aws
	SpecName   string `json:"spec_name,omitempty"`   // Which spec created this

	// Flags
	Revocable bool `json:"revocable"`

	// Credential data (sensitive - will be HMAC salted by the format layer)
	// Contains the actual credential values like access_key, secret_key, password, etc.
	Data map[string]string `json:"data,omitempty"`

	// Metadata holds non-secret, descriptive attributes (e.g. the forwarded
	// token's subject). Logged in clear by default; salt-able per key via
	// salt_fields (response.credential.metadata[.key]).
	Metadata map[string]string `json:"metadata,omitempty"`

	// AssertionIDs are the ids of the assertion entries of the JWTs Warden
	// signed to obtain the credential, or what the exchange that produced it
	// reused, in the order the mint used them. Every response the credential
	// serves names them, a cache hit's included.
	AssertionIDs []string `json:"assertion_ids,omitempty"`
}

// Assertion records a JWT Warden signed: what it is for, the key that signed
// it, its header and its claims. The JWT itself is never written: Token is
// written as token_hmac, its salted form under the device's key, by which a
// token found elsewhere is matched with sys/audit-hash.
//
// An assertion entry carries the request and the auth of the request that
// started the signing, or none, for a JWT signed with no request.
type Assertion struct {
	// ID identifies the JWT: its jti, or one Warden made for a JWT with none.
	ID string `json:"id"`

	// Kind is what the JWT is: an identity assertion, a grant, or a client
	// assertion.
	Kind string `json:"kind"`

	// SpecName and SourceName are the credential spec and source the JWT was
	// signed for, when it was signed for one.
	SpecName   string `json:"spec_name,omitempty"`
	SourceName string `json:"source_name,omitempty"`

	// Slot is the token-exchange slot an identity assertion fills: subject or
	// actor. It is credential when the assertion is exchanged for nothing: the
	// upstream receives it as the credential.
	Slot string `json:"slot,omitempty"`

	// Profile is the assertion profile that shaped an identity assertion's
	// claims.
	Profile string `json:"profile,omitempty"`

	// Trigger is what signed a JWT with no request: a rotation, a
	// revocation, a publish, a driver being built.
	Trigger string `json:"trigger,omitempty"`

	// NamespaceID is the namespace a JWT with no request was signed in, so
	// that sources of one name in two namespaces are told apart. A JWT
	// signed for a request is in that request's namespace_id.
	NamespaceID string `json:"namespace_id,omitempty"`

	// Signer is the key that signed, as the signer names it.
	Signer Signer `json:"signer"`

	// The header.
	Alg     string `json:"alg"`
	Kid     string `json:"kid,omitempty"`
	X5tS256 string `json:"x5t_s256,omitempty"`
	Typ     string `json:"typ,omitempty"`

	// The registered claims.
	Iss string   `json:"iss,omitempty"`
	Sub string   `json:"sub,omitempty"`
	Aud Audience `json:"aud,omitempty"`
	JTI string   `json:"jti,omitempty"`
	Iat int64    `json:"iat,omitempty"`
	Nbf int64    `json:"nbf,omitempty"`
	Exp int64    `json:"exp,omitempty"`

	// WardenRole is the JWT's warden_role claim: the top level's, else the
	// first actor's that has one. A profile that renders the role under
	// another claim (the aws profile's session tags) leaves it empty; the
	// entry's auth names the role all the same. WardenResource is the one
	// downstream resource the JWT is for.
	WardenRole     string `json:"warden_role,omitempty"`
	WardenResource string `json:"warden_resource,omitempty"`

	// Act is the RFC 8693 act chain the JWT asserts, outermost first.
	Act []ActorRef `json:"act,omitempty"`

	// Claims are the claims no field above holds, flattened: an object's
	// members under dotted keys. Every device salts them.
	Claims map[string]string `json:"claims,omitempty"`

	// SubOf and ActOf name the field of the entry that Sub and the first
	// actor of Act repeat, as a salt or omit path names it
	// (credential.RepeatsPrincipal and the others); empty when they repeat
	// none. The actors after the first repeat the user's own chain, under
	// auth.user. A device salts and omits each value as it does the field it
	// repeats, since one left in clear beside the other salted would undo it.
	SubOf string `json:"-"`
	ActOf string `json:"-"`

	// Token is the compact JWT. It is written only as token_hmac, and only
	// by a device with an HMAC key.
	Token opaque.Value[string] `json:"-"`
}

// Signer names the key that signed a JWT, as the signer does: a transit
// namespace, mount and key with its version, a cloud KMS key, Google's IAM
// for a service account, or "local" for a key Warden holds itself.
type Signer struct {
	Backend   string `json:"backend,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Mount     string `json:"mount,omitempty"`
	Key       string `json:"key,omitempty"`
	Version   string `json:"version,omitempty"`
}

// Audience is a JWT's aud claim: written as a string when it holds one value,
// as a JWT writes it, and as a list otherwise.
type Audience []string

// MarshalJSON implements json.Marshaler.
func (a Audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

// UnmarshalJSON implements json.Unmarshaler, reading either form MarshalJSON
// writes, so an entry read back from a log decodes.
func (a *Audience) UnmarshalJSON(data []byte) error {
	var many []string
	if err := json.Unmarshal(data, &many); err == nil {
		*a = many
		return nil
	}
	var one string
	if err := json.Unmarshal(data, &one); err != nil {
		return err
	}
	*a = Audience{one}
	return nil
}

// EntryType defines the type of audit entry
type EntryType string

const (
	EntryTypeRequest  EntryType = "request"
	EntryTypeResponse EntryType = "response"
	// EntryTypeAssertion is the entry of a JWT Warden signed, written before
	// the JWT leaves Warden.
	EntryTypeAssertion EntryType = "assertion"
)

// Format defines the serialization format for audit logs.
//
// A format appends to the buffer it is given, so that a device formats entry
// after entry in the same one. It does not change the entry: every device is
// handed the same.
type Format interface {
	// AppendRequest appends entry, formatted as a request, to dst and
	// returns the extended buffer.
	AppendRequest(ctx context.Context, dst []byte, entry *LogEntry) ([]byte, error)

	// AppendResponse appends entry, formatted as a response, to dst and
	// returns the extended buffer.
	AppendResponse(ctx context.Context, dst []byte, entry *LogEntry) ([]byte, error)

	// AppendAssertion appends entry, formatted as an assertion, to dst and
	// returns the extended buffer.
	AppendAssertion(ctx context.Context, dst []byte, entry *LogEntry) ([]byte, error)

	// Name returns the format name
	Name() string
}

// Sink is the interface for audit log destinations
type Sink interface {
	// Write writes the formatted entry to the sink. The entry is the
	// caller's, who reuses it once Write returns: a sink that needs it
	// longer copies it.
	Write(ctx context.Context, entry []byte) error

	// Close closes the sink and releases resources
	Close() error

	// Name returns the sink name
	Name() string

	// Type returns the sink type (file, syslog, socket, etc.)
	Type() string
}

// Device represents an audit device that combines a format and sink
type Device interface {
	// LogRequest logs a request
	LogRequest(ctx context.Context, entry *LogEntry) error

	// LogResponse logs a response
	LogResponse(ctx context.Context, entry *LogEntry) error

	// LogAssertion logs the entry of a signed JWT
	LogAssertion(ctx context.Context, entry *LogEntry) error

	// LogTestRequest logs a test request to verify the device is working correctly
	LogTestRequest(ctx context.Context) error

	// Close closes the device
	Close() error

	// Name returns the device name
	Name() string

	// Enabled returns whether the device is enabled
	Enabled() bool

	// SetEnabled sets the enabled state
	SetEnabled(enabled bool)

	logical.Backend
}

// FilterFunc is a function that filters audit entries
type FilterFunc func(entry *LogEntry) bool

// SaltFunc is a function that salts sensitive data
type SaltFunc func(ctx context.Context, data string) (string, error)

// DeviceConfig contains configuration for an audit device
type DeviceConfig struct {
	Name        string                 `json:"name"`
	Type        string                 `json:"type"`
	Class       string                 `json:"class,omitempty"`
	Description string                 `json:"description,omitempty"`
	Accessor    string                 `json:"accessor,omitempty"`
	Options     map[string]interface{} `json:"options,omitempty"`
	Enabled     bool                   `json:"enabled"`
	Format      string                 `json:"format"`
	Prefix      string                 `json:"prefix,omitempty"`
	HMACKey     string                 `json:"hmac_key,omitempty"`

	// Filtering options
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	IncludePaths []string `json:"include_paths,omitempty"`

	// Performance options
	BufferSize  int           `json:"buffer_size,omitempty"`
	FlushPeriod time.Duration `json:"flush_period,omitempty"`

	// Warnings name what the factory changed in the operator's configuration
	// to keep the device safe. Reported through WarningReporter.
	Warnings []string `json:"-"`
}

// WarningReporter is implemented by a device whose factory changed its
// configuration. Core logs the warnings with the device's mount path, at
// enable and at every unseal: factories have no logger of their own.
type WarningReporter interface {
	Warnings() []string
}

// AuditManager manages audit devices
type AuditManager interface {
	// RegisterDevice registers a new audit device
	RegisterDevice(name string, device Device) error

	// UnregisterDevice unregisters an audit device
	UnregisterDevice(name string) error

	// GetDevice returns a device by name
	GetDevice(name string) (Device, error)

	// ListDevices returns all registered devices
	ListDevices() []string

	// LogRequest logs a request to all enabled devices.
	// Returns (continue, error) where continue is true if at least one device
	// succeeded, and the error is nil whenever it is: the error is why no
	// device took the entry.
	LogRequest(ctx context.Context, entry *LogEntry) (bool, error)

	// LogResponse logs a response to all enabled devices, and returns what
	// LogRequest does.
	LogResponse(ctx context.Context, entry *LogEntry) (bool, error)

	// LogAssertion logs the entry of a signed JWT to all enabled devices, and
	// returns what LogRequest does. A JWT signed for a request is not sent
	// unless a device took its entry.
	LogAssertion(ctx context.Context, entry *LogEntry) (bool, error)

	// Reset closes and unregisters every device: the teardown before a seal.
	// If it closed any, the manager refuses every entry from then on, until
	// Resume.
	Reset(ctx context.Context) error

	// Resume lets entries through again after a Reset, once the devices of
	// the next unseal are registered.
	Resume()

	// Close closes all devices
	Close() error
}

type AuditAccess interface {
	// LogRequest logs a request to all enabled devices.
	// Returns (continue, error) where continue is true if at least one device
	// succeeded, and the error is nil whenever it is: the error is why no
	// device took the entry.
	LogRequest(ctx context.Context, entry *LogEntry) (bool, error)

	// LogResponse logs a response to all enabled devices, and returns what
	// LogRequest does.
	LogResponse(ctx context.Context, entry *LogEntry) (bool, error)
}

type Factory interface {
	Type() string
	Class() string
	Create(ctx context.Context,
		mountPath string,
		description string,
		accessor string,
		config map[string]any) (Device, error)
	// Initialize gives the factory the logger its devices report to. Core
	// calls it once, before any Create.
	Initialize(logger *logger.GatedLogger) error
}

// ConfigValidator is implemented by a factory that can check a device
// configuration before the device is enabled. Core refuses a new device whose
// configuration it rejects; a stored one is still loaded, through Create.
type ConfigValidator interface {
	ValidateConfig(config map[string]any) error
}
