package logical

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Bounds on a role's free-form fields. The number of roles is not bounded: a
// role lookup is one map access however many there are.
const (
	MaxRoleDescriptionBytes   = 1024
	MaxRoleMetadataKeys       = 32
	MaxRoleMetadataKeyBytes   = 128
	MaxRoleMetadataValueBytes = 1024
)

// Role is a namespace role: what a caller running under it may do (Policies,
// CredSpecName) and how discovery describes it (Description, Skill,
// ProviderPath).
//
// A *Role published by the role store is never written again: a write builds a
// new value and publishes it, so any number of readers share one without a
// lock. Code that wants to change a role works on Clone().
type Role struct {
	Name         string            `json:"name"`
	Description  string            `json:"description,omitempty"`
	Policies     []string          `json:"policies"` // sorted, deduplicated
	CredSpecName string            `json:"cred_spec_name,omitempty"`
	Skill        string            `json:"skill,omitempty"`
	ProviderPath string            `json:"provider_path,omitempty"` // with a trailing slash
	Metadata     map[string]string `json:"metadata,omitempty"`

	// GovernedOnly makes the role grantable through governed membership
	// only: a static group, listing a governed, active entity. No virtual
	// group grants it, so neither an unclaimed agent nor a human holds it.
	GovernedOnly bool `json:"governed_only,omitempty"`

	// KeyProofOnly grants the role only to a request whose credential proved
	// possession of its key on that request: a DPoP-bound ticket, or a client
	// certificate from a TLS handshake. A bearer credential, or a certificate
	// a proxy passed in a header, is refused.
	KeyProofOnly bool `json:"key_proof_only,omitempty"`

	// TicketKeyProof grants the role to a ticket only when the request proved
	// possession of the ticket's key (DPoP); a raw workload token or
	// certificate presented on the request needs no proof. It is set on
	// built-in roles only: a ticket lives for hours on a person's machine and
	// can be copied, while a workload credential is short-lived and pinned by
	// its mount.
	TicketKeyProof bool `json:"ticket_key_proof,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// GrantedThrough reports whether a membership grant of the given group type
// holds r: every grant does, except a virtual one of a GovernedOnly role.
func (r *Role) GrantedThrough(t GroupType) bool {
	return !r.GovernedOnly || t != GroupTypeVirtual
}

// Clone returns a deep copy of r, or nil for a nil role. Its Policies has no
// spare capacity, so an append to it always allocates and never writes into
// memory another copy could see.
func (r *Role) Clone() *Role {
	if r == nil {
		return nil
	}
	out := *r
	out.Policies = slices.Clip(slices.Clone(r.Policies))
	out.Metadata = maps.Clone(r.Metadata)
	return &out
}

// Hash identifies the role's content: two roles with the same name, fields and
// metadata hash alike, whenever they were written. A writer that read a role
// passes its hash back to make the write conditional on nothing having changed
// since. Timestamps are not part of it.
func (r *Role) Hash() string {
	h := sha256.New()
	// Length-prefixed, so no choice of values can make two different roles
	// serialize to the same bytes.
	field := func(s string) { fmt.Fprintf(h, "%d:%s", len(s), s) }
	field(r.Name)
	field(r.Description)
	fmt.Fprintf(h, "%d:", len(r.Policies))
	for _, p := range r.Policies {
		field(p)
	}
	field(r.CredSpecName)
	field(r.Skill)
	field(r.ProviderPath)
	keys := slices.Sorted(maps.Keys(r.Metadata))
	fmt.Fprintf(h, "%d:", len(keys))
	for _, k := range keys {
		field(k)
		field(r.Metadata[k])
	}
	// Only when set, so a role without it hashes as it did before it
	// existed; the marker cannot be taken for a length-prefixed field.
	if r.GovernedOnly {
		fmt.Fprint(h, "governed_only")
	}
	if r.KeyProofOnly {
		fmt.Fprint(h, "key_proof_only")
	}
	if r.TicketKeyProof {
		fmt.Fprint(h, "ticket_key_proof")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// KeyProofRequired reports whether r refuses a request that proved no key: a
// KeyProofOnly role always, a TicketKeyProof role when the credential is a
// ticket.
func (r *Role) KeyProofRequired(ticket bool) bool {
	return r.KeyProofOnly || (r.TicketKeyProof && ticket)
}

// rootPolicy is the policy that makes a token a root token. No login and no
// role may hand it out.
const rootPolicy = "root"

// nonAssignablePolicies are policies that exist but that no login and no role
// may hand out, beyond rootPolicy.
var nonAssignablePolicies = []string{}

// IsNonAssignablePolicy reports whether name is a policy that exists but may not
// be handed out. It does not cover rootPolicy, which is refused separately.
func IsNonAssignablePolicy(name string) bool {
	return slices.Contains(nonAssignablePolicies, name)
}

// ValidateAssignablePolicies refuses a policy list that holds a name with no
// canonical form, the root policy or a non-assignable one. Names are compared
// in canonical form, the form the policy store resolves them by, so no
// spelling of "root" gets past. It is the one check for every place that hands
// policies to a caller: a login (LoginCreateToken) and a role write. The error
// is plain; each caller attaches the status it answers with.
func ValidateAssignablePolicies(policies []string) error {
	for _, name := range policies {
		p, ok := CanonicalPolicyName(name)
		if !ok {
			return fmt.Errorf("invalid policy name %.64q: %s", name, PolicyNameRule)
		}
		if p == rootPolicy {
			return fmt.Errorf("policy %q cannot be assigned: it would grant a root token", rootPolicy)
		}
		if IsNonAssignablePolicy(p) {
			return fmt.Errorf("cannot assign policy %q", p)
		}
	}
	return nil
}
