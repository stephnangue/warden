package credential

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Spec-config keys that name the user a credential acts for.
const (
	// DelegatedUserAuthMountKey names the auth mount the user has to have signed in
	// through. An operator gives its path or its accessor; the spec stores the
	// accessor, so a mount enabled later at the same path is not the one named.
	// Setting it declares that the spec acts for a user (SpecDeclaresActingUser): the
	// mint is refused without one.
	//
	// It is on the spec, beside the mapping it belongs to. A claim means someone
	// only together with the identity provider that asserted it, and one spec can be
	// minted through several provider mounts, each with its own user_auth_path.
	DelegatedUserAuthMountKey = "delegated_user_auth_mount"

	// DelegatedUserClaimKey names the one claim of the verified user that says who
	// the credential acts for.
	DelegatedUserClaimKey = "delegated_user_claim"
)

// ActingUser is the verified user a credential acts for: the value of one claim,
// and the auth mount that verified it.
type ActingUser struct {
	Claim         string
	Value         string
	MountAccessor string
}

// UserMinter is an optional interface for drivers that can mint a credential that
// acts for the verified user of the request, at an upstream that is given the
// user's name rather than a token of theirs. The minting layer calls it for a spec
// that declares an acting user, and for no other; a driver that does not implement
// it is refused such a spec.
//
// user comes from ResolveActingUser. A driver never reads the user from anywhere
// else.
type UserMinter interface {
	// MintCredentialForUser mints a credential that acts for user. The return
	// contract matches SourceDriver.MintCredential. A driver wraps
	// ErrUserNotAllowed when the upstream has no such user, or one the spec may not
	// act for, and never repeats the claim's value in an error.
	MintCredentialForUser(ctx context.Context, spec *CredSpec, user *ActingUser) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)
}

// ActingUserFactory is an optional interface for driver factories with specs that
// act for a user. It is asked when a spec is written, before any driver exists.
type ActingUserFactory interface {
	// ActsForUser reports whether a spec with this config is minted through
	// UserMinter. It must be pure: it reads the config and nothing else.
	ActsForUser(specConfig Config) bool
}

// SpecDeclaresActingUser reports whether a spec acts for the verified user of the
// request.
func SpecDeclaresActingUser(specConfig Config) bool {
	return specConfig.Get(DelegatedUserAuthMountKey) != ""
}

// ValidateActingUserSpec checks what a spec says about the user it acts for against
// its source. It applies when the spec is written and again when the source
// changes. factory is the source's, and nil when it is not known, which refuses a
// spec that declares an acting user. Pure: it reads the two configs only.
func ValidateActingUserSpec(factory SourceDriverFactory, specConfig, sourceConfig Config) error {
	f, ok := factory.(ActingUserFactory)
	acts := ok && f.ActsForUser(specConfig)
	if !SpecDeclaresActingUser(specConfig) {
		if acts {
			return fmt.Errorf("'%s' is required: name the auth mount the user signs in through, since the claim means someone only to the identity provider behind it",
				DelegatedUserAuthMountKey)
		}
		return nil
	}
	if !acts {
		return fmt.Errorf("'%s' is not supported by this source type and mint_method", DelegatedUserAuthMountKey)
	}
	if specConfig.Get(DelegatedUserClaimKey) == "" {
		return fmt.Errorf("'%s' is required with '%s'", DelegatedUserClaimKey, DelegatedUserAuthMountKey)
	}
	if err := ValidateDelegatedUserClaim(specConfig); err != nil {
		return err
	}
	// Nothing is left to revoke such a credential with when its source's own
	// secret is fetched as the caller, so it would act for the user until it
	// expired.
	if specConfig.Get(ConfigSecretSpec) != "" || sourceConfig.Get(ConfigSecretSpec) != "" {
		return fmt.Errorf("'%s' does not combine with '%s': a credential that acts for a user has to be revocable after the request, when there is no caller to fetch the source's secret as",
			DelegatedUserAuthMountKey, ConfigSecretSpec)
	}
	if SpecRequestsExchange(specConfig) {
		return fmt.Errorf("'%s' does not combine with '%s': the upstream is given the user's name, not a token", DelegatedUserAuthMountKey, ConfigSubjectTokenSource)
	}
	return nil
}

// ValidateDelegatedUserClaim refuses a delegated_user_claim that names more than
// one claim.
func ValidateDelegatedUserClaim(specConfig Config) error {
	if claim := specConfig.Get(DelegatedUserClaimKey); strings.ContainsAny(claim, ", \t") {
		return fmt.Errorf("'%s' names one claim, got %q", DelegatedUserClaimKey, claim)
	}
	return nil
}

// ResolveActingUser returns the user spec acts for, taken from the verified user
// of the request, or nil when the spec acts for none. It is the one place that
// decides it.
//
// It wraps ErrUserRequired when the request has no user, ErrReservedPrincipal when
// the user's principal could pass for an agent's, and ErrUserNotAllowed when the
// user signed in through another mount or lacks the claim. No error repeats the
// claim's value.
func ResolveActingUser(spec *CredSpec, user *UserContext) (*ActingUser, error) {
	if !SpecDeclaresActingUser(spec.Config) {
		return nil, nil
	}
	if user == nil {
		return nil, fmt.Errorf("spec %q acts for a user: %w", spec.Name, ErrUserRequired)
	}
	mount := spec.Config.Get(DelegatedUserAuthMountKey)
	if user.MountAccessor != mount {
		return nil, fmt.Errorf("spec %q: the user did not sign in through its %s: %w", spec.Name, DelegatedUserAuthMountKey, ErrUserNotAllowed)
	}
	if err := ReservedPrincipalError(user.Subject); err != nil {
		return nil, fmt.Errorf("spec %q: %w", spec.Name, err)
	}
	claim := spec.Config.Get(DelegatedUserClaimKey)
	value := user.Claim(claim)
	if value == "" {
		return nil, fmt.Errorf("spec %q: the user has no %q claim: %w", spec.Name, claim, ErrUserNotAllowed)
	}
	return &ActingUser{Claim: claim, Value: value, MountAccessor: mount}, nil
}

// Matches reports whether user is still the one a credential was minted for. A
// cached credential is keyed by the user's token, and that token keeps its id when
// the auth mount maps its claims differently.
func (a *ActingUser) Matches(user *UserContext) bool {
	return user != nil && user.MountAccessor == a.MountAccessor &&
		user.Claim(a.Claim) == a.Value && !HasReservedSubjectPrefix(user.Subject)
}

// servesUser reports whether a credential may be served to a caller with this
// user: always, unless it acts for another.
func (c *Credential) servesUser(user *UserContext) bool {
	return c.ActingFor == nil || c.ActingFor.Matches(user)
}
