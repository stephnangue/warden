package credential

import (
	"context"
	"time"

	"github.com/stephnangue/warden/logger"
)

// SourceDriverFactory creates source driver instances
// This mirrors the Provider Factory pattern in provider/interface.go
//
// Configuration Values:
// All config values are passed as map[string]string for consistency with CLI flags.
// Drivers must parse string values to their expected types using the helper functions
// in config_helpers.go (GetInt, GetBool, GetDuration, etc.).
//
// Example:
//
//	func (f *MyDriverFactory) ValidateConfig(config Config) error {
//	    // Validate required fields exist
//	    if err := credential.ValidateRequired(config, "address", "token"); err != nil {
//	        return err
//	    }
//	    // Validate type conversions
//	    if _, err := credential.GetIntRequired(config, "max_retries"); err != nil {
//	        return err
//	    }
//	    return nil
//	}
type SourceDriverFactory interface {
	// Type returns the driver type identifier (e.g., "vault", "aws_secrets_manager", "local")
	Type() string

	// Create instantiates a new driver with the given configuration
	// Config values are strings - use credential.Get* helpers to parse to expected types
	Create(config Config, logger *logger.GatedLogger) (SourceDriver, error)

	// ValidateConfig validates driver-specific configuration
	// Config values are strings - use credential.Get* helpers to validate types
	ValidateConfig(config Config) error

	// SensitiveConfigFields returns the list of config keys that should be masked in output
	SensitiveConfigFields() []string

	// StoredSecrets returns the long-lived secrets this source config makes Warden
	// hold: the secret config keys present with a non-empty value, plus a
	// description of any held outside config (such as a token inherited from the
	// server's environment). Nil means the source is keyless.
	//
	// It is decided from the fields present, never from auth_method or
	// secret_spec, so a config that names a keyless mode while still carrying a
	// secret is reported. It is not a masking list: SensitiveConfigFields may
	// name more keys than the secrets held.
	StoredSecrets(config Config) []string

	// InferCredentialType determines the credential type from the spec config.
	// Simple sources return a fixed type (ignoring specConfig).
	// Multi-type sources inspect specConfig (e.g., mint_method) to disambiguate.
	// Returns error if the type cannot be inferred and must be provided explicitly.
	InferCredentialType(specConfig Config) (string, error)
}

// GatedDriverFactory is a SourceDriverFactory whose drivers sign JWTs. The
// registry builds its drivers with CreateWithGate, never Create: each is handed
// the gate it releases every JWT it signs through, bound to its source, and
// keeps it for its life. A driver built by Create has no gate, and signs
// nothing.
//
// ctx says whose build it is, for what the build itself signs: the request
// that wrote the source, or with none the trigger TriggerDriverBuild. It
// carries no deadline or cancellation; the driver bounds its own calls as
// Create does.
type GatedDriverFactory interface {
	CreateWithGate(ctx context.Context, config Config, log *logger.GatedLogger, gate *BoundGate) (SourceDriver, error)
}

// SourceDriver defines the interface for credential source drivers.
// Each driver encapsulates the logic for communicating with a specific credential
// backend (e.g., Vault, AWS IAM/STS, Azure AD, GCP IAM) to mint short-lived
// credentials on behalf of authenticated clients.
//
// The core credential manager calls MintCredential with a CredSpec when a streaming
// request needs credentials. The driver reads spec.Config to decide which API call
// to make (e.g., STS AssumeRole, OAuth2 token exchange, service account impersonation)
// and returns raw credential data that the credential type's Parse method structures
// into a Credential object.
//
// Drivers may optionally implement Rotatable (to rotate their own source credentials),
// SpecRotatable (to rotate credentials embedded in specs), and/or ExchangeMinter (to
// consume caller-derived RFC 8693 token-exchange inputs at mint time).
type SourceDriver interface {
	// MintCredential retrieves or mint raw credential data from the source
	// Takes a CredSpec as input
	// Returns:
	//   - rawData: map of credential fields
	//   - metadata: map of fields about the credentials, such as the subject
	//   - leaseTTL: duration of the lease (0 for static credentials)
	//   - leaseID: identifier for revocation (empty for static)
	//   - error: any error encountered
	MintCredential(ctx context.Context, spec *CredSpec) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)

	// Revoke attempts to revoke a lease/credential (best-effort)
	// Returns nil if revocation is not supported or succeeds
	Revoke(ctx context.Context, leaseID string) error

	// Type returns the driver type
	Type() string

	// Cleanup releases resources
	Cleanup(ctx context.Context) error
}

// SpecVerifier is an optional interface for drivers that can verify spec credentials
// at creation time. This is called during ValidateSpec to catch invalid credentials
// early (e.g., wrong GitHub PAT, invalid app_id) rather than failing at gateway time.
//
// Unlike MintCredential, VerifySpec is only called during spec creation/update —
// not on every login or gateway request. Drivers can make lightweight API calls
// here that would be too expensive for the hot path.
type SpecVerifier interface {
	// VerifySpec validates that the spec's credentials are functional by making
	// a lightweight API call to the upstream provider.
	// Returns nil if verification succeeds or is not applicable for this spec config.
	VerifySpec(ctx context.Context, spec *CredSpec) error
}

// RotationConfigValidator is an optional interface for driver factories that can
// tell, from source config alone, that a source will never be able to rotate.
//
// It exists because a source accepted with a rotation_period its driver cannot
// honour does not fail loudly — it fails on a schedule, forever. Every cycle the
// manager finds SupportsRotation false, errors, retries to MaxRotateAttempts,
// parks the entry as failed, comes back after FailedMinAge and repeats, visible
// only in server logs and never to the operator who created the source.
//
// SupportsRotation cannot serve this purpose at config time. It is a method on a
// live driver, and some implementations probe the upstream to answer (Azure asks
// Microsoft Graph whether it holds the permissions), which is not something a
// config write should do. Others answer false for configurations that are
// perfectly valid and required to carry a rotation_period anyway — a token-auth
// hvault source is the standing example.
//
// So this is opt-in per factory and must be pure: read the config map, return an
// error naming the missing key, touch nothing else. A factory that does not
// implement it is simply not checked. Drivers whose SupportsRotation is already
// pure config inspection can adopt it as the need arises.
type RotationConfigValidator interface {
	// ValidateRotationConfig returns an error if a rotation_period on this config
	// could never be honoured. It is called only when a rotation_period is set.
	ValidateRotationConfig(config Config) error
}

// RotationManagedConfig is implemented by the factory of a driver that rotates.
// It names the config keys a rotation rewrites with values of its own: the
// operator writes them once, and from the first rotation on the stored value is
// the rotation's while the one the operator wrote is revoked. Source and spec
// reads list those a config holds as rotation_managed, so a client that keeps
// config declared elsewhere (Terraform) stops comparing them instead of sending
// a revoked value back.
//
// The lists are static: every key any configuration of the driver may have
// rewritten, whatever its auth method. They are never enforced on a rotation,
// whose new credential already exists upstream when its config is stored: a
// rotation that rewrites a key its list misses is stored all the same and
// logged. Each driver's rotation tests check its list.
type RotationManagedConfig interface {
	// RotationManagedFields returns the keys of a source's config that its
	// PrepareRotation rewrites, and the keys of the config of a spec drawing on
	// the source that its PrepareSpecRotation rewrites. Either may be nil. The
	// caller only reads them.
	RotationManagedFields() (source, spec []string)
}

// Rotatable is an optional interface for drivers that support credential rotation.
// Credential sources can implement this to allow periodic rotation of their
// authentication credentials (e.g., Vault AppRole secret_id, AWS IAM keys).
//
// Rotation uses scheduled credential activation:
//  1. PrepareRotation: Generate new credentials and schedule activation
//  2. [wait activateAfter duration for credential propagation]
//  3. CommitRotation: Activate new credentials in driver (after persist)
//  4. CleanupRotation: Destroy old credentials (best-effort)
//
// Drivers with eventual consistency (AWS, Azure) return a positive activateAfter
// to allow propagation. Drivers with immediate consistency (Vault) return 0.
type Rotatable interface {
	// SupportsRotation returns true if this driver instance can rotate its credentials.
	// This depends on the driver configuration - for example, Vault AppRole with
	// role_name supports rotation, but token auth may not.
	SupportsRotation() bool

	// PrepareRotation generates new credentials and schedules their activation.
	// Both old and new credentials remain valid during the overlap period.
	//
	// Returns:
	//   - newConfig: updated config map with new credentials (will be persisted)
	//   - cleanupConfig: driver-specific config needed to destroy old credentials
	//     Examples:
	//       - Vault AppRole: {"secret_id_accessor": "old-accessor-uuid"}
	//       - AWS IAM: {"access_key_id": "old-key-id"}
	//   - activateAfter: how long to wait before activating (0 = activate immediately).
	//     Drivers with eventual consistency (AWS, Azure) return a positive duration
	//     to allow propagation. Drivers with immediate consistency (Vault) return 0.
	//   - error: if new credential generation fails
	//
	// IMPORTANT: This method must NOT modify driver internal state or destroy old credentials.
	PrepareRotation(ctx context.Context) (newConfig map[string]string, cleanupConfig map[string]string, activateAfter time.Duration, err error)

	// CommitRotation activates new credentials in the driver's internal state.
	// Called AFTER the new config has been persisted to storage and the
	// activateAfter delay has elapsed.
	//
	// The driver should:
	//   1. Update its internal config with newConfig
	//   2. Re-authenticate using the new credentials
	//
	// Returns error if activation fails (e.g., re-authentication fails).
	CommitRotation(ctx context.Context, newConfig map[string]string) error

	// CleanupRotation destroys old credentials using the cleanupConfig from PrepareRotation.
	// Called AFTER CommitRotation succeeds and new credentials are active.
	//
	// Returns error if cleanup fails. The RotationManager will:
	//   1. Retry cleanup with exponential backoff (up to 3 immediate attempts)
	//   2. If all retries fail, persist cleanupConfig to storage
	//   3. Retry persisted cleanups daily (max 7 days, then abandon)
	//
	// The cleanupConfig format is driver-specific.
	CleanupRotation(ctx context.Context, cleanupConfig map[string]string) error
}

// ExpiringRotatable is implemented by a Rotatable driver whose rotated credential
// expires by itself, and so must be made to outlast the wait for the next
// rotation. The rotation manager calls PrepareRotationLasting in place of
// PrepareRotation.
type ExpiringRotatable interface {
	Rotatable

	// PrepareRotationLasting is PrepareRotation for a credential that lasts at
	// least minLifetime, the longest the next rotation may be scheduled away. If
	// the upstream does not allow that, it returns an error and leaves the current
	// credential in place. A driver that wants time to retry a failed rotation
	// adds it on top.
	PrepareRotationLasting(ctx context.Context, minLifetime time.Duration) (newConfig map[string]string, cleanupConfig map[string]string, activateAfter time.Duration, err error)
}

// StagedRotationDiscarder is implemented by a Rotatable driver whose
// PrepareRotation can stage (return activateAfter > 0). It turns the newConfig a
// PrepareRotation returned into a cleanup config naming the credential that
// prepare created, so that CleanupRotation — called on an instance that still
// authenticates with the old credential — deletes the staged one instead.
//
// The rotation manager uses it when a staged rotation must be abandoned: an
// operator edited or deleted the source first, the source left the schedule, or
// the entry was found orphaned at restore. Without it the staged credential
// stays live upstream with nothing left that knows about it.
type StagedRotationDiscarder interface {
	StagedCleanupConfig(ctx context.Context, newConfig map[string]string) (map[string]string, error)
}

// StagedSpecRotationDiscarder is StagedRotationDiscarder for SpecRotatable: it
// names the credential PrepareSpecRotation created, for CleanupSpecRotation.
type StagedSpecRotationDiscarder interface {
	StagedSpecCleanupConfig(ctx context.Context, newConfig map[string]string) (map[string]string, error)
}

// SpecRotatable is an optional interface for drivers that can rotate credentials
// stored in credential specs. This is used when specs contain embedded credentials
// that need periodic rotation (e.g., Azure pre-provisioned service principal credentials).
//
// The source driver uses its own permissions to rotate the spec's credentials.
// For example, an Azure source with Application.ReadWrite.All permission can rotate
// the client_secret of a workload SP stored in a spec.
//
// The rotation follows the same scheduled activation pattern as Rotatable:
//  1. PrepareSpecRotation: Generate new credentials and schedule activation
//  2. [wait activateAfter duration for credential propagation]
//  3. CommitSpecRotation: Signal activation (spec config already updated)
//  4. CleanupSpecRotation: Destroy old credentials (best-effort)
type SpecRotatable interface {
	// SupportsSpecRotation returns true if this driver can rotate credentials in specs.
	// This typically requires the source to have elevated permissions (e.g., Graph API
	// Application.ReadWrite.All for Azure) to manage credentials on other applications.
	SupportsSpecRotation() bool

	// PrepareSpecRotation generates new credentials for the spec and schedules activation.
	// Both old and new credentials remain valid during the overlap period.
	//
	// Returns:
	//   - newConfig: updated spec config map with new credentials (will replace spec.Config)
	//   - cleanupConfig: data needed to destroy old credentials later
	//   - activateAfter: how long to wait before activating (0 = activate immediately)
	//   - error: if new credential generation fails
	//
	// IMPORTANT: This method must NOT destroy old credentials - both must remain valid.
	PrepareSpecRotation(ctx context.Context, spec *CredSpec) (newConfig map[string]string, cleanupConfig map[string]string, activateAfter time.Duration, err error)

	// CommitSpecRotation is called AFTER the spec config has been updated in storage
	// and the activateAfter delay has elapsed.
	// The driver can perform any post-update actions (e.g., clearing caches).
	//
	// Parameters:
	//   - spec: the spec being rotated (with original config, not yet updated)
	//   - newConfig: the new config that was persisted
	CommitSpecRotation(ctx context.Context, spec *CredSpec, newConfig map[string]string) error

	// CleanupSpecRotation destroys old credentials using the cleanupConfig from PrepareSpecRotation.
	// Called AFTER CommitSpecRotation succeeds and new credentials are active.
	//
	// Returns error if cleanup fails. The RotationManager will retry with backoff.
	CleanupSpecRotation(ctx context.Context, cleanupConfig map[string]string) error
}

// RawRotatedRefreshTokenKey is a reserved key the OAuth2 driver may set in the
// rawData returned by MintCredential to surface a refresh token that the provider
// rotated during a refresh. The minting layer consumes and strips it (persisting
// the new token) before the credential is parsed, so it never reaches the
// credential's Data map.
const RawRotatedRefreshTokenKey = "__rotated_refresh_token"

// RawRotatedRefreshTokenExpiresAtKey is a reserved key the OAuth2 driver may set
// in rawData alongside RawRotatedRefreshTokenKey to surface the rotated refresh
// token's new expiry (RFC3339). Providers that rotate the refresh token reset its
// lifetime on each refresh, so the connect-time refresh_token_expires_at goes
// stale. The minting layer consumes and strips this key, updating the spec's
// refresh_token_expires_at so it tracks the rotated token, before the credential
// is parsed — so it never reaches the credential's Data map.
const RawRotatedRefreshTokenExpiresAtKey = "__rotated_refresh_token_expires_at"

// RawAdjunctFieldsKey is a reserved key a driver sets in the rawData returned by
// MintCredential to name the fields it resolved beyond the credential's primary
// one — the comma-separated names an operator declared in credential_fields.
//
// The parser consumes and strips it before the credential is parsed, then copies
// exactly those fields into the credential's Data map. Stripping first matters:
// a lenient type such as key_value copies every string key it is given, so a key
// left in rawData would land in Data itself.
//
// Only the apikey driver sets it, and the parser honours it only from that
// driver. Two drivers return fetched secret payloads verbatim, so a key appearing
// in rawData is not proof that Warden put it there — it may be a field of someone's
// Vault secret.
const RawAdjunctFieldsKey = "__adjunct_fields"

// OAuth2Authorizer is an optional interface for drivers that support an OAuth2
// authorization-code consent flow. The CLI captures only the authorization code
// on a loopback redirect; the server builds the authorize URL and performs the
// code→token exchange using the client secret it holds, then seals the returned
// keys into the spec.
type OAuth2Authorizer interface {
	// BuildAuthorizeURL assembles the provider authorize URL for the given spec,
	// loopback redirect URI, CSRF state and (optional) PKCE code challenge.
	BuildAuthorizeURL(spec *CredSpec, redirectURI, state, codeChallenge string) (string, error)

	// ExchangeAuthorizationCode exchanges an authorization code for tokens and
	// returns the spec-config keys to seal (notably "refresh_token", or a static
	// "access_token" for providers that do not issue refresh tokens).
	ExchangeAuthorizationCode(ctx context.Context, spec *CredSpec, code, redirectURI, codeVerifier string) (map[string]string, error)

	// AuthorizationIssuer returns the issuer identifier the caller must find in
	// an RFC 9207 "iss" callback parameter, or "" when the source records
	// none. It travels with the authorize URL because the check it enables
	// happens in the CLI, at the callback, before the code is sent back for
	// redemption — which is the whole of the mix-up defense.
	AuthorizationIssuer() string
}

// ExchangeMinter is an optional interface for drivers that consume caller-derived
// RFC 8693 token-exchange inputs (a subject token and optional actor token). The
// minting layer type-asserts for it and calls MintCredentialWithExchange only when
// inputs are non-nil; otherwise MintCredential is used. When inputs are present and
// the driver does not implement this interface, minting fails closed rather than
// dropping the caller's bearer token.
//
// Every subject/actor token reaching a driver is trusted at the source — a
// Warden-minted assertion, the agent's verified inbound JWT, or the user's
// auth-method-validated credential — so a driver forwards it to an STS as-is
// without re-validating. (There is no caller-supplied, unverified token source.)
//
// A driver implementing this interface asserts it at compile time:
//
//	var _ credential.ExchangeMinter = (*TokenExchangeDriver)(nil)
type ExchangeMinter interface {
	// MintCredentialWithExchange mints a credential using the given exchange
	// inputs. The return contract matches SourceDriver.MintCredential.
	MintCredentialWithExchange(ctx context.Context, spec *CredSpec, inputs *ExchangeInputs) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)
}

// ChainedSecretMinter is an optional interface for secret-backed drivers that can
// mint a credential from secret material Warden fetched on their behalf via
// credential chaining (secret_spec). Instead of holding a standing secret, the
// consuming spec references another cred spec; the minting layer mints that spec as
// the caller, extracts the material, and hands it here. The minting layer
// type-asserts for this interface and fails closed if a chained spec targets a
// driver that does not implement it.
//
// A driver implementing this interface asserts it at compile time:
//
//	var _ credential.ChainedSecretMinter = (*GitHubDriver)(nil)
type ChainedSecretMinter interface {
	// MintFromSecret mints a credential using the given fetched secret material.
	// The return contract matches SourceDriver.MintCredential. A driver may wrap
	// credential.ErrChainedSecretRejected when the downstream rejects the fetched
	// secret, so the minting layer evicts any cached secret and retries once.
	MintFromSecret(ctx context.Context, spec *CredSpec, material SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)
}

// ChainedExchangeMinter is an ExchangeMinter whose client-authentication secret
// (client_secret, or the private_key for private_key_jwt) is itself sourced via
// credential chaining (secret_spec) rather than stored on the source. Warden fetches
// the referenced secret material and performs the RFC 8693 / 7523 exchange in one call,
// so nothing about the client secret is stored in Warden.
//
// It is distinct from ChainedSecretMinter (which mints directly from the material with
// no exchange) and from ExchangeMinter (which reads client auth from its own config).
// A driver implementing it asserts so at compile time:
//
//	var _ credential.ChainedExchangeMinter = (*TokenExchangeDriver)(nil)
//
// As with the other chained interfaces, a driver may wrap
// credential.ErrChainedSecretRejected (e.g. mapping an upstream invalid_client) so the
// minting layer evicts a cached secret and retries once.
type ChainedExchangeMinter interface {
	// MintCredentialWithExchangeFromSecret mints a credential using both the caller's
	// exchange inputs and the fetched client-auth secret. The return contract matches
	// SourceDriver.MintCredential.
	MintCredentialWithExchangeFromSecret(ctx context.Context, spec *CredSpec, inputs *ExchangeInputs, material SecretMaterial) (map[string]interface{}, map[string]interface{}, time.Duration, string, error)
}
