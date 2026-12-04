package credential

import (
	"context"
	"time"
)

// CredentialFieldSchema describes a field in credential data
type CredentialFieldSchema struct {
	// Description explains what this field contains
	Description string

	// Sensitive indicates the field should be masked in output
	Sensitive bool
}

// TypeMetadata describes a credential type's characteristics
type TypeMetadata struct {
	// Name is the canonical type identifier (e.g., "aws_access_keys", "vault_token")
	Name string

	// Category for organization (e.g., "database", "cloud_iam", "oauth")
	Category string

	// Description for documentation/logging
	Description string

	// DefaultTTL is the recommended TTL for this credential type (0 = use system default)
	DefaultTTL time.Duration
}

// Type defines the interface for pluggable credential types.
//
// A Type has two responsibilities:
//
//  1. Spec config validation — ConfigSchema defines the declarative schema for
//     spec configuration fields, ValidateConfig validates those fields and checks
//     source compatibility, RequiresSpecRotation indicates whether the config
//     contains embedded credentials that must be rotated, and SensitiveConfigFields
//     lists the config keys that should be masked in API responses.
//
//  2. Credential output — Parse converts raw source data into a Credential,
//     Validate checks it is well-formed, FieldSchemas describes the output
//     fields (including sensitivity), and Revoke releases the credential.
type Type interface {
	// Metadata returns the type's metadata
	Metadata() TypeMetadata

	// ConfigSchema returns the declarative schema for CredSpec.Config validation.
	// This defines which config fields are valid, their types, constraints, and documentation.
	// Returns nil if the type doesn't require any config fields.
	//
	// Example:
	//   []*FieldValidator{
	//     StringField("token_role").Required().Describe("Vault token role"),
	//     DurationField("ttl").Describe("Token TTL"),
	//   }
	ConfigSchema() []*FieldValidator

	// ValidateConfig validates the Config for a CredSpec
	// This allows credential types to validate their configuration before creation
	// sourceType parameter enables source-specific validation rules:
	// - "local": validates that config contains the credential values directly
	// - "vault": validates that config contains Vault path/mount configuration
	// Returns an error if required config values are missing or invalid
	ValidateConfig(config Config, sourceType string) error

	// Parse converts raw credential data from source into structured Credential
	// rawData contains the source-specific credential fields
	// metadata contains the metadata about the credential
	// leaseTTL is the lease duration from the source (0 for static)
	// leaseID is the lease identifier for revocation (empty for static)
	Parse(rawData, metadata map[string]interface{}, leaseTTL time.Duration, leaseID string) (*Credential, error)

	// Validate checks if credential data is well-formed
	Validate(cred *Credential) error

	// Revoke releases the credential (best-effort)
	// Returns nil if revocation is not supported or succeeds
	Revoke(ctx context.Context, cred *Credential, driver SourceDriver) error

	// RequiresSpecRotation indicates if this type embeds credentials in the spec
	// config that must be rotated. When true, rotation_period is mandatory.
	RequiresSpecRotation() bool

	// SensitiveConfigFields returns the list of spec config keys that should be
	// masked in output (e.g., "client_secret", "secret_id").
	SensitiveConfigFields() []string

	// StoredSecrets returns the long-lived secrets this spec config makes Warden
	// hold: the secret config keys present with a non-empty value, or a
	// description of one the server will seal (such as the token a connect-gated
	// flow stores). Nil means the spec holds no secret of its own. Locators,
	// identifiers and adjunct fields are not secrets.
	//
	// It judges the spec config alone. Whether the spec's source holds a secret,
	// and the rule that a local-source spec is itself the credential, are decided
	// by the caller.
	StoredSecrets(config Config) []string

	// FieldSchemas returns metadata about the credential's data fields
	// Used for masking sensitive fields in responses
	FieldSchemas() map[string]*CredentialFieldSchema
}

// PrimaryFieldProvider is an optional interface a credential Type implements to
// expose its primary data field. Credential chaining's field discovery uses it as a
// fallback: when a consuming spec sets no secret_field and the referenced
// credential has more than one data key, the referenced type's primary field
// selects the secret (e.g. api_key). Types with no single primary field (like the
// generic key_value type) simply do not implement it.
type PrimaryFieldProvider interface {
	// PrimaryField returns the name of the type's primary data field, or "".
	PrimaryField() string
}

// ConnectGated is an optional interface a credential Type implements when some of
// its specs require a one-time interactive `cred spec connect` step before they
// can mint (e.g. OAuth2 authorization_code). Connect-gating is derived from the
// spec config, so it is modeled on the type — which owns config semantics —
// rather than on the driver, mirroring RequiresSpecRotation. ValidateSpec rejects
// rotation_period for a connect-gated spec and skips its test-mint until connected.
type ConnectGated interface {
	// RequiresConnect reports whether this spec config uses a connect-gated flow.
	RequiresConnect(config Config) bool

	// IsConnected reports whether the one-time connect has completed for this spec
	// config (e.g. a refresh token or static access token has been sealed).
	IsConnected(config Config) bool
}

// ConfigSensitivity is an optional interface a credential Type implements when
// which of its spec-config keys are secret depends on the config itself.
//
// SensitiveConfigFields is a fixed list, which is enough for a type whose config
// keys are all known at compile time. It is not enough for a type an operator can
// extend: a spec may carry adjunct fields the type has never heard of, and one of
// them may be a second secret. A type implementing this decides per config, and
// should fail safe — mask what it cannot vouch for, since over-masking costs a
// reader some clarity while under-masking leaks a key.
type ConfigSensitivity interface {
	// SensitiveConfigFieldsFor returns the spec-config keys to mask for this
	// config. It supersedes SensitiveConfigFields rather than adding to it, so an
	// implementation must include everything that list would have returned.
	SensitiveConfigFieldsFor(config Config) []string

	// DeclaredConfigFields returns the keys SensitiveConfigFieldsFor masks only
	// when SensitiveConfigFields names them; it masks every other key a config
	// holds. This states the rule without a config, so a client can tell which
	// keys a read will mask before it writes any.
	DeclaredConfigFields() []string
}

// SystemManagedConfig is an optional interface a credential Type implements when
// some of its spec-config keys are written by the server rather than by an
// operator — sealed during an interactive connect, or replaced by the mint
// pipeline as it rotates them. Such a key is documented as not operator-set, and
// this is what makes that documentation true.
//
// Enforcement belongs to the spec create and update handlers, because they are
// the only place the caller's own input is still distinguishable from stored
// state; by the time a write reaches the config store the two have merged.
// Internal writers therefore bypass it by construction rather than by opting
// out. Any new operator-facing surface that writes spec config must route
// through the same check, or the guarantee is only as wide as the paths that
// remember it.
type SystemManagedConfig interface {
	// SystemManagedConfigFields returns the spec-config keys the server owns.
	SystemManagedConfigFields() []string
}
