package types

import (
	"fmt"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
)

// GitLabAccessTokenCredType handles GitLab project, group and personal access tokens
type GitLabAccessTokenCredType struct {
	*BaseTokenType
}

// NewGitLabAccessTokenCredType creates a new GitLab access token credential type
func NewGitLabAccessTokenCredType() *GitLabAccessTokenCredType {
	return &GitLabAccessTokenCredType{
		BaseTokenType: &BaseTokenType{
			TypeMetadata: credential.TypeMetadata{
				Name:        credential.TypeGitLabAccessToken,
				Category:    credential.CategoryAPI,
				Description: "GitLab access token for API authentication",
				DefaultTTL:  0, // Project/group tokens have explicit expiry set at creation
			},
			FieldConfig: TokenFieldConfig{
				PrimaryField:      "access_token",
				AlternativeFields: []string{},
				OptionalFields:    []string{"token_id", "expires_at", "scopes"},
				FieldSchemas: map[string]*credential.CredentialFieldSchema{
					"access_token": {
						Description: "GitLab access token for API authentication",
						Sensitive:   true,
					},
					"token_id": {
						Description: "GitLab token ID for revocation",
						Sensitive:   false,
					},
					"expires_at": {
						Description: "Token expiration date (YYYY-MM-DD)",
						Sensitive:   false,
					},
					"scopes": {
						Description: "Comma-separated list of token scopes",
						Sensitive:   false,
					},
				},
			},
			Revocable: true, // GitLab tokens can be revoked via LeaseID
		},
	}
}

// ConfigSchema returns the declarative schema for GitLab access token credential config
func (t *GitLabAccessTokenCredType) ConfigSchema() []*credential.FieldValidator {
	return []*credential.FieldValidator{
		credential.StringField("mint_method").
			Required().
			OneOf("project_access_token", "group_access_token", GitLabMintMethodPersonal, GitLabMintMethodUserPersonal, GitLabMintMethodImpersonation).
			Describe("Type of GitLab token to create. personal_access_token is a fine-grained token of the source's own user; " +
				"user_personal_access_token and impersonation_token are fine-grained tokens of the verified user of the request").
			Example("project_access_token"),

		// Project token fields (required when mint_method=project_access_token)
		credential.StringField("project_id").
			Describe("GitLab project ID (required for project tokens)").
			Example("12345"),

		// Group token fields (required when mint_method=group_access_token)
		credential.StringField("group_id").
			Describe("GitLab group ID (required for group tokens)").
			Example("67890"),

		// Project and group token fields
		credential.StringField("scopes").
			Describe("Comma-separated list of token scopes (required for project and group tokens)").
			Example("api,read_repository,write_repository"),

		credential.StringField("access_level").
			OneOf("10", "20", "30", "40", "50", "guest", "reporter", "developer", "maintainer", "owner").
			Describe("Access level for the token, required for project and group tokens (numeric: 10=guest, 20=reporter, 30=developer, 40=maintainer, 50=owner)").
			Example("30"),

		// Fine-grained token fields (every other mint_method). Their rules depend on
		// each other: see ParseGitLabGranularScope.
		credential.StringField(gitlabPermissionsKey).
			Describe("Comma-separated GitLab permissions of a fine-grained token (required for one). They apply to what project_ids, group_ids or access names").
			Example("read_job,read_pipeline"),

		credential.StringField(gitlabProjectIDsKey).
			Describe("Comma-separated numeric IDs of the projects a fine-grained token reaches").
			Example("6,42"),

		credential.StringField(gitlabGroupIDsKey).
			Describe("Comma-separated numeric IDs of the groups a fine-grained token reaches, with everything below them").
			Example("5"),

		credential.StringField(gitlabAccessKey).
			Describe("What a fine-grained token reaches when no project_ids or group_ids are set: all_memberships, personal_projects or user").
			Example(GitLabAccessAll),

		credential.StringField(gitlabUserPermissionsKey).
			Describe("Comma-separated permissions on what belongs to the token's user, beside those on projects and groups. read_user is what GET /user needs").
			Example("read_user"),

		// Fields that name the user (mint_method=user_personal_access_token or
		// impersonation_token)
		credential.StringField(credential.DelegatedUserAuthMountKey).
			Describe("Auth mount the user signs in through (required for tokens that act for a user)").
			Example("auth/jwt-users/"),

		credential.StringField(credential.DelegatedUserClaimKey).
			Describe("The claim of the verified user that names their GitLab account (required for tokens that act for a user). " +
				"Name a claim the user cannot change: whoever controls it is whoever the token acts as").
			Example("sub"),

		credential.StringField(GitLabUserLookupKey).
			Describe("How the claim names the account: identity, the user's ID at gitlab_identity_provider; or id, the GitLab user ID, when GitLab itself signs the user in").
			Example(GitLabLookupIdentity),

		credential.StringField(GitLabIdentityProviderKey).
			Describe("GitLab's name for the sign-in provider whose user ID the claim holds (required for gitlab_user_lookup=identity)").
			Example("openid_connect"),

		// Common fields
		credential.StringField("token_name").
			Describe("Name for the access token (required for project and group tokens; fine-grained tokens default to warden-<spec name>)").
			Example("warden-backend-token"),

		credential.DurationField("ttl").
			Describe("Minimum token lifetime. Expiry is a date, so the token lives until the first UTC midnight at or after this. " +
				"A token that acts for a user is revoked at the end of its ttl (default 1h, at most 24h)").
			Example("24h"),
	}
}

// gitlabPersonalTokenKeys are the keys a personal_access_token spec may set. The
// chaining keys are for the store, which can see the source, to rule on.
var gitlabPersonalTokenKeys = append([]string{
	"mint_method", "token_name", "ttl",
	credential.ConfigSecretSpec, credential.ConfigSecretField, credential.ConfigSecretCacheTTL,
}, gitlabGranularScopeKeys...)

// ValidateConfig validates the Config for a GitLab access token credential spec
func (t *GitLabAccessTokenCredType) ValidateConfig(config credential.Config, sourceType string) error {
	// Step 1: Validate source type compatibility
	if sourceType != credential.SourceTypeGitLab {
		return fmt.Errorf("gitlab_access_token credentials require a gitlab source, got: %s", sourceType)
	}

	// Step 2: Validate config against schema
	schema := t.ConfigSchema()
	if err := credential.ValidateSchema(config, schema...); err != nil {
		return err
	}

	// Step 3: Conditional validation based on mint_method
	mintMethod := config.Get("mint_method")
	switch mintMethod {
	case "project_access_token":
		if config.Get("project_id") == "" {
			return fmt.Errorf("'project_id' is required when mint_method is project_access_token")
		}
		return validateGitLabResourceToken(config, mintMethod)
	case "group_access_token":
		if config.Get("group_id") == "" {
			return fmt.Errorf("'group_id' is required when mint_method is group_access_token")
		}
		return validateGitLabResourceToken(config, mintMethod)
	case GitLabMintMethodPersonal:
		return validateGitLabPersonalToken(config)
	case GitLabMintMethodUserPersonal, GitLabMintMethodImpersonation:
		return validateGitLabUserToken(config, mintMethod)
	}

	return nil
}

// validateGitLabResourceToken checks a project or group token spec. A fine-grained
// key on one would be stored and never sent, leaving a spec that reads narrower
// than the token it mints.
func validateGitLabResourceToken(config credential.Config, mintMethod string) error {
	for _, key := range []string{"token_name", "scopes", "access_level"} {
		if config.Get(key) == "" {
			return fmt.Errorf("field '%s' is required when mint_method is %s", key, mintMethod)
		}
	}
	if set := config.Present(gitlabGranularScopeKeys...); len(set) > 0 {
		return fmt.Errorf("%s: only for fine-grained tokens (mint_method=%s, %s or %s); a %s takes 'scopes' and 'access_level'",
			strings.Join(set, ", "), GitLabMintMethodPersonal, GitLabMintMethodUserPersonal, GitLabMintMethodImpersonation, mintMethod)
	}
	if set := config.Present(gitlabUserKeys...); len(set) > 0 {
		return fmt.Errorf("%s: only for tokens that act for a user (mint_method=%s or %s)",
			strings.Join(set, ", "), GitLabMintMethodUserPersonal, GitLabMintMethodImpersonation)
	}
	return nil
}

// validateGitLabPersonalToken checks a fine-grained personal token spec.
func validateGitLabPersonalToken(config credential.Config) error {
	if err := refuseUnknownGitLabKeys(config, GitLabMintMethodPersonal, gitlabPersonalTokenKeys); err != nil {
		return err
	}
	if ttl := credential.GetDuration(config, "ttl", time.Hour); ttl <= 0 {
		return fmt.Errorf("'ttl' must be positive, got %s", ttl)
	}
	_, err := ParseGitLabGranularScope(config)
	return err
}

// RequiresSpecRotation returns false — GitLab access tokens are dynamic and
// minted per session; the spec doesn't embed rotatable credentials.
func (t *GitLabAccessTokenCredType) RequiresSpecRotation() bool {
	return false
}

// SensitiveConfigFields returns spec config keys that should be masked in output
func (t *GitLabAccessTokenCredType) SensitiveConfigFields() []string {
	return nil
}

// StoredSecrets reports nothing: its config holds only scopes and token settings.
func (t *GitLabAccessTokenCredType) StoredSecrets(_ credential.Config) []string {
	return nil
}
