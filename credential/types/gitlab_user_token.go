package types

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
)

// The gitlab mint methods for a fine-grained token of the verified user of the
// request, created with an administrator's token. The user sees a personal access
// token in their settings, and does not see an impersonation token.
const (
	GitLabMintMethodUserPersonal  = "user_personal_access_token"
	GitLabMintMethodImpersonation = "impersonation_token"
)

// Spec-config keys that say how a user's claim names a GitLab account.
const (
	GitLabUserLookupKey       = "gitlab_user_lookup"
	GitLabIdentityProviderKey = "gitlab_identity_provider"
)

// Values of GitLabUserLookupKey.
const (
	// GitLabLookupID reads the claim as the GitLab user ID, which it is only when
	// GitLab itself signed the user in.
	GitLabLookupID = "id"
	// GitLabLookupIdentity reads the claim as the user's ID at the identity provider
	// named by GitLabIdentityProviderKey, which GitLab keeps as extern_uid.
	GitLabLookupIdentity = "identity"
)

// Bounds of the ttl of a token that acts for a user.
const (
	GitLabUserTokenDefaultTTL = time.Hour
	gitlabUserTokenMinTTL     = time.Minute
	gitlabUserTokenMaxTTL     = 24 * time.Hour
)

// gitlabUserKeys are the keys that name the user a token acts for.
var gitlabUserKeys = []string{
	credential.DelegatedUserAuthMountKey, credential.DelegatedUserClaimKey, GitLabUserLookupKey, GitLabIdentityProviderKey,
}

// gitlabUserTokenKeys are the keys a spec that acts for a user may set. There is no
// chaining key: its source holds the token that revokes what it mints.
var gitlabUserTokenKeys = slices.Concat([]string{"mint_method", "token_name", "ttl"}, gitlabGranularScopeKeys, gitlabUserKeys)

// gitlabUserPermissions are the permissions on what belongs to the user that a
// token acting for them may have. They only read.
var gitlabUserPermissions = []string{"read_user", "read_personal_access_token"}

// gitlabProviderPattern is the shape of the name GitLab gives a sign-in provider.
var gitlabProviderPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// GitLabActsForUser reports whether a gitlab spec mints a token for the verified
// user of the request.
func GitLabActsForUser(specConfig credential.Config) bool {
	switch specConfig.Get("mint_method") {
	case GitLabMintMethodUserPersonal, GitLabMintMethodImpersonation:
		return true
	}
	return false
}

// ParseGitLabUserScope is ParseGitLabGranularScope for a token that acts for a
// user. Of what belongs to the user themselves, it may only read a little.
func ParseGitLabUserScope(config credential.Config) (*GitLabGranularScope, error) {
	scope, err := ParseGitLabGranularScope(config)
	if err != nil {
		return nil, err
	}
	if scope.Access == GitLabAccessUser {
		return nil, fmt.Errorf("%s=%s is not supported for a token that acts for a user: use '%s'", gitlabAccessKey, GitLabAccessUser, gitlabUserPermissionsKey)
	}
	for _, p := range scope.UserPermissions {
		if !slices.Contains(gitlabUserPermissions, p) {
			return nil, fmt.Errorf("'%s' may hold only %s for a token that acts for a user, got %s",
				gitlabUserPermissionsKey, strings.Join(gitlabUserPermissions, " and "), p)
		}
	}
	return scope, nil
}

// validateGitLabUserToken checks a spec that acts for a user. Whether the auth
// mount fits needs more than the spec, and is checked where the spec is stored.
func validateGitLabUserToken(config credential.Config, mintMethod string) error {
	if err := refuseUnknownGitLabKeys(config, mintMethod, gitlabUserTokenKeys); err != nil {
		return err
	}

	provider := config.Get(GitLabIdentityProviderKey)
	switch lookup := config.Get(GitLabUserLookupKey); lookup {
	case GitLabLookupID:
		// Another claim may hold the ID of a user who did not sign in, as user_id does
		// in the token of a CI job.
		if claim := config.Get(credential.DelegatedUserClaimKey); claim != "sub" {
			return fmt.Errorf("%s=%s requires %s=sub, got %q", GitLabUserLookupKey, GitLabLookupID, credential.DelegatedUserClaimKey, claim)
		}
		if provider != "" {
			return fmt.Errorf("'%s' applies to %s=%s only", GitLabIdentityProviderKey, GitLabUserLookupKey, GitLabLookupIdentity)
		}
	case GitLabLookupIdentity:
		if !gitlabProviderPattern.MatchString(provider) {
			return fmt.Errorf("%s=%s requires '%s', the name GitLab gives the sign-in provider, such as openid_connect; got %q",
				GitLabUserLookupKey, GitLabLookupIdentity, GitLabIdentityProviderKey, provider)
		}
		// Each group has its own provider under this one name, so it does not say
		// which of them vouched for the user.
		if strings.EqualFold(provider, "group_saml") {
			return fmt.Errorf("'%s' must not be group_saml: the name is shared by the SAML providers of every group", GitLabIdentityProviderKey)
		}
	default:
		return fmt.Errorf("'%s' must be %s or %s, got %q", GitLabUserLookupKey, GitLabLookupID, GitLabLookupIdentity, lookup)
	}

	if ttl := credential.GetDuration(config, "ttl", GitLabUserTokenDefaultTTL); ttl < gitlabUserTokenMinTTL || ttl > gitlabUserTokenMaxTTL {
		return fmt.Errorf("'ttl' must be between %s and %s for a token that acts for a user, got %s", gitlabUserTokenMinTTL, gitlabUserTokenMaxTTL, ttl)
	}
	_, err := ParseGitLabUserScope(config)
	return err
}

// refuseUnknownGitLabKeys refuses a key that is set and not among known, so a
// misspelled one cannot go unnoticed.
func refuseUnknownGitLabKeys(config credential.Config, mintMethod string, known []string) error {
	var unknown []string
	for key, value := range config.All() {
		if value != "" && !slices.Contains(known, key) {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(unknown)
	return fmt.Errorf("%s: not supported when mint_method is %s", strings.Join(unknown, ", "), mintMethod)
}
