package drivers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/logger"
)

const (
	// gitlabSelfTokensPath is where a user creates a personal access token of
	// their own.
	gitlabSelfTokensPath = "/api/v4/user/personal_access_tokens"

	// gitlabPersonalTokensPath is where any personal access token is revoked, by id.
	gitlabPersonalTokensPath = "/api/v4/personal_access_tokens"

	// gitlabMaxDescription is the longest token description GitLab takes.
	gitlabMaxDescription = 255
)

// GitLabChainedMaxTTL bounds the ttl of a fine-grained token minted from a chained
// source. Nothing can revoke such a token (see mintLeaseID), so it stays live until
// it expires.
const GitLabChainedMaxTTL = 24 * time.Hour

// GitLabGranularSpecError refuses a fine-grained token spec its source cannot
// serve. Only a layer that sees both configs can tell, so it is applied when the
// spec is written, again when its source changes, and at mint. Pure: it reads the
// configs only.
func GitLabGranularSpecError(specCfg, sourceCfg credential.Config) error {
	if types.GitLabActsForUser(specCfg) {
		if !credential.GetBool(sourceCfg, gitlabUserTokensKey, false) {
			return fmt.Errorf("mint_method=%s requires a gitlab source with %s=true, whose personal access token is an administrator's",
				specCfg.Get("mint_method"), gitlabUserTokensKey)
		}
		return nil
	}
	if specCfg.Get("mint_method") != types.GitLabMintMethodPersonal {
		return nil
	}
	if method := gitlabAuthMethod(sourceCfg); method != "pat" {
		return fmt.Errorf("mint_method=%s requires a gitlab source with auth_method=pat, got %s: the new token belongs to the user of the source's own personal access token",
			types.GitLabMintMethodPersonal, method)
	}
	if ttl := gitlabSpecTTL(specCfg); ttl > GitLabChainedMaxTTL && sourceCfg.Get(credential.ConfigSecretSpec) != "" {
		return fmt.Errorf("'ttl' %s exceeds the %s ceiling for a fine-grained token on a chained gitlab source: revocation cannot run without a caller to fetch the source's token as, so a minted token stays live until it expires",
			ttl, GitLabChainedMaxTTL)
	}
	return nil
}

// gitlabGranularScope is one entry of the granular_scopes a create sends.
type gitlabGranularScope struct {
	Access      string   `json:"access"`
	Permissions []string `json:"permissions"`
	ProjectIDs  []int64  `json:"project_ids,omitempty"`
	GroupIDs    []int64  `json:"group_ids,omitempty"`
}

// gitlabGranularScopes is scope as a create sends it.
func gitlabGranularScopes(scope *types.GitLabGranularScope) []gitlabGranularScope {
	scopes := []gitlabGranularScope{{
		Access:      scope.Access,
		Permissions: scope.Permissions,
		ProjectIDs:  scope.ProjectIDs,
		GroupIDs:    scope.GroupIDs,
	}}
	if len(scope.UserPermissions) > 0 {
		scopes = append(scopes, gitlabGranularScope{Access: types.GitLabAccessUser, Permissions: scope.UserPermissions})
	}
	return scopes
}

// gitlabGrantedProjects reads the granular_scopes of a created token, one entry per
// project, group or other reach, and returns the projects and groups it was granted.
//
// It is an error for an entry to go beyond what was asked. Less is not: GitLab
// leaves out a project or group the token's user cannot see, and says nothing. But
// it is an error when none is left, since a token that keeps only its user
// permissions would pass for one that works.
func gitlabGrantedProjects(asked *types.GitLabGranularScope, raw json.RawMessage) (projects, groups []int64, err error) {
	var granted []struct {
		Access      string   `json:"access"`
		Permissions []string `json:"permissions"`
		ProjectID   *int64   `json:"project_id"`
		GroupID     *int64   `json:"group_id"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &granted); err != nil {
			return nil, nil, fmt.Errorf("failed to parse the granular_scopes GitLab granted: %w", err)
		}
	}
	if len(granted) == 0 {
		return nil, nil, errors.New("GitLab did not say what the token was granted: the answer has no granular_scopes")
	}

	for _, g := range granted {
		permissions := asked.Permissions
		switch {
		case g.Access == types.GitLabAccessUser && len(asked.UserPermissions) > 0:
			permissions = asked.UserPermissions
		case g.Access != asked.Access:
			return nil, nil, fmt.Errorf("GitLab granted the token access %q, which the spec does not ask for", g.Access)
		}
		for _, p := range g.Permissions {
			if !slices.Contains(permissions, p) {
				return nil, nil, fmt.Errorf("GitLab granted the token the permission %q, which the spec does not ask for", p)
			}
		}

		switch {
		case g.ProjectID != nil && g.GroupID == nil && slices.Contains(asked.ProjectIDs, *g.ProjectID):
			projects = append(projects, *g.ProjectID)
		case g.GroupID != nil && g.ProjectID == nil && slices.Contains(asked.GroupIDs, *g.GroupID):
			groups = append(groups, *g.GroupID)
		case g.ProjectID != nil || g.GroupID != nil || g.Access == types.GitLabAccessSelected:
			return nil, nil, errors.New("GitLab granted the token a project or group the spec does not ask for")
		}
	}

	if asked.Access == types.GitLabAccessSelected && len(projects)+len(groups) == 0 {
		// The status GitLab itself answers when nothing else was asked for.
		return nil, nil, &httputil.StatusError{Status: http.StatusUnprocessableEntity, Err: errors.New(gitlabNothingVisible)}
	}
	slices.Sort(projects)
	slices.Sort(groups)
	return projects, groups, nil
}

const gitlabNothingVisible = "the token's GitLab user can see none of the spec's project_ids and group_ids"

// granularCreateHint is what GitLab's own answer to a refused create leaves out, or
// "".
func granularCreateHint(err error) string {
	var refused *httputil.StatusError
	if !errors.As(err, &refused) {
		return ""
	}
	switch text := refused.Error(); {
	case refused.Status == http.StatusInternalServerError:
		return "GitLab answers 500 to a permission it does not know: check the spec's permissions and user_permissions"
	case refused.Status == http.StatusForbidden && strings.Contains(text, "equal or lesser permissions"):
		return "a fine-grained source token can hand out only the permissions it holds, on the same projects and groups"
	case refused.Status == http.StatusUnprocessableEntity && strings.Contains(text, "At least one granular scope"):
		return gitlabNothingVisible
	}
	return ""
}

// mintPersonalAccessToken creates a fine-grained personal access token for the user
// the source's own token belongs to.
//
// chained carries the source credentials fetched via credential chaining (nil for
// an inline source). A chained mint is also leaseless: see mintLeaseID.
func (d *GitLabDriver) mintPersonalAccessToken(ctx context.Context, spec *credential.CredSpec, chained *gitlabChainedAuth) (map[string]interface{}, map[string]interface{}, time.Duration, string, error) {
	if err := GitLabGranularSpecError(spec.Config, d.sourceConfig()); err != nil {
		return nil, nil, 0, "", err
	}
	scope, err := types.ParseGitLabGranularScope(spec.Config)
	if err != nil {
		return nil, nil, 0, "", err
	}
	rawData, metadata, ttl, err := d.mintGranularToken(ctx, spec, scope, granularMint{
		kind:   "personal access token",
		path:   gitlabSelfTokensPath,
		tokens: gitlabPersonalTokensPath,
		ttl:    gitlabSpecTTL(spec.Config),
	}, chained)
	if err != nil {
		return nil, nil, 0, "", err
	}
	return rawData, metadata, ttl, mintLeaseID(types.GitLabMintMethodPersonal, "self", rawData["token_id"].(string), chained), nil
}

// granularMint says which fine-grained token to create.
type granularMint struct {
	kind   string        // what errors and logs call it
	path   string        // where it is created
	tokens string        // the collection it is deleted from
	ttl    time.Duration // how long it has to last at least
	owner  int64         // the user it has to act as; 0 for the source's own
}

// mintGranularToken creates a fine-grained token and checks it against what was
// asked for. A token that does not pass is deleted. The lifetime returned is
// GitLab's, up to a day longer than m.ttl.
func (d *GitLabDriver) mintGranularToken(ctx context.Context, spec *credential.CredSpec, scope *types.GitLabGranularScope, m granularMint, chained *gitlabChainedAuth) (map[string]interface{}, map[string]interface{}, time.Duration, error) {
	expiresAt, ttl := tokenExpiry(time.Now(), m.ttl)
	result, err := d.createToken(ctx, m.kind, m.path, m.tokens, map[string]interface{}{
		"name":            credential.GetString(spec.Config, "token_name", "warden-"+spec.Name),
		"description":     gitlabTokenDescription(spec),
		"granular_scopes": gitlabGranularScopes(scope),
		"expires_at":      expiresAt,
	}, chained)
	if err != nil {
		hint := granularCreateHint(err)
		if m.owner != 0 {
			return nil, nil, 0, gitlabCallerError("failed to create the "+m.kind, hint, err)
		}
		if hint != "" {
			err = fmt.Errorf("%w (%s)", err, hint)
		}
		return nil, nil, 0, err
	}

	projects, groups, err := gitlabGrantedProjects(scope, result.GranularScopes)
	if err == nil && m.owner != 0 && result.UserID != m.owner {
		err = errors.New("GitLab created it for another user")
	}
	if err != nil {
		d.discardToken(ctx, m.kind, m.tokens, result.ID, chained)
		return nil, nil, 0, fmt.Errorf("the new %s was not used: %w", m.kind, err)
	}

	expiresAt, ttl = grantedExpiry(time.Now(), expiresAt, ttl, result.ExpiresAt)
	tokenID := strconv.Itoa(result.ID)

	rawData := map[string]interface{}{
		"access_token": result.Token,
		"token_id":     tokenID,
		"expires_at":   expiresAt,
	}

	metadata := map[string]interface{}{
		"token_kind":  spec.Config.Get("mint_method"),
		"token_id":    tokenID,
		"expires_at":  expiresAt,
		"access":      scope.Access,
		"permissions": strings.Join(scope.Permissions, ","),
	}
	for key, value := range map[string]string{
		"project_ids":      joinGitLabIDs(projects),
		"group_ids":        joinGitLabIDs(groups),
		"user_permissions": strings.Join(scope.UserPermissions, ","),
	} {
		if value != "" {
			metadata[key] = value
		}
	}

	if d.logger != nil {
		if len(projects) < len(scope.ProjectIDs) || len(groups) < len(scope.GroupIDs) {
			d.logger.Warn("GitLab left out projects or groups the token's user cannot see",
				logger.String("spec", spec.Name),
				logger.String("granted_project_ids", joinGitLabIDs(projects)),
				logger.String("granted_group_ids", joinGitLabIDs(groups)),
			)
		}
		d.logger.Debug("minted GitLab "+m.kind,
			logger.String("spec", spec.Name),
			logger.String("token_id", tokenID),
		)
	}

	return rawData, metadata, ttl, nil
}

// gitlabTokenDescription says in GitLab where a token came from.
func gitlabTokenDescription(spec *credential.CredSpec) string {
	text := fmt.Sprintf("Minted by Warden from credential spec %s on source %s", spec.Name, spec.Source)
	if len(text) > gitlabMaxDescription {
		text = strings.ToValidUTF8(text[:gitlabMaxDescription], "")
	}
	return text
}

// joinGitLabIDs writes ids as a spec does: comma-separated.
func joinGitLabIDs(ids []int64) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(out, ",")
}
