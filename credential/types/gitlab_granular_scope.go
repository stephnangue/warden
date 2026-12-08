package types

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/stephnangue/warden/credential"
)

// GitLabMintMethodPersonal is the gitlab mint method for a fine-grained personal
// access token of the source's own user.
const GitLabMintMethodPersonal = "personal_access_token"

// Spec-config keys that say what a fine-grained GitLab token may do.
const (
	gitlabPermissionsKey     = "permissions"
	gitlabProjectIDsKey      = "project_ids"
	gitlabGroupIDsKey        = "group_ids"
	gitlabAccessKey          = "access"
	gitlabUserPermissionsKey = "user_permissions"
)

// gitlabGranularScopeKeys are the keys ParseGitLabGranularScope reads. They mean
// nothing to a project or group access token, which cannot be fine-grained.
var gitlabGranularScopeKeys = []string{
	gitlabPermissionsKey, gitlabProjectIDsKey, gitlabGroupIDsKey, gitlabAccessKey, gitlabUserPermissionsKey,
}

// What a fine-grained token reaches, as GitLab names it. GitLab also has
// "instance", which no spec may ask for.
const (
	GitLabAccessSelected = "selected_memberships" // the projects and groups named by id
	GitLabAccessAll      = "all_memberships"      // every project and group the user is a member of
	GitLabAccessPersonal = "personal_projects"    // the projects in the user's own namespace
	GitLabAccessUser     = "user"                 // what belongs to the user, outside any project
)

// maxGitLabScopeEntries bounds each list of a scope.
const maxGitLabScopeEntries = 100

// gitlabPermissionPattern is the shape of a permission name. Whether GitLab knows
// the name is for GitLab to say.
var gitlabPermissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,99}$`)

// gitlabTokenPermissions let a token create, rotate or revoke personal access
// tokens, its own among them. Warden manages the tokens it mints, so no spec may
// hand them out.
var gitlabTokenPermissions = []string{
	"create_personal_access_token", "rotate_personal_access_token", "revoke_personal_access_token",
}

// GitLabGranularScope is what a fine-grained GitLab token may do: Permissions on
// what Access names and, when UserPermissions is set, those on what belongs to
// the user. Every list is sorted and holds no duplicate; GitLab refuses one.
type GitLabGranularScope struct {
	Access          string
	Permissions     []string
	ProjectIDs      []int64 // with GroupIDs, set exactly when Access is GitLabAccessSelected
	GroupIDs        []int64
	UserPermissions []string // only when Access is not GitLabAccessUser
}

// ParseGitLabGranularScope reads the scope keys of a spec. project_ids and
// group_ids name what the token reaches. Without them access must, so a token
// never reaches everything its user does because a list was left out.
func ParseGitLabGranularScope(config credential.Config) (*GitLabGranularScope, error) {
	permissions, err := parseGitLabPermissions(config, gitlabPermissionsKey)
	if err != nil {
		return nil, err
	}
	if len(permissions) == 0 {
		return nil, fmt.Errorf("'%s' is required: name at least one permission, such as read_job", gitlabPermissionsKey)
	}
	scope := &GitLabGranularScope{Access: config.Get(gitlabAccessKey), Permissions: permissions}

	if scope.ProjectIDs, err = parseGitLabIDs(config, gitlabProjectIDsKey); err != nil {
		return nil, err
	}
	if scope.GroupIDs, err = parseGitLabIDs(config, gitlabGroupIDsKey); err != nil {
		return nil, err
	}
	selected := len(scope.ProjectIDs)+len(scope.GroupIDs) > 0

	switch scope.Access {
	case "", GitLabAccessSelected:
		if !selected {
			return nil, fmt.Errorf("name what the token reaches: '%s' or '%s', or set '%s' to %s, %s or %s",
				gitlabProjectIDsKey, gitlabGroupIDsKey, gitlabAccessKey, GitLabAccessAll, GitLabAccessPersonal, GitLabAccessUser)
		}
		scope.Access = GitLabAccessSelected
	case GitLabAccessAll, GitLabAccessPersonal, GitLabAccessUser:
		if selected {
			return nil, fmt.Errorf("'%s' and '%s' do not combine with %s=%s: drop the ids, or drop '%s'",
				gitlabProjectIDsKey, gitlabGroupIDsKey, gitlabAccessKey, scope.Access, gitlabAccessKey)
		}
	default:
		return nil, fmt.Errorf("'%s' must be one of: %s, %s, %s, %s; got %q",
			gitlabAccessKey, GitLabAccessSelected, GitLabAccessAll, GitLabAccessPersonal, GitLabAccessUser, scope.Access)
	}

	if scope.UserPermissions, err = parseGitLabPermissions(config, gitlabUserPermissionsKey); err != nil {
		return nil, err
	}
	if len(scope.UserPermissions) > 0 && scope.Access == GitLabAccessUser {
		return nil, fmt.Errorf("'%s' does not combine with %s=%s: put every permission in '%s'",
			gitlabUserPermissionsKey, gitlabAccessKey, GitLabAccessUser, gitlabPermissionsKey)
	}
	return scope, nil
}

// parseGitLabPermissions reads a comma-separated list of permission names, nil
// when the key is not set.
func parseGitLabPermissions(config credential.Config, key string) ([]string, error) {
	return parseGitLabList(config, key, func(name string) (string, error) {
		if !gitlabPermissionPattern.MatchString(name) {
			return "", fmt.Errorf("'%s' entry %q must be a GitLab permission name, such as read_job", key, name)
		}
		if slices.Contains(gitlabTokenPermissions, name) {
			return "", fmt.Errorf("'%s' must not include %s: Warden manages the tokens it mints", key, name)
		}
		return name, nil
	})
}

// parseGitLabIDs reads a comma-separated list of numeric ids, nil when the key is
// not set. Each id is written one way only, as GitLab writes it.
func parseGitLabIDs(config credential.Config, key string) ([]int64, error) {
	return parseGitLabList(config, key, func(raw string) (int64, error) {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
			return 0, fmt.Errorf("'%s' entry %q must be a numeric id, such as 42", key, raw)
		}
		return id, nil
	})
}

// parseGitLabList splits a comma-separated value and parses each entry, sorted and
// without duplicates. A key that is set but names nothing is an error: for an id
// list it would otherwise read as no list at all.
func parseGitLabList[T int64 | string](config credential.Config, key string, parse func(string) (T, error)) ([]T, error) {
	raw := config.Get(key)
	if raw == "" {
		return nil, nil
	}
	var list []T
	for _, entry := range strings.Split(raw, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		value, err := parse(entry)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("'%s' is set but names nothing", key)
	}
	slices.Sort(list)
	list = slices.Compact(list)
	if len(list) > maxGitLabScopeEntries {
		return nil, fmt.Errorf("'%s' names %d entries, more than the %d allowed", key, len(list), maxGitLabScopeEntries)
	}
	return list, nil
}
