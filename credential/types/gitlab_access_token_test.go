package types

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitLabAccessTokenCredType_Metadata(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()
	metadata := ct.Metadata()

	assert.Equal(t, credential.TypeGitLabAccessToken, metadata.Name)
	assert.Equal(t, credential.CategoryAPI, metadata.Category)
	assert.Equal(t, "GitLab access token for API authentication", metadata.Description)
	assert.Equal(t, time.Duration(0), metadata.DefaultTTL)
}

func TestGitLabAccessTokenCredType_ValidateConfig(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()

	tests := []struct {
		name       string
		config     map[string]string
		sourceType string
		wantErr    bool
		errMsg     string
	}{
		{
			name: "valid project_access_token config",
			config: map[string]string{
				"mint_method":  "project_access_token",
				"project_id":   "42",
				"token_name":   "warden-test",
				"scopes":       "api",
				"access_level": "30",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    false,
		},
		{
			name: "valid group_access_token config",
			config: map[string]string{
				"mint_method":  "group_access_token",
				"group_id":     "mygroup",
				"token_name":   "warden-test",
				"scopes":       "api,read_api",
				"access_level": "40",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    false,
		},
		{
			name:       "missing mint_method",
			config:     map[string]string{},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    true,
			errMsg:     "'mint_method' is required",
		},
		{
			name: "unsupported mint_method",
			config: map[string]string{
				"mint_method": "personal_token",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    true,
			errMsg:     "must be one of:",
		},
		{
			name: "project_access_token missing project_id",
			config: map[string]string{
				"mint_method":  "project_access_token",
				"token_name":   "test",
				"scopes":       "api",
				"access_level": "30",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    true,
			errMsg:     "project_id",
		},
		{
			name: "project_access_token missing token_name",
			config: map[string]string{
				"mint_method":  "project_access_token",
				"project_id":   "42",
				"scopes":       "api",
				"access_level": "30",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    true,
			errMsg:     "token_name",
		},
		{
			name: "group_access_token missing group_id",
			config: map[string]string{
				"mint_method":  "group_access_token",
				"token_name":   "test",
				"scopes":       "api",
				"access_level": "30",
			},
			sourceType: credential.SourceTypeGitLab,
			wantErr:    true,
			errMsg:     "group_id",
		},
		{
			name: "unsupported source type",
			config: map[string]string{
				"token": "test",
			},
			sourceType: "aws",
			wantErr:    true,
			errMsg:     "require a gitlab source",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ct.ValidateConfig(credential.NewConfig(tt.config), tt.sourceType)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// Each mint method takes its own keys and refuses those of the others, which would
// be stored and never sent.
func TestGitLabAccessTokenCredType_ValidateConfig_FineGrained(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()
	project := map[string]string{"mint_method": "project_access_token", "project_id": "42", "token_name": "t", "scopes": "api", "access_level": "30"}
	group := map[string]string{"mint_method": "group_access_token", "group_id": "7", "token_name": "t", "scopes": "api", "access_level": "30"}
	personal := map[string]string{"mint_method": "personal_access_token", "project_ids": "6", "permissions": "read_job"}
	user := map[string]string{"mint_method": "impersonation_token", "project_ids": "6", "permissions": "read_job",
		"delegated_user_auth_mount": "auth_jwt_users", "delegated_user_claim": "oid", "gitlab_user_lookup": "identity", "gitlab_identity_provider": "openid_connect"}

	for _, tc := range []struct {
		name  string
		base  map[string]string
		extra map[string]string
		want  string
	}{
		{"personal", personal, nil, ""},
		{"personal, all its keys", personal, map[string]string{"group_ids": "5", "access": "selected_memberships", "user_permissions": "read_user", "token_name": "t", "ttl": "1h"}, ""},
		{"personal, chaining keys are for the store", personal, map[string]string{"secret_spec": "s", "secret_field": "f", "secret_cache_ttl": "1m"}, ""},
		{"personal, cleared keys", personal, map[string]string{"scopes": "", "project_id": ""}, ""},
		{"personal, project and group keys", personal, map[string]string{"scopes": "api", "access_level": "30", "project_id": "1", "group_id": "1"},
			"access_level, group_id, project_id, scopes: not supported"},
		{"personal, misspelled key", personal, map[string]string{"user_permission": "read_user"}, "user_permission: not supported"},
		{"personal, exchange key", personal, map[string]string{"subject_token_source": "agent_identity"}, "subject_token_source: not supported"},
		{"personal, user keys", personal, map[string]string{"delegated_user_claim": "sub", "delegated_user_auth_mount": "m"}, "delegated_user_auth_mount, delegated_user_claim: not supported"},
		{"personal, zero ttl", personal, map[string]string{"ttl": "0s"}, "'ttl' must be positive"},
		{"personal, negative ttl", personal, map[string]string{"ttl": "-1h"}, "'ttl' must be positive"},
		{"personal, bad scope", personal, map[string]string{"permissions": "Read Job"}, "must be a GitLab permission name"},

		{"project without scopes", project, map[string]string{"scopes": ""}, "'scopes' is required"},
		{"group without access_level", group, map[string]string{"access_level": ""}, "'access_level' is required"},
		{"project with permissions", project, map[string]string{"permissions": "read_job"}, "permissions: only for fine-grained tokens"},
		{"group with ids", group, map[string]string{"group_ids": "5", "project_ids": "6"}, "project_ids, group_ids: only for fine-grained tokens"},
		{"group with access", group, map[string]string{"access": "all_memberships", "user_permissions": "read_user"}, "access, user_permissions: only for fine-grained tokens"},
		{"project with a user", project, map[string]string{"delegated_user_claim": "sub", "gitlab_user_lookup": "id"}, "delegated_user_claim, gitlab_user_lookup: only for tokens that act for a user"},

		{"user, by identity", user, nil, ""},
		{"user, all its keys", user, map[string]string{"group_ids": "5", "user_permissions": "read_user,read_personal_access_token", "token_name": "t", "ttl": "24h"}, ""},
		{"user, every membership", user, map[string]string{"project_ids": "", "access": "all_memberships"}, ""},
		{"user, a visible token", user, map[string]string{"mint_method": "user_personal_access_token"}, ""},
		{"user, by id", user, map[string]string{"gitlab_user_lookup": "id", "gitlab_identity_provider": "", "delegated_user_claim": "sub"}, ""},
		{"user, by id of another claim", user, map[string]string{"gitlab_user_lookup": "id", "gitlab_identity_provider": "", "delegated_user_claim": "user_id"}, "requires delegated_user_claim=sub"},
		{"user, by id with a provider", user, map[string]string{"gitlab_user_lookup": "id", "delegated_user_claim": "sub"}, "applies to gitlab_user_lookup=identity only"},
		{"user, no lookup", user, map[string]string{"gitlab_user_lookup": ""}, "must be id or identity"},
		{"user, no provider", user, map[string]string{"gitlab_identity_provider": ""}, "requires 'gitlab_identity_provider'"},
		{"user, provider with a space", user, map[string]string{"gitlab_identity_provider": "openid connect"}, "requires 'gitlab_identity_provider'"},
		{"user, group SAML", user, map[string]string{"gitlab_identity_provider": "Group_SAML"}, "must not be group_saml"},
		{"user, chained", user, map[string]string{"secret_spec": "s"}, "secret_spec: not supported when mint_method is impersonation_token"},
		{"user, legacy scopes", user, map[string]string{"scopes": "api"}, "scopes: not supported"},
		{"user, ttl too short", user, map[string]string{"ttl": "59s"}, "'ttl' must be between 1m0s and 24h0m0s"},
		{"user, ttl too long", user, map[string]string{"ttl": "25h"}, "'ttl' must be between 1m0s and 24h0m0s"},
		{"user, access to the user", user, map[string]string{"project_ids": "", "access": "user"}, "access=user is not supported"},
		{"user, writes to the user", user, map[string]string{"user_permissions": "read_user,create_ssh_key"}, "got create_ssh_key"},
		{"user, no permissions", user, map[string]string{"permissions": ""}, "'permissions' is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ct.ValidateConfig(credential.NewConfig(tc.base).WithAll(tc.extra), credential.SourceTypeGitLab)
			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestParseGitLabGranularScope(t *testing.T) {
	list := func(n int) string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = strconv.Itoa(i + 1)
		}
		return strings.Join(ids, ",")
	}

	for _, tc := range []struct {
		name   string
		config map[string]string
		want   *GitLabGranularScope
	}{
		{"projects and groups, sorted without duplicates",
			map[string]string{"permissions": " read_pipeline, read_job,read_job,", "project_ids": "42, 6,42", "group_ids": "5"},
			&GitLabGranularScope{Access: "selected_memberships", Permissions: []string{"read_job", "read_pipeline"}, ProjectIDs: []int64{6, 42}, GroupIDs: []int64{5}}},
		{"access named beside ids",
			map[string]string{"permissions": "read_job", "project_ids": "6", "access": "selected_memberships"},
			&GitLabGranularScope{Access: "selected_memberships", Permissions: []string{"read_job"}, ProjectIDs: []int64{6}}},
		{"all memberships and the user",
			map[string]string{"permissions": "read_job", "access": "all_memberships", "user_permissions": "read_user"},
			&GitLabGranularScope{Access: "all_memberships", Permissions: []string{"read_job"}, UserPermissions: []string{"read_user"}}},
		{"personal projects",
			map[string]string{"permissions": "read_job", "access": "personal_projects"},
			&GitLabGranularScope{Access: "personal_projects", Permissions: []string{"read_job"}}},
		{"user",
			map[string]string{"permissions": "read_user", "access": "user"},
			&GitLabGranularScope{Access: "user", Permissions: []string{"read_user"}}},
		{"duplicates do not count toward the limit",
			map[string]string{"permissions": strings.Repeat("read_job,", 101), "project_ids": "6"},
			&GitLabGranularScope{Access: "selected_memberships", Permissions: []string{"read_job"}, ProjectIDs: []int64{6}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseGitLabGranularScope(credential.NewConfig(tc.config))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	for _, tc := range []struct {
		name string
		// The config, on top of permissions=read_job and project_ids=6.
		config map[string]string
		want   string
	}{
		{"no permissions", map[string]string{"permissions": ""}, "'permissions' is required"},
		{"permissions name nothing", map[string]string{"permissions": " , "}, "'permissions' is set but names nothing"},
		{"permission with a hyphen", map[string]string{"permissions": "read-job"}, "must be a GitLab permission name"},
		{"permission too long", map[string]string{"permissions": strings.Repeat("a", 101)}, "must be a GitLab permission name"},
		{"may create tokens", map[string]string{"permissions": "read_job,create_personal_access_token"}, "must not include create_personal_access_token"},
		{"may rotate tokens", map[string]string{"user_permissions": "rotate_personal_access_token"}, "must not include rotate_personal_access_token"},
		{"may revoke tokens", map[string]string{"user_permissions": "revoke_personal_access_token"}, "must not include revoke_personal_access_token"},
		{"reaches nothing", map[string]string{"project_ids": ""}, "name what the token reaches"},
		{"selected without ids", map[string]string{"project_ids": "", "access": "selected_memberships"}, "name what the token reaches"},
		{"ids name nothing", map[string]string{"project_ids": ",", "access": "all_memberships"}, "'project_ids' is set but names nothing"},
		{"ids with wider access", map[string]string{"access": "all_memberships"}, "do not combine with access=all_memberships"},
		{"instance", map[string]string{"project_ids": "", "access": "instance"}, "'access' must be one of"},
		{"instance with ids", map[string]string{"access": "instance"}, "'access' must be one of"},
		{"user twice", map[string]string{"project_ids": "", "access": "user", "user_permissions": "read_user"}, "does not combine with access=user"},
		{"project path", map[string]string{"project_ids": "team/project"}, "must be a numeric id"},
		{"zero", map[string]string{"project_ids": "0"}, "must be a numeric id"},
		{"negative", map[string]string{"group_ids": "-5"}, "must be a numeric id"},
		{"leading zero", map[string]string{"project_ids": "06"}, "must be a numeric id"},
		{"plus sign", map[string]string{"project_ids": "+6"}, "must be a numeric id"},
		{"exponent", map[string]string{"project_ids": "1e+06"}, "must be a numeric id"},
		{"past int64", map[string]string{"project_ids": "9223372036854775808"}, "must be a numeric id"},
		{"too many", map[string]string{"project_ids": list(101)}, "names 101 entries, more than the 100 allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := credential.NewConfig(map[string]string{"permissions": "read_job", "project_ids": "6"}).WithAll(tc.config)
			_, err := ParseGitLabGranularScope(config)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestGitLabAccessTokenCredType_Parse(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()

	tests := []struct {
		name     string
		rawData  map[string]interface{}
		leaseTTL time.Duration
		leaseID  string
		wantErr  bool
		errMsg   string
	}{
		{
			name: "valid token with all fields",
			rawData: map[string]interface{}{
				"access_token": "glpat-xxxxxx",
				"token_id":     "42",
				"expires_at":   "2026-03-15",
				"scopes":       "api,read_api",
			},
			leaseTTL: 24 * time.Hour,
			leaseID:  "project_access_token:42:99",
			wantErr:  false,
		},
		{
			name: "valid token with minimal fields",
			rawData: map[string]interface{}{
				"access_token": "glpat-minimal",
			},
			leaseTTL: 1 * time.Hour,
			leaseID:  "lease-123",
			wantErr:  false,
		},
		{
			name:     "missing access_token",
			rawData:  map[string]interface{}{},
			leaseTTL: 1 * time.Hour,
			leaseID:  "lease-123",
			wantErr:  true,
			errMsg:   "missing or invalid access_token",
		},
		{
			name: "empty access_token",
			rawData: map[string]interface{}{
				"access_token": "",
			},
			leaseTTL: 1 * time.Hour,
			leaseID:  "lease-123",
			wantErr:  true,
			errMsg:   "missing or invalid access_token",
		},
		{
			name: "no lease (static token)",
			rawData: map[string]interface{}{
				"access_token": "glpat-static",
			},
			leaseTTL: 0,
			leaseID:  "",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cred, err := ct.Parse(tt.rawData, nil, tt.leaseTTL, tt.leaseID)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				require.NoError(t, err)
				assert.NotNil(t, cred)
				assert.Equal(t, credential.TypeGitLabAccessToken, cred.Type)
				assert.Equal(t, credential.CategoryAPI, cred.Category)
				assert.Equal(t, tt.leaseTTL, cred.LeaseTTL)
				assert.Equal(t, tt.leaseID, cred.LeaseID)
				assert.NotEmpty(t, cred.Data["access_token"])
				if tt.leaseID != "" {
					assert.True(t, cred.Revocable)
				} else {
					assert.False(t, cred.Revocable)
				}
			}
		})
	}
}

func TestGitLabAccessTokenCredType_Parse_OptionalFields(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()

	rawData := map[string]interface{}{
		"access_token": "glpat-test",
		"token_id":     "42",
		"expires_at":   "2026-03-15",
		"scopes":       "api,read_api",
	}

	cred, err := ct.Parse(rawData, nil, 24*time.Hour, "lease-1")
	require.NoError(t, err)

	assert.Equal(t, "glpat-test", cred.Data["access_token"])
	assert.Equal(t, "42", cred.Data["token_id"])
	assert.Equal(t, "2026-03-15", cred.Data["expires_at"])
	assert.Equal(t, "api,read_api", cred.Data["scopes"])
}

func TestGitLabAccessTokenCredType_Validate(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()

	tests := []struct {
		name    string
		cred    *credential.Credential
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid credential",
			cred: &credential.Credential{
				Type: credential.TypeGitLabAccessToken,
				Data: map[string]string{
					"access_token": "glpat-xxxxxx",
				},
			},
			wantErr: false,
		},
		{
			name: "wrong type",
			cred: &credential.Credential{
				Type: credential.TypeVaultToken,
				Data: map[string]string{
					"access_token": "glpat-xxxxxx",
				},
			},
			wantErr: true,
			errMsg:  "expected type gitlab_access_token",
		},
		{
			name: "missing access_token",
			cred: &credential.Credential{
				Type: credential.TypeGitLabAccessToken,
				Data: map[string]string{},
			},
			wantErr: true,
			errMsg:  "missing access_token",
		},
		{
			name: "empty access_token",
			cred: &credential.Credential{
				Type: credential.TypeGitLabAccessToken,
				Data: map[string]string{
					"access_token": "",
				},
			},
			wantErr: true,
			errMsg:  "missing access_token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ct.Validate(tt.cred)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGitLabAccessTokenCredType_RequiresSpecRotation(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()
	assert.False(t, ct.RequiresSpecRotation())
}

func TestGitLabAccessTokenCredType_SensitiveConfigFields(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()
	assert.Nil(t, ct.SensitiveConfigFields())
}

func TestGitLabAccessTokenCredType_FieldSchemas(t *testing.T) {
	ct := NewGitLabAccessTokenCredType()
	schemas := ct.FieldSchemas()

	assert.Contains(t, schemas, "access_token")
	assert.True(t, schemas["access_token"].Sensitive)
	assert.NotEmpty(t, schemas["access_token"].Description)

	assert.Contains(t, schemas, "token_id")
	assert.False(t, schemas["token_id"].Sensitive)

	assert.Contains(t, schemas, "expires_at")
	assert.False(t, schemas["expires_at"].Sensitive)

	assert.Contains(t, schemas, "scopes")
	assert.False(t, schemas["scopes"].Sensitive)
}
