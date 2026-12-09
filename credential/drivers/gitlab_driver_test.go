package drivers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/credential/types"
	"github.com/stephnangue/warden/helper/httputil"
	"github.com/stephnangue/warden/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestGitLabDriver creates a GitLabDriver suitable for unit testing (PAT mode)
func newTestGitLabDriver(patToken string) *GitLabDriver {
	return &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"auth_method":           "pat",
				"personal_access_token": patToken,
			}),
		},
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func TestGitLabDriverFactory_Type(t *testing.T) {
	factory := &GitLabDriverFactory{}
	assert.Equal(t, credential.SourceTypeGitLab, factory.Type())
}

func TestGitLabDriverFactory_SensitiveConfigFields(t *testing.T) {
	factory := &GitLabDriverFactory{}
	fields := factory.SensitiveConfigFields()
	assert.Contains(t, fields, "personal_access_token")
	assert.Contains(t, fields, "application_secret")
	assert.Len(t, fields, 2)
}

func TestGitLabDriverFactory_ValidateConfig(t *testing.T) {
	factory := &GitLabDriverFactory{}

	tests := []struct {
		name    string
		config  credential.Config
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid PAT config",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"auth_method":           "pat",
				"personal_access_token": "glpat-xxxxx",
			}),
			wantErr: false,
		},
		{
			name: "valid PAT config with default auth_method",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"personal_access_token": "glpat-xxxxx",
			}),
			wantErr: false,
		},
		{
			name: "valid OAuth2 config",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":     "https://gitlab.example.com",
				"auth_method":        "oauth2",
				"application_id":     "app-123",
				"application_secret": "secret-456",
			}),
			wantErr: false,
		},
		{
			name: "valid HTTP address",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":        "http://gitlab.local",
				"personal_access_token": "glpat-xxxxx",
			}),
			wantErr: false,
		},
		{
			name:    "missing gitlab_address",
			config:  credential.NewConfig(map[string]string{}),
			wantErr: true,
			errMsg:  "gitlab_address",
		},
		{
			name: "invalid gitlab_address scheme",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "ftp://gitlab.example.com",
			}),
			wantErr: true,
			errMsg:  "must use http:// or https://",
		},
		{
			name: "gitlab_address missing host",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://",
			}),
			wantErr: true,
			errMsg:  "must include a host",
		},
		{
			name: "PAT mode missing token",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "pat",
			}),
			wantErr: true,
			errMsg:  "personal_access_token",
		},
		{
			name: "OAuth2 mode missing application_id",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":     "https://gitlab.example.com",
				"auth_method":        "oauth2",
				"application_secret": "secret-456",
			}),
			wantErr: true,
			errMsg:  "application_id",
		},
		{
			name: "OAuth2 mode missing application_secret",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "oauth2",
				"application_id": "app-123",
			}),
			wantErr: true,
			errMsg:  "application_secret",
		},
		{
			name: "unsupported auth_method",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "ldap",
			}),
			wantErr: true,
			errMsg:  "must be one of",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := factory.ValidateConfig(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGitLabDriver_Type(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	assert.Equal(t, credential.SourceTypeGitLab, driver.Type())
}

func TestGitLabDriver_Cleanup(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	err := driver.Cleanup(context.Background())
	assert.NoError(t, err)
}

func TestGitLabDriver_Revoke_EmptyLeaseID(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	err := driver.Revoke(context.Background(), "")
	assert.NoError(t, err)
}

func TestGitLabDriver_Revoke_InvalidLeaseFormat(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	err := driver.Revoke(context.Background(), "invalid-format")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid lease ID format")
}

func TestGitLabDriver_Revoke_UnknownTokenType(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	err := driver.Revoke(context.Background(), "unknown_type:123:456")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown token type")
}

func TestGitLabDriver_MintCredential_UnsupportedMintMethod(t *testing.T) {
	driver := newTestGitLabDriver("test-token")

	spec := &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "invalid_method",
		}),
	}
	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mint_method 'invalid_method'")
}

func TestGitLabDriver_MintCredential_MissingMintMethod(t *testing.T) {
	driver := newTestGitLabDriver("test-token")

	spec := &credential.CredSpec{
		Name:   "test-spec",
		Type:   credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{}),
	}
	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported mint_method")
}

func TestGitLabDriver_SupportsRotation(t *testing.T) {
	tests := []struct {
		name       string
		authMethod string
		want       bool
	}{
		{"PAT mode supports rotation", "pat", true},
		{"OAuth2 mode supports rotation", "oauth2", true},
		{"default (PAT) supports rotation", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"personal_access_token": "test-token",
			}
			if tt.authMethod != "" {
				config["auth_method"] = tt.authMethod
			}
			driver := &GitLabDriver{
				credSource: &credential.CredSource{
					Type:   credential.SourceTypeGitLab,
					Config: credential.NewConfig(config),
				},
				httpClient: &http.Client{Timeout: 30 * time.Second},
			}
			assert.Equal(t, tt.want, driver.SupportsRotation())
		})
	}
}

func TestGitLabDriver_CleanupRotation_NoOp(t *testing.T) {
	driver := newTestGitLabDriver("test-token")
	err := driver.CleanupRotation(context.Background(), map[string]string{
		"old_token_id": "123",
	})
	assert.NoError(t, err)
}

func TestGitLabDriver_MintProjectAccessToken(t *testing.T) {
	// Set up mock server
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Contains(t, r.URL.Path, "/api/v4/projects/42/access_tokens")
		assert.Equal(t, "test-pat", r.Header.Get("PRIVATE-TOKEN"))

		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":    99,
			"token": "glpat-minted-token",
		})
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":  "project_access_token",
			"project_id":   "42",
			"token_name":   "warden-test",
			"scopes":       "api,read_api",
			"access_level": "30",
			"ttl":          "24h",
		}),
	}

	rawData, _, ttl, leaseID, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "glpat-minted-token", rawData["access_token"])
	assert.Equal(t, "99", rawData["token_id"])
	// Expiry is a date, so the lease runs to the first UTC midnight at or after the
	// requested 24h — at least the request, under a day more.
	assert.GreaterOrEqual(t, ttl, 24*time.Hour)
	assert.Less(t, ttl, 48*time.Hour)
	assert.Equal(t, "project_access_token:42:99", leaseID)
}

func TestGitLabDriver_MintGroupAccessToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Contains(t, r.URL.Path, "/api/v4/groups/mygroup/access_tokens")

		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id":    77,
			"token": "glpat-group-token",
		})
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":  "group_access_token",
			"group_id":     "mygroup",
			"token_name":   "warden-test",
			"scopes":       "api",
			"access_level": "40",
		}),
	}

	rawData, _, _, leaseID, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, "glpat-group-token", rawData["access_token"])
	assert.Equal(t, "77", rawData["token_id"])
	assert.Equal(t, "group_access_token:mygroup:77", leaseID)
}

// GitLab receives the number of the level the spec names, whichever of the two
// accepted forms it uses, and nothing at all for a value that is neither.
func TestGitLabDriver_AccessLevelSent(t *testing.T) {
	var sent []any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		sent = append(sent, body["access_level"])
		json.NewEncoder(w).Encode(map[string]any{"id": 1, "token": "glpat-minted"})
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	for _, method := range []string{"project_access_token", "group_access_token"} {
		for _, tc := range []struct {
			level string // "" leaves the key out
			want  []any
		}{
			{"guest", []any{10.0}},
			{"reporter", []any{20.0}},
			{"developer", []any{30.0}},
			{"maintainer", []any{40.0}},
			{"owner", []any{50.0}},
			{"10", []any{10.0}},
			{"50", []any{50.0}},
			{"", []any{30.0}},
			{"Guest", nil},
			{"1e+01", nil},
		} {
			t.Run(method+"/"+tc.level, func(t *testing.T) {
				sent = nil
				config := map[string]string{"mint_method": method, "project_id": "42", "group_id": "7"}
				if tc.level != "" {
					config["access_level"] = tc.level
				}
				_, _, _, _, err := driver.MintCredential(context.Background(), &credential.CredSpec{
					Name: "test-spec", Type: credential.TypeGitLabAccessToken, Config: credential.NewConfig(config),
				})
				assert.Equal(t, tc.want == nil, err != nil)
				assert.Equal(t, tc.want, sent)
			})
		}
	}
}

func TestGitLabDriver_Revoke_ProjectAccessToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "/api/v4/projects/42/access_tokens/99", r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	err := driver.Revoke(context.Background(), "project_access_token:42:99")
	assert.NoError(t, err)
}

// GitLab answers 404 naming the access token when the token no longer exists:
// that is ErrLeaseGone, which the manager counts as revoked. A 404 for the
// project the source cannot see says nothing about the token, and stays an error.
func TestGitLabDriver_Revoke_AlreadyGone(t *testing.T) {
	const project, personal = "project_access_token:42:99", "personal_access_token:self:99"
	for _, tc := range []struct {
		name     string
		leaseID  string
		body     string
		wantGone bool
	}{
		{"token not found", project, `{"message":"404 project Access Token Not Found"}`, true},
		{"token not found, older releases", project, `{"message":"404 Could not find project access token with token_id: 99 Not Found"}`, true},
		{"project not visible", project, `{"message":"404 Project Not Found"}`, false},
		{"project token, nothing named", project, `{"message":"404 Not found"}`, false},
		{"personal token not found", personal, `{"message":"404 Not found"}`, true},
		{"personal token, path not served", personal, `{"error":"404 Not Found"}`, false},
		{"personal token, not GitLab", personal, `<html>404 Not Found</html>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(tc.body))
			}))
			defer server.Close()

			driver := &GitLabDriver{
				credSource: &credential.CredSource{
					Type: credential.SourceTypeGitLab,
					Config: credential.NewConfig(map[string]string{
						"gitlab_address":        server.URL,
						"auth_method":           "pat",
						"personal_access_token": "test-pat",
					}),
				},
				httpClient: server.Client(),
			}

			err := driver.Revoke(context.Background(), tc.leaseID)
			require.Error(t, err)
			assert.Equal(t, tc.wantGone, errors.Is(err, credential.ErrLeaseGone))
		})
	}
}

func TestGitLabDriver_Revoke_GroupAccessToken(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "/api/v4/groups/mygroup/access_tokens/77", r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	err := driver.Revoke(context.Background(), "group_access_token:mygroup:77")
	assert.NoError(t, err)
}

// gitlabTransport answers the driver's requests in place of a server.
type gitlabTransport func(*http.Request) (*http.Response, error)

func (f gitlabTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func gitlabAnswer(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// An answer that names a token without carrying it fails the mint, and the token
// is deleted with the credentials that created it, even if the caller has gone.
func TestGitLabDriver_UnusableTokenIsDeleted(t *testing.T) {
	project := map[string]string{"mint_method": "project_access_token", "project_id": "team/app"}
	group := map[string]string{"mint_method": "group_access_token", "group_id": "7"}
	personal := map[string]string{"mint_method": "personal_access_token", "project_ids": "6", "permissions": "read_job"}

	tests := []struct {
		name        string
		spec        map[string]string
		chained     *gitlabChainedAuth
		answer      string
		deleteCode  int
		wantErr     string
		wantDeleted []string
	}{
		{"project, empty token", project, nil, `{"id":58,"token":""}`, 204, "empty token",
			[]string{"/api/v4/projects/team%2Fapp/access_tokens/58 glpat-inline"}},
		{"group, no token", group, nil, `{"id":58}`, 204, "empty token",
			[]string{"/api/v4/groups/7/access_tokens/58 glpat-inline"}},
		{"token of the wrong type", group, nil, `{"id":58,"token":1}`, 204, "failed to parse response",
			[]string{"/api/v4/groups/7/access_tokens/58 glpat-inline"}},
		{"chained source", project, &gitlabChainedAuth{secret: "glpat-chained"}, `{"id":58,"token":""}`, 204, "empty token",
			[]string{"/api/v4/projects/team%2Fapp/access_tokens/58 glpat-chained"}},
		{"personal, empty token", personal, nil, `{"id":58,"token":""}`, 204, "empty token",
			[]string{"/api/v4/personal_access_tokens/58 glpat-inline"}},
		{"personal, chained source", personal, &gitlabChainedAuth{secret: "glpat-chained"}, `{"id":58,"token":"t"}`, 204, "no granular_scopes",
			[]string{"/api/v4/personal_access_tokens/58 glpat-chained"}},
		{"delete refused", group, nil, `{"id":58,"token":""}`, 403, "empty token",
			[]string{"/api/v4/groups/7/access_tokens/58 glpat-inline"}},
		{"no id to delete", group, nil, `{"token":""}`, 204, "empty token", nil},
		{"not JSON", group, nil, `<html>`, 204, "failed to parse response", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var deleted []string
			driver := newTestGitLabDriver("glpat-inline")
			driver.httpClient = &http.Client{Transport: gitlabTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost {
					cancel()
					return gitlabAnswer(http.StatusCreated, tc.answer)
				}
				assert.Equal(t, http.MethodDelete, r.Method)
				assert.NoError(t, r.Context().Err(), "the delete outlives the caller")
				_, bounded := r.Context().Deadline()
				assert.True(t, bounded, "the delete has a deadline")
				deleted = append(deleted, r.URL.EscapedPath()+" "+r.Header.Get("PRIVATE-TOKEN"))
				return gitlabAnswer(tc.deleteCode, "")
			})}

			rawData, _, _, leaseID, err := driver.mint(ctx, &credential.CredSpec{Name: "s", Config: credential.NewConfig(tc.spec)}, tc.chained)
			assert.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, rawData)
			assert.Empty(t, leaseID)
			assert.Equal(t, tc.wantDeleted, deleted)
		})
	}
}

// A create GitLab may have run is not sent again, and the error says so. One it
// refused to run for now is.
func TestGitLabDriver_CreateIsNotReplayed(t *testing.T) {
	const mayHaveActed = "GitLab may still have acted on the request"
	created := func() (*http.Response, error) {
		return gitlabAnswer(http.StatusCreated, `{"id":58,"token":"glpat-new","granular_scopes":[{"access":"selected_memberships","permissions":["read_job"],"project_id":6}]}`)
	}

	tests := []struct {
		name        string
		first       func() (*http.Response, error)
		wantCreates int
		wantUnknown bool
	}{
		{"connection lost", func() (*http.Response, error) { return nil, errors.New("connection reset") }, 1, true},
		{"answer lost", func() (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{},
				Body: io.NopCloser(iotest.ErrReader(errors.New("connection reset")))}, nil
		}, 1, true},
		{"server error", func() (*http.Response, error) { return gitlabAnswer(http.StatusBadGateway, "") }, 1, true},
		{"refused", func() (*http.Response, error) { return gitlabAnswer(http.StatusForbidden, "") }, 1, false},
		{"rate limited", func() (*http.Response, error) { return gitlabAnswer(http.StatusTooManyRequests, "") }, 2, false},
	}
	for _, tc := range tests {
		for _, spec := range []map[string]string{
			{"mint_method": "project_access_token", "project_id": "42"},
			{"mint_method": "group_access_token", "group_id": "7"},
			{"mint_method": "personal_access_token", "project_ids": "6", "permissions": "read_job"},
		} {
			t.Run(tc.name+"/"+spec["mint_method"], func(t *testing.T) {
				t.Parallel()
				creates := 0
				driver := newTestGitLabDriver("glpat-inline")
				driver.httpClient = &http.Client{Transport: gitlabTransport(func(r *http.Request) (*http.Response, error) {
					assert.Equal(t, http.MethodPost, r.Method)
					if creates++; creates == 1 {
						return tc.first()
					}
					return created()
				})}

				rawData, _, _, _, err := driver.mint(t.Context(), &credential.CredSpec{Name: "s", Config: credential.NewConfig(spec)}, nil)
				assert.Equal(t, tc.wantCreates, creates)
				if tc.wantCreates > 1 {
					require.NoError(t, err)
					assert.Equal(t, "glpat-new", rawData["access_token"])
					return
				}
				require.Error(t, err)
				assert.Equal(t, tc.wantUnknown, strings.Contains(err.Error(), mayHaveActed), err.Error())
			})
		}
	}

	t.Run("oauth2 grant failed, nothing was sent", func(t *testing.T) {
		t.Parallel()
		driver := newTestGitLabDriver("")
		driver.credSource.Config = credential.NewConfig(map[string]string{
			"gitlab_address":     "https://gitlab.example.com",
			"auth_method":        "oauth2",
			"application_id":     "app",
			"application_secret": "secret",
		})
		driver.tokenCache = NewTokenCache()
		driver.httpClient = &http.Client{Transport: gitlabTransport(func(r *http.Request) (*http.Response, error) {
			assert.Equal(t, "/oauth/token", r.URL.Path)
			return nil, errors.New("connection reset")
		})}
		_, _, _, _, err := driver.mint(t.Context(), projectTokenSpec(), nil)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), mayHaveActed)
	})
}

// personalTokenSpec is a fine-grained token spec with extra config on top.
func personalTokenSpec(extra map[string]string) *credential.CredSpec {
	config := credential.NewConfig(map[string]string{
		"mint_method": "personal_access_token",
		"project_ids": "42,6",
		"permissions": "read_pipeline,read_job,read_job",
	})
	return &credential.CredSpec{Name: "ci-read", Type: credential.TypeGitLabAccessToken, Source: "gitlab-bot", Config: config.WithAll(extra)}
}

// A fine-grained token is asked for exactly as the spec says, and the metadata
// records what GitLab granted. An inline source gets a lease and a chained one
// does not.
func TestGitLabDriver_MintPersonalAccessToken(t *testing.T) {
	var gotAuth string
	var got map[string]interface{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/api/v4/user/personal_access_tokens", r.URL.Path)
		gotAuth, got = r.Header.Get("PRIVATE-TOKEN"), nil
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.WriteHeader(http.StatusCreated)
		// Project 42 is one the user cannot see.
		_, _ = w.Write([]byte(`{"id":58,"token":"glpat-fine","scopes":["granular"],"granular_scopes":[
			{"access":"selected_memberships","permissions":["read_job","read_pipeline"],"project_id":6,"group_id":null},
			{"access":"user","permissions":["read_user"],"project_id":null,"group_id":null}]}`))
	}))
	defer server.Close()

	spec := personalTokenSpec(map[string]string{"user_permissions": "read_user"})
	inline := newTestGitLabDriver("glpat-inline")
	inline.credSource.Config = inline.credSource.Config.With("gitlab_address", server.URL)
	inline.httpClient = server.Client()

	rawData, metadata, ttl, leaseID, err := inline.MintCredential(t.Context(), spec)
	require.NoError(t, err)
	assert.Equal(t, "glpat-inline", gotAuth)
	assert.Equal(t, "warden-ci-read", got["name"])
	assert.Equal(t, "Minted by Warden from credential spec ci-read on source gitlab-bot", got["description"])
	assert.Equal(t, []interface{}{
		map[string]interface{}{"access": "selected_memberships", "permissions": []interface{}{"read_job", "read_pipeline"}, "project_ids": []interface{}{6.0, 42.0}},
		map[string]interface{}{"access": "user", "permissions": []interface{}{"read_user"}},
	}, got["granular_scopes"])
	assert.NotContains(t, got, "scopes")
	assert.Equal(t, "glpat-fine", rawData["access_token"])
	assert.Equal(t, "58", rawData["token_id"], "the gateway refuses requests on this id")
	assert.Equal(t, got["expires_at"], rawData["expires_at"])
	assert.GreaterOrEqual(t, ttl, 24*time.Hour-time.Minute)
	assert.Equal(t, "personal_access_token:self:58", leaseID)
	assert.Equal(t, map[string]interface{}{
		"token_kind":       "personal_access_token",
		"token_id":         "58",
		"expires_at":       got["expires_at"],
		"access":           "selected_memberships",
		"permissions":      "read_job,read_pipeline",
		"project_ids":      "6",
		"user_permissions": "read_user",
	}, metadata)

	chained := newChainedGitLabDriver(server)
	spec = personalTokenSpec(map[string]string{"user_permissions": "read_user", "token_name": "ci bot"})
	_, _, _, leaseID, err = chained.MintFromSecret(t.Context(), spec, credential.SecretMaterial{Data: map[string]string{"pat": "glpat-chained"}})
	require.NoError(t, err)
	assert.Equal(t, "glpat-chained", gotAuth)
	assert.Equal(t, "ci bot", got["name"])
	assert.Empty(t, leaseID)
}

// What GitLab granted is checked against what the spec asks for. Less is accepted
// as long as a project or group is left.
func TestGitLabGrantedProjects(t *testing.T) {
	parse := func(config map[string]string) *types.GitLabGranularScope {
		scope, err := types.ParseGitLabGranularScope(credential.NewConfig(config))
		require.NoError(t, err)
		return scope
	}
	selected := parse(map[string]string{"permissions": "read_job,read_pipeline", "project_ids": "6,42", "group_ids": "5", "user_permissions": "read_user"})
	noUser := parse(map[string]string{"permissions": "read_job", "project_ids": "6"})
	all := parse(map[string]string{"permissions": "read_job", "access": "all_memberships"})
	user := parse(map[string]string{"permissions": "read_user", "access": "user"})

	for _, tc := range []struct {
		name         string
		asked        *types.GitLabGranularScope
		granted      string
		wantProjects []int64
		wantGroups   []int64
		wantErr      string
	}{
		{"everything", selected, `[
			{"access":"selected_memberships","permissions":["read_pipeline","read_job"],"project_id":42},
			{"access":"selected_memberships","permissions":["read_job"],"project_id":6,"group_id":null},
			{"access":"selected_memberships","permissions":["read_job"],"group_id":5},
			{"access":"user","permissions":["read_user"]}]`, []int64{6, 42}, []int64{5}, ""},
		{"one project left out", selected, `[{"access":"selected_memberships","permissions":["read_job"],"project_id":6}]`, []int64{6}, nil, ""},
		{"all memberships", all, `[{"access":"all_memberships","permissions":["read_job"]}]`, nil, nil, ""},
		{"user only", user, `[{"access":"user","permissions":["read_user"]}]`, nil, nil, ""},

		{"only the user permissions left", selected, `[{"access":"user","permissions":["read_user"]}]`, nil, nil, "can see none"},
		{"absent", selected, ``, nil, nil, "no granular_scopes"},
		{"null", selected, `null`, nil, nil, "no granular_scopes"},
		{"empty", selected, `[]`, nil, nil, "no granular_scopes"},
		{"another shape", selected, `{}`, nil, nil, "failed to parse"},
		{"another project", selected, `[{"access":"selected_memberships","permissions":["read_job"],"project_id":7}]`, nil, nil, "a project or group the spec does not ask for"},
		{"a project's id as a group", selected, `[{"access":"selected_memberships","permissions":["read_job"],"group_id":6}]`, nil, nil, "a project or group the spec does not ask for"},
		{"selected, but nothing named", selected, `[{"access":"selected_memberships","permissions":["read_job"]}]`, nil, nil, "a project or group the spec does not ask for"},
		{"another permission", selected, `[{"access":"selected_memberships","permissions":["read_job","push_code"],"project_id":6}]`, nil, nil, `permission "push_code"`},
		{"a user permission on a project", selected, `[{"access":"selected_memberships","permissions":["read_user"],"project_id":6}]`, nil, nil, `permission "read_user"`},
		{"a project permission on the user", selected, `[{"access":"user","permissions":["read_job"]}]`, nil, nil, `permission "read_job"`},
		{"wider access", selected, `[{"access":"all_memberships","permissions":["read_job"]}]`, nil, nil, `access "all_memberships"`},
		{"user access not asked for", noUser, `[{"access":"user","permissions":["read_job"]}]`, nil, nil, `access "user"`},
		{"instance", all, `[{"access":"instance","permissions":["read_job"]}]`, nil, nil, `access "instance"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			projects, groups, err := gitlabGrantedProjects(tc.asked, json.RawMessage(tc.granted))
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantProjects, projects)
			assert.Equal(t, tc.wantGroups, groups)
		})
	}
}

// A refused create says what GitLab's answer leaves out, and keeps its status.
func TestGitLabDriver_MintPersonalAccessToken_Refused(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		wantHint string
	}{
		{"unknown permission", 500, `{"message":"500 Internal Server Error"}`, "check the spec's permissions"},
		{"source holds less", 403, `{"message":"A granular token can only create tokens with equal or lesser permissions."}`, "only the permissions it holds"},
		{"nothing visible", 422, `{"message":"At least one granular scope must be provided"}`, "can see none"},
		{"another refusal", 403, `{"error":"insufficient_granular_scope"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driver := newTestGitLabDriver("glpat-inline")
			driver.httpClient = &http.Client{Transport: gitlabTransport(func(*http.Request) (*http.Response, error) {
				return gitlabAnswer(tc.status, tc.body)
			})}
			_, _, _, _, err := driver.MintCredential(t.Context(), personalTokenSpec(nil))
			require.ErrorContains(t, err, tc.body)
			assert.ErrorContains(t, err, tc.wantHint)
			assert.Equal(t, tc.wantHint == "", strings.HasSuffix(err.Error(), tc.body))
			var refused *httputil.StatusError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, tc.status, refused.Status)
		})
	}
}

// A source that cannot serve a fine-grained token is refused before any request.
func TestGitLabGranularSpecError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    map[string]string
		source  map[string]string
		wantErr string
	}{
		{"inline", map[string]string{"ttl": "720h"}, nil, ""},
		{"chained, default ttl", nil, map[string]string{"secret_spec": "pat"}, ""},
		{"chained, at the ceiling", map[string]string{"ttl": "24h"}, map[string]string{"secret_spec": "pat"}, ""},
		{"chained, over the ceiling", map[string]string{"ttl": "25h"}, map[string]string{"secret_spec": "pat"}, "exceeds the 24h0m0s ceiling"},
		{"oauth2", nil, map[string]string{"auth_method": "oauth2"}, "requires a gitlab source with auth_method=pat"},
		{"project token on oauth2", map[string]string{"mint_method": "project_access_token"}, map[string]string{"auth_method": "oauth2"}, ""},
		{"project token, chained and long", map[string]string{"mint_method": "project_access_token", "ttl": "720h"}, map[string]string{"secret_spec": "pat"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := personalTokenSpec(tc.spec)
			driver := newTestGitLabDriver("glpat-inline")
			driver.credSource.Config = driver.credSource.Config.WithAll(tc.source)
			err := GitLabGranularSpecError(spec.Config, driver.credSource.Config)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)

			driver.httpClient = &http.Client{Transport: gitlabTransport(func(*http.Request) (*http.Response, error) {
				t.Error("nothing is sent")
				return nil, errors.New("unexpected request")
			})}
			_, _, _, _, err = driver.mint(t.Context(), spec, nil)
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// A personal token is revoked by its number alone: any other id could name the
// source's own token.
func TestGitLabDriver_Revoke_PersonalAccessToken(t *testing.T) {
	var sent []string
	driver := newTestGitLabDriver("glpat-inline")
	driver.httpClient = &http.Client{Transport: gitlabTransport(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Method+" "+r.URL.EscapedPath())
		return gitlabAnswer(http.StatusNoContent, "")
	})}

	for _, id := range []string{"self", "", "0", "-58", "+58", "self.json", "58/rotate", "self:58"} {
		assert.ErrorContains(t, driver.Revoke(t.Context(), "personal_access_token:self:"+id), "invalid token ID", id)
	}
	assert.Empty(t, sent)

	require.NoError(t, driver.Revoke(t.Context(), "personal_access_token:self:58"))
	assert.Equal(t, []string{"DELETE /api/v4/personal_access_tokens/58"}, sent)
}

func TestGitLabTokenDescription(t *testing.T) {
	long := gitlabTokenDescription(&credential.CredSpec{Name: strings.Repeat("é", 200), Source: "gitlab-bot"})
	assert.LessOrEqual(t, len(long), gitlabMaxDescription)
	assert.True(t, utf8.ValidString(long))
}

func TestGitLabDriver_MintProjectAccessToken_APIError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"insufficient_scope"}`))
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":  "project_access_token",
			"project_id":   "42",
			"token_name":   "warden-test",
			"scopes":       "api",
			"access_level": "30",
		}),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create project access token")
}

func TestGitLabDriver_ConfigAccessors(t *testing.T) {
	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com/",
				"auth_method":           "pat",
				"personal_access_token": "glpat-test",
			}),
		},
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}

	// getGitLabAddress trims trailing slash
	assert.Equal(t, "https://gitlab.example.com", driver.getGitLabAddress())
	assert.Equal(t, "pat", driver.getAuthMethod())
	assert.Equal(t, "glpat-test", driver.getPAT())
}

func TestGitLabDriver_ConfigAccessors_Defaults(t *testing.T) {
	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type:   credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{}),
		},
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}

	assert.Equal(t, "", driver.getGitLabAddress())
	assert.Equal(t, "pat", driver.getAuthMethod()) // default
	assert.Equal(t, "", driver.getPAT())
}

func TestGitLabDriver_PrepareRotation_PAT_FastPath(t *testing.T) {
	callCount := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v4/personal_access_tokens/self":
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{"id": 10})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/personal_access_tokens/10/rotate":
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"id":    11,
				"token": "glpat-new-rotated-token",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "glpat-old-token",
			}),
		},
		httpClient: server.Client(),
	}

	before := driver.credSource.Config
	newConfig, cleanupConfig, activateAfter, err := driver.PrepareRotation(context.Background())
	require.NoError(t, err)
	assertRotationRewritesOnlyDeclared(t, &GitLabDriverFactory{}, false, before, newConfig)

	// GitLab rotate is atomic — must use fast path (no activation delay)
	assert.Equal(t, time.Duration(0), activateAfter, "GitLab PAT rotation must use activateAfter=0 (fast path)")
	assert.Equal(t, "glpat-new-rotated-token", newConfig["personal_access_token"])
	assert.Equal(t, "10", cleanupConfig["old_token_id"])
	assert.Equal(t, 2, callCount)

	// Eager update: driver config should already reflect the new token
	assert.Equal(t, "glpat-new-rotated-token", driver.credSource.Config.Get("personal_access_token"),
		"driver config must be eagerly updated since old token is already revoked")
}

// A rotated source token is given an expiry that outlasts the next rotation, or
// the rotation fails and the current token stays.
func TestGitLabDriver_PATRotationExpiry(t *testing.T) {
	const day = 24 * time.Hour
	in := func(d time.Duration) string {
		expiresAt, _ := tokenExpiry(time.Now(), d)
		return expiresAt
	}
	limit := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	limited := func(expiresAt string) (*http.Response, error) {
		if expiresAt > limit {
			return gitlabAnswer(http.StatusBadRequest, `{"message":"400 Bad request - Expiration date must be before `+limit+`"}`)
		}
		return gitlabAnswer(http.StatusOK, `{"id":11,"token":"glpat-new"}`)
	}
	unlimited := func(string) (*http.Response, error) {
		return gitlabAnswer(http.StatusOK, `{"id":11,"token":"glpat-new"}`)
	}

	tests := []struct {
		name        string
		minLifetime time.Duration
		self        int
		rotate      func(expiresAt string) (*http.Response, error)
		wantAsked   []string
		wantErr     string
	}{
		{"no period given", 0, 200, unlimited, []string{in(90 * day)}, ""},
		{"a week", 7 * day, 200, unlimited, []string{in(90 * day)}, ""},
		{"a long period", 99 * day, 200, unlimited, []string{in(200 * day)}, ""},
		{"longer than any token", 365 * day, 200, unlimited, nil, "set a shorter rotation_period"},
		{"GitLab allows less, enough", 20 * day, 200, limited, []string{in(90 * day), limit}, ""},
		{"GitLab allows less, not enough", 30 * day, 200, limited, []string{in(90 * day)}, "set a shorter rotation_period"},
		{"refused for another reason", 7 * day, 200, func(string) (*http.Response, error) {
			return gitlabAnswer(http.StatusBadRequest, `{"message":"400 Bad request - Token already revoked"}`)
		}, []string{in(90 * day)}, "Token already revoked"},
		{"answer lost", 7 * day, 200, func(string) (*http.Response, error) {
			return nil, errors.New("connection reset")
		}, []string{in(90 * day)}, "GitLab may still have acted on the request"},
		{"token already rotated away", 7 * day, 401, unlimited, nil, "failed to get current PAT info"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			driver := newTestGitLabDriver("glpat-old")
			driver.httpClient = &http.Client{Transport: gitlabTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet {
					return gitlabAnswer(tc.self, `{"id":10}`)
				}
				assert.Equal(t, "/api/v4/personal_access_tokens/10/rotate", r.URL.Path)
				assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
				var body map[string]string
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				asked = append(asked, body["expires_at"])
				return tc.rotate(body["expires_at"])
			})}

			newConfig, _, _, err := driver.PrepareRotationLasting(t.Context(), tc.minLifetime)
			assert.Equal(t, tc.wantAsked, asked)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				assert.Equal(t, "glpat-old", driver.getPAT())
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "glpat-new", newConfig["personal_access_token"])
		})
	}
}

func TestGitLabDriver_PrepareRotation_OAuth2_FastPath(t *testing.T) {
	callCount := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v4/applications/app-123/renew-secret":
			w.WriteHeader(http.StatusOK)
			json.NewEncoder(w).Encode(map[string]interface{}{
				"secret": "new-rotated-secret",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":     server.URL,
				"auth_method":        "oauth2",
				"application_id":     "app-123",
				"application_secret": "old-secret",
			}),
		},
		tokenCache: NewTokenCache(),
		httpClient: server.Client(),
	}

	// Pre-set a cached OAuth2 token so the driver can authenticate API calls without
	// the test server having to serve the grant. The key is the fingerprint of the
	// credentials the bearer was granted from, so it must be built the same way the
	// driver builds it.
	driver.tokenCache.Set(oauth2CacheKey("app-123", "old-secret"), "cached-bearer-token", time.Now().Add(1*time.Hour))

	before := driver.credSource.Config
	newConfig, cleanupConfig, activateAfter, err := driver.PrepareRotation(context.Background())
	require.NoError(t, err)
	assertRotationRewritesOnlyDeclared(t, &GitLabDriverFactory{}, false, before, newConfig)

	// GitLab renew-secret is atomic — must use fast path (no activation delay)
	assert.Equal(t, time.Duration(0), activateAfter, "GitLab OAuth2 rotation must use activateAfter=0 (fast path)")
	assert.Equal(t, "new-rotated-secret", newConfig["application_secret"])
	assert.Equal(t, "app-123", cleanupConfig["application_id"])
	assert.Equal(t, 1, callCount)

	// Eager update: driver config and OAuth2 cache should already be updated
	assert.Equal(t, "new-rotated-secret", driver.credSource.Config.Get("application_secret"),
		"driver config must be eagerly updated since old secret is already invalidated")
	// Token cache generation should be invalidated (internal state, can't easily test directly)
}

func TestGitLabTokenExpiry(t *testing.T) {
	// The API expresses expiry as a date and kills the token at midnight UTC on it,
	// so the granted lifetime always lands on a day boundary at or after now+ttl.
	tests := []struct {
		name        string
		now         time.Time
		ttl         time.Duration
		wantDate    string
		wantGranted time.Duration
	}{
		{
			name:        "deadline already on a boundary grants exactly the ttl",
			now:         time.Date(2026, 8, 24, 0, 0, 0, 0, time.UTC),
			ttl:         24 * time.Hour,
			wantDate:    "2026-08-25",
			wantGranted: 24 * time.Hour,
		},
		{
			name:        "mid-day deadline rounds up to the next boundary",
			now:         time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC),
			ttl:         24 * time.Hour,
			wantDate:    "2026-08-26",
			wantGranted: 39 * time.Hour,
		},
		{
			name:        "late-day mint still clears the requested ttl",
			now:         time.Date(2026, 8, 24, 23, 0, 0, 0, time.UTC),
			ttl:         24 * time.Hour,
			wantDate:    "2026-08-26",
			wantGranted: 25 * time.Hour,
		},
		{
			// Truncating instead of rounding up would name today's midnight, which
			// has already passed — a token dead on arrival.
			name:        "sub-day ttl lands on tomorrow, never a past boundary",
			now:         time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC),
			ttl:         time.Hour,
			wantDate:    "2026-08-25",
			wantGranted: 15 * time.Hour,
		},
		{
			name:        "multi-day ttl",
			now:         time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC),
			ttl:         72 * time.Hour,
			wantDate:    "2026-08-28",
			wantGranted: 87 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			date, granted := tokenExpiry(tt.now, tt.ttl)
			assert.Equal(t, tt.wantDate, date)
			assert.Equal(t, tt.wantGranted, granted)
		})
	}
}

func TestGitLabTokenExpiry_IgnoresServerTimezone(t *testing.T) {
	// Formatting in the server's local zone rather than UTC lands on the wrong day
	// for a server running ahead of UTC. Same instant, two zones, one answer.
	instant := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	ahead := instant.In(time.FixedZone("UTC+10", 10*60*60))
	behind := instant.In(time.FixedZone("UTC-7", -7*60*60))

	wantDate, wantGranted := tokenExpiry(instant, 24*time.Hour)

	for name, now := range map[string]time.Time{"ahead": ahead, "behind": behind} {
		t.Run(name, func(t *testing.T) {
			date, granted := tokenExpiry(now, 24*time.Hour)
			assert.Equal(t, wantDate, date)
			assert.Equal(t, wantGranted, granted)
		})
	}
}

func TestGitLabTokenExpiry_Invariants(t *testing.T) {
	// Across every mint hour and a spread of ttls: the token always outlives the
	// requested ttl, by under a day, and the date is always in the future.
	for hour := 0; hour < 24; hour++ {
		now := time.Date(2026, 8, 24, hour, 30, 0, 0, time.UTC)
		for _, ttl := range []time.Duration{time.Minute, time.Hour, 12 * time.Hour, 24 * time.Hour, 72 * time.Hour} {
			date, granted := tokenExpiry(now, ttl)

			assert.GreaterOrEqual(t, granted, ttl,
				"hour=%d ttl=%s: token must live at least the requested ttl", hour, ttl)
			assert.Less(t, granted, ttl+24*time.Hour,
				"hour=%d ttl=%s: overshoot must stay under a day", hour, ttl)

			parsed, err := time.ParseInLocation("2006-01-02", date, time.UTC)
			require.NoError(t, err)
			assert.True(t, parsed.After(now),
				"hour=%d ttl=%s: expiry %s must be in the future", hour, ttl, date)
		}
	}
}

func TestGitLabTokenExpiry_StaysInsideTheLifetimeLimit(t *testing.T) {
	// Rounding up must not push the request past the maximum lifetime the server
	// enforces: a ttl at the limit used to mint fine, and asking for a day more
	// would fail it outright.
	now := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)

	for _, ttl := range []time.Duration{maxTokenLifetime - time.Hour, maxTokenLifetime, maxTokenLifetime + 30*24*time.Hour} {
		t.Run(ttl.String(), func(t *testing.T) {
			date, granted := tokenExpiry(now, ttl)

			parsed, err := time.ParseInLocation("2006-01-02", date, time.UTC)
			require.NoError(t, err)
			assert.False(t, parsed.After(now.Add(maxTokenLifetime)),
				"expiry %s exceeds the limit %s", date, now.Add(maxTokenLifetime).Format("2006-01-02"))
			assert.True(t, parsed.After(now), "expiry %s must be in the future", date)
			assert.Equal(t, parsed.Sub(now), granted)
		})
	}
}

func TestGitLabGrantedExpiry(t *testing.T) {
	// The response's expires_at is authoritative: an instance with a shorter
	// maximum lifetime answers with a nearer date, and a lease derived from the
	// request would then outlive the token it names.
	now := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	const requested = "2026-08-26"
	requestedTTL := 39 * time.Hour

	tests := []struct {
		name        string
		granted     string
		wantDate    string
		wantGranted time.Duration
	}{
		{"server agrees", "2026-08-26", requested, requestedTTL},
		{"server says nothing", "", requested, requestedTTL},
		{"server clamps to a nearer date", "2026-08-25", "2026-08-25", 15 * time.Hour},
		{"server grants a later date", "2026-08-28", "2026-08-28", 87 * time.Hour},
		{"unparseable falls back to the request", "not-a-date", requested, requestedTTL},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			date, granted := grantedExpiry(now, requested, requestedTTL, tt.granted)
			assert.Equal(t, tt.wantDate, date)
			assert.Equal(t, tt.wantGranted, granted)
		})
	}
}

func TestGitLabDriver_MintHonoursServerExpiry(t *testing.T) {
	// End to end through a mint: a server that clamps the date must shorten the
	// lease and the reported expires_at with it, not leave the credential cached
	// past the point it stops working.
	clamped := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02")

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"id": 99, "token": "glpat-minted-token", "expires_at": clamped,
		})
	}))
	defer server.Close()

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":        server.URL,
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
		},
		httpClient: server.Client(),
	}

	spec := &credential.CredSpec{
		Name: "test-spec", Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method": "project_access_token", "project_id": "42",
			"token_name": "warden-test", "scopes": "api", "access_level": "30",
			// Long enough that the driver would have asked for a much later date.
			"ttl": "720h",
		}),
	}

	rawData, _, ttl, _, err := driver.MintCredential(context.Background(), spec)
	require.NoError(t, err)

	assert.Equal(t, clamped, rawData["expires_at"], "the server's date must be the one reported")
	assert.Less(t, ttl, 48*time.Hour, "the lease must follow the server's date, not the request")
	assert.Greater(t, ttl, time.Duration(0))
}

func TestGitLabDriverFactory_ValidateConfig_Chaining(t *testing.T) {
	factory := &GitLabDriverFactory{}

	tests := []struct {
		name    string
		config  credential.Config
		wantErr bool
		errMsg  string
	}{
		{
			name: "chained PAT source needs no inline token",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "pat",
				"secret_spec":    "gitlab-pat-from-vault",
				"secret_field":   "pat",
			}),
		},
		{
			name: "chained source accepts a cache ttl",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":   "https://gitlab.example.com",
				"secret_spec":      "gitlab-pat-from-vault",
				"secret_cache_ttl": "30m",
			}),
		},
		{
			name: "non-chained source still requires the inline token",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "pat",
			}),
			wantErr: true,
			errMsg:  "personal_access_token",
		},
		{
			name: "chaining plus an inline token leaves a secret at rest",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"auth_method":           "pat",
				"secret_spec":           "gitlab-pat-from-vault",
				"personal_access_token": "glpat-still-here",
			}),
			wantErr: true,
			errMsg:  "must be omitted when secret_spec is set",
		},
		{
			// A chained oauth2 source holds neither half: the referenced spec
			// supplies the pair.
			name: "oauth2 chained holding neither half",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "oauth2",
				"secret_spec":    "gitlab-app-secret",
			}),
			wantErr: false,
		},
		{
			name: "oauth2 chained but secret still inline",
			config: credential.NewConfig(map[string]string{
				"gitlab_address":     "https://gitlab.example.com",
				"auth_method":        "oauth2",
				"application_secret": "secret-456",
				"secret_spec":        "gitlab-app-secret",
			}),
			wantErr: true,
			errMsg:  "application_secret must be omitted when secret_spec is set",
		},
		{
			// The id follows the secret out of config. Keeping it would name one
			// application while presenting a secret fetched for another.
			name: "oauth2 chained but id still inline",
			config: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "oauth2",
				"application_id": "app-123",
				"secret_spec":    "gitlab-app-secret",
			}),
			wantErr: true,
			errMsg:  "application_id must be omitted when secret_spec is set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := factory.ValidateConfig(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestGitLabDriverFactory_Create_ChainedSkipsVerifyAuth(t *testing.T) {
	// A chained source has no token at construction time, so Create must not try to
	// authenticate — there is nothing to authenticate with until a request arrives.
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	log, _ := logger.NewGatedLogger(nil, logger.GatedWriterConfig{})
	factory := &GitLabDriverFactory{}
	driver, err := factory.Create(credential.NewConfig(map[string]string{
		"gitlab_address":  server.URL,
		"auth_method":     "pat",
		"secret_spec":     "gitlab-pat-from-vault",
		"tls_skip_verify": "true",
	}), log)

	require.NoError(t, err)
	require.NotNil(t, driver)
	assert.Zero(t, calls, "chained Create must not call the API")
}

func TestGitLabDriver_MintCredential_FailsClosedWhenChained(t *testing.T) {
	// The manager routes chained specs to MintFromSecret. Reaching MintCredential
	// means that routing was bypassed, so it must not fall through to an inline
	// token the source does not have.
	tests := []struct {
		name         string
		sourceConfig credential.Config
		specConfig   credential.Config
	}{
		{
			name: "secret_spec on the source",
			sourceConfig: credential.NewConfig(map[string]string{
				"gitlab_address": "https://gitlab.example.com",
				"auth_method":    "pat",
				"secret_spec":    "gitlab-pat-from-vault",
			}),
			specConfig: credential.NewConfig(map[string]string{"mint_method": "project_access_token", "project_id": "42"}),
		},
		{
			name: "secret_spec on the spec",
			sourceConfig: credential.NewConfig(map[string]string{
				"gitlab_address":        "https://gitlab.example.com",
				"auth_method":           "pat",
				"personal_access_token": "test-pat",
			}),
			specConfig: credential.NewConfig(map[string]string{
				"mint_method": "project_access_token",
				"project_id":  "42",
				"secret_spec": "gitlab-pat-from-vault",
			}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			driver := &GitLabDriver{
				credSource: &credential.CredSource{Type: credential.SourceTypeGitLab, Config: tt.sourceConfig},
				httpClient: &http.Client{Timeout: 30 * time.Second},
			}
			spec := &credential.CredSpec{Name: "test-spec", Type: credential.TypeGitLabAccessToken, Config: tt.specConfig}

			_, _, _, _, err := driver.MintCredential(context.Background(), spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must mint from fetched secret material")
		})
	}
}

// newChainedGitLabDriver builds a chained (secret_spec, no inline token) driver
// pointed at the given test server.
func newChainedGitLabDriver(server *httptest.Server) *GitLabDriver {
	return &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address": server.URL,
				"auth_method":    "pat",
				"secret_spec":    "gitlab-pat-from-vault",
			}),
		},
		httpClient: server.Client(),
	}
}

func projectTokenSpec() *credential.CredSpec {
	return &credential.CredSpec{
		Name: "test-spec",
		Type: credential.TypeGitLabAccessToken,
		Config: credential.NewConfig(map[string]string{
			"mint_method":  "project_access_token",
			"project_id":   "42",
			"token_name":   "warden-test",
			"scopes":       "api",
			"access_level": "30",
			"ttl":          "24h",
		}),
	}
}

func TestGitLabDriver_MintFromSecret(t *testing.T) {
	var gotToken string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("PRIVATE-TOKEN")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]interface{}{"id": 99, "token": "glpat-minted-token"})
	}))
	defer server.Close()

	tests := []struct {
		name      string
		material  credential.SecretMaterial
		wantToken string
	}{
		{
			name:      "resolved field",
			material:  credential.SecretMaterial{Data: map[string]string{"pat": "glpat-from-vault"}, Field: "pat"},
			wantToken: "glpat-from-vault",
		},
		{
			name:      "conventional key when no field resolved",
			material:  credential.SecretMaterial{Data: map[string]string{"personal_access_token": "glpat-conventional"}},
			wantToken: "glpat-conventional",
		},
		{
			name:      "short conventional key when no field resolved",
			material:  credential.SecretMaterial{Data: map[string]string{"pat": "glpat-short"}},
			wantToken: "glpat-short",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotToken = ""
			driver := newChainedGitLabDriver(server)

			rawData, _, ttl, leaseID, err := driver.MintFromSecret(context.Background(), projectTokenSpec(), tt.material)
			require.NoError(t, err)

			assert.Equal(t, tt.wantToken, gotToken, "fetched token must authenticate the mint")
			assert.Equal(t, "glpat-minted-token", rawData["access_token"])
			assert.GreaterOrEqual(t, ttl, 24*time.Hour)
			// Chained mints are leaseless: revocation runs with no caller and could
			// not re-fetch the token needed to authenticate the delete.
			assert.Empty(t, leaseID)
		})
	}
}

func TestGitLabDriver_MintFromSecret_Errors(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("must not reach the API without a token")
	}))
	defer server.Close()

	tests := []struct {
		name       string
		authMethod string
		material   credential.SecretMaterial
		errMsg     string
	}{
		{
			// A resolved-but-empty field is a misconfigured secret_field, not an
			// invitation to authenticate with some other value in the payload.
			name:     "resolved field is empty",
			material: credential.SecretMaterial{Data: map[string]string{"pat": "", "other": "glpat-wrong"}, Field: "pat"},
			errMsg:   `secret_field "pat" is empty or absent`,
		},
		{
			name:     "no field and no conventional key",
			material: credential.SecretMaterial{Data: map[string]string{"unexpected": "glpat-wrong"}},
			errMsg:   "no personal access token in fetched secret material",
		},
		{
			name:       "oauth2 resolved field is empty",
			authMethod: "oauth2",
			material:   credential.SecretMaterial{Data: map[string]string{"application_secret": "", "other": "wrong"}, Field: "application_secret"},
			errMsg:     `secret_field "application_secret" is empty or absent`,
		},
		{
			name:       "oauth2 with no field and no conventional key",
			authMethod: "oauth2",
			material:   credential.SecretMaterial{Data: map[string]string{"unexpected": "wrong"}},
			errMsg:     "no application secret in fetched secret material",
		},
		{
			name:       "auth_method drifted to something neither method understands",
			authMethod: "mtls",
			material:   credential.SecretMaterial{Data: map[string]string{"pat": "glpat-from-vault"}, Field: "pat"},
			errMsg:     "supports auth_method=pat or oauth2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			driver := newChainedGitLabDriver(server)
			if tt.authMethod != "" {
				driver.credSource.Config = driver.credSource.Config.With("auth_method", tt.authMethod)
			}

			_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(), tt.material)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errMsg)
		})
	}
}

func TestGitLabDriver_MintFromSecret_RejectedTokenIsRetryable(t *testing.T) {
	// A token rotated at its source goes stale in the chained-secret cache. Marking
	// the rejection lets the minting layer evict it and retry once, instead of
	// failing every request until the entry ages out.
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			defer server.Close()

			driver := newChainedGitLabDriver(server)
			material := credential.SecretMaterial{Data: map[string]string{"pat": "glpat-stale"}, Field: "pat"}

			_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(), material)
			require.Error(t, err)
			assert.ErrorIs(t, err, credential.ErrChainedSecretRejected)
		})
	}
}

func TestGitLabDriver_MintFromSecret_OtherFailuresAreNotRetryable(t *testing.T) {
	// Only an authentication rejection implicates the fetched token. A 404 means the
	// project is wrong; evicting and refetching would not help.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	driver := newChainedGitLabDriver(server)
	material := credential.SecretMaterial{Data: map[string]string{"pat": "glpat-fine"}, Field: "pat"}

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(), material)
	require.Error(t, err)
	assert.NotErrorIs(t, err, credential.ErrChainedSecretRejected)
}

func TestGitLabDriver_SupportsRotation_ChainedSourceOwnsNothing(t *testing.T) {
	for _, authMethod := range []string{"pat", "oauth2"} {
		t.Run(authMethod, func(t *testing.T) {
			driver := &GitLabDriver{
				credSource: &credential.CredSource{
					Type: credential.SourceTypeGitLab,
					Config: credential.NewConfig(map[string]string{
						"gitlab_address": "https://gitlab.example.com",
						"auth_method":    authMethod,
						"secret_spec":    "gitlab-pat-from-vault",
					}),
				},
				httpClient: &http.Client{Timeout: 30 * time.Second},
			}
			assert.False(t, driver.SupportsRotation())
		})
	}
}

// --- oauth2 credential chaining ---

// gitlabOAuth2Fake stands in for the GitLab instance across the oauth2 chaining
// tests: it grants a bearer per application secret and accepts that bearer on the
// mint. Both halves are swappable so a test can rotate the secret mid-run, and both
// call counts are recorded because the point of most of these tests is how many
// grants happened.
type gitlabOAuth2Fake struct {
	mu sync.Mutex

	acceptedSecret  string
	bearerForSecret map[string]string

	grantSecrets []string // client_secret seen on each /oauth/token call
	grantIDs     []string // client_id seen on each /oauth/token call
	mintBearers  []string // Authorization seen on each mint call
	mintStatus   int      // when non-zero, the status the mint answers instead of 200
}

func newGitLabOAuth2Fake(acceptedSecret, bearer string) *gitlabOAuth2Fake {
	return &gitlabOAuth2Fake{
		acceptedSecret:  acceptedSecret,
		bearerForSecret: map[string]string{acceptedSecret: bearer},
	}
}

func (f *gitlabOAuth2Fake) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		switch {
		case r.URL.Path == "/oauth/token":
			require.NoError(t, r.ParseForm())
			assert.Equal(t, "client_credentials", r.Form.Get("grant_type"))
			secret := r.Form.Get("client_secret")
			f.grantSecrets = append(f.grantSecrets, secret)
			f.grantIDs = append(f.grantIDs, r.Form.Get("client_id"))

			if secret != f.acceptedSecret {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]interface{}{"error": "invalid_client"})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token": f.bearerForSecret[secret],
				"token_type":   "bearer",
				"expires_in":   7200,
			})

		default:
			f.mintBearers = append(f.mintBearers, r.Header.Get("Authorization"))
			if f.mintStatus != 0 {
				w.WriteHeader(f.mintStatus)
				json.NewEncoder(w).Encode(map[string]interface{}{"message": "401 Unauthorized"})
				return
			}
			if got, want := r.Header.Get("Authorization"), "Bearer "+f.bearerForSecret[f.acceptedSecret]; got != want {
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]interface{}{"message": "401 Unauthorized"})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"id": 99, "token": "glpat-minted-token"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// rotate swaps the secret the fake accepts and the bearer it grants for it,
// standing in for the secret being rotated wherever it is held.
func (f *gitlabOAuth2Fake) rotate(secret, bearer string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acceptedSecret = secret
	f.bearerForSecret[secret] = bearer
}

func (f *gitlabOAuth2Fake) snapshot() (grants []string, mints []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.grantSecrets...), append([]string(nil), f.mintBearers...)
}

func (f *gitlabOAuth2Fake) grantClientIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.grantIDs...)
}

// A chained oauth2 source carries neither half of the client credential — config
// validation refuses both — so the fixture holds no application_id either.
func newChainedOAuth2GitLabDriver(server *httptest.Server) *GitLabDriver {
	return &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address": server.URL,
				"auth_method":    "oauth2",
				"secret_spec":    "gitlab-app-secret",
			}),
		},
		tokenCache: NewTokenCache(),
		httpClient: server.Client(),
	}
}

// chainedPair is the payload a chained oauth2 source expects: both halves together.
func chainedPair(applicationID, secret string) credential.SecretMaterial {
	return credential.SecretMaterial{Data: map[string]string{
		"application_id":     applicationID,
		"application_secret": secret,
	}}
}

func TestGitLabDriver_MintFromSecret_OAuth2_ChainedSecretReachesGrant(t *testing.T) {
	fake := newGitLabOAuth2Fake("app-secret-from-store", "bearer-for-store-secret")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	rawData, _, ttl, leaseID, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
		chainedPair("app-123", "app-secret-from-store"))
	require.NoError(t, err)

	grants, mints := fake.snapshot()
	require.Len(t, grants, 1, "the mint must be preceded by exactly one grant")
	assert.Equal(t, "app-secret-from-store", grants[0],
		"the grant must carry the chained secret, which appears in no config")
	require.Len(t, mints, 1)
	assert.Equal(t, "Bearer bearer-for-store-secret", mints[0])

	assert.Equal(t, "glpat-minted-token", rawData["access_token"])
	assert.GreaterOrEqual(t, ttl, 24*time.Hour)
	assert.Empty(t, leaseID, "a chained mint is leaseless: it has no secret of its own to revoke with")
}

func TestGitLabDriver_OAuth2CacheKeyIsolation(t *testing.T) {
	// The bearer cache is keyed by the credentials it was granted from. Two callers
	// whose chained secret resolves differently must each get their own grant —
	// under a single fixed key the second would be served the first's bearer.
	fake := newGitLabOAuth2Fake("secret-a", "bearer-a")
	fake.bearerForSecret["secret-b"] = "bearer-b"
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	mintWith := func(secret string) error {
		_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
			chainedPair("app-123", secret))
		return err
	}

	require.NoError(t, mintWith("secret-a"))

	// Same secret again: this one must be served from cache.
	require.NoError(t, mintWith("secret-a"))
	grants, _ := fake.snapshot()
	assert.Len(t, grants, 1, "a repeated secret must reuse the cached bearer")

	// A different secret must not reuse it. Accept it upstream so the mint succeeds
	// and the bearer it carried can be inspected.
	fake.rotate("secret-b", "bearer-b")
	require.NoError(t, mintWith("secret-b"))

	grants, mints := fake.snapshot()
	require.Len(t, grants, 2, "a different secret must trigger its own grant")
	assert.Equal(t, []string{"secret-a", "secret-b"}, grants)
	require.Len(t, mints, 3)
	assert.Equal(t, "Bearer bearer-b", mints[2], "the second caller must not be served the first's bearer")
}

func TestGitLabDriver_OAuth2ChainedSecretRejectionIsRetryable(t *testing.T) {
	// A secret rotated where it is held goes stale in the chained-secret cache. The
	// token endpoint is where that surfaces in oauth2 mode — one call earlier than
	// in pat mode — so the marking has to happen there for the minting layer to
	// evict and retry.
	fake := newGitLabOAuth2Fake("current-secret", "bearer-current")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
		chainedPair("app-123", "stale-secret"))
	require.Error(t, err)
	assert.ErrorIs(t, err, credential.ErrChainedSecretRejected)
}

func TestGitLabDriver_OAuth2InlineSecretRejectionIsNotRetryable(t *testing.T) {
	// An inline source owns its secret: nothing upstream can refetch a fresher one,
	// so marking the error would buy a pointless retry of the same credentials.
	fake := newGitLabOAuth2Fake("current-secret", "bearer-current")
	server := fake.server(t)

	driver := &GitLabDriver{
		credSource: &credential.CredSource{
			Type: credential.SourceTypeGitLab,
			Config: credential.NewConfig(map[string]string{
				"gitlab_address":     server.URL,
				"auth_method":        "oauth2",
				"application_id":     "app-123",
				"application_secret": "stale-secret",
			}),
		},
		tokenCache: NewTokenCache(),
		httpClient: server.Client(),
	}

	_, _, _, _, err := driver.MintCredential(context.Background(), projectTokenSpec())
	require.Error(t, err)
	assert.NotErrorIs(t, err, credential.ErrChainedSecretRejected)
}

func TestGitLabDriver_OAuth2BearerEvictedOnUnauthorized(t *testing.T) {
	// A bearer the upstream refuses must not stay cached: the minting layer's one
	// retry would replay it and fail identically, and an inline source would keep
	// failing until the bearer expired on its own.
	fake := newGitLabOAuth2Fake("app-secret", "bearer-one")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	material := chainedPair("app-123", "app-secret")

	// First mint: grant succeeds and caches a bearer with a long expiry, but the
	// upstream refuses it — as it would for a bearer revoked out of band.
	fake.mu.Lock()
	fake.mintStatus = http.StatusUnauthorized
	fake.mu.Unlock()

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(), material)
	require.Error(t, err)
	assert.ErrorIs(t, err, credential.ErrChainedSecretRejected)

	// Second mint with the same secret: the cached bearer is gone, so this must
	// re-grant rather than reuse it.
	fake.mu.Lock()
	fake.mintStatus = 0
	fake.mu.Unlock()

	_, _, _, _, err = driver.MintFromSecret(context.Background(), projectTokenSpec(), material)
	require.NoError(t, err)

	grants, _ := fake.snapshot()
	assert.Len(t, grants, 2, "the refused bearer must have been evicted, forcing a fresh grant")
}

func TestGitLabOAuth2CacheKey(t *testing.T) {
	// The key must separate every distinct pair, including pairs that would collide
	// if the two fields were simply concatenated.
	assert.Equal(t, oauth2CacheKey("app", "secret"), oauth2CacheKey("app", "secret"))
	assert.NotEqual(t, oauth2CacheKey("app", "secret"), oauth2CacheKey("app", "other"))
	assert.NotEqual(t, oauth2CacheKey("app", "secret"), oauth2CacheKey("other", "secret"))
	assert.NotEqual(t, oauth2CacheKey("ab", "c"), oauth2CacheKey("a", "bc"))

	assert.NotContains(t, oauth2CacheKey("app", "secret"), "secret", "the raw secret must not sit in the key")
}

// --- the client id travels with its secret ---

// TestGitLabDriver_OAuth2_ChainedPairReachesGrant is what carrying the id in the
// payload is for: the grant presents a client identity that appears in no config at
// all, so one source and one spec can front many applications.
func TestGitLabDriver_OAuth2_ChainedPairReachesGrant(t *testing.T) {
	fake := newGitLabOAuth2Fake("secret-from-store", "bearer-for-store")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
		chainedPair("app-from-store", "secret-from-store"))
	require.NoError(t, err)

	grants, _ := fake.snapshot()
	require.Len(t, grants, 1)
	assert.Equal(t, "secret-from-store", grants[0])
	assert.Equal(t, []string{"app-from-store"}, fake.grantClientIDs(),
		"the grant must present the payload's id; the source holds none")
}

// Two applications over one source and one spec — the arrangement the pair-in-payload
// design exists to allow. Their bearers must not be shared: the cache key covers both
// halves, so a differing id alone is enough to separate them.
func TestGitLabDriver_OAuth2_DistinctClientsDoNotShareABearer(t *testing.T) {
	fake := newGitLabOAuth2Fake("shared-secret", "bearer-a")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	mintAs := func(appID string) error {
		_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
			chainedPair(appID, "shared-secret"))
		return err
	}

	require.NoError(t, mintAs("app-one"))
	require.NoError(t, mintAs("app-one"))
	grants, _ := fake.snapshot()
	assert.Len(t, grants, 1, "the same pair must reuse the cached bearer")

	require.NoError(t, mintAs("app-two"))
	assert.Equal(t, []string{"app-one", "app-two"}, fake.grantClientIDs(),
		"a different application must grant its own bearer even when the secret matches")
}

// The id has nowhere to fall back to, so a payload without one is a broken payload —
// caught before any request rather than surfacing as an opaque invalid_client.
func TestGitLabDriver_OAuth2_PayloadWithoutAnIDFailsBeforeAnyRequest(t *testing.T) {
	fake := newGitLabOAuth2Fake("secret", "bearer")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	for _, tc := range []struct {
		name string
		data map[string]string
	}{
		{"id absent", map[string]string{"application_secret": "secret"}},
		{"id present but empty", map[string]string{"application_secret": "secret", "application_id": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
				credential.SecretMaterial{Data: tc.data})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "no application id in fetched secret material")

			grants, _ := fake.snapshot()
			assert.Empty(t, grants, "a payload missing the id must not reach the token endpoint")
		})
	}
}

// client_id is accepted as the conventional alternative, mirroring client_secret.
func TestGitLabDriver_OAuth2_ClientIDIsAConventionalAlternative(t *testing.T) {
	fake := newGitLabOAuth2Fake("s", "b")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
		credential.SecretMaterial{Data: map[string]string{"client_id": "app-alt", "client_secret": "s"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"app-alt"}, fake.grantClientIDs())
}

// A payload carrying both conventional names is ambiguous, and the order the driver
// tries them decides which application it authenticates as — so pin it rather than
// leave a silent grant-as-the-wrong-client available to a reordering.
func TestGitLabDriver_OAuth2_ConventionalKeyPrecedence(t *testing.T) {
	fake := newGitLabOAuth2Fake("secret-preferred", "bearer")
	driver := newChainedOAuth2GitLabDriver(fake.server(t))

	_, _, _, _, err := driver.MintFromSecret(context.Background(), projectTokenSpec(),
		credential.SecretMaterial{Data: map[string]string{
			"application_id":     "app-preferred",
			"client_id":          "app-fallback",
			"application_secret": "secret-preferred",
			"client_secret":      "secret-fallback",
		}})
	require.NoError(t, err)

	grants, _ := fake.snapshot()
	assert.Equal(t, []string{"secret-preferred"}, grants, "application_secret precedes client_secret")
	assert.Equal(t, []string{"app-preferred"}, fake.grantClientIDs(), "application_id precedes client_id")
}
