package forgejo

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithGitSuffix(t *testing.T) {
	for target, want := range map[string]string{
		"/acme/new/info/refs?service=git-upload-pack":     "/acme/new.git/info/refs?service=git-upload-pack",
		"/acme/new/git-upload-pack":                       "/acme/new.git/git-upload-pack",
		"/acme/new/git-receive-pack":                      "/acme/new.git/git-receive-pack",
		"/acme/new.git/info/refs?service=git-upload-pack": "/acme/new.git/info/refs?service=git-upload-pack",
		"/acme/new": "/acme/new",
		"/api/v1/repos/acme/new/contents/info/refs":    "/api/v1/repos/acme/new/contents/info/refs",
		"/api/v1/repos/acme/new?ref=x/git-upload-pack": "/api/v1/repos/acme/new?ref=x/git-upload-pack",
		"/api/v1/info/refs":                            "/api/v1/info/refs",
		"/":                                            "/", "": "",
	} {
		got, changed := withGitSuffix(target)
		assert.Equal(t, want, got)
		assert.Equal(t, want != target, changed, target)
	}
}

// Forgejo names itself in two ways: its Link header with the address it is
// configured with, and the redirect of a renamed owner or repository with a path
// alone. Both come back on the gateway, on every method and with no credential
// too, as Git's first request has none.
func TestGateway_Links(t *testing.T) {
	const (
		external = "https://git.example.com/forge"
		gateway  = "https://warden.example.com/v1/forgejo/role/dev/gateway"
		link     = `<` + external + `/api/v1/repos/acme/widgets/issues?page=2>; rel="next",<https://other.example.com/x>; rel="last"`
		git      = "acme/old.git/info/refs?service=git-upload-pack"
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "br", r.Header.Get("Accept-Encoding"), "no body is read")
		path, renamed := strings.CutPrefix(r.URL.RequestURI(), "/forge/")
		require.True(t, renamed)
		if strings.Contains(path, "acme/old") {
			// For a renamed repository, Forgejo drops the .git of a Git request.
			path = strings.Replace(path, "acme/old.git/", "acme/old/", 1)
			w.Header().Set("Location", "/forge/"+strings.Replace(path, "acme/old", "acme/new", 1))
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Link", link)
	}))
	defer upstream.Close()

	for _, tc := range []struct {
		name, method, target string
		off                  bool
		header, want         string
	}{
		{"paging", "GET", "api/v1/repos/acme/widgets/issues", false, "Link",
			`<` + gateway + `/api/v1/repos/acme/widgets/issues?page=2>; rel="next",<https://other.example.com/x>; rel="last"`},
		{"a renamed repository", "GET", "api/v1/repos/acme/old/issues?state=open", false, "Location", gateway + "/api/v1/repos/acme/new/issues?state=open"},
		{"a write to one", "POST", "api/v1/repos/acme/old/issues", false, "Location", gateway + "/api/v1/repos/acme/new/issues"},
		{"Git on one", "GET", git, false, "Location", gateway + "/acme/new.git/info/refs?service=git-upload-pack"},
		{"paging, turned off", "GET", "api/v1/repos/acme/widgets/issues", true, "Link", link},
		{"a redirect, turned off", "GET", "api/v1/repos/acme/old", true, "Location", "/forge/api/v1/repos/acme/new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := newBackend(t, map[string]any{
				"forgejo_url": upstream.URL + "/forge", "forgejo_external_url": external, "rewrite_links": !tc.off,
				"auto_auth_path": "auth/jwt/", "tls_skip_verify": true,
			})
			require.NoError(t, err)
			path, _, _ := strings.Cut(tc.target, "?")
			for _, anonymous := range []bool{false, true} {
				if anonymous && tc.target != git {
					continue
				}
				r := httptest.NewRequest(tc.method, "/v1/forgejo/gateway/"+tc.target, nil)
				r.Header.Set("Accept-Encoding", "br")
				req := &logical.Request{
					Path: "gateway/" + path, MountPoint: "forgejo/", AuditPath: "role/dev/gateway/" + path,
					HTTPRequest: r, ResponseWriter: httptest.NewRecorder(), Streamed: true, StreamUnauthenticated: anonymous,
				}
				if !anonymous {
					req.Credential = &credential.Credential{Type: credential.TypeAPIKey, Data: map[string]string{"api_key": "secret"}}
				}
				_, err := b.HandleRequest(t.Context(), req)
				require.NoError(t, err)
				assert.Equal(t, tc.want, req.ResponseWriter.Header().Get(tc.header), "without a credential: %v", anonymous)
			}
		})
	}
}
