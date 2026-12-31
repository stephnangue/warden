package httpproxy

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

const linkPrefix = "https://warden.example.com/v1/gitlab/role/reviewer/gateway"

// testLinks rewrites as the gitlab provider does.
var testLinks = &LinkRewriter{APIPrefix: "/api/v4/", ExternalURLKey: "gitlab_external_url"}

func rewritten(t *testing.T, base string, header http.Header) http.Header {
	t.Helper()
	resp := &http.Response{StatusCode: http.StatusOK, Header: header}
	assert.NoError(t, testLinks.Rewrite(resp, RewriteContext{Prefix: linkPrefix, UpstreamBase: base}))
	return resp.Header
}

func TestLinkRewriter_Rewrite(t *testing.T) {
	t.Run("offset paging", func(t *testing.T) {
		h := rewritten(t, "https://gitlab.example.com", http.Header{"Link": {
			`<https://gitlab.example.com/api/v4/projects/team%2Fproject/issues?page=2&per_page=2>; rel="next", <https://gitlab.example.com/api/v4/projects/team%2Fproject/issues?page=1&per_page=2>; rel="first"`,
		}})
		assert.Equal(t, `<`+linkPrefix+`/api/v4/projects/team%2Fproject/issues?page=2&per_page=2>; rel="next", <`+linkPrefix+`/api/v4/projects/team%2Fproject/issues?page=1&per_page=2>; rel="first"`, h.Get("Link"))
	})
	t.Run("relative URL root drops out", func(t *testing.T) {
		h := rewritten(t, "https://forge.example.com/gitlab/", http.Header{"Link": {`<https://forge.example.com/gitlab/api/v4/projects?page=2>; rel="next"`}})
		assert.Equal(t, `<`+linkPrefix+`/api/v4/projects?page=2>; rel="next"`, h.Get("Link"))
	})
	t.Run("host letter case", func(t *testing.T) {
		h := rewritten(t, "https://gitlab.example.com", http.Header{"Link": {`<https://GitLab.Example.com/api/v4/projects?page=2>; rel="next"`}})
		assert.Equal(t, `<`+linkPrefix+`/api/v4/projects?page=2>; rel="next"`, h.Get("Link"))
	})
	t.Run("another origin is left beside one rewritten", func(t *testing.T) {
		h := rewritten(t, "https://gitlab.example.com", http.Header{"Link": {`<https://other.example.com/api/v4/x>; rel="a", <https://gitlab.example.com/api/v4/y>; rel="b"`}})
		assert.Equal(t, `<https://other.example.com/api/v4/x>; rel="a", <`+linkPrefix+`/api/v4/y>; rel="b"`, h.Get("Link"))
	})
	t.Run("outside the REST API or the root is left alone", func(t *testing.T) {
		for _, link := range []string{
			`<https://gitlab.example.com/admin>; rel="next"`,
			`<https://gitlab.example.com/api/v4>; rel="next"`,
			`<https://gitlab.example.com.evil/api/v4/x>; rel="next"`,
		} {
			assert.Equal(t, link, rewritten(t, "https://gitlab.example.com", http.Header{"Link": {link}}).Get("Link"))
		}
		link := `<https://forge.example.com/api/v4/x>; rel="next"`
		assert.Equal(t, link, rewritten(t, "https://forge.example.com/gitlab", http.Header{"Link": {link}}).Get("Link"))
	})
	t.Run("malformed is left as it was", func(t *testing.T) {
		for _, link := range []string{`<https://gitlab.example.com/api/v4/x; rel="next"`, `broken`, `; title="<https://gitlab.example.com/api/v4/x>"`} {
			assert.Equal(t, link, rewritten(t, "https://gitlab.example.com", http.Header{"Link": {link}}).Get("Link"))
		}
	})
	t.Run("moved project Location", func(t *testing.T) {
		h := rewritten(t, "https://gitlab.example.com", http.Header{"Location": {"https://gitlab.example.com/api/v4/projects/42"}})
		assert.Equal(t, linkPrefix+"/api/v4/projects/42", h.Get("Location"))
	})
	t.Run("object storage Location passes", func(t *testing.T) {
		loc := "https://bucket.s3.amazonaws.com/artifacts/x?X-Amz-Signature=y"
		assert.Equal(t, loc, rewritten(t, "https://gitlab.example.com", http.Header{"Location": {loc}}).Get("Location"))
	})
	t.Run("no prefix leaves everything", func(t *testing.T) {
		link := `<https://gitlab.example.com/api/v4/x>; rel="next"`
		resp := &http.Response{Header: http.Header{"Link": {link}}}
		assert.NoError(t, testLinks.Rewrite(resp, RewriteContext{UpstreamBase: "https://gitlab.example.com"}))
		assert.Equal(t, link, resp.Header.Get("Link"))
	})

	// Warden reaches GitLab at an internal address; GitLab writes its
	// external_url in links and the request's host in a Location.
	external := func(ext string, header http.Header) http.Header {
		t.Helper()
		resp := &http.Response{StatusCode: http.StatusOK, Header: header}
		assert.NoError(t, testLinks.Rewrite(resp, RewriteContext{
			Prefix: linkPrefix, UpstreamBase: "http://10.0.0.5:8929", State: map[string]any{"gitlab_external_url": ext},
		}))
		return resp.Header
	}
	t.Run("a link under gitlab_external_url", func(t *testing.T) {
		h := external("https://gitlab.example.com", http.Header{"Link": {
			`<https://gitlab.example.com/api/v4/projects?page=2>; rel="next", <http://10.0.0.5:8929/api/v4/projects?page=1>; rel="first", <https://other.example.com/api/v4/x>; rel="last"`,
		}})
		assert.Equal(t, `<`+linkPrefix+`/api/v4/projects?page=2>; rel="next", <`+linkPrefix+`/api/v4/projects?page=1>; rel="first", <https://other.example.com/api/v4/x>; rel="last"`, h.Get("Link"))
	})
	t.Run("a Location under gitlab_address beside it", func(t *testing.T) {
		h := external("https://gitlab.example.com", http.Header{"Location": {"http://10.0.0.5:8929/api/v4/projects/42"}})
		assert.Equal(t, linkPrefix+"/api/v4/projects/42", h.Get("Location"))
	})
	t.Run("gitlab_external_url with a relative URL root", func(t *testing.T) {
		h := external("https://forge.example.com/gitlab", http.Header{"Link": {`<https://forge.example.com/gitlab/api/v4/projects?page=2>; rel="next"`}})
		assert.Equal(t, `<`+linkPrefix+`/api/v4/projects?page=2>; rel="next"`, h.Get("Link"))
		link := `<https://forge.example.com/api/v4/projects?page=2>; rel="next"`
		assert.Equal(t, link, external("https://forge.example.com/gitlab", http.Header{"Link": {link}}).Get("Link"), "outside the root")
	})
	t.Run("unset, a link under another host is left", func(t *testing.T) {
		link := `<https://gitlab.example.com/api/v4/projects?page=2>; rel="next"`
		assert.Equal(t, link, external("", http.Header{"Link": {link}}).Get("Link"))
	})
	t.Run("nothing allocated when nothing moves", func(t *testing.T) {
		resp := &http.Response{Header: http.Header{
			"Link":     {`<https://other.example.com/api/v4/x>; rel="next"`},
			"Location": {"https://bucket.s3.amazonaws.com/x"},
		}}
		rc := RewriteContext{Prefix: linkPrefix, UpstreamBase: "http://10.0.0.5:8929", State: map[string]any{"gitlab_external_url": "https://gitlab.example.com"}}
		assert.Zero(t, testing.AllocsPerRun(100, func() { _ = testLinks.Rewrite(resp, rc) }))
	})
	t.Run("another API's prefix", func(t *testing.T) {
		other := &LinkRewriter{APIPrefix: "/api/v1/", ExternalURLKey: "other_external_url"}
		resp := &http.Response{Header: http.Header{"Link": {`<https://git.example.com/api/v1/x?page=2>; rel="next", <https://git.example.com/api/v4/x>; rel="last"`}}}
		assert.NoError(t, other.Rewrite(resp, RewriteContext{
			Prefix: linkPrefix, UpstreamBase: "http://10.0.0.5:3000", State: map[string]any{"other_external_url": "https://git.example.com"},
		}))
		assert.Equal(t, `<`+linkPrefix+`/api/v1/x?page=2>; rel="next", <https://git.example.com/api/v4/x>; rel="last"`, resp.Header.Get("Link"))
	})
}

// A Location without a host is moved for the upstream that asks for it, whatever
// path it names, and one that only looks like a path is not.
func TestLinkRewriter_RootRelativeLocation(t *testing.T) {
	const direct, served = "https://git.example.com", "https://example.com/forge/"
	for _, tc := range []struct {
		name, base, external, location, want string
	}{
		{"API", direct, "", "/api/v1/repos/acme/new?page=2", linkPrefix + "/api/v1/repos/acme/new?page=2"},
		{"outside the API", direct, "", "/acme/new.git/info/refs?service=git-upload-pack", linkPrefix + "/acme/new.git/info/refs?service=git-upload-pack"},
		{"escaping is kept", direct, "", "/api/v1/repos/acme/a%2Fb", linkPrefix + "/api/v1/repos/acme/a%2Fb"},
		{"root", direct, "", "/", linkPrefix + "/"},
		{"served under a path", served, "", "/forge/api/v1/user", linkPrefix + "/api/v1/user"},
		{"beside that path", served, "", "/forgery/api/v1/user", "/forgery/api/v1/user"},
		{"that path itself", served, "", "/forge", "/forge"},
		{"external address under a path", "http://10.0.0.5:3000", served, "/forge/api/v1/user", linkPrefix + "/api/v1/user"},
		{"external address at the root", "http://10.0.0.5:3000/forge", direct, "/forge/api/v1/user", linkPrefix + "/forge/api/v1/user"},
		{"another host", direct, "", "//other.example.com/api/v1/user", "//other.example.com/api/v1/user"},
		{"another host, backslash", direct, "", `/\other.example.com/api/v1/user`, `/\other.example.com/api/v1/user`},
		{"relative to the request", direct, "", "new/issues", "new/issues"},
		{"with a host, API", direct, "", direct + "/api/v1/user", linkPrefix + "/api/v1/user"},
		{"with a host, outside the API", direct, "", direct + "/acme/new", direct + "/acme/new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := RewriteContext{Prefix: linkPrefix, UpstreamBase: tc.base, State: map[string]any{"x_external_url": tc.external}}
			moved := func(root bool) string {
				l := &LinkRewriter{APIPrefix: "/api/v1/", ExternalURLKey: "x_external_url", RootRelative: root}
				resp := &http.Response{Header: http.Header{"Location": {tc.location}}}
				assert.NoError(t, l.Rewrite(resp, rc))
				return resp.Header.Get("Location")
			}
			assert.Equal(t, tc.want, moved(true))
			if tc.location[0] == '/' {
				assert.Equal(t, tc.location, moved(false), "left alone unless asked for")
			}
		})
	}

	l := &LinkRewriter{APIPrefix: "/api/v1/", ExternalURLKey: "x_external_url", RootRelative: true}
	resp := &http.Response{Header: http.Header{"Location": {"//other.example.com/x"}}}
	rc := RewriteContext{Prefix: linkPrefix, UpstreamBase: direct}
	assert.Zero(t, testing.AllocsPerRun(100, func() { _ = l.Rewrite(resp, rc) }))
}

func TestLinkRewriter_CheckExternalURL(t *testing.T) {
	for _, ok := range []string{"https://gitlab.example.com", "http://localhost:8929", "https://forge.example.com/gitlab", "HTTPS://GitLab.example.com"} {
		assert.NoError(t, testLinks.checkExternalURL(ok), ok)
	}
	for _, bad := range []string{"gitlab.example.com", "ftp://gitlab.example.com", "https://", "https://u:p@gitlab.example.com", "https://gitlab.example.com?a=1", "https://gitlab.example.com?", "https://gitlab.example.com#f", "https://gitlab.example.com/%zz"} {
		assert.ErrorContains(t, testLinks.checkExternalURL(bad), "gitlab_external_url", bad)
	}
}

func TestLinkRewriter_Requested(t *testing.T) {
	for method, want := range map[string]bool{"GET": true, "HEAD": true, "POST": false, "PUT": false} {
		assert.Equal(t, want, testLinks.Requested(&http.Request{Method: method}, nil), method)
	}
	assert.False(t, testLinks.Requested(&http.Request{Method: "GET"}, map[string]any{"rewrite_links": false}))
}
