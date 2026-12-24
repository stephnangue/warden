package upstream

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestURL(t *testing.T) {
	cases := []struct {
		name, base, path, query string
		wantPath, wantWire      string
	}{
		{"plain", "https://api.example.com", "/repos/org/x", "", "/repos/org/x", "/repos/org/x"},
		{"empty path keeps the base as is", "https://mcp.example.com/mcp", "", "", "/mcp", "/mcp"},
		{"trailing slash kept", "https://mcp.example.com/mcp", "/", "", "/mcp/", "/mcp/"},
		{"no slash added between", "https://api.example.com/", "/x", "", "//x", "//x"},
		// A decoded path is escaped once and never decoded again.
		{"literal percent-dot", "https://api.example.com", "/a/%2e%2e/b", "", "/a/%2e%2e/b", "/a/%252e%252e/b"},
		{"literal percent", "https://api.example.com", "/100%", "", "/100%", "/100%25"},
		{"space", "https://api.example.com", "/a b", "", "/a b", "/a%20b"},
		// The operator's own escaping in the base survives.
		{"escaped base", "https://gitlab.example.com/api/v4/projects/group%2Fproj", "/issues", "", "/api/v4/projects/group/proj/issues", "/api/v4/projects/group%2Fproj/issues"},
		{"query", "https://api.example.com", "/x", "a=1&b=%2F", "/x", "/x"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := URL(tc.base, tc.path, tc.query)
			require.NoError(t, err)
			assert.Equal(t, tc.wantPath, u.Path)
			assert.Equal(t, tc.wantWire, u.EscapedPath())
			assert.Equal(t, tc.query, u.RawQuery)
		})
	}
}

func TestURL_RefusesUnusableBase(t *testing.T) {
	for _, base := range []string{"", "api.example.com", "https://", "://x", "https://x/%zz"} {
		_, err := URL(base, "/x", "")
		assert.Error(t, err, "%q", base)
	}
}

// TestURL_UpstreamReceivesWhatWasAuthorized sends through a real client: the
// upstream decodes the wire path once and gets back the path the request was
// authorized on, never a dot segment.
func TestURL_UpstreamReceivesWhatWasAuthorized(t *testing.T) {
	var gotRequestURI, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequestURI, gotPath = r.RequestURI, r.URL.Path
	}))
	defer srv.Close()

	authorized := "/repos/org/public/%2e%2e/secret" // what a %252e%252e request decodes to
	u, err := URL(srv.URL, authorized, "")
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()

	assert.Equal(t, "/repos/org/public/%252e%252e/secret", gotRequestURI)
	assert.Equal(t, authorized, gotPath)
}

// EscapedURL keeps the client's escaping only when it decodes to exactly the
// authorized path, and keeps the base's own escaping in front of it.
func TestEscapedURL(t *testing.T) {
	u, err := EscapedURL("https://gitlab.example.com/a%20b", "/api/v4/projects/team/project", "/api/v4/projects/team%2Fproject", "page=2")
	require.NoError(t, err)
	assert.Equal(t, "https://gitlab.example.com/a%20b/api/v4/projects/team%2Fproject?page=2", u.String())

	for _, escaped := range []string{"/api/v4/projects/other", "/api/v4/projects/team%252Fproject", "/api/v4/projects/team%zz"} {
		_, err := EscapedURL("https://gitlab.example.com", "/api/v4/projects/team/project", escaped, "")
		assert.Error(t, err, escaped)
	}
}

// StripHopByHop removes what every Connection line names, whatever the case
// and spacing, then the hop-by-hop headers, and nothing else.
func TestStripHopByHop(t *testing.T) {
	h := http.Header{
		"Connection":          {"X-First, x-second", " ,X-Third,, ", "keep-alive"},
		"X-First":             {"1"},
		"X-Second":            {"2"},
		"X-Third":             {"3"},
		"Proxy-Connection":    {"keep-alive"},
		"Keep-Alive":          {"timeout=5"},
		"Proxy-Authenticate":  {"Basic"},
		"Proxy-Authorization": {"Basic eDp5"},
		"Te":                  {"trailers"},
		"Trailer":             {"X-Checksum"},
		"Trailers":            {"X-Checksum"},
		"Transfer-Encoding":   {"chunked"},
		"Upgrade":             {"websocket"},
		"Authorization":       {"Bearer client"},
		"X-Kept":              {"kept"},
	}
	StripHopByHop(h)
	assert.Equal(t, http.Header{"Authorization": {"Bearer client"}, "X-Kept": {"kept"}}, h)

	StripHopByHop(nil) // reads and deletes on a nil header are no-ops
}

// NamedByConnection finds a name exactly where StripHopByHop removes it, and
// changes nothing.
func TestNamedByConnection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		want  bool
	}{
		{"no Connection", nil, false},
		{"other names", []string{"keep-alive, Upgrade"}, false},
		{"named", []string{"Content-Type"}, true},
		{"any case", []string{"cOnTeNt-tYpE"}, true},
		{"in a list, with spaces and a tab", []string{"keep-alive, \t Content-Type ,close"}, true},
		{"on a later line", []string{"keep-alive", ", ,", "close, content-type"}, true},
		{"part of another name", []string{"X-Content-Type, Content-Type-Options"}, false},
		{"quoted", []string{`"Content-Type"`}, false},
		{"inner space", []string{"Content- Type"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{"Content-Type": {"application/json"}}
			if tc.lines != nil {
				h["Connection"] = tc.lines
			}
			before := h.Clone()
			var got bool
			assert.Zero(t, testing.AllocsPerRun(100, func() { got = NamedByConnection(h, "Content-Type") }))
			assert.Equal(t, tc.want, got)
			assert.Equal(t, before, h)

			StripHopByHop(h)
			assert.Equal(t, tc.want, len(h["Content-Type"]) == 0, "StripHopByHop agrees")
		})
	}
	assert.False(t, NamedByConnection(nil, "Content-Type"))
}

func TestStripHopByHop_AllocatesNothing(t *testing.T) {
	h := http.Header{"Authorization": {"Bearer client"}}
	lines, v := []string{"X-First, X-Second", "Keep-Alive"}, []string{"1"}
	allocs := testing.AllocsPerRun(100, func() {
		h["Connection"], h["X-First"], h["X-Second"], h["Keep-Alive"] = lines, v, v, v
		StripHopByHop(h)
	})
	assert.Zero(t, allocs)
	assert.Equal(t, http.Header{"Authorization": {"Bearer client"}}, h)

	delete(h, "Connection")
	assert.Zero(t, testing.AllocsPerRun(100, func() { StripHopByHop(h) }))
}
