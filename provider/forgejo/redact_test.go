package forgejo

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Forgejo's 401 repeats the credential it refused. The client gets the rest of
// the message, and no other answer changes.
func TestGateway_CredentialIsRemovedFrom401(t *testing.T) {
	const secret = "eyJhbGci.eyJzdWIi.c2ln-_x"
	message := `{"message":"access token does not exist [sha: ` + secret + `]\ntask with token \"` + secret + `\"\nclaim mismatch: warden_role","url":"/api/swagger"}`
	const cleaned = `{"message":"access token does not exist [sha: [removed by Warden]]\ntask with token \"[removed by Warden]\"\nclaim mismatch: warden_role","url":"/api/swagger"}`

	var answer func(w http.ResponseWriter)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "br", r.Header.Get("Accept-Encoding"), "the client's own compression is asked for")
		answer(w)
	}))
	defer upstream.Close()
	// The credential is removed whether or not the mount rewrites links.
	var mounts []logical.Backend
	for _, rewrite := range []bool{true, false} {
		b, err := newBackend(t, map[string]any{"forgejo_url": upstream.URL, "auto_auth_path": "auth/jwt/", "tls_skip_verify": true, "rewrite_links": rewrite})
		require.NoError(t, err)
		mounts = append(mounts, b)
	}

	reply := func(status int, encoding, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	const git = "acme/widgets.git/info/refs?service=git-upload-pack"
	for _, tc := range []struct {
		name, method, target string
		answer               func(http.ResponseWriter)
		status               int
		want                 string
	}{
		{"REST", "GET", "api/v1/user", reply(401, "", message), 401, cleaned},
		{"Git", "GET", git, reply(401, "", message), 401, cleaned},
		{"another 401", "GET", "api/v1/user", reply(401, "", `{"message":"x"}`), 401, `{"message":"x"}`},
		{"empty", "GET", "api/v1/user", reply(401, "", ""), 401, ""},
		{"compressed", "GET", "api/v1/user", reply(401, "br", "\x01\x02"), 401, unreadUnauthorized},
		{"too long", "GET", "api/v1/user", reply(401, "", secret+strings.Repeat("x", maxUnauthorizedBody)), 401, unreadUnauthorized},
		{"breaks off", "GET", "api/v1/user", func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "4096")
			reply(401, "", secret)(w)
		}, 401, unreadUnauthorized},
		{"HEAD", "HEAD", "api/v1/user", func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "4096")
			reply(401, "", "")(w)
		}, 401, ""},
		{"200", "GET", "api/v1/user", reply(200, "br", "\x01"+secret), 200, "\x01" + secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer = tc.answer
			path, _, _ := strings.Cut(tc.target, "?")
			// Without an AuditPath the gateway knows no external address for the
			// mount. The answer is the same.
			for i, auditPath := range []string{"gateway/" + path, "", "gateway/" + path, ""} {
				b := mounts[i/2]
				r := httptest.NewRequest(tc.method, "/v1/forgejo/gateway/"+tc.target, nil)
				r.Header.Set("Accept-Encoding", "br")
				w := httptest.NewRecorder()
				_, err := b.HandleRequest(t.Context(), &logical.Request{
					Path: "gateway/" + path, AuditPath: auditPath, HTTPRequest: r, ResponseWriter: w, Streamed: true,
					Credential: &credential.Credential{Type: credential.TypeOAuthBearerToken, Data: map[string]string{"api_key": secret}},
				})
				require.NoError(t, err)
				assert.Equal(t, tc.status, w.Code)
				assert.Equal(t, tc.want, w.Body.String())
				if tc.status == 401 {
					assert.Empty(t, w.Header().Get("Content-Encoding"))
					length := strconv.Itoa(len(tc.want))
					if tc.method == "HEAD" {
						length = "4096"
					}
					assert.Equal(t, length, w.Header().Get("Content-Length"))
				} else {
					assert.Equal(t, "br", w.Header().Get("Content-Encoding"), "the client keeps its compression")
				}
			}
		})
	}
}

// The first request of Git carries no credential, and its challenge passes as
// Forgejo wrote it.
func TestGateway_GitChallengePasses(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"))
		w.Header().Set("WWW-Authenticate", `Basic realm="Forgejo"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	defer upstream.Close()
	b, err := newBackend(t, map[string]any{"forgejo_url": upstream.URL, "auto_auth_path": "auth/jwt/", "tls_skip_verify": true})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	_, err = b.HandleRequest(t.Context(), &logical.Request{
		Path:           "gateway/acme/widgets.git/info/refs",
		HTTPRequest:    httptest.NewRequest("GET", "/v1/forgejo/gateway/acme/widgets.git/info/refs?service=git-upload-pack", nil),
		ResponseWriter: w, Streamed: true, StreamUnauthenticated: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, `Basic realm="Forgejo"`, w.Header().Get("WWW-Authenticate"))
	assert.Equal(t, "Unauthorized\n", w.Body.String())
}
