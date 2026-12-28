package core

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pushingBackend takes every POST for a git push.
type pushingBackend struct {
	logical.Backend
	canonical func(string) (string, string, bool)
}

func (b *pushingBackend) GitPush(r *http.Request) (func(string) (string, string, bool), bool) {
	return b.canonical, r.Method == http.MethodPost
}

// gitPushBody is a push as git sends it, without its pack: an update given as
// "<action> <ref>", an option as "-o <option>". No item is the push git sends
// before a large one.
func gitPushBody(items ...string) string {
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	zero, id := strings.Repeat("0", 40), strings.Repeat("a", 40)
	ids := map[string]string{"create": zero + " " + id, "update": id + " " + id, "delete": id + " " + zero}
	var updates, options strings.Builder
	caps := "\x00 report-status side-band-64k push-options agent=git/2.50.1"
	for _, item := range items {
		verb, rest, _ := strings.Cut(item, " ")
		if verb == "-o" {
			options.WriteString(pkt(rest))
			continue
		}
		updates.WriteString(pkt(ids[verb] + " " + rest + caps))
		caps = ""
	}
	if updates.Len() == 0 {
		return "0000"
	}
	return updates.String() + "0000" + options.String() + "0000"
}

func gzipped(t testing.TB, s string) string {
	t.Helper()
	var b strings.Builder
	w := gzip.NewWriter(&b)
	_, err := io.WriteString(w, s)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return b.String()
}

func TestExtractGitPush(t *testing.T) {
	const pack = "PACK\x00\x00\x00\x02 and the rest"
	request := func(method string, body io.Reader) *logical.Request {
		r, err := http.NewRequest(method, "/v1/github/gateway/acme/app.git/git-receive-pack", body)
		require.NoError(t, err)
		return &logical.Request{HTTPRequest: r}
	}

	t.Run("a push: its head is read, and its body is whole again", func(t *testing.T) {
		// One byte at a time, both ways: the head and the pack meet anywhere.
		body := gitPushBody("create refs/heads/a", "delete refs/tags/v1", "-o ci.variable=A=1") + pack
		req := request(http.MethodPost, iotest.OneByteReader(strings.NewReader(body)))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Nil(t, req.GitPush.ParseErr)
		require.Len(t, req.GitPush.Updates, 2)
		assert.Equal(t, logical.GitRefActionDelete, req.GitPush.Updates[1].Action)
		assert.Equal(t, []logical.GitPushOption{{Name: "ci.variable", Value: "A=1", Known: true}}, req.GitPush.Options)
		assert.True(t, gitPushMovesRefs(req))

		got, err := io.ReadAll(iotest.OneByteReader(req.HTTPRequest.Body))
		require.NoError(t, err)
		assert.Equal(t, body, string(got))
	})
	t.Run("the backend names the options", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a", "-o x=1")))
		require.NoError(t, extractGitPush(req, &pushingBackend{canonical: func(string) (string, string, bool) { return "main-name", "v", true }}))
		assert.Equal(t, []logical.GitPushOption{{Name: "main-name", Value: "v", Known: true}}, req.GitPush.Options)
	})
	t.Run("the push before a large one moves nothing", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader("0000"))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.NotNil(t, req.GitPush)
		assert.False(t, gitPushMovesRefs(req))
	})
	t.Run("a gzipped push is judged and forwarded as what it holds", func(t *testing.T) {
		body := gitPushBody("create refs/heads/a", "-o ci.skip") + strings.Repeat(pack, 10_000)
		for name, encoding := range map[string]string{"as JGit sends it": "gzip", "in capitals": "GZIP"} {
			sent := &closeCounter{Reader: iotest.OneByteReader(strings.NewReader(gzipped(t, body)))}
			req := request(http.MethodPost, sent)
			r := req.HTTPRequest
			r.ContentLength = 1234
			r.Header.Set("Content-Encoding", encoding)
			r.Header.Set("Content-Length", "1234")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.Nil(t, req.GitPush.ParseErr, name)
			require.Len(t, req.GitPush.Updates, 1)
			assert.Equal(t, "refs/heads/a", req.GitPush.Updates[0].Ref)
			assert.Len(t, req.GitPush.Options, 1)
			assert.False(t, req.GitPush.Unsized, "it came with a length")

			assert.Empty(t, r.Header, "nothing says that it was encoded")
			assert.EqualValues(t, -1, r.ContentLength)
			got, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			assert.True(t, body == string(got), name)
			require.NoError(t, r.Body.Close())
			assert.Equal(t, 1, sent.closed)
		}
	})
	t.Run("a gzipped push of what gzip makes no smaller", func(t *testing.T) {
		noise := make([]byte, 4<<20)
		_, _ = rand.NewChaCha8([32]byte{}).Read(noise)
		body := gitPushBody("create refs/heads/a") + string(noise)
		req := request(http.MethodPost, strings.NewReader(gzipped(t, body)))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Nil(t, req.GitPush.ParseErr)
		got, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.True(t, body == string(got))
	})
	t.Run("a gzipped push that moves nothing", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gzipped(t, "0000")))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.False(t, gitPushMovesRefs(req))
	})
	t.Run("a gzip that can't be read is no push to judge", func(t *testing.T) {
		whole := gzipped(t, gitPushBody("create refs/heads/a"))
		for name, body := range map[string]string{"not a gzip": gitPushBody("create refs/heads/a"), "corrupt": whole[:12] + "\xff\xff\xff\xff" + whole[16:]} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			err := extractGitPush(req, &pushingBackend{})
			assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err), name)
			assert.Nil(t, req.GitPush, name)
		}
		for name, body := range map[string]string{"empty": "", "cut in the head": whole[:len(whole)/2]} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "malformed_push", req.GitPush.ParseErr.Kind, name)
		}
	})
	t.Run("what follows bytes that are no gzip is not read as one", func(t *testing.T) {
		junk := strings.Repeat("x", 4096) // what one read takes
		req := request(http.MethodPost, strings.NewReader(junk+gzipped(t, gitPushBody("create refs/heads/a"))))
		gunzipPush(req.HTTPRequest)
		for range 2 {
			got, err := io.ReadAll(req.HTTPRequest.Body)
			assert.ErrorIs(t, err, gzip.ErrHeader)
			assert.Empty(t, got)
		}
	})
	// The error ends the request to the host, which must not take what it got for
	// a whole push.
	t.Run("a gzip that goes wrong after the head", func(t *testing.T) {
		whole := gzipped(t, gitPushBody("create refs/heads/a")+strings.Repeat(pack, 10_000))
		blocks := strings.Repeat("\x00\x00\x00\xff\xff", 1<<20) // stored, of no bytes
		for name, body := range map[string]string{
			"cut":                 whole[:len(whole)-9],
			"a wrong checksum":    whole[:len(whole)-8] + "\x00\x00\x00\x00" + whole[len(whole)-4:],
			"followed by more":    whole + "more bytes",
			"then holds nothing":  whole + "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + blocks,
			"a header, then more": whole + "\x1f\x8b\x08",
		} {
			req := request(http.MethodPost, strings.NewReader(body))
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.Nil(t, req.GitPush.ParseErr, name)
			for range 2 {
				_, err := io.Copy(io.Discard, req.HTTPRequest.Body)
				assert.Error(t, err, name)
			}
		}
	})
	t.Run("two gzips, one after the other, are one push", func(t *testing.T) {
		head, rest := gitPushBody("create refs/heads/a"), strings.Repeat(pack, 100)
		req := request(http.MethodPost, strings.NewReader(gzipped(t, head[:20])+gzipped(t, head[20:]+rest)))
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		require.Len(t, req.GitPush.Updates, 1)
		got, err := io.ReadAll(req.HTTPRequest.Body)
		require.NoError(t, err)
		assert.Equal(t, head+rest, string(got))
	})
	t.Run("a gzip that holds too much, or nothing for too long", func(t *testing.T) {
		items := make([]string, 12_000)
		for i := range items {
			items[i] = fmt.Sprintf("create refs/heads/%06d", i)
		}
		// Stored blocks of no bytes: a valid gzip that goes on without a byte of push.
		const header, emptyBlock = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", "\x00\x00\x00\xff\xff"
		for name, body := range map[string]string{
			"too much": gzipped(t, gitPushBody(items...)),
			"nothing":  header + strings.Repeat(emptyBlock, 1<<20),
		} {
			sent := strings.NewReader(body)
			req := request(http.MethodPost, sent)
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			require.NoError(t, extractGitPush(req, &pushingBackend{}), name)
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "push_head_too_large", req.GitPush.ParseErr.Kind, name)
			if name == "nothing" {
				assert.Equal(t, gzipAhead, len(body)-sent.Len())
			}
		}
	})
	t.Run("what is left of a gzipped push is thrown away as it was sent", func(t *testing.T) {
		sent := strings.NewReader(gzipped(t, gitPushBody("create refs/heads/a")+strings.Repeat("0", 64<<20)))
		size := sent.Len()
		req := request(http.MethodPost, sent)
		req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		n, err := io.Copy(io.Discard, req.HTTPRequest.Body.(logical.EncodedBody).Encoded())
		require.NoError(t, err)
		assert.Zero(t, sent.Len())
		assert.LessOrEqual(t, n, int64(size))
	})
	t.Run("a push that was not gzipped is thrown away whole", func(t *testing.T) {
		body := gitPushBody("create refs/heads/a") + pack
		req := request(http.MethodPost, strings.NewReader(body))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		got, err := io.ReadAll(req.HTTPRequest.Body.(logical.EncodedBody).Encoded())
		require.NoError(t, err)
		assert.Equal(t, body, string(got))
	})
	t.Run("a push with no length", func(t *testing.T) {
		req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a")))
		req.HTTPRequest.ContentLength = -1
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.True(t, req.GitPush.Unsized)
	})
	t.Run("refused as it stands", func(t *testing.T) {
		for name, encodings := range map[string][]string{"none named": {""}, "another": {"deflate"}, "two": {"gzip, gzip"}, "two headers": {"gzip", "gzip"}} {
			req := request(http.MethodPost, strings.NewReader(gitPushBody("create refs/heads/a")))
			req.HTTPRequest.Header["Content-Encoding"] = encodings
			require.NoError(t, extractGitPush(req, &pushingBackend{}))
			require.NotNil(t, req.GitPush.ParseErr, name)
			assert.Equal(t, "encoded_body", req.GitPush.ParseErr.Kind, name)
			assert.True(t, gitPushMovesRefs(req), name)
		}
		bodyless := request(http.MethodPost, nil)
		bodyless.HTTPRequest.Body = nil
		big := request(http.MethodPost, strings.NewReader(strings.Repeat("ffffx", 1<<19)))
		require.NoError(t, extractGitPush(bodyless, &pushingBackend{}))
		require.NotNil(t, bodyless.GitPush.ParseErr)
		assert.Equal(t, "malformed_push", bodyless.GitPush.ParseErr.Kind)
		assert.True(t, gitPushMovesRefs(bodyless))
		require.NoError(t, extractGitPush(big, &pushingBackend{}))
		assert.NotNil(t, big.GitPush.ParseErr)
	})
	t.Run("a head over the limit", func(t *testing.T) {
		items := make([]string, 12_000)
		for i := range items {
			items[i] = fmt.Sprintf("create refs/heads/%06d", i)
		}
		req := request(http.MethodPost, strings.NewReader(gitPushBody(items...)))
		require.NoError(t, extractGitPush(req, &pushingBackend{}))
		assert.Equal(t, "push_head_too_large", req.GitPush.ParseErr.Kind)
	})
	t.Run("a client that goes away is no push to judge", func(t *testing.T) {
		req := request(http.MethodPost, iotest.ErrReader(errors.New("i/o timeout")))
		err := extractGitPush(req, &pushingBackend{})
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(err))
		assert.Nil(t, req.GitPush)
	})
	t.Run("not a push", func(t *testing.T) {
		req := request(http.MethodGet, strings.NewReader("0000"))
		body := req.HTTPRequest.Body
		for name, backend := range map[string]logical.Backend{"another request": &pushingBackend{}, "another backend": &fakeBackend{}} {
			require.NoError(t, extractGitPush(req, backend), name)
			assert.Nil(t, req.GitPush, name)
			assert.Equal(t, body, req.HTTPRequest.Body, name)
			assert.False(t, gitPushMovesRefs(req), name)
			assert.Zero(t, testing.AllocsPerRun(100, func() { _ = extractGitPush(req, backend) }), name)
		}
		assert.NoError(t, extractGitPush(&logical.Request{}, &pushingBackend{}))
	})
}

type closeCounter struct {
	io.Reader
	closed int
}

func (c *closeCounter) Close() error { c.closed++; return nil }

func TestPushBody(t *testing.T) {
	rest := &closeCounter{Reader: strings.NewReader("pack")}
	body := &pushBody{head: []byte("head"), rest: rest}
	buf := make([]byte, 3)
	for _, want := range []string{"hea", "d", "pac", "k"} {
		n, err := body.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, want, string(buf[:n]))
	}
	assert.Nil(t, body.head, "the head is let go once it is read")
	_, err := body.Read(buf)
	assert.ErrorIs(t, err, io.EOF)
	require.NoError(t, body.Close())
	assert.Equal(t, 1, rest.closed)
}

func BenchmarkExtractGitPush(b *testing.B) {
	for _, bc := range []struct{ name, method, body, encoding string }{
		{"not a push", http.MethodGet, "", ""},
		{"one update", http.MethodPost, gitPushBody("create refs/heads/agent/fix"), ""},
		{"one update, gzipped", http.MethodPost, gzipped(b, gitPushBody("create refs/heads/agent/fix")), "gzip"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			reader := strings.NewReader("")
			r := httptest.NewRequest(bc.method, "/v1/github/gateway/acme/app.git/git-receive-pack", nil)
			body := io.NopCloser(reader)
			req, backend, encoding := &logical.Request{HTTPRequest: r}, &pushingBackend{}, []string{bc.encoding}
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(bc.body)
				r.Body = body
				if bc.encoding != "" {
					r.Header["Content-Encoding"] = encoding
				}
				if err := extractGitPush(req, backend); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// gitPushBackend is a git provider that takes pushes, and keeps what it gets to
// forward.
type gitPushBackend struct {
	gitProbeBackend
	forwarded int
	body      string
	started   chan struct{} // closed once the first byte of the body is read, when set
	native    logical.GatewayErrorRenderer
}

func (b *gitPushBackend) GitPush(r *http.Request) (func(string) (string, string, bool), bool) {
	return gitProbeHooks.GitPush(r)
}

// RoutesStreamingPath routes the paths with a role, as the git providers do.
func (b *gitPushBackend) RoutesStreamingPath(path string) bool {
	return strings.HasPrefix(path, "gateway") || strings.HasPrefix(path, "role/")
}

func (b *gitPushBackend) HandleRequest(_ context.Context, req *logical.Request) (*logical.Response, error) {
	b.forwarded++
	if b.started != nil {
		_, _ = io.ReadFull(req.HTTPRequest.Body, make([]byte, 1))
		close(b.started)
	}
	body, err := io.ReadAll(req.HTTPRequest.Body)
	b.body = string(body)
	return &logical.Response{StatusCode: http.StatusOK, Streamed: true}, err
}

// gitPushEnv is a gitGateEnv whose role "pusher" also has the git policy "push",
// which lets it create branches under agent/. "role-pusher" has it beside a grant
// on the path with the role, and "unruled" has no git policy.
func gitPushEnv(t *testing.T, configure ...func(*gitPushBackend)) (*gitGateEnv, *gitPushBackend) {
	t.Helper()
	b := &gitPushBackend{gitProbeBackend: *gitBackend("jwt")}
	for _, c := range configure {
		c(b)
	}
	e := newGitGateEnv(t, "jwt", b)
	require.NoError(t, setRawPolicy(t, e.c.policyStore, "push", PolicyTypeGit, `
path "gl/gateway/team/*" {
  branch "agent/*" { allowed = ["create"] }
  branch "mine/*" {
    allowed   = ["create"]
    condition = "user.present && ref.short == 'mine/' + user.principal"
  }
}`))
	// As an older version stored it: it grants on the path with the role alone.
	putRawPolicy(t, e.c, namespace.RootNamespace, "role-path", PolicyTypeCBP, `path "gl/role/+/gateway/*" { capabilities = ["create"] }`)
	require.NoError(t, e.c.credConfigStore.CreateSource(e.ctx, &credential.CredSource{Name: "push-src", Type: "local"}))
	require.NoError(t, e.c.credConfigStore.CreateSpec(e.ctx, &credential.CredSpec{
		Name: "push-token", Type: credential.TypeAPIKey, Source: "push-src",
		Config: credential.NewConfig(map[string]string{"api_key": "secret"}),
	}))
	for role, policies := range map[string][]string{
		"pusher": {"access-reader", "push"}, "role-pusher": {"role-path", "push"}, "unruled": {"access-reader"},
	} {
		grantRole(t, e.c, e.ctx, testGrant{Role: role, Policies: policies, Spec: "push-token", Mount: "auth/jwt/"})
	}
	return e, b
}

func pushRequest(path, body, role string) *logical.Request {
	req := gitRequest(http.MethodPost, path, "", nil)
	req.HTTPRequest.Body = io.NopCloser(strings.NewReader(body))
	req.HTTPRequest.ContentLength = int64(len(body))
	if role != "" {
		req.HTTPRequest.SetBasicAuth(role, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
	}
	return req
}

// A push through the whole request path: it is forwarded byte for byte when git
// policies allow it, and never when they don't.
func TestGitPush_Enforced(t *testing.T) {
	const path = "gateway/team/notes.git/git-receive-pack"
	const pack = "PACK and what follows"
	allowed, refused := gitPushBody("create refs/heads/agent/a")+pack, gitPushBody("create refs/heads/agent/a", "update refs/heads/main")+pack

	denied := func(t *testing.T, b *gitPushBackend, auth *logical.Auth, err error, ruleType, description string) {
		t.Helper()
		require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
		assert.Equal(t, http.StatusForbidden, logical.GetErrorCode(err))
		var gitErr *ErrGitPolicyDenied
		require.ErrorAs(t, err, &gitErr)
		assert.Equal(t, ruleType, gitErr.Decision.RuleType)
		assert.Equal(t, description, gitErr.GitDenyDescription())
		assert.Same(t, gitErr.Decision, auth.GitDecision)
		assert.Zero(t, b.forwarded)
	}

	// One stanza answers for every way to name the role.
	for name, tc := range map[string]struct {
		path, user string
		role       string // in X-Warden-Role
		configure  func(*gitPushBackend)
	}{
		"role as the user name":  {path: path, user: "pusher"},
		"role in the path":       {path: "role/pusher/" + path, user: "x"},
		"role in X-Warden-Role":  {path: path, user: "x", role: "pusher"},
		"default_role":           {path: path, user: "", configure: func(b *gitPushBackend) { b.defaultAuthRole = "pusher" }},
		"granted on a role path": {path: path, user: "role-pusher"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, body := range []string{allowed, refused} {
				configure := tc.configure
				if configure == nil {
					configure = func(*gitPushBackend) {}
				}
				e, b := gitPushEnv(t, configure)
				req := pushRequest(tc.path, body, "x")
				req.HTTPRequest.SetBasicAuth(tc.user, "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
				if tc.role != "" {
					req.HTTPRequest.Header.Set("X-Warden-Role", tc.role)
				}
				_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
				if body == refused {
					denied(t, b, auth, err, "ref_not_allowed", "update of branch main is not allowed")
					assert.False(t, auth.PolicyRoleForm)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, body, b.body)
				require.NotNil(t, auth.GitDecision)
				assert.Equal(t, "push", auth.GitDecision.PolicyName)
			}
		})
	}

	t.Run("the push before a large one is forwarded", func(t *testing.T) {
		e, b := gitPushEnv(t)
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, "0000", "pusher"))
		require.NoError(t, err)
		assert.Equal(t, "0000", b.body)
		assert.Equal(t, "no_update", auth.GitDecision.RuleType)
	})
	t.Run("no git policy in scope", func(t *testing.T) {
		for _, body := range []string{allowed, "0000"} {
			e, b := gitPushEnv(t)
			_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, body, "unruled"))
			denied(t, b, auth, err, "no_git_policy", "no git policy covers this path")
		}
		// The rest of git goes on without one.
		e, b := gitPushEnv(t)
		for _, req := range []*logical.Request{
			pushRequest("gateway/team/notes.git/git-upload-pack", "0032want", "unruled"),
			gitRequest(http.MethodGet, "gateway/team/notes.git/info/refs?service=git-receive-pack", "", nil),
		} {
			req.Path, _, _ = strings.Cut(req.Path, "?")
			req.HTTPRequest.SetBasicAuth("unruled", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
			_, _, err := e.c.handleNonLoginRequest(e.ctx, req)
			require.NoError(t, err, req.Path)
		}
		assert.Equal(t, 2, b.forwarded)
	})
	t.Run("a push that can't be read, with no git policy either", func(t *testing.T) {
		for kind, body := range map[string]string{"malformed_push": "", "encoded_body": refused} {
			for _, role := range []string{"pusher", "unruled"} {
				e, b := gitPushEnv(t)
				req := pushRequest(path, body, role)
				if kind == "encoded_body" {
					req.HTTPRequest.Header.Set("Content-Encoding", "deflate")
				}
				_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
				description := map[string]string{"malformed_push": "the push is not one that git sends", "encoded_body": "a push can't have a Content-Encoding other than gzip"}[kind]
				denied(t, b, auth, err, kind, description)
			}
		}
	})
	t.Run("a gzipped push answers to them too", func(t *testing.T) {
		for body, lands := range map[string]bool{allowed: true, refused: false} {
			e, b := gitPushEnv(t)
			req := pushRequest(path, gzipped(t, body), "pusher")
			req.HTTPRequest.Header.Set("Content-Encoding", "gzip")
			_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
			if !lands {
				denied(t, b, auth, err, "ref_not_allowed", "update of branch main is not allowed")
				continue
			}
			require.NoError(t, err)
			assert.Equal(t, body, b.body)
		}
	})
	t.Run("a capability denial comes first", func(t *testing.T) {
		e, b := gitPushEnv(t)
		require.NoError(t, setRawPolicy(t, e.c.policyStore, "access-reader", PolicyTypeCBP, `path "gl/*" { capabilities = ["read"] }`))
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, allowed, "pusher"))
		require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
		var gitErr *ErrGitPolicyDenied
		assert.False(t, errors.As(err, &gitErr))
		assert.Nil(t, auth.GitDecision)
		assert.Zero(t, b.forwarded)
	})
	t.Run("a fetch answers to no git policy", func(t *testing.T) {
		e, b := gitPushEnv(t)
		req := pushRequest("gateway/team/notes.git/git-upload-pack", "0032want", "pusher")
		_, auth, err := e.c.handleNonLoginRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, "0032want", b.body)
		assert.Nil(t, req.GitPush)
		assert.Nil(t, auth.GitDecision)
	})
	t.Run("a client that stops sending", func(t *testing.T) {
		e, b := gitPushEnv(t)
		req := pushRequest(path, "", "pusher")
		req.HTTPRequest.Body = io.NopCloser(iotest.ErrReader(errors.New("i/o timeout")))
		resp, _, err := e.c.handleNonLoginRequest(e.ctx, req)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, logical.GetErrorCode(resp.Err))
		assert.Zero(t, b.forwarded)
	})

	t.Run("a condition that needs a user asks for one", func(t *testing.T) {
		mine := gitPushBody("create refs/heads/mine/ana")
		for _, tc := range []struct {
			name, body string
			userLeg    bool
			challenged bool
		}{
			{"on a mount with a user", mine, true, true},
			{"on a mount without one", mine, false, false},
			{"not when a user would not help", gitPushBody("create refs/heads/mine/ana", "update refs/heads/main"), true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, b := gitPushEnv(t, func(b *gitPushBackend) {
					if tc.userLeg {
						b.userAuthPath = "auth/user-jwt/"
					}
				})
				req := pushRequest(path, tc.body, "pusher")
				if tc.userLeg { // the password is the user's then
					req.HTTPRequest.Header.Del("Authorization")
					req.HTTPRequest.Header.Set("X-Warden-Agent-Token", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.x")
					req.HTTPRequest.Header.Set("X-Warden-Role", "pusher")
				}
				resp, _, err := e.c.handleNonLoginRequest(e.ctx, req)
				assert.Zero(t, b.forwarded)
				if !tc.challenged {
					require.ErrorIs(t, err, sdklogical.ErrPermissionDenied)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
				assert.Contains(t, resp.Headers.Get("WWW-Authenticate"), `Basic realm="warden"`)
			})
		}
	})
}

// The request entry and the response entry of a push both say what it asked for
// and what the git policies answered.
func TestGitPush_Audited(t *testing.T) {
	const path = "gateway/team/notes.git/git-receive-pack"
	const created = `"action":"create","old":"0000000000000000000000000000000000000000","new":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	const agentA = `{"ref":"refs/heads/agent/a",` + created + `,"decision":"allow","matched_rule":"branch \"agent/*\"","policy_name":"push"}`
	const mainRefused = `{"ref":"refs/heads/main","action":"update","old":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
		`"new":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","decision":"deny"}`

	for name, tc := range map[string]struct {
		body, role string
		responses  bool // no request entry: the request was answered before it
		decision   string
		push       string
	}{
		"allowed": {
			body: gitPushBody("create refs/heads/agent/a"), role: "pusher",
			decision: `{"decision":"allow","rule_type":"allowed_ref","policy_name":"push","matched_rule":"branch \"agent/*\"","ref":"refs/heads/agent/a","action":"create"}`,
			push:     `{"updates":[` + agentA + `],"signed":false}`,
		},
		"one of two refused, and an option": {
			body: gitPushBody("create refs/heads/agent/a", "update refs/heads/main", "-o ci.variable=TOKEN=s3cret"), role: "pusher",
			decision: `{"decision":"deny","rule_type":"ref_not_allowed","policy_name":"push","ref":"refs/heads/main","action":"update"}`,
			push:     `{"updates":[` + agentA + `,` + mainRefused + `],"push_options":["ci.variable"],"signed":false}`,
		},
		"no git policy in scope": {
			body: gitPushBody("create refs/heads/agent/a"), role: "unruled",
			decision: `{"decision":"deny","rule_type":"no_git_policy"}`,
			push:     `{"updates":[{"ref":"refs/heads/agent/a",` + created + `,"decision":"deny"}],"signed":false}`,
		},
		"not one git sends": {
			body: "s3cret", role: "pusher",
			decision: `{"decision":"deny","rule_type":"malformed_push"}`,
		},
		"the push before a large one": {
			body: "0000", role: "pusher",
			decision: `{"decision":"allow","rule_type":"no_update"}`,
		},
		"no credential": {
			body: gitPushBody("create refs/heads/agent/a"), responses: true,
			push: `{"updates":[{"ref":"refs/heads/agent/a",` + created + `}],"signed":false}`,
		},
		"the push before a large one, with no credential": {
			body: "0000", responses: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := gitPushEnv(t)
			rec := &entryCapture{}
			e.c.auditManager = rec
			req := pushRequest(path, tc.body, tc.role)
			if tc.role == "" {
				req = pushRequest("role/pusher/"+path, tc.body, "")
			}
			_, _ = e.c.handleCancelableRequest(e.ctx, req)

			seen := map[string]int{}
			for _, line := range rec.written(t) {
				assert.NotContains(t, line, "s3cret")
				var entry struct {
					Type    string
					Request struct{ Path string }
					Auth    struct {
						PolicyResults *struct {
							GitDecision json.RawMessage `json:"git_decision"`
							GitPush     json.RawMessage `json:"git_push"`
						} `json:"policy_results"`
					}
				}
				require.NoError(t, json.Unmarshal([]byte(line), &entry))
				if !strings.HasSuffix(entry.Request.Path, "git-receive-pack") {
					continue // the agent's login
				}
				seen[entry.Type]++
				if tc.decision == "" && tc.push == "" {
					assert.Nil(t, entry.Auth.PolicyResults)
					continue
				}
				require.NotNil(t, entry.Auth.PolicyResults, line)
				assert.Equal(t, tc.decision, string(entry.Auth.PolicyResults.GitDecision))
				assert.Equal(t, tc.push, string(entry.Auth.PolicyResults.GitPush))
			}
			want := map[string]int{"request": 1, "response": 1}
			if tc.responses {
				want = map[string]int{"response": 1}
			}
			assert.Equal(t, want, seen)
		})
	}
}

// A push with no credential is not passed to the host, unless it moves nothing.
func TestGitPush_Unauthenticated(t *testing.T) {
	const path = "role/pusher/gateway/team/notes.git/git-receive-pack"
	for name, body := range map[string]string{
		"allowed":             gitPushBody("create refs/heads/agent/a"),
		"refused":             gitPushBody("update refs/heads/main"),
		"unreadable":          "not a push",
		"no update, and more": "0000" + gitPushBody("update refs/heads/main"),
	} {
		t.Run(name, func(t *testing.T) {
			e, b := gitPushEnv(t)
			resp, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, body, ""))
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
			assert.Equal(t, `Basic realm="warden"`, resp.Headers.Get("WWW-Authenticate"))
			assert.Zero(t, b.forwarded)
		})
	}
	t.Run("another spelling of the path", func(t *testing.T) {
		for _, body := range []string{"0000", gitPushBody("update refs/heads/main")} {
			e, b := gitPushEnv(t)
			resp, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest("role/pusher/gateway/team/notes/git-receive-pack", body, ""))
			require.NoError(t, err)
			assert.Equal(t, http.StatusUnauthorized, logical.GetErrorCode(resp.Err))
			assert.Zero(t, b.forwarded)
		}
	})
	t.Run("the push before a large one", func(t *testing.T) {
		e, b := gitPushEnv(t)
		_, _, err := e.c.handleNonLoginRequest(e.ctx, pushRequest(path, "0000", ""))
		require.NoError(t, err)
		assert.Equal(t, 1, b.forwarded)
		assert.Equal(t, "0000", b.body)
	})
}

// The pack streams: the backend reads it while the client is still sending.
func TestGitPush_PackStreams(t *testing.T) {
	e, b := gitPushEnv(t, func(b *gitPushBackend) { b.started = make(chan struct{}) })
	head, pack := gitPushBody("create refs/heads/agent/a"), strings.Repeat("0123456789abcdef", 4<<20/16)
	r, w := io.Pipe()
	req := pushRequest("gateway/team/notes.git/git-receive-pack", "", "pusher")
	req.HTTPRequest.Body, req.HTTPRequest.ContentLength = r, int64(len(head)+len(pack))

	go func() {
		_, _ = io.WriteString(w, head)
		select {
		case <-b.started:
			_, _ = io.WriteString(w, pack)
			_ = w.Close()
		case <-time.After(10 * time.Second):
			_ = w.CloseWithError(errors.New("nothing was forwarded before the pack was sent"))
		}
	}()
	_, _, err := e.c.handleNonLoginRequest(e.ctx, req)
	require.NoError(t, err)
	assert.True(t, head[1:]+pack == b.body, "the push is forwarded byte for byte")
}

// RenderGatewayError answers as the provider in native does, when set.
func (b *gitPushBackend) RenderGatewayError(req *logical.Request, f *logical.GatewayFailure) *logical.Response {
	if b.native == nil {
		return nil
	}
	return b.native.RenderGatewayError(req, f)
}

// nativeGitRefusals is the real github provider, for the answers it gives to
// failures.
func nativeGitRefusals(t *testing.T) logical.GatewayErrorRenderer {
	t.Helper()
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	b, err := github.Factory(context.Background(), &logical.BackendConfig{Logger: log, StorageView: &sdklogical.InmemStorage{}})
	require.NoError(t, err)
	return b.(logical.GatewayErrorRenderer)
}
