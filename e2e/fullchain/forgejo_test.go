//go:build e2e

package fullchain

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	h "github.com/stephnangue/warden/e2e/helpers"
)

// forgejo takes one credential for its REST API and for Git, and two kinds of
// it: the JWT Warden signs, and a stored access token. The rows here hold it to
// what only a whole chain shows: that what policy judged is what Forgejo reads,
// and that the credential stays between Warden and Forgejo.

const (
	forgejoAudience = "u:2c1f0f0e-4a52-4f53-9a3f-6a1b8f1f3f10"
	forgejoToken    = "fc-forgejo-not-a-real-token"

	forgejoFile = "api/v1/repos/acme/widgets/contents/README.md"
)

// forgejoEnv is called with the JWT Warden signs. Its policy lets a write to the
// API name a branch under agent/ and no other, and lets issues be written to.
var forgejoEnv = h.ProviderEnv{
	Mount:      "fc-forgejo",
	Type:       "forgejo",
	URLKey:     "forgejo_url",
	CredType:   "oauth_bearer_token",
	SourceType: "warden_assertion",
	CredConfig: map[string]string{
		"subject_token_source": "warden_identity",
		"assertion_audience":   forgejoAudience,
	},
	ExtraPolicyRules: `  condition = "request.operation == 'read' || request.path.contains('/issues/') || request.path.endsWith('/user/keys') || (has(request.data.new_branch) ? request.data.new_branch : request.data.branch).startsWith('agent/')"`,
}

// forgejoTokenEnv is called with a stored access token.
var forgejoTokenEnv = h.ProviderEnv{
	Mount:      "fc-forgejo-token",
	Type:       "forgejo",
	URLKey:     "forgejo_url",
	CredType:   "api_key",
	CredConfig: map[string]string{"api_key": forgejoToken},
}

func forgejoOpts(t *testing.T, env h.ProviderEnv) h.ChainOpts {
	t.Helper()
	return h.ChainOpts{AgentCertPEM: agentCert(t), Bearer: h.FullChainUserJWT(t), Role: env.CertRole()}
}

// TestForgejo_OneCredentialForTheAPIAndGit sends each kind of credential as
// Forgejo takes it: a bearer token on the API, and the Basic password on Git.
func TestForgejo_OneCredentialForTheAPIAndGit(t *testing.T) {
	ensureEnv(t)

	for _, env := range []h.ProviderEnv{forgejoEnv, forgejoTokenEnv} {
		t.Run(env.CredType, func(t *testing.T) {
			// One certificate for every request: another would be another agent token.
			opts := forgejoOpts(t, env)
			sent := func(port int, path string) string {
				t.Helper()
				upstream.Reset()
				opts.Path = path
				status, body, _ := h.ChainRequest(t, port, env, opts)
				h.AssertChain(t, upstream, status, body, h.ChainWant{Status: 200, Absent: h.AlwaysAbsent(), UpstreamCalls: 1})
				return upstream.Last(t).Header.Get("Authorization")
			}

			credential, ok := strings.CutPrefix(sent(leaderPort, "api/v1/user"), "Bearer ")
			if !ok || credential == opts.Bearer {
				t.Fatal("the API did not receive a bearer token of Warden's")
			}
			if env.CredType == "api_key" {
				if credential != forgejoToken {
					t.Errorf("the API received %q, want the stored token", credential)
				}
			} else {
				claims := h.VerifyAssertion(t, leaderPort, credential)
				if claims["aud"] != forgejoAudience {
					t.Errorf("aud = %v, want %q", claims["aud"], forgejoAudience)
				}
				if want := h.AssertedRole(t, claims, env.CertRole()); claims["warden_role"] != want {
					t.Errorf("warden_role = %v, want %q", claims["warden_role"], want)
				}
			}

			want := "Basic " + base64.StdEncoding.EncodeToString([]byte("warden:"+credential))
			if got := sent(leaderPort, "acme/widgets.git/info/refs?service=git-upload-pack"); got != want {
				t.Error("Git did not receive the same credential as the Basic password")
			}
			if got := sent(h.GetStandbyPort(t), "api/v1/user"); got != "Bearer "+credential {
				t.Error("a request through a standby carried another credential")
			}
		})
	}
}

// forgejoWrites answers a write of a file with the branch Forgejo writes to. It
// reads the request as Forgejo does: it looks for its kind of body anywhere in
// the label, takes a form's fields under the names of its Go struct, query
// included, and matches the keys of a JSON object in any case.
func forgejoWrites(w http.ResponseWriter, r *http.Request) {
	var fields struct {
		Branch    string `json:"branch"`
		NewBranch string `json:"new_branch"`
	}
	label := r.Header.Get("Content-Type")
	switch {
	case strings.Contains(label, "form-urlencoded"):
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		fallthrough
	case label == "", strings.Contains(label, "multipart/form-data"):
		_ = r.ParseMultipartForm(1 << 20)
		fields.Branch, fields.NewBranch = r.Form.Get("branch_name"), r.Form.Get("new_branch_name")
	case strings.Contains(label, "json"):
		_ = json.NewDecoder(r.Body).Decode(&fields)
	}
	branch := "main" // the default branch
	if fields.NewBranch != "" {
		branch = fields.NewBranch
	} else if fields.Branch != "" {
		branch = fields.Branch
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"wrote": branch})
}

// TestForgejo_PolicyJudgesWhatForgejoReads sends writes that name a branch under
// agent/ to policy and the default branch to Forgejo. Each is sent to the
// stand-in alone first, which writes to main, and then through Warden, which
// refuses it.
func TestForgejo_PolicyJudgesWhatForgejoReads(t *testing.T) {
	ensureEnv(t)
	upstream.SetHandler(t, forgejoWrites)
	opts := forgejoOpts(t, forgejoEnv)

	const (
		jsonType = "application/json"
		formType = "application/x-www-form-urlencoded"
		twoNames = "branch=agent/x&branch_name=main"
	)
	multipart := "--b\r\nContent-Disposition: form-data; name=\"branch\"\r\n\r\nagent/x\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"branch_name\"\r\n\r\nmain\r\n--b--\r\n"

	for _, tc := range []struct {
		name, method, query, label, body string
		status                           int
		wrote                            string // by Forgejo, asked directly
	}{
		{"a branch the role may write to", "PUT", "", jsonType, `{"branch":"agent/x"}`, 201, "agent/x"},
		{"a new branch from main", "POST", "", jsonType, `{"branch":"main","new_branch":"agent/y"}`, 201, "agent/y"},
		{"main", "PUT", "", jsonType, `{"branch":"main"}`, 403, "main"},
		{"main as the new branch", "PUT", "", jsonType, `{"branch":"agent/x","new_branch":"main"}`, 403, "main"},
		{"no branch", "PUT", "", jsonType, `{"content":"YQ=="}`, 403, "main"},

		{"a second key in another case", "PUT", "", jsonType, `{"branch":"agent/x","Branch":"main"}`, 400, "main"},
		{"the branch in the query", "PUT", "?branch=agent/x", jsonType, `{"content":"YQ=="}`, 400, "main"},
		{"a form", "PUT", "", formType, twoNames, 415, "main"},
		{"a body that is JSON to policy and a form to Forgejo", "PUT", "", jsonType + "; x=form-urlencoded",
			`{"branch":"agent/x","x":"&branch_name=main&y="}`, 415, "main"},
		// Policy reads no field of a multipart form, so the condition is not met.
		{"a multipart form", "PUT", "", "multipart/form-data; boundary=b", multipart, 403, "main"},
		{"a query alone", "DELETE", "?" + twoNames, "", "", 400, "main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			direct := httptest.NewRequest(tc.method, "/"+forgejoFile+tc.query, strings.NewReader(tc.body))
			if tc.label != "" {
				direct.Header.Set("Content-Type", tc.label)
			}
			answer := httptest.NewRecorder()
			forgejoWrites(answer, direct)
			if want := `{"wrote":"` + tc.wrote + `"}`; strings.TrimSpace(answer.Body.String()) != want {
				t.Fatalf("the stand-in answers %s, want %s: the row proves nothing", answer.Body, want)
			}

			upstream.Reset()
			o := opts
			o.Method, o.Path, o.Body = tc.method, forgejoFile+tc.query, tc.body
			if tc.label != "" {
				o.Headers = map[string]string{"Content-Type": tc.label}
			}
			status, body, _ := h.ChainRequest(t, leaderPort, forgejoEnv, o)
			calls := 0
			if tc.status == http.StatusCreated {
				calls = 1
				if !strings.Contains(string(body), tc.wrote) {
					t.Errorf("answer %s, want a write to %s", body, tc.wrote)
				}
			}
			h.AssertChain(t, upstream, status, body, h.ChainWant{Status: tc.status, UpstreamCalls: calls})
		})
	}
}

// TestForgejo_OnlyWardensCredential refuses a request that brings Forgejo a
// credential or a user of its own, or that acts on Warden's.
func TestForgejo_OnlyWardensCredential(t *testing.T) {
	ensureEnv(t)
	opts := forgejoOpts(t, forgejoEnv)

	const upload = "api/v1/repos/acme/widgets/issues/7/assets?name=a.txt"
	form := func(part string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"a.txt\"\r\n\r\nhello\r\n" + part + "--b--\r\n"
	}
	multipart := map[string]string{"Content-Type": "multipart/form-data; boundary=b"}

	for _, tc := range []struct {
		name, method, path, body string
		headers                  map[string]string
		status                   int
	}{
		{"an upload", "POST", upload, form(""), multipart, 200},
		{"a token part in an upload", "POST", upload, form("--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nmine\r\n"), multipart, 400},
		{"a token in the query", "GET", "api/v1/user?token=mine", "", nil, 400},
		{"a token in the query of Git", "GET", "acme/widgets.git/info/refs?service=git-upload-pack&token=mine", "", nil, 400},
		{"Sudo", "GET", "api/v1/user", "", map[string]string{"Sudo": "admin"}, 400},
		{"a new SSH key", "POST", "api/v1/user/keys", `{"title":"k","key":"ssh-ed25519 AAAA"}`, nil, 403},
		{"a page of the site", "GET", "acme/widgets", "", nil, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream.Reset()
			o := opts
			o.Method, o.Path, o.Body, o.Headers = tc.method, tc.path, tc.body, tc.headers
			status, body, _ := h.ChainRequest(t, leaderPort, forgejoEnv, o)
			calls := 0
			if tc.status == http.StatusOK {
				calls = 1
			}
			h.AssertChain(t, upstream, status, body, h.ChainWant{Status: tc.status, UpstreamCalls: calls})
		})
	}

	// Git's first request brings no identity and is passed on for Forgejo to
	// challenge. It is held to the same rule.
	upstream.Reset()
	status, body, _ := h.ChainRequest(t, leaderPort, forgejoEnv, h.ChainOpts{
		Path: "acme/widgets.git/info/refs?service=git-upload-pack&token=mine",
	})
	h.AssertChain(t, upstream, status, body, h.ChainWant{Status: 400})
}

// TestForgejo_LinksAreFollowedThroughTheGateway pages a listing, and writes to a
// renamed repository. Forgejo names its own address in the first and a path
// without a host in the second: the caller finds both on Warden, and the request
// that follows is judged and sent with Warden's credential like any other.
func TestForgejo_LinksAreFollowedThroughTheGateway(t *testing.T) {
	ensureEnv(t)
	const issues = "/api/v1/repos/acme/widgets/issues"
	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/acme/old/"):
			w.Header().Set("Location", strings.Replace(r.URL.RequestURI(), "/acme/old/", "/acme/widgets/", 1))
			w.WriteHeader(http.StatusTemporaryRedirect)
		case r.URL.Query().Get("page") == "":
			w.Header().Set("Link", "<"+upstream.URL+issues+"?page=2>; rel=\"next\"")
		}
	})
	// The links go onto Warden's external base, the protected-resource
	// resource_url.
	h.EnableProtectedResourceMetadata(t, leaderPort)
	t.Cleanup(func() { h.DisableProtectedResourceMetadata(t, leaderPort) })

	opts := forgejoOpts(t, forgejoEnv)
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
		header, before, after    string // around the URL to follow
		follow                   string // what Forgejo then receives
	}{
		{"paging", "GET", issues, "", 200, "Link", "<", `>; rel="next"`, issues + "?page=2"},
		{"a write to a renamed repository", "POST", "/api/v1/repos/acme/old/issues/7/comments", `{"body":"hi"}`,
			307, "Location", "", "", "/api/v1/repos/acme/widgets/issues/7/comments"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, port := range []int{leaderPort, h.GetStandbyPort(t)} {
				upstream.Reset()
				o := opts
				o.Method, o.Path, o.Body = tc.method, strings.TrimPrefix(tc.path, "/"), tc.body
				status, body, header := h.ChainRequest(t, port, forgejoEnv, o)
				h.AssertChain(t, upstream, status, body, h.ChainWant{Status: tc.status, UpstreamCalls: 1})
				sent := upstream.Last(t).RequestURI

				got := header.Get(tc.header)
				target := strings.TrimSuffix(strings.TrimPrefix(got, tc.before), tc.after)
				uri, onWarden := strings.CutPrefix(target, h.UserLegResourceURL)
				if !onWarden || !strings.HasSuffix(uri, "/gateway"+tc.follow) {
					t.Fatalf("%s to %s: %s = %q, want %s on the gateway", tc.method, sent, tc.header, got, tc.follow)
				}

				upstream.Reset()
				o.Path, o.RequestURI = "", uri
				status, body, _ = h.ChainRequest(t, port, forgejoEnv, o)
				h.AssertChain(t, upstream, status, body, h.ChainWant{Status: 200, UpstreamCalls: 1})
				last := upstream.Last(t)
				if last.RequestURI != tc.follow {
					t.Errorf("Forgejo received %q, want %q", last.RequestURI, tc.follow)
				}
				if auth := last.Header.Get("Authorization"); !strings.HasPrefix(auth, "Bearer ") || strings.Contains(auth, o.Bearer) {
					t.Error("the request that followed did not carry Warden's credential")
				}
			}
		})
	}
}

// TestForgejo_RefusedCredentialIsNotRepeated answers a 401 as Forgejo's API
// does, with the credential it was sent in the message: the caller gets the
// reason and not the credential.
func TestForgejo_RefusedCredentialIsNotRepeated(t *testing.T) {
	ensureEnv(t)
	upstream.SetHandler(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"message": "access token does not exist [sha: " + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") + "]\nclaim mismatch: warden_role",
		})
	})

	opts := forgejoOpts(t, forgejoEnv)
	opts.Path = "api/v1/user"
	for _, port := range []int{leaderPort, h.GetStandbyPort(t)} {
		upstream.Reset()
		status, body, _ := h.ChainRequest(t, port, forgejoEnv, opts)
		h.AssertChain(t, upstream, status, body, h.ChainWant{Status: 401, UpstreamCalls: 1})
		sent := strings.TrimPrefix(upstream.Last(t).Header.Get("Authorization"), "Bearer ")
		if sent == "" || strings.Contains(string(body), sent) {
			t.Fatal("the caller received the credential Warden sent")
		}
		if !strings.Contains(string(body), "claim mismatch: warden_role") {
			t.Errorf("the reason was lost: %s", body)
		}
	}
}
