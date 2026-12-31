package forgejo

import (
	"net/http"
	"strings"

	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// externalURLKey is the mount setting naming the address Forgejo writes in its
// Link headers, its ROOT_URL, when Warden reaches it at another forgejo_url.
const externalURLKey = "forgejo_external_url"

// links moves the paging URLs of Forgejo's API onto the gateway, and the
// redirects of a renamed owner or repository, which it writes without a host.
// The client then follows them through Warden, where policy judges the new name.
var links = &httpproxy.LinkRewriter{APIPrefix: apiPrefix, ExternalURLKey: externalURLKey, RootRelative: true}

// rewriteRequested reports whether rewriteResponse has something to look for.
// It takes every method, since a write or the first request of Git can be
// redirected too.
func rewriteRequested(r *http.Request, state map[string]any) bool {
	return links.Enabled(state) || sendsCredential(r)
}

// rewriteResponse takes Warden's credential out of a 401, and moves the links of
// a response onto the gateway unless the mount turned that off.
func rewriteResponse(resp *http.Response, rc httpproxy.RewriteContext) error {
	if err := removeCredential(resp); err != nil {
		return err
	}
	if rc.Prefix == "" || !links.Enabled(rc.State) {
		return nil
	}
	if err := links.Rewrite(resp, rc); err != nil {
		return err
	}
	if path, onGateway := strings.CutPrefix(resp.Header.Get("Location"), rc.Prefix); onGateway {
		if served, changed := withGitSuffix(path); changed {
			resp.Header.Set("Location", rc.Prefix+served)
		}
	}
	return nil
}

// withGitSuffix puts ".git" after the repository in the URL of a Git request
// that lacks it. Forgejo drops it when it redirects a renamed repository, and
// the mount serves Git with it only.
func withGitSuffix(target string) (string, bool) {
	if strings.HasPrefix(target, apiPrefix) {
		return target, false
	}
	path, _, _ := strings.Cut(target, "?")
	for _, service := range [...]string{"/info/refs", "/git-upload-pack", "/git-receive-pack"} {
		repo, isGit := strings.CutSuffix(path, service)
		if isGit && strings.Count(repo, "/") == 2 && !strings.HasSuffix(repo, ".git") {
			return repo + ".git" + target[len(repo):], true
		}
	}
	return target, false
}
