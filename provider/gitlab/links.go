package gitlab

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// stateRewriteLinks is the mount setting that turns link rewriting on. It is
// on unless set to false, on every mount.
const stateRewriteLinks = "rewrite_links"

func rewriteLinksEnabled(state map[string]any) bool {
	v, ok := state[stateRewriteLinks].(bool)
	return !ok || v
}

// stateExternalURL is the mount setting naming the address GitLab writes in
// its links, its external_url, when Warden reaches GitLab at another
// gitlab_address. GitLab takes a link's host from external_url, whatever host
// the request named. Empty, the default, means gitlab_address.
const stateExternalURL = "gitlab_external_url"

func externalURL(state map[string]any) string {
	v, _ := state[stateExternalURL].(string)
	return v
}

// checkExternalURL accepts an http or https URL with a host and at most a
// path, GitLab's relative URL root: no user, query or fragment. Links are
// only compared with it; no request is ever sent to it.
func checkExternalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", stateExternalURL, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an http or https URL, such as https://gitlab.example.com", stateExternalURL)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%s must not carry a user, a query or a fragment", stateExternalURL)
	}
	return nil
}

// upstreamBase is one address GitLab answers by: its origin
// (scheme://host[:port]) and the path of its relative URL root, without a
// trailing slash.
type upstreamBase struct{ origin, path string }

// rewriteRequested rewrites the responses that page or move: GET and HEAD.
// A git push or a GraphQL POST is never rewritten.
func rewriteRequested(r *http.Request, state map[string]any) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && rewriteLinksEnabled(state)
}

// rewriteLinks puts the GitLab REST URLs a response names in its headers onto
// the gateway: each Link target, and a Location (a moved project answers 301
// with one). Only a URL followed by /api/v4/ under one of two addresses is
// touched: the upstream this request went to, which GitLab puts in a
// Location, and gitlab_external_url, which it puts in a Link when set. A
// relative URL root is part of either address, so it drops out. Everything
// else passes byte for byte: other origins (object storage, a CDN), the
// query, the parameters, the other links.
//
// It fails open, link by link: a value it cannot scan is left as GitLab wrote
// it, which is never worse than not rewriting. The body is never read
// (RewriteHeadersOnly), so its compression is kept. It only reads its
// arguments, rc.State included, so it is safe on the proxy's concurrent
// response path, and it allocates only when a header moves.
func rewriteLinks(resp *http.Response, rc httpproxy.RewriteContext) error {
	if rc.Prefix == "" {
		return nil
	}
	var known [2]upstreamBase
	bases := known[:0]
	if origin, path, ok := splitBase(rc.UpstreamBase); ok {
		bases = append(bases, upstreamBase{origin, path})
	}
	if ext := externalURL(rc.State); ext != "" {
		if origin, path, ok := splitBase(ext); ok {
			bases = append(bases, upstreamBase{origin, path})
		}
	}
	if len(bases) == 0 {
		return nil
	}
	if values := resp.Header.Values("Link"); len(values) > 0 {
		var out []string
		for i, v := range values {
			moved, changed := rewriteLinkValue(v, bases, rc.Prefix)
			if changed && out == nil {
				out = make([]string, len(values))
				copy(out, values)
			}
			if changed {
				out[i] = moved
			}
		}
		if out != nil {
			resp.Header["Link"] = out
		}
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if moved, ok := onGateway(loc, bases, rc.Prefix); ok {
			resp.Header.Set("Location", moved)
		}
	}
	return nil
}

// splitBase splits a configured base URL into its origin (scheme://host[:port])
// and its path without a trailing slash, by hand: only its own text is
// compared, and nothing is decoded.
func splitBase(base string) (origin, path string, ok bool) {
	scheme := strings.Index(base, "://")
	if scheme <= 0 {
		return "", "", false
	}
	rest := base[scheme+len("://"):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return base, "", rest != ""
	}
	if slash == 0 {
		return "", "", false
	}
	return base[:scheme+len("://")+slash], strings.TrimRight(rest[slash:], "/"), true
}

// onGateway returns target moved onto prefix when it names GitLab's REST API
// under one of bases: the origin, in any letter case as hosts are, then the
// base's path and /api/v4/, exactly. The part after the base's path is kept as
// GitLab escaped it.
func onGateway(target string, bases []upstreamBase, prefix string) (string, bool) {
	for _, base := range bases {
		if len(target) <= len(base.origin) || !strings.EqualFold(target[:len(base.origin)], base.origin) {
			continue
		}
		rest := target[len(base.origin):]
		if !strings.HasPrefix(rest, base.path) || !strings.HasPrefix(rest[len(base.path):], "/api/v4/") {
			continue
		}
		return prefix + rest[len(base.path):], true
	}
	return "", false
}

// rewriteLinkValue rewrites the <target> of each link in one Link header value
// (`<url>; rel="next", <url>; rel="first"`). A '<' inside a quoted parameter
// is not a target. Nothing is allocated unless a target moves.
func rewriteLinkValue(v string, bases []upstreamBase, prefix string) (string, bool) {
	var b strings.Builder
	last := 0
	quoted := false
scan:
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case quoted:
			if c == '\\' {
				i++
			} else if c == '"' {
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '<':
			end := strings.IndexByte(v[i+1:], '>')
			if end < 0 {
				break scan // unterminated: the rest is left as it is
			}
			if moved, ok := onGateway(v[i+1:i+1+end], bases, prefix); ok {
				if last == 0 {
					b.Grow(len(v) + len(prefix))
				}
				b.WriteString(v[last : i+1])
				b.WriteString(moved)
				last = i + 1 + end
			}
			i += end + 1
		}
	}
	if b.Len() == 0 {
		return v, false
	}
	b.WriteString(v[last:])
	return b.String(), true
}
