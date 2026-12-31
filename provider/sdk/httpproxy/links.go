package httpproxy

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stephnangue/warden/framework"
)

// RewriteLinksKey is the mount setting that turns link rewriting on. It is on
// unless set to false, on every mount.
const RewriteLinksKey = "rewrite_links"

// LinkRewriter puts the URLs of an upstream's API that a response names in its
// headers onto the gateway, for a spec that sets Requested as RewriteResponse,
// Rewrite as ModifyResponse, and RewriteHeadersOnly. It carries the two mount
// settings this takes: RewriteLinksKey and ExternalURLKey. It is read only once
// the spec is built.
type LinkRewriter struct {
	// APIPrefix begins the path of the API, such as "/api/v4/". Only a URL under
	// it is moved.
	APIPrefix string

	// ExternalURLKey is the mount setting naming the address the upstream writes
	// in its links, when Warden reaches it at another. Such an upstream takes a
	// link's host from its own settings, whatever host the request named. Empty,
	// the setting's default, means the address Warden reaches.
	ExternalURLKey string

	// RootRelative also moves a Location that names no host, only a path such as
	// /api/v1/repos/acme/new-name, for an upstream that redirects so. Unmoved, the
	// client would look for the path on Warden itself. Any path of the upstream is
	// moved, not the API's alone: the gateway judges it like any other request.
	RootRelative bool
}

// Enabled reports whether the mount rewrites links.
func (l *LinkRewriter) Enabled(state map[string]any) bool {
	v, ok := state[RewriteLinksKey].(bool)
	return !ok || v
}

// ExternalURL returns the mount's ExternalURLKey, or "".
func (l *LinkRewriter) ExternalURL(state map[string]any) string {
	v, _ := state[l.ExternalURLKey].(string)
	return v
}

// checkExternalURL accepts an http or https URL with a host and at most a path,
// the one the upstream is served under: no user, query or fragment. Links are
// only compared with it; no request is ever sent to it.
func (l *LinkRewriter) checkExternalURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", l.ExternalURLKey, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be an http or https URL, such as https://git.example.com", l.ExternalURLKey)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%s must not carry a user, a query or a fragment", l.ExternalURLKey)
	}
	return nil
}

// ReadConfig puts the two settings in out, for OnConfigRead.
func (l *LinkRewriter) ReadConfig(state, out map[string]any) {
	out[RewriteLinksKey] = l.Enabled(state)
	out[l.ExternalURLKey] = l.ExternalURL(state)
}

// WriteConfig takes the two settings of a config write into state, for
// OnConfigWrite.
func (l *LinkRewriter) WriteConfig(d *framework.FieldData, state map[string]any) error {
	if v, ok := d.GetOk(RewriteLinksKey); ok {
		if b, ok := v.(bool); ok {
			state[RewriteLinksKey] = b
		}
	}
	if v, ok := d.GetOk(l.ExternalURLKey); ok {
		ext, _ := v.(string)
		ext = strings.TrimRight(ext, "/")
		if ext != "" {
			if err := l.checkExternalURL(ext); err != nil {
				return err
			}
		}
		state[l.ExternalURLKey] = ext
	}
	return nil
}

// InitializeConfig takes the two settings of a stored or mount-time config into
// state, for OnInitialize.
func (l *LinkRewriter) InitializeConfig(config, state map[string]any) {
	if b, ok := ConfigBool(config[RewriteLinksKey]); ok {
		state[RewriteLinksKey] = b
	}
	if ext, ok := config[l.ExternalURLKey].(string); ok {
		state[l.ExternalURLKey] = strings.TrimRight(ext, "/")
	}
}

// ValidateConfig checks the two settings, for ValidateExtraConfig.
func (l *LinkRewriter) ValidateConfig(conf map[string]any) error {
	if v, set := conf[RewriteLinksKey]; set {
		if _, ok := ConfigBool(v); !ok {
			return fmt.Errorf("invalid %s %v: must be a boolean", RewriteLinksKey, v)
		}
	}
	if v, set := conf[l.ExternalURLKey]; set {
		ext, ok := v.(string)
		if !ok {
			return fmt.Errorf("invalid %s %v: must be a string", l.ExternalURLKey, v)
		}
		if ext = strings.TrimRight(ext, "/"); ext != "" {
			return l.checkExternalURL(ext)
		}
	}
	return nil
}

// upstreamBase is one address the upstream answers by: its origin
// (scheme://host[:port]) and the path it is served under, without a trailing
// slash.
type upstreamBase struct{ origin, path string }

// Requested rewrites the responses that page or move: GET and HEAD. A git push
// or a GraphQL POST is never rewritten.
func (l *LinkRewriter) Requested(r *http.Request, state map[string]any) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && l.Enabled(state)
}

// Rewrite puts the API's URLs a response names in its headers onto the gateway:
// each Link target, and a Location (a project that moved answers 301 with one).
// Only a URL followed by APIPrefix under one of two addresses is touched: the
// upstream this request went to, and the mount's ExternalURLKey when set. The
// path the upstream is served under is part of either address, so it drops out.
// Everything else passes byte for byte: other origins (object storage, a CDN),
// the query, the parameters, the other links. With RootRelative, a Location
// without a host is moved too.
//
// It fails open, link by link: a value it cannot scan is left as the upstream
// wrote it, which is never worse than not rewriting. The body is never read, so
// its compression is kept. It only reads its arguments, rc.State included, so it
// is safe on the proxy's concurrent response path, and it allocates only when a
// header moves.
func (l *LinkRewriter) Rewrite(resp *http.Response, rc RewriteContext) error {
	if rc.Prefix == "" {
		return nil
	}
	var known [2]upstreamBase
	bases := known[:0]
	if origin, path, ok := splitBase(rc.UpstreamBase); ok {
		bases = append(bases, upstreamBase{origin, path})
	}
	if ext := l.ExternalURL(rc.State); ext != "" {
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
			moved, changed := l.rewriteLinkValue(v, bases, rc.Prefix)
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
		moved, ok := l.onGateway(loc, bases, rc.Prefix)
		if !ok && l.RootRelative {
			moved, ok = rootOnGateway(loc, bases, rc.Prefix)
		}
		if ok {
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

// onGateway returns target moved onto prefix when it names the API under one of
// bases: the origin, in any letter case as hosts are, then the base's path and
// APIPrefix, exactly. The part after the base's path is kept as the upstream
// escaped it.
func (l *LinkRewriter) onGateway(target string, bases []upstreamBase, prefix string) (string, bool) {
	for _, base := range bases {
		if len(target) <= len(base.origin) || !strings.EqualFold(target[:len(base.origin)], base.origin) {
			continue
		}
		rest := target[len(base.origin):]
		if !strings.HasPrefix(rest, base.path) || !strings.HasPrefix(rest[len(base.path):], l.APIPrefix) {
			continue
		}
		return prefix + rest[len(base.path):], true
	}
	return "", false
}

// rootOnGateway returns target moved onto prefix when it is a path without a
// host: not //host/path, nor /\host/path, which clients read as the same. The
// path the upstream is served under drops out. The external address is the last
// of bases and is tried first, since the upstream writes its own.
func rootOnGateway(target string, bases []upstreamBase, prefix string) (string, bool) {
	if target[0] != '/' || (len(target) > 1 && (target[1] == '/' || target[1] == '\\')) {
		return "", false
	}
	for i := len(bases) - 1; i >= 0; i-- {
		if rest, ok := strings.CutPrefix(target, bases[i].path); ok && strings.HasPrefix(rest, "/") {
			return prefix + rest, true
		}
	}
	return "", false
}

// rewriteLinkValue rewrites the <target> of each link in one Link header value
// (`<url>; rel="next", <url>; rel="first"`). A '<' inside a quoted parameter
// is not a target. Nothing is allocated unless a target moves.
func (l *LinkRewriter) rewriteLinkValue(v string, bases []upstreamBase, prefix string) (string, bool) {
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
			if moved, ok := l.onGateway(v[i+1:i+1+end], bases, prefix); ok {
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
