// Package upstream builds the URL a gateway request is forwarded to, and
// removes the client's hop-by-hop headers from it (StripHopByHop).
//
// The path a request is authorized on is the decoded request path. Forwarding
// must send that same path, re-escaped, and nothing else. Concatenating it into
// a string and parsing the string again decodes it a second time: a client that
// sends "%252e%252e" is authorized on a literal "%2e%2e" segment and the
// upstream receives "%2e%2e", which it may resolve as "..". Every gateway that
// forwards a request path builds its URL here.
//
// The escaping on the wire may be the client's own (EscapedURL), when it
// decodes to that same authorized path: an upstream that reads "%2F" inside an
// identifier then receives it.
package upstream

import (
	"fmt"
	"net/url"
	"strings"
)

// URL returns base with path appended and rawQuery as its query. base is the
// operator's configured upstream ("https://api.example.com" or one with a path
// such as "https://mcp.example.com/mcp"), parsed once; its own escaping is
// kept. path is a decoded request path: it is appended exactly as given and
// escaped once on the wire, never decoded again.
//
// The result's path is base's path followed by path, with no slash added or
// removed, so ".../gateway" and ".../gateway/" still reach different upstream
// paths.
func URL(base, path, rawQuery string) (*url.URL, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q: scheme and host are required", base)
	}
	escaped := u.EscapedPath() + (&url.URL{Path: path}).EscapedPath()
	u.Path += path
	// Kept only while it is a valid encoding of Path; net/url falls back to
	// escaping Path itself otherwise.
	u.RawPath = escaped
	u.RawQuery = rawQuery
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// EscapedURL is URL with escapedPath, the client's own escaping of path, kept
// on the wire. It refuses an escapedPath that does not decode to exactly path,
// the path the request was authorized on, so no caller can forward anything
// policy did not see. Nothing is decoded twice.
func EscapedURL(base, path, escapedPath, rawQuery string) (*url.URL, error) {
	if decoded, err := url.PathUnescape(escapedPath); err != nil || decoded != path {
		return nil, fmt.Errorf("escaped path does not decode to the authorized path")
	}
	u, err := URL(base, path, rawQuery)
	if err != nil {
		return nil, err
	}
	// u.RawPath is base's escaping followed by path's canonical one; keep the
	// base part and put the client's in place of the rest.
	u.RawPath = strings.TrimSuffix(u.RawPath, (&url.URL{Path: path}).EscapedPath()) + escapedPath
	return u, nil
}
