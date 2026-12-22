package httpproxy

import (
	"net/http"
	"strings"

	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/upstream"
)

// BaseHeadersToRemove is the standard set of headers stripped from all proxied
// requests, besides the hop-by-hop ones upstream.StripHopByHop removes.
// Provider specs can add extra headers via ExtraHeadersToRemove.
var BaseHeadersToRemove = append(logical.WardenRequestHeaders(),
	// Security headers (replaced with provider credentials)
	"Authorization",
	// Proxy headers
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Real-Ip",
	"Forwarded",
)

// StripInboundHeaders removes from h every inbound header that must not reach the
// upstream: the hop-by-hop headers and the ones the request's Connection lines
// name (upstream.StripHopByHop), BaseHeadersToRemove, and the spec's
// ExtraHeadersToRemove and ExtraHeaderPrefixesToRemove.
func (s *ProviderSpec) StripInboundHeaders(h http.Header) {
	upstream.StripHopByHop(h)
	for _, name := range BaseHeadersToRemove {
		h.Del(name)
	}
	for _, name := range s.ExtraHeadersToRemove {
		h.Del(name)
	}
	if len(s.ExtraHeaderPrefixesToRemove) > 0 {
		removeHeaderPrefixes(h, s.ExtraHeaderPrefixesToRemove)
	}
}

// removeHeaderPrefixes deletes every header whose name begins with one of
// prefixes, ignoring case. Deleting from a map while ranging over it is safe in Go.
func removeHeaderPrefixes(h http.Header, prefixes []string) {
	for name := range h {
		for _, p := range prefixes {
			if len(name) >= len(p) && strings.EqualFold(name[:len(p)], p) {
				delete(h, name)
				break
			}
		}
	}
}
