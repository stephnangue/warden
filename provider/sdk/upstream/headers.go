package upstream

import (
	"iter"
	"net/http"
	"net/textproto"
	"strings"
)

// hopByHop are the headers that belong to one connection, not to the request
// (RFC 9110 §7.6.1, and the older ones proxies still meet), in canonical form.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Trailers", "Transfer-Encoding", "Upgrade",
}

// connectionNames yields every header name h's Connection lines hold, on every
// line, as sent. It is the only reader of Connection, so what
// NamedByConnection finds is what StripHopByHop removes.
func connectionNames(h http.Header) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, line := range h["Connection"] {
			for name := range strings.SplitSeq(line, ",") {
				if name = textproto.TrimString(name); name != "" && !yield(name) {
					return
				}
			}
		}
	}
}

// StripHopByHop removes from h the headers of the client's connection to
// Warden: every header a Connection line names, on every line, then the
// hop-by-hop headers themselves, Connection among them. A gateway calls it
// before it sets any header, so no Connection line can name a header Warden
// sets. It allocates nothing when no Connection line names a header in other
// than canonical form.
func StripHopByHop(h http.Header) {
	for name := range connectionNames(h) {
		h.Del(name)
	}
	for _, name := range hopByHop {
		delete(h, name)
	}
}

// NamedByConnection reports whether a Connection line of h names header, in
// any case, so that StripHopByHop would remove it. It changes nothing and
// allocates nothing.
func NamedByConnection(h http.Header, header string) bool {
	for name := range connectionNames(h) {
		if strings.EqualFold(name, header) {
			return true
		}
	}
	return false
}
