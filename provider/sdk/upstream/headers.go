package upstream

import (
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

// StripHopByHop removes from h the headers of the client's connection to
// Warden: every header a Connection line names, on every line, then the
// hop-by-hop headers themselves, Connection among them. It is the only reader
// of Connection in a gateway: a gateway calls it before it sets any header,
// so no Connection line can name a header Warden sets. It allocates nothing
// when no Connection line names a header in other than canonical form.
func StripHopByHop(h http.Header) {
	for _, line := range h["Connection"] {
		for name := range strings.SplitSeq(line, ",") {
			if name = textproto.TrimString(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHop {
		delete(h, name)
	}
}
