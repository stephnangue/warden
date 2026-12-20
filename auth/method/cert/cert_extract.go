package cert

import (
	"crypto/x509"

	"github.com/stephnangue/warden/listener"
	"github.com/stephnangue/warden/logical"
)

// extractClientCert extracts the client certificate from the request.
// The cert forwarding middleware stores it in the request context after
// extracting it from either the header the listener names for its trusted
// proxies (trusted_proxy_client_cert_header) or, on a listener without
// trusted proxies, the TLS connection state (direct mTLS / LB passthrough).
// On cluster-forwarded requests (standby → leader), the header is
// re-forwarded and re-parsed, so ForwardedClientCert works correctly
// for all paths.
func extractClientCert(req *logical.Request) *x509.Certificate {
	if req.HTTPRequest == nil {
		return nil
	}

	return listener.ForwardedClientCert(req.HTTPRequest.Context())
}
