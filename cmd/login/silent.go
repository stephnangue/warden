package login

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/stephnangue/warden/api"
	"github.com/stephnangue/warden/cmd/helpers"
)

// silentTimeout bounds the silent sign-in: an identity provider that signs a
// person in with no page answers at once, and a login that falls back to the
// browser waits no longer. Tests shorten it.
var silentTimeout = 3 * time.Second

// silentSignIn tries to finish the sign-in with no browser. It fetches the
// authorization URL itself, with prompt=none added (OpenID Connect Core 1.0,
// 3.1.2.1), and follows no redirect. An identity provider that signs the
// person in with no page, a dev or test one, answers with a redirect to
// redirectURI carrying a code and the login's state: that is the sign-in's
// result. Anything else gives ok=false, and the browser takes the same URL:
// an error such as login_required, a page, a failure to connect. The state
// is still unused then, since no answer reached Warden's callback.
//
// Some URLs are never tried (silentAllowed). The request carries no cookie,
// so it can't ride a browser's session, and nothing of Warden's: no header,
// no client certificate, since the URL is the server's choice (silentClient).
func silentSignIn(ctx context.Context, client *api.Client, authURL, redirectURI, state string) (callbackResult, bool) {
	u, err := url.Parse(authURL)
	if err != nil || !silentAllowed(u) {
		return callbackResult{}, false
	}
	// Appended, not re-encoded: the rest of the URL reaches the provider as
	// the server wrote it.
	if u.RawQuery == "" {
		u.RawQuery = "prompt=none"
	} else {
		u.RawQuery += "&prompt=none"
	}

	ctx, cancel := context.WithTimeout(ctx, silentTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return callbackResult{}, false
	}
	hc := silentClient(client, u)
	defer hc.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		return callbackResult{}, false
	}
	// The body is never read: only the redirect matters.
	_ = resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return callbackResult{}, false
	}
	loc, err := resp.Location()
	if err != nil {
		return callbackResult{}, false
	}
	want, err := url.Parse(redirectURI)
	if err != nil || loc.Scheme != want.Scheme || loc.Host != want.Host || loc.Path != want.Path {
		return callbackResult{}, false
	}
	q := loc.Query()
	if q.Get("state") != state || q.Get("code") == "" || q.Get("error") != "" {
		return callbackResult{}, false
	}
	return callbackResult{Code: q.Get("code")}, true
}

// silentAllowed reports whether the sign-in may be tried silently at u. Not
// when u asks for a fresh sign-in (prompt: prompt=login is what a mount's
// reauthenticate_after asks for) or for a strength of authentication
// (acr_values, claims: a mount's mfa_options), which a provider that signs
// people in with no page would answer with a sign-in the mount then refuses,
// at every attempt. Nor at a link-local, multicast or unspecified address:
// no identity provider is reached there, and a cloud's metadata service is.
func silentAllowed(u *url.URL) bool {
	q := u.Query()
	if q.Has("prompt") || q.Has("acr_values") || q.Has("claims") {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil &&
		(ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()) {
		return false
	}
	return true
}

// silentClient is the silent sign-in's own HTTP client, never the API
// client's, which carries Warden's headers and a client certificate: it sends
// no cookie, follows no redirect, and gives up after silentTimeout. The roots
// the API client trusts for Warden (WARDEN_CACERT, the dev CA of -dev-tls) are
// trusted only at Warden's own address, where dev mode serves its identity
// provider; anywhere else, the system's.
func silentClient(client *api.Client, target *url.URL) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if sameOrigin(target, client.Address()) {
		if tc := client.TLSConfig(); tc != nil {
			transport.TLSClientConfig.RootCAs = tc.RootCAs
			transport.TLSClientConfig.InsecureSkipVerify = tc.InsecureSkipVerify
			transport.TLSClientConfig.ServerName = tc.ServerName
		}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   silentTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sameOrigin reports whether u is at Warden's address addr: the same scheme,
// host and port, a default port written or not, in any case.
func sameOrigin(u *url.URL, addr string) bool {
	a, err := url.Parse(addr)
	if err != nil {
		return false
	}
	x, errX := helpers.NormalizeAddr(u.Scheme + "://" + u.Host)
	y, errY := helpers.NormalizeAddr(a.Scheme + "://" + a.Host)
	return errX == nil && errY == nil && x == y
}

// checkAuthURL refuses an authorization URL that isn't an http or https URL
// before anything fetches or opens it: the browser opener hands it to the
// system (open, xdg-open), which would open other schemes too.
func checkAuthURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("starting the sign-in: the server returned an authorization URL that isn't an http or https URL")
	}
	return nil
}
