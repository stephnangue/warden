package helper

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// ErrIdPUnreachable marks a config write that failed because the identity
// provider could not be reached: the connection failed (DNS, dial, TLS, a
// timeout, the request's deadline) or the provider answered 5xx. The write
// answers 502, which says "try again"; a config the provider rejects, or one
// that is wrong by itself, answers 400, which says "fix the config".
var ErrIdPUnreachable = errors.New("the identity provider could not be reached")

// probeTimeout bounds one probe of an identity provider.
const probeTimeout = 10 * time.Second

// ProbeURL fetches rawURL, an identity provider's discovery document or key
// set, trusting caPEM when it is set, as a config write does before it
// trusts what the provider publishes. It returns nil on a 200, an error
// wrapping ErrIdPUnreachable when the provider can't be reached, and any
// other error for a config that is wrong: a URL that isn't an http or https
// URL with a host, a CA that doesn't parse, or an answer other than 200 and
// 5xx (a 404 names a wrong URL).
func ProbeURL(ctx context.Context, rawURL, caPEM string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http or https URL", rawURL)
	}
	client, err := probeClient(caPEM)
	if err != nil {
		return err
	}
	if t, ok := client.Transport.(*http.Transport); ok {
		defer t.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIdPUnreachable, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode >= 500:
		return fmt.Errorf("%w: %s answered %d", ErrIdPUnreachable, rawURL, resp.StatusCode)
	}
	return fmt.Errorf("%s answered %d", rawURL, resp.StatusCode)
}

// probeClient is the client of one probe. Without caPEM it is the default
// transport's. With it, a clone of the default transport trusting caPEM, so
// the probe goes through the proxy the environment names, with the default
// timeouts, as the discovery that follows the probe does; ProbeURL closes its
// connections once the probe is done.
func probeClient(caPEM string) (*http.Client, error) {
	client := &http.Client{Timeout: probeTimeout}
	if caPEM == "" {
		return client, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("failed to parse CA certificate")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool}
	client.Transport = t
	return client, nil
}

// Unreachable reports whether err, from a config write that called an
// identity provider, is a failure to reach it: ErrIdPUnreachable, the
// request's deadline, a network error or a timeout, or a TLS failure. A
// wrong oidc_discovery_ca_pem is a TLS failure: it is retried too, and the
// error says why.
func Unreachable(err error) bool {
	if errors.Is(err, ErrIdPUnreachable) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var (
		opErr      *net.OpError
		dnsErr     *net.DNSError
		verifyErr  *tls.CertificateVerificationError
		authErr    x509.UnknownAuthorityError
		hostErr    x509.HostnameError
		invalidErr x509.CertificateInvalidError
		recordErr  tls.RecordHeaderError
		netErr     net.Error
	)
	switch {
	case errors.As(err, &opErr), errors.As(err, &dnsErr), errors.As(err, &verifyErr),
		errors.As(err, &authErr), errors.As(err, &hostErr), errors.As(err, &invalidErr),
		errors.As(err, &recordErr):
		return true
	case errors.As(err, &netErr):
		return netErr.Timeout()
	}
	return false
}

// IdPWriteStatus is the status of a config write that failed with err after
// calling an identity provider: 502 when it couldn't be reached, else 400.
func IdPWriteStatus(err error) int {
	if Unreachable(err) {
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
}
