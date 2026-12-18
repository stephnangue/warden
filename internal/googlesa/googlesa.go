// Package googlesa obtains Google access tokens with a service-account key, for
// the GCP source driver and the GCS publisher, and hands the JWT each token is
// obtained with to the assertion gate before it is sent.
//
// x/oauth2 signs a key's grant, a JWT, inside itself and posts it to Google's
// token endpoint at once, with no context. No caller sees the grant between the
// two, so this package catches it on the wire: the HTTP client handed to x/oauth2
// is wrapped, and a request carrying a JWT-bearer grant leaves only once the gate
// has released the grant, as signed for the caller's context.
package googlesa

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper"
	"github.com/stephnangue/warden/helper/opaque"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// jwtBearerGrantType is the grant_type of the request x/oauth2 posts a
// service-account grant in (RFC 7523).
const jwtBearerGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// Gate releases a signed JWT once its audit entry is recorded, as
// *credential.AssertionGate and *credential.BoundGate do.
type Gate interface {
	Release(ctx context.Context, a *credential.SignedAssertion) (string, error)
}

// Validate refuses keyJSON unless it is a service-account key. Any other type of
// document is refused: an external_account one, say, would have token minting
// read the files or call the URLs it names. Nothing is signed.
func Validate(keyJSON string) error {
	_, err := google.CredentialsFromJSONWithType(context.Background(), []byte(keyJSON), google.ServiceAccount)
	return err
}

// Token obtains an access token for scopes with the service-account key keyJSON,
// over client, or over the default transport when client is nil. Its grant is
// released through gate as signed for ctx: for ctx's request, or under ctx's
// trigger when it has none. A grant the gate refuses is not sent, and Token
// returns the refusal as the gate gave it, so errors.Is finds
// credential.ErrAssertionNotRecorded through it: x/oauth2 would have flattened it.
func Token(ctx context.Context, client *http.Client, gate Gate, keyJSON string, scopes ...string) (*oauth2.Token, error) {
	tap := &grantTap{ctx: ctx, gate: gate}
	tapped := &http.Client{}
	if client != nil {
		*tapped = *client
	}
	tap.base, tapped.Transport = tapped.Transport, tap

	creds, err := google.CredentialsFromJSONWithType(context.WithValue(ctx, oauth2.HTTPClient, tapped),
		[]byte(keyJSON), google.ServiceAccount, scopes...)
	if err != nil {
		return nil, fmt.Errorf("service-account key: %w", err)
	}
	tok, err := creds.TokenSource.Token()
	if refusal := tap.refusal(); refusal != nil {
		return nil, refusal
	}
	return tok, err
}

// grantTap is the transport x/oauth2 posts through. It releases the grant a
// request carries through the gate before the request leaves, and keeps a
// refusal for Token to return. One serves one Token call.
type grantTap struct {
	ctx  context.Context
	gate Gate
	base http.RoundTripper

	mu      sync.Mutex
	refused error
}

func (t *grantTap) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if req.Body == nil {
		return base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	// The values parsed before a malformed pair are kept, so a grant is found
	// whatever follows it.
	if form, _ := url.ParseQuery(string(body)); form.Get("grant_type") == jwtBearerGrantType {
		if err := t.release(form.Get("assertion")); err != nil {
			t.mu.Lock()
			t.refused = err
			t.mu.Unlock()
			return nil, err
		}
	}
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	return base.RoundTrip(out)
}

// release hands grant to the gate. What does not decode as a signed JWT is
// refused rather than sent with no entry.
func (t *grantTap) release(grant string) error {
	if t.gate == nil {
		return fmt.Errorf("%w: the grant's signer is not wired to the audit devices", credential.ErrAssertionNotRecorded)
	}
	header, claims, err := helper.ParseJWTUnverified(grant)
	if err != nil {
		return fmt.Errorf("the grant x/oauth2 signed does not decode: %w", err)
	}
	_, err = t.gate.Release(t.ctx, &credential.SignedAssertion{
		Kind:   credential.AssertionKindGrant,
		Signer: credential.SignerRef{Backend: credential.SignerLocal},
		Alg:    header.Alg,
		Kid:    header.Kid,
		Typ:    header.Typ,
		JWT:    opaque.New(grant),
		Claims: opaque.New(claims),
	})
	return err
}

func (t *grantTap) refusal() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refused
}
