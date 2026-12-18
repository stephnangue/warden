package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	capoidc "github.com/hashicorp/cap/oidc"
	"github.com/hashicorp/cap/oidc/clientassertion"
	"golang.org/x/oauth2"

	"github.com/stephnangue/warden/api/dpop"
	"github.com/stephnangue/warden/auth/helper"
	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/framework"
	jwtparse "github.com/stephnangue/warden/helper"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/helper/selector"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

var (
	errLoginRefused      = errors.New("the identity provider did not complete the login, or its ID token did not verify")
	errRedirectNotListed = errors.New("redirect_uri is not one of the mount's allowed_redirect_uris")
	errKeyRequired       = errors.New("this mount binds sessions to a key the client holds (dpop_enabled), and the login " +
		"offered none (dpop_jkt): sign in with a current warden CLI, without -no-store, or ask an operator to set " +
		"dpop_enabled=false on the mount")
	errKeyNotProven = errors.New("the login's DPoP proof of the key it offered is missing or invalid")
	// errNotRecorded answers a login whose client assertion no audit device
	// recorded. What failed goes to the log, not to the caller.
	errNotRecorded = errors.New("internal error")
)

// clientAssertionType is the client_assertion_type of a JWT client assertion
// (RFC 7523 §2.2).
const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func (b *oidcAuthBackend) pathAuthURL() *framework.Path {
	return &framework.Path{
		Pattern: "auth_url",
		Fields: map[string]*framework.FieldSchema{
			"redirect_uri": {
				Type:        framework.TypeString,
				Description: "Where the identity provider sends the browser back: one of allowed_redirect_uris (a loopback one on any port).",
				Required:    true,
			},
			"login_binding": {
				Type:        framework.TypeString,
				Description: "base64url SHA-256 of a 32-byte secret the client keeps, presented as login_proof at callback.",
				Required:    true,
			},
			"dpop_jkt": {
				Type: framework.TypeString,
				Description: "RFC 7638 thumbprint of the P-256 key the session is to be bound to (RFC 9449 §10), proven at " +
					"callback with a DPoP proof. Required when the mount binds sessions (dpop_enabled).",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleAuthURL,
				Summary:  "Start a login: the identity provider's authorization URL and the login state",
			},
		},
		HelpSynopsis: "Start a login",
		HelpDescription: "Returns the authorization URL to open in a browser and the state the identity provider " +
			"sends back. The pending login is sealed into the state: the mount keeps nothing.",
	}
}

func (b *oidcAuthBackend) pathCallback() *framework.Path {
	return &framework.Path{
		Pattern: "callback",
		Fields: map[string]*framework.FieldSchema{
			"state": {
				Type:        framework.TypeString,
				Description: "The state auth_url returned, as the identity provider sent it back.",
			},
			"code": {
				Type:        framework.TypeString,
				Description: "The authorization code the identity provider sent back.",
			},
			"login_proof": {
				Type:        framework.TypeString,
				Description: "base64url of the secret whose hash was sent as login_binding.",
			},
			"error": {
				Type:        framework.TypeString,
				Description: "The error the identity provider sent back instead of a code, if any.",
			},
			"error_description": {
				Type:        framework.TypeString,
				Description: "The identity provider's description of that error.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.handleCallback,
				Summary:  "Finish a login: exchange the code and issue a session",
			},
		},
		HelpSynopsis: "Finish a login",
		HelpDescription: "Exchanges the authorization code at the identity provider, verifies the ID token and " +
			"issues a ticket token: a self-contained session carrying no role. The identity provider's tokens " +
			"are discarded.",
	}
}

// handleAuthURL starts a login. It checks the redirect URI, the binding and
// the key thumbprint offered, if any, draws a PKCE verifier and a nonce, and
// seals them with the redirect URI, the binding, the thumbprint, the namespace
// and an expiry into the state; the authorization URL carries that state.
// Nothing is stored. A mount that binds sessions refuses a login offering no
// key here, before the browser opens; callback binds the session only if the
// mount binds sessions then.
func (b *oidcAuthBackend) handleAuthURL(ctx context.Context, _ *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, p, release, err := b.live(ctx)
	if err != nil {
		return b.unavailable(err), nil
	}
	defer release()
	redirectURI := d.Get("redirect_uri").(string)
	binding := d.Get("login_binding").(string)
	if !redirectAllowed(cfg.AllowedRedirectURIs, redirectURI) {
		return badRequest(errRedirectNotListed), nil
	}
	if err := checkBinding(binding); err != nil {
		return badRequest(err), nil
	}
	// The key offered is sealed even on a mount that does not bind now, so a
	// login started before the mount began binding still binds at callback.
	jkt := d.Get("dpop_jkt").(string)
	switch {
	case jkt != "" && !dpop.ValidThumbprint(jkt):
		return badRequest(errors.New("dpop_jkt must be the base64url SHA-256 thumbprint of a key (RFC 7638)")), nil
	case jkt == "" && cfg.dpop():
		return badRequest(errKeyRequired), nil
	}
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		return internalError(errors.New("namespace missing")), nil
	}

	verifier, err := capoidc.NewCodeVerifier()
	if err != nil {
		return internalError(err), nil
	}
	nonce, err := capoidc.NewID()
	if err != nil {
		return internalError(err), nil
	}
	state, err := b.sealState(ctx, &pendingLogin{
		V:           1,
		Verifier:    verifier.Verifier(),
		Nonce:       nonce,
		RedirectURI: redirectURI,
		Binding:     binding,
		NamespaceID: ns.ID,
		ExpiresAt:   time.Now().Add(stateTTL).Unix(),
		JKT:         jkt,
	})
	if err != nil {
		return internalError(err), nil
	}
	// What mfa_options ask of the sign-in is a request the identity provider
	// may ignore; the callback checks the ID token against the configuration
	// it then finds.
	opts := append([]capoidc.Option{capoidc.WithState(state), capoidc.WithNonce(nonce), capoidc.WithPKCE(verifier)},
		cfg.signIn.options()...)
	oreq, err := capoidc.NewRequest(stateTTL, redirectURI, opts...)
	if err != nil {
		return internalError(err), nil
	}
	authURL, err := p.AuthURL(ctx, oreq)
	if err != nil {
		return internalError(err), nil
	}
	return &logical.Response{StatusCode: http.StatusOK, Data: map[string]any{
		"auth_url": authURL,
		"state":    state,
	}}, nil
}

// handleCallback finishes a login. It opens the state, checks that it was
// started in this namespace and that its redirect URI is still allowed, and
// only then relays an error the identity provider sent back. It checks that
// the caller holds the secret the login was bound to, exchanges the code, and
// verifies the ID token: signature, iss, aud, azp, expiry, nonce, and the
// access token and code hashes. The ID token's claims become the admission's
// facts, kept to what the mount publishes; the sign-in must meet mfa_options
// (checkSignIn), the alias must be derivable and the session must fit in a
// ticket. With reauthenticate_after the session ends when the sign-in grows
// older than it. The identity provider's tokens are discarded.
func (b *oidcAuthBackend) handleCallback(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	cfg, p, release, err := b.live(ctx)
	if err != nil {
		return b.unavailable(err), nil
	}
	defer release()
	ns, err := namespace.FromContext(ctx)
	if err != nil || ns == nil {
		return internalError(errors.New("namespace missing")), nil
	}

	now := time.Now()
	state := d.Get("state").(string)
	pending, err := b.openState(ctx, state, now)
	if err != nil || pending.NamespaceID != ns.ID {
		return badRequest(errStateInvalid), nil
	}
	if !redirectAllowed(cfg.AllowedRedirectURIs, pending.RedirectURI) {
		return badRequest(errRedirectNotListed), nil
	}
	if idpErr := d.Get("error").(string); idpErr != "" {
		return badRequest(fmt.Errorf("the identity provider refused the login: %s", idpError(idpErr, d.Get("error_description").(string)))), nil
	}
	if !proofMatches(pending.Binding, d.Get("login_proof").(string)) {
		return badRequest(errProofMismatch), nil
	}
	// A mount that binds sessions binds this one to the key the login offered,
	// once the caller proves it holds it, before the code is spent. A login
	// that offered none (started by an older client before the mount began
	// binding) starts again; one finished after the mount stopped binding is
	// issued a bearer session.
	var jkt string
	if cfg.dpop() {
		if pending.JKT == "" {
			return badRequest(errKeyRequired), nil
		}
		if err := checkLoginProof(req, pending.JKT, now); err != nil {
			b.logger.Debug("oidc login: key proof refused", logger.Err(err))
			return badRequest(errKeyNotProven), nil
		}
		jkt = pending.JKT
	}
	code := d.Get("code").(string)
	if code == "" {
		return badRequest(errors.New("code is required")), nil
	}

	claims, err := b.exchange(ctx, cfg, p, pending, state, code)
	if errors.Is(err, credential.ErrAssertionNotRecorded) {
		// The client assertion was signed and not sent: the login is refused as
		// a request no audit device records is, not as one the provider refused.
		b.logger.Error("oidc login refused: no audit device recorded its client assertion", logger.Err(err))
		return internalError(errNotRecorded), nil
	}
	if err != nil {
		b.logger.Warn("oidc login refused", logger.Err(err))
		return &logical.Response{StatusCode: http.StatusUnauthorized, Err: errLoginRefused}, nil
	}

	// One naming for the whole callback: the one cfg compiled to, so the
	// claims kept, the alias and the mfa_options checks all follow the
	// configuration in force now. A write since auth_url applies here; core
	// checks every request against the naming in force then.
	naming := cfg.Naming()
	if naming == nil {
		return b.unavailable(errConfigInvalid), nil
	}
	if err := checkDistributedClaims(claims, naming); err != nil {
		return badRequest(err), nil
	}
	kept := keptClaims(claims, naming)
	facts := selector.NewClaims(kept)
	factsJSON, err := facts.EncodeJSON()
	if err != nil {
		return internalError(err), nil
	}
	adm := &logical.Admission{
		Facts:    facts,
		Mount:    b.mountFacts,
		AuthTime: authTime(claims),
		Bytes:    int64(len(factsJSON)),
	}
	// The exchange took a round trip: freshness is measured from its end.
	now = time.Now()
	if err := checkSignIn(adm, naming, cfg.MFAOptions, now); err != nil {
		if errors.Is(err, errConfigInvalid) {
			return b.unavailable(err), nil
		}
		return &logical.Response{StatusCode: http.StatusForbidden, Err: err}, nil
	}
	ttl := sessionTTL(cfg.SessionTTL, adm, naming, now)
	alias := adm.DeriveAlias(naming)
	if alias == "" {
		return badRequest(fmt.Errorf("alias_name_source %q yields no usable value on this ID token", naming.AliasSource)), nil
	}
	adm.PrincipalID = alias

	if n := ticketLen(alias, naming.Kind, adm.AuthTime, ns.ID, req.MountAccessor, factsJSON, jkt, now, ttl); n > logical.MaxTicketLen {
		return badRequest(fmt.Errorf("the session would be %d bytes (limit %d): the mapped claims are too large; "+
			"map fewer claims, or claims with fewer values", n, logical.MaxTicketLen)), nil
	}

	data := map[string]any{"principal_id": alias}
	if jkt != "" {
		adm.Binding = &logical.KeyBinding{JKT: jkt}
		data["dpop_bound"] = "true"
	}
	return &logical.Response{
		StatusCode: http.StatusOK,
		Auth: &logical.Auth{
			PrincipalID: alias,
			TokenType:   logical.TokenTypeTicket,
			TokenTTL:    ttl,
			ClientIP:    req.ClientIP,
			Admission:   adm,
		},
		Data: data,
	}, nil
}

// checkLoginProof checks the DPoP proof of the key jkt names that the callback
// request carries (RFC 9449 §5): over its method and path, fresh at now (when
// the request arrived, else now). A login proof signs no ticket and no request
// context.
func checkLoginProof(req *logical.Request, jkt string, now time.Time) error {
	if req.HTTPRequest == nil {
		return errors.New("the callback arrived without its HTTP request")
	}
	path, ok := dpop.RequestPath(req.HTTPRequest)
	if !ok {
		return errors.New("the request line's target does not parse")
	}
	if !req.ReceivedAt.IsZero() {
		now = req.ReceivedAt
	}
	_, err := dpop.Verify(req.HTTPRequest.Header.Values(dpop.HeaderName), &dpop.Want{
		JKT: jkt, Method: req.HTTPRequest.Method, Path: path, Now: now,
	})
	return err
}

// exchange redeems the code at the token endpoint and returns the verified ID
// token's claims. The request carries exactly one client authentication, the
// mount's (exchangeCode); the ID token is then verified as cap verifies it
// after its own exchange, against the request rebuilt from the pending login.
// A client assertion is sent only once an audit device has recorded it, for
// the login request ctx carries; otherwise the code is not redeemed and the
// error wraps credential.ErrAssertionNotRecorded.
func (b *oidcAuthBackend) exchange(ctx context.Context, cfg *oidcConfig, p *liveProvider,
	pending *pendingLogin, state, code string) (map[string]any, error) {
	var assertion string
	if cfg.ClientAuth == clientAuthKeyJWT {
		signed, err := b.newAssertion(cfg, p.tokenURL)
		if err != nil {
			return nil, fmt.Errorf("client assertion: %w", err)
		}
		if assertion, err = b.gate.Release(ctx, signed); err != nil {
			return nil, fmt.Errorf("client assertion: %w", err)
		}
	}
	httpCtx, err := p.HTTPClientContext(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := exchangeCode(httpCtx, cfg, p.tokenURL, pending.RedirectURI, code, pending.Verifier, assertion)
	if err != nil {
		return nil, err
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, errors.New("the token response carries no id_token")
	}
	oreq, err := capoidc.NewRequest(time.Until(time.Unix(pending.ExpiresAt, 0)), pending.RedirectURI,
		capoidc.WithState(state), capoidc.WithNonce(pending.Nonce))
	if err != nil {
		return nil, err
	}
	idToken := capoidc.IDToken(rawID)
	claims, err := p.VerifyIDToken(ctx, idToken, oreq)
	if err != nil {
		return nil, fmt.Errorf("id_token: %w", err)
	}
	if tok.AccessToken != "" {
		if _, err := idToken.VerifyAccessToken(capoidc.AccessToken(tok.AccessToken)); err != nil {
			return nil, fmt.Errorf("access_token: %w", err)
		}
	}
	if cHash, _ := claims["c_hash"].(string); cHash != "" {
		if _, err := idToken.VerifyAuthorizationCode(code); err != nil {
			return nil, fmt.Errorf("code hash: %w", err)
		}
	}
	return claims, nil
}

// exchangeCode redeems code at tokenURL, authenticating as cfg.ClientAuth
// says and in no other way: client_secret as HTTP Basic (RFC 6749 §2.3.1),
// none and private_key_jwt as form parameters (the client ID, and for
// private_key_jwt the assertion, RFC 7523 §2.2). The style is set, never
// probed, so no request carries two client authentications. ctx carries the
// HTTP client (oauth2.HTTPClient).
func exchangeCode(ctx context.Context, cfg *oidcConfig, tokenURL, redirectURI, code, verifier, assertion string) (*oauth2.Token, error) {
	oc := oauth2.Config{
		ClientID:    cfg.ClientID,
		RedirectURL: redirectURI,
		Endpoint:    oauth2.Endpoint{TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
	opts := []oauth2.AuthCodeOption{oauth2.VerifierOption(verifier)}
	switch cfg.ClientAuth {
	case clientAuthSecret:
		oc.ClientSecret = cfg.ClientSecret
		oc.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	case clientAuthKeyJWT:
		opts = append(opts,
			oauth2.SetAuthURLParam("client_assertion_type", clientAssertionType),
			oauth2.SetAuthURLParam("client_assertion", assertion))
	}
	tok, err := oc.Exchange(ctx, code, opts...)
	if err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	return tok, nil
}

// newClientAssertion signs the private_key_jwt assertion: issuer and subject
// the client ID, audience the token endpoint (RFC 7523 §3), with the key's
// kid and, when a certificate is configured, its x5t#S256 thumbprint. It
// returns the assertion described for its audit entry. cap writes the jti
// and the times as it signs, so the claims are read back from the token.
func newClientAssertion(cfg *oidcConfig, tokenURL string) (*credential.SignedAssertion, error) {
	var opts []clientassertion.Option
	if cfg.ClientAssertionKID != "" {
		opts = append(opts, clientassertion.WithKeyID(cfg.ClientAssertionKID))
	}
	if cfg.x5tS256 != "" {
		opts = append(opts, clientassertion.WithHeaders(map[string]string{"x5t#S256": cfg.x5tS256}))
	}
	j, err := clientassertion.NewJWTWithRSAKey(cfg.ClientID, []string{tokenURL}, clientassertion.RS256, cfg.privateKey, opts...)
	if err != nil {
		return nil, err
	}
	raw, err := j.Serialize()
	if err != nil {
		return nil, err
	}
	claims, err := jwtparse.ParseJWTClaimsUnverified(raw)
	if err != nil {
		return nil, fmt.Errorf("the signed assertion does not decode: %w", err)
	}
	// cap writes typ JWT in every header it signs.
	return &credential.SignedAssertion{
		Kind:    credential.AssertionKindClient,
		Signer:  credential.SignerRef{Backend: credential.SignerLocal},
		Alg:     string(clientassertion.RS256),
		Kid:     cfg.ClientAssertionKID,
		X5tS256: cfg.x5tS256,
		Typ:     "JWT",
		JWT:     opaque.New(raw),
		Claims:  opaque.New(claims),
	}, nil
}

// checkDistributedClaims refuses an ID token in which a claim the mount reads
// is delivered elsewhere (OpenID Connect Core §5.6.2: listed in _claim_names
// and absent): matching would see none of its values, and a person would
// silently lose every group it grants.
func checkDistributedClaims(claims map[string]any, n *logical.MountNaming) error {
	names, _ := claims["_claim_names"].(map[string]any)
	if len(names) == 0 {
		return nil
	}
	for _, k := range n.Mapping.Sources() {
		top := k.Name
		if k.IsPointer() {
			top = k.Path[0]
		}
		if _, elsewhere := names[top]; !elsewhere {
			continue
		}
		if _, present := claims[top]; !present {
			return fmt.Errorf("the ID token delivers claim %q elsewhere (distributed claims), so it cannot be matched; "+
				"have the identity provider put it in the ID token, or map another claim", top)
		}
	}
	return nil
}

// authTime returns when the person authenticated, the ID token's auth_time, or
// zero when it carries none. It never falls back to iat: a silent sign-in on an
// identity provider session issues a fresh iat for an old authentication.
func authTime(claims map[string]any) time.Time {
	return helper.IssuedAt(map[string]any{"iat": claims["auth_time"]})
}

// ticketLen is the length of the ticket core would issue for this login, bound
// to the key jkt names when it is set, so a login whose ticket would be refused
// on every request is refused here, with its reason, rather than by core as an
// internal error.
func ticketLen(alias, kind string, auth time.Time, nsID, accessor string, facts []byte, jkt string, now time.Time, ttl time.Duration) int {
	p := logical.TicketPayload{
		V:             logical.TicketPayloadVersion,
		Alias:         alias,
		PrincipalID:   alias,
		Kind:          kind,
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(ttl).Unix(),
		NamespaceID:   nsID,
		MountAccessor: accessor,
		Facts:         facts,
	}
	if !auth.IsZero() {
		p.AuthTime = auth.Unix()
	}
	if jkt != "" {
		p.Cnf = &logical.TicketConfirmation{JKT: jkt}
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return logical.MaxTicketLen + 1
	}
	return logical.TicketLen(len(plain))
}

// maxIdPErrorRunes bounds the identity provider's error text relayed.
const maxIdPErrorRunes = 256

// idpError renders the identity provider's error for the caller: valid UTF-8,
// without control characters, at most maxIdPErrorRunes runes. It is the
// identity provider's text, relayed, and reaches the audit log.
func idpError(code, description string) string {
	s := code
	if description != "" {
		s += ": " + description
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > maxIdPErrorRunes {
		s = string(r[:maxIdPErrorRunes])
	}
	return s
}

// unavailable answers a login on a mount that cannot proceed: not configured
// (400), its configuration invalid (503), or its identity provider
// unreachable (503).
func (b *oidcAuthBackend) unavailable(err error) *logical.Response {
	switch {
	case errors.Is(err, errNotConfigured):
		return badRequest(err)
	case errors.Is(err, errConfigInvalid):
		return &logical.Response{StatusCode: http.StatusServiceUnavailable, Err: err}
	}
	b.logger.Warn("oidc login: identity provider unavailable", logger.Err(err))
	return &logical.Response{StatusCode: http.StatusServiceUnavailable, Err: errors.New("the identity provider cannot be reached")}
}

func internalError(err error) *logical.Response {
	return &logical.Response{StatusCode: http.StatusInternalServerError, Err: err}
}
