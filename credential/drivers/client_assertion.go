package drivers

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/stephnangue/warden/credential"
	"github.com/stephnangue/warden/helper/opaque"
	"github.com/stephnangue/warden/internal/remotesign"
)

// Client authentication to an OAuth 2.0 token endpoint, shared by every driver that
// authenticates as a client: the methods, the RFC 7523 client assertion and how it is
// signed, and how a client credential fetched through credential chaining is read.
// Keeping one copy means two drivers configured alike put the same bytes on the wire.
//
// Every error returned here is unprefixed; each driver names itself when it wraps one.

// Client-authentication methods selected by a source's `client_auth` config.
//
// kms_private_key_jwt puts the same assertion on the wire as private_key_jwt — the
// authorization server cannot tell them apart — but the key is held in a KMS and Warden
// never sees it. It is a separate method rather than a modifier because the two are
// configured from opposite ends: one takes a key, the other takes a reference to a
// capability, and nothing an operator sets for one is meaningful for the other.
//
// none makes Warden a public client (RFC 6749 §2.1): it presents no client credential,
// only its client_id when one is set (§2.3), and the token endpoint identifies the
// caller by the subject token alone. With a warden_identity subject that token is
// Warden's own signed assertion, so the source stores no secret at all.
const (
	clientAuthSecretBasic      = "client_secret_basic"
	clientAuthSecretPost       = "client_secret_post"
	clientAuthPrivateKeyJWT    = "private_key_jwt"
	clientAuthKMSPrivateKeyJWT = "kms_private_key_jwt"
	clientAuthNone             = "none"
)

// clientAssertionType is the RFC 7523 client-assertion type for private_key_jwt.
const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// clientAssertionTTL bounds the lifetime of a signed client assertion.
const clientAssertionTTL = 5 * time.Minute

// Values of a source's `client_assertion_aud`: what a client assertion names as its
// audience. token_url is the token endpoint the assertion is sent to, which is what
// RFC 7523 allowed and what Okta and Entra document. issuer is the authorization
// server's issuer identifier, which draft-ietf-oauth-rfc7523bis requires as the sole
// audience to close the audience-injection attack, and which a server enforcing it
// accepts and nothing else.
const (
	clientAssertionAudTokenURL = "token_url"
	clientAssertionAudIssuer   = "issuer"
)

// clientAssertionAudience is the aud a client assertion carries: issuer when the
// source asks for the issuer identifier, else the endpoint the assertion is sent to.
// Validation guarantees issuer is set whenever mode asks for it.
func clientAssertionAudience(mode, endpoint, issuer string) string {
	if mode == clientAssertionAudIssuer {
		return issuer
	}
	return endpoint
}

// kmsCapabilitySkew is how far ahead of a capability's expiry it is treated as already
// spent. Building and sending an assertion is not instantaneous, and a capability that
// expires mid-flight fails at the token endpoint as an opaque client-auth error rather
// than as the expiry it is.
const kmsCapabilitySkew = 10 * time.Second

// chainedClientAuth carries the client credential a single mint fetched through
// credential chaining. A nil pointer means the inline source config.
//
// secret is whichever half client_auth calls for: the client secret for
// client_secret_post/basic, or the PEM private key for private_key_jwt. kid is the
// optional key id naming that private key, and is empty for the secret methods. It
// holds fetched values only — never the mode — and is threaded by parameter rather than
// stored on a driver, so concurrent mints resolving different pairs cannot cross.
type chainedClientAuth struct {
	clientID string
	secret   string
	kid      string
	// kms is set instead of secret when the referenced spec minted a signing
	// capability rather than a key. The two are mutually exclusive: one carries the
	// key, the other carries permission to use a key it will never see.
	kms *remotesign.Capability
}

// payloadFields names where one client's credential sits in a chained payload.
type payloadFields struct {
	// id, secret and key name the client id, its client secret and its PEM private key.
	id, secret, key string
	// kids name the fields the key's id may travel under, in the order they are read.
	kids []string
	// selected marks the client whose secret or key the source's secret_field selects,
	// and whose secret a single-key payload is. Any other client is read by its field
	// names alone.
	selected bool
}

// clientPayloadFields are the fields of a client's credential in a chained payload, for
// a source that authenticates as one client.
var clientPayloadFields = payloadFields{
	id: "client_id", secret: "client_secret", key: "private_key",
	kids: []string{"client_assertion_kid", "kid"}, selected: true,
}

// chainedClientAuthFromMaterial reads a whole client credential out of fetched secret
// material. clientAuth decides which half the secret is — a client secret or a PEM
// private key — and so which conventional key names apply.
//
// secret_field names the secret alone, so a field that resolved to nothing is a
// misconfigured source rather than an invitation to look elsewhere: the conventional
// keys are consulted only when no field was resolved at all. The id is read by
// convention for the same reason, and has nowhere to fall back to — a source in
// chaining mode holds no client_id — so its absence is an error raised here, before any
// request is sent.
//
// Every "the payload lacks what I need" error carries ErrChainedSecretIncomplete, so a
// cached payload that predates a key it now has to hold is refetched once rather than
// failing for the rest of its secret_cache_ttl.
func chainedClientAuthFromMaterial(clientAuth string, material credential.SecretMaterial) (*chainedClientAuth, error) {
	return chainedClientAuthFromPayload(clientAuth, material, clientPayloadFields)
}

// chainedClientAuthFromPayload is chainedClientAuthFromMaterial for a client whose
// credential sits under the given fields, so one payload can carry more than one
// client.
func chainedClientAuthFromPayload(clientAuth string, material credential.SecretMaterial, fields payloadFields) (*chainedClientAuth, error) {
	// The id is never the secret. A payload holding nothing but an id resolves that
	// lone key as the secret field — the single-key shortcut has no way to know
	// better — and without this the same value would be spent as both halves of the
	// pair, which the endpoint answers with invalid_client and the chained path then
	// misreads as a rotated secret.
	if fields.selected && material.Field == fields.id {
		return nil, fmt.Errorf("the fetched secret material holds a client id but no secret (secret_field resolved to '%s', which names the id and never the secret): %w", fields.id, credential.ErrChainedSecretIncomplete)
	}

	// Only the selected client's secret comes through the field selector; any other is
	// read by name, as is the selected one when nothing was selected.
	secret, field := "", ""
	if fields.selected {
		secret, field = material.Secret(), material.Field
	}
	var kid string
	var kms *remotesign.Capability

	switch clientAuth {
	case clientAuthKMSPrivateKeyJWT:
		// Nothing secret is selected here: the payload is a set of coordinates read by
		// name, so material.Field plays no part. Clear whatever the generic selector
		// picked out — leaving a coordinate sitting in the secret slot would present it
		// as key material to anything that later reads the struct.
		secret = ""
		var err error
		if kms, err = remotesign.DecodeCapability(material.Data); err != nil {
			return nil, capabilityError(err)
		}
	case clientAuthSecretPost, clientAuthSecretBasic, "":
		if secret == "" && field == "" {
			secret = material.Data[fields.secret]
		}
		if secret == "" {
			if field != "" {
				return nil, fmt.Errorf("secret_field %q is empty or absent in the fetched secret material: %w", field, credential.ErrChainedSecretIncomplete)
			}
			return nil, fmt.Errorf("no client secret in fetched secret material (%sstore it under '%s'): %w", setSecretField(fields), fields.secret, credential.ErrChainedSecretIncomplete)
		}
	case clientAuthPrivateKeyJWT:
		if secret == "" && field == "" {
			secret = material.Data[fields.key]
		}
		if secret == "" {
			if field != "" {
				return nil, fmt.Errorf("secret_field %q is empty or absent in the fetched secret material: %w", field, credential.ErrChainedSecretIncomplete)
			}
			return nil, fmt.Errorf("no private key in fetched secret material (%sstore it under '%s'): %w", setSecretField(fields), fields.key, credential.ErrChainedSecretIncomplete)
		}
		// Optional, and read by convention like the id: an authorization server that
		// resolves the key from the client id alone needs none. When it is present it
		// has to be the one stored beside this key, which is why a chained source is
		// refused an inline client_assertion_kid rather than falling back to it.
		for _, name := range fields.kids {
			if kid = material.Data[name]; kid != "" {
				break
			}
		}
	case clientAuthNone:
		// A public client presents its id alone, read below like any other. Only a client
		// the payload carries beside the selected one can be public: the selected client
		// is the one the source chains a credential for, and a public client has none.
		if fields.selected {
			return nil, unsupportedChainedClientAuth(clientAuth)
		}
	default:
		return nil, unsupportedChainedClientAuth(clientAuth)
	}

	clientID := material.Data[fields.id]
	if clientID == "" {
		beside := " alongside the secret"
		if clientAuth == clientAuthNone {
			beside = ""
		}
		return nil, fmt.Errorf("no client id in fetched secret material (store it under '%s'%s): %w", fields.id, beside, credential.ErrChainedSecretIncomplete)
	}

	return &chainedClientAuth{clientID: clientID, secret: secret, kid: kid, kms: kms}, nil
}

// setSecretField is the hint that secret_field could name a missing secret, for the
// client it selects; for another client it is empty.
func setSecretField(fields payloadFields) string {
	if fields.selected {
		return "set secret_field, or "
	}
	return ""
}

// unsupportedChainedClientAuth refuses a client_auth that credential chaining cannot
// supply a credential for. It is a source-config error, not a payload one: refetching
// cannot change the answer, so it must not carry the sentinel that asks the manager to
// try again.
func unsupportedChainedClientAuth(clientAuth string) error {
	return fmt.Errorf("credential chaining supports client_auth=%s, %s, %s or %s, got %q",
		clientAuthSecretPost, clientAuthSecretBasic, clientAuthPrivateKeyJWT, clientAuthKMSPrivateKeyJWT, clientAuth)
}

// basicClientAuthHeader is the client_secret_basic Authorization header: per RFC 6749
// §2.3.1 the id and secret are form-urlencoded first, then Basic-encoded.
func basicClientAuthHeader(clientID, clientSecret string) string {
	creds := url.QueryEscape(clientID) + ":" + url.QueryEscape(clientSecret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(creds))
}

// clientAssertionClaims builds the claims of an RFC 7523 client assertion: a
// short-lived JWT with iss=sub=client_id, naming aud as the one server it is for, with
// a fresh jti so no two assertions are alike.
func clientAssertionClaims(clientID, aud string) (map[string]interface{}, error) {
	jti, err := newJTI()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return map[string]interface{}{
		"iss": clientID,
		"sub": clientID,
		"aud": aud,
		"jti": jti,
		"iat": now.Unix(),
		"exp": now.Add(clientAssertionTTL).Unix(),
	}, nil
}

// signClientAssertionLocal signs client-assertion claims with an RSA key held in this
// process, stamping kid in the header when there is one, and returns the assertion
// once gate has recorded it.
func signClientAssertionLocal(ctx context.Context, gate *credential.BoundGate, key *rsa.PrivateKey, kid string, claims map[string]interface{}) (string, error) {
	assertion, err := signRS256JWT(key, kidHeader(kid), claims)
	if err != nil {
		return "", fmt.Errorf("failed to sign client assertion: %w", err)
	}
	return releaseClientAssertion(ctx, gate, assertion, claims, "RS256", kid, "", credential.SignerRef{Backend: credential.SignerLocal})
}

// signClientAssertionWithCapability signs client-assertion claims with a key the
// capability names but Warden cannot read, and returns the assertion once gate has
// recorded it.
//
// Errors are mapped deliberately. Anything meaning "this capability is spent" carries
// ErrChainedSecretRejected, so the minting layer discards the cached one and mints a
// fresh capability — the same self-healing a rotated secret gets. Anything meaning "the
// KMS is unreachable" carries no sentinel at all: a refetch cannot mend a network, and
// evicting a perfectly good capability would turn a blip into a stampede. Nor does an
// assertion no audit device recorded: the capability signed it, and a new one would
// fare no better.
func signClientAssertionWithCapability(ctx context.Context, gate *credential.BoundGate, signers *remotesign.CapabilitySigners, c *remotesign.Capability, claims map[string]interface{}) (string, error) {
	assertion, err := signWithCapability(ctx, signers, c, kidHeader(c.Kid), claims)
	if err != nil {
		return "", err
	}
	return releaseClientAssertion(ctx, gate, assertion, claims, c.Ref.Alg, c.Kid, "", capabilitySigner(c))
}

// releaseClientAssertion hands a client assertion just signed to gate, and returns it
// once its audit entry is recorded: a request that no device records is not served,
// and neither is the JWT signed for it. alg, kid and x5tS256 are its header's; typ is
// the "JWT" SignCompactJWS writes when the header names none.
func releaseClientAssertion(ctx context.Context, gate *credential.BoundGate, assertion string, claims map[string]interface{}, alg, kid, x5tS256 string, signer credential.SignerRef) (string, error) {
	return gate.Release(ctx, &credential.SignedAssertion{
		Kind:    credential.AssertionKindClient,
		Signer:  signer,
		Alg:     alg,
		Kid:     kid,
		X5tS256: x5tS256,
		Typ:     "JWT",
		JWT:     opaque.New(assertion),
		Claims:  opaque.New(claims),
	})
}

// capabilitySigner names the key a capability signs with as its store names it, so
// that the store's record of the signature can be matched with the assertion's entry.
func capabilitySigner(c *remotesign.Capability) credential.SignerRef {
	namespace, mount := c.Location()
	return credential.SignerRef{
		Backend:   c.Backend,
		Namespace: namespace,
		Mount:     mount,
		Key:       c.Ref.KeyName,
		Version:   c.Ref.Version,
	}
}

// signWithCapability signs claims under header with the key a capability names, with
// the error mapping signClientAssertionWithCapability documents.
func signWithCapability(ctx context.Context, signers *remotesign.CapabilitySigners, c *remotesign.Capability, header map[string]string, claims map[string]interface{}) (string, error) {
	// Cheaper than discovering the same thing from a refused signature, and it keeps a
	// spent capability distinguishable from a broken one.
	if !c.ExpiresAt.IsZero() && time.Now().Add(kmsCapabilitySkew).After(c.ExpiresAt) {
		return "", fmt.Errorf("the fetched signing capability expired at %s: %w",
			c.ExpiresAt.Format(time.RFC3339), credential.ErrChainedSecretRejected)
	}

	assertion, err := signers.SignJWS(ctx, c, header, claims)
	if err != nil {
		return "", capabilityError(err)
	}
	return assertion, nil
}

// Client assertions signed with an X.509 certificate's key, the form Entra ID calls a
// certificate credential: the header names the certificate by its SHA-256 thumbprint
// (x5t#S256) and nothing else, the algorithm is PS256, and nbf is set. The pieces
// live here, beside the other client-assertion code, so any driver authenticating to
// a server that identifies its key by certificate builds the same bytes.

// certAssertionAlg is the JWS alg of a certificate client assertion. Entra ID asks for
// PS256, and only that is sent.
const certAssertionAlg = "PS256"

// certAssertionHeader is the JWS header of a certificate client assertion beyond alg
// and typ. No kid: Entra documents x5t#S256 alone as the way it finds the key.
func certAssertionHeader(x5tS256 string) map[string]string {
	return map[string]string{"x5t#S256": x5tS256}
}

// certClientAssertionClaims is clientAssertionClaims with nbf, which Entra lists among
// a certificate assertion's claims. The shared function is left as it is so drivers
// already sending assertions keep putting the same bytes on the wire.
func certClientAssertionClaims(clientID, aud string) (map[string]interface{}, error) {
	claims, err := clientAssertionClaims(clientID, aud)
	if err != nil {
		return nil, err
	}
	claims["nbf"] = claims["iat"]
	return claims, nil
}

// signCertClientAssertionLocal signs a certificate client assertion with the
// certificate's private key held in this process, and returns it once gate has
// recorded it.
func signCertClientAssertionLocal(ctx context.Context, gate *credential.BoundGate, key *rsa.PrivateKey, x5tS256 string, claims map[string]interface{}) (string, error) {
	assertion, err := signRSAJWT(key, certAssertionAlg, certAssertionHeader(x5tS256), claims)
	if err != nil {
		return "", fmt.Errorf("failed to sign client assertion: %w", err)
	}
	return releaseClientAssertion(ctx, gate, assertion, claims, certAssertionAlg, "", x5tS256, credential.SignerRef{Backend: credential.SignerLocal})
}

// signCertClientAssertionWithCapability signs a certificate client assertion with a
// key held in a KMS, and returns it once gate has recorded it. The capability decides
// the algorithm, so it must be PS256: a capability for any other alg is a
// misconfigured signer spec, refused before the store is asked to sign. Errors are
// mapped as signClientAssertionWithCapability documents.
func signCertClientAssertionWithCapability(ctx context.Context, gate *credential.BoundGate, signers *remotesign.CapabilitySigners, c *remotesign.Capability, x5tS256 string, claims map[string]interface{}) (string, error) {
	if c.Ref.Alg != certAssertionAlg {
		return "", fmt.Errorf("the signing capability is for %s, but a certificate client assertion is signed %s (set signing_alg=%s on the signer spec)",
			c.Ref.Alg, certAssertionAlg, certAssertionAlg)
	}
	assertion, err := signWithCapability(ctx, signers, c, certAssertionHeader(x5tS256), claims)
	if err != nil {
		return "", err
	}
	return releaseClientAssertion(ctx, gate, assertion, claims, certAssertionAlg, "", x5tS256, capabilitySigner(c))
}

// kidHeader is the JWS header carrying kid, or an empty one when there is no kid.
func kidHeader(kid string) map[string]string {
	header := map[string]string{}
	if kid != "" {
		header["kid"] = kid
	}
	return header
}

// capabilityError adds the chaining sentinel a capability failure calls for, keeping
// the original in the chain so the store's status stays readable. A backend this build
// cannot drive gets no sentinel: refetching yields the same backend.
func capabilityError(err error) error {
	switch {
	case errors.Is(err, remotesign.ErrCapabilityIncomplete):
		return fmt.Errorf("%w: %w", err, credential.ErrChainedSecretIncomplete)
	case errors.Is(err, remotesign.ErrCapabilityRejected):
		return fmt.Errorf("%w: %w", err, credential.ErrChainedSecretRejected)
	}
	return err
}
