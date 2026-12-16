// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	spiffelib "github.com/stephnangue/warden/auth/spiffe"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// transparentCredential is the credential a transparent auth mount admits from
// a request, in the form its identity token is keyed by.
type transparentCredential struct {
	// kind tells credentials of one value but different extraction apart in
	// the login singleflight key: "cert", "jwt", "spiffe-jwt", "spiffe-cert".
	kind string
	// key is the credential's identity-token lookup value: the raw JWT, or
	// the hex SHA-256 fingerprint of the client certificate.
	key string
	// cert reports that the credential is a certificate, not a bearer.
	cert bool
}

// transparentCredentialOf returns the credential a mount of the given format
// (an auth method of mountType at mountPath) admits from req: the explicit
// credential when one is given (the secondary, user path: bearer formats
// only, used verbatim), else req.ClientToken or the presented client
// certificate.
//
// Cases group by what the credential looks like on the wire (cert vs JWT
// bearer): a generic JWT and a Kubernetes service account JWT both arrive as
// JWTs in the Authorization header and share the same parse path. The
// identity token is keyed per mount, so formats sharing an extraction case
// never share an entry.
//
// It is the one place the key is derived: implicit auth logs in with it, and
// discovery names a role-less caller's identity with it, so both give one
// credential the same identity token ID.
//
// A refusal names what the mount requires and what the request lacks, never
// the slot a token rides in: the provider decides that (a Bearer, git's Basic
// password, an API key header), so "bearer" would mislead a client that sent
// Basic. A request with no token is told so apart from one whose token is not
// of the required kind. It names no mount (authMountRefusal).
func transparentCredentialOf(req *logical.Request, credential string, format logical.CredentialFormat, mountType, mountPath string) (transparentCredential, error) {
	explicitCred := credential != ""
	bearer := credential
	if bearer == "" {
		bearer = req.ClientToken
	}
	refuse := func(msg string) (transparentCredential, error) {
		return transparentCredential{}, refusedAt(mountType, mountPath, msg)
	}

	switch format {
	case logical.CredentialFormatCert:
		if explicitCred {
			return refuse("the auth mount admits only a TLS client certificate, and a user credential cannot be one")
		}
		clientCert := extractTransparentClientCert(req)
		if clientCert == nil {
			return refuse("the auth mount requires a TLS client certificate and the request presents none")
		}
		return transparentCredential{kind: "cert", key: certFingerprintHex(clientCert.Raw), cert: true}, nil

	case logical.CredentialFormatJWT, logical.CredentialFormatKubernetesJWT:
		if bearer == "" {
			return refuse("the auth mount requires a JWT and the request presents none")
		}
		if !strings.HasPrefix(bearer, "eyJ") {
			return refuse("the auth mount requires a JWT and the credential presented is not one")
		}
		return transparentCredential{kind: "jwt", key: bearer}, nil

	case logical.CredentialFormatSPIFFE:
		// Unified SPIFFE mount: accept either a JWT-SVID (bearer) or an
		// X.509-SVID (TLS/forwarded cert). Prefer an explicitly-presented
		// JWT-SVID over an ambient mesh-forwarded cert — a sidecar makes a
		// forwarded cert present on most requests, so cert-first would shadow
		// the JWT path and mis-attribute a JWT-SVID workload to the cert
		// identity. A JWT-SVID is a bearer JWT whose (unverified) sub is a
		// spiffe:// ID; the mount re-verifies it against the trust-domain bundle.
		if spiffelib.IsJWTSVID(bearer) {
			return transparentCredential{kind: "spiffe-jwt", key: bearer}, nil
		}
		if explicitCred {
			// The secondary (user) path is bearer-only; an X.509-SVID can't ride a
			// header, so a non-SVID credential here is a misconfigured user mount.
			return refuse("the auth mount requires a JWT-SVID and the credential presented is not one")
		}
		if clientCert := extractTransparentClientCert(req); clientCert != nil {
			return transparentCredential{kind: "spiffe-cert", key: certFingerprintHex(clientCert.Raw), cert: true}, nil
		}
		if bearer == "" {
			return refuse("the auth mount requires a JWT-SVID or an X.509-SVID client certificate and the request presents neither")
		}
		return refuse("the auth mount requires a JWT-SVID or an X.509-SVID client certificate; the credential presented is not a JWT-SVID and the request presents no certificate")

	default:
		return refuse(fmt.Sprintf("the auth mount's credential format %q is not supported for implicit auth", format))
	}
}

// gitCertAgentReady reports whether a git smart-HTTP request that carries no
// credential in a header, on a path backend passes through unauthenticated, is
// one implicit auth can admit now rather than git's credential-less probe: the
// provider's auto_auth_path mount authenticates its client certificate, and it
// names its role in X-Warden-Role or in the path. Git's first request is then
// authenticated, and the clone needs no password.
//
// Each condition keeps a probe that has to stay one, so that the upstream's
// challenge brings git back with what the URL carries:
//   - The role is one the request names (explicitProviderRole). The Basic
//     username is sent only after a challenge, and it outranks default_role,
//     so a request with default_role alone might be admitted under a role its
//     client did not mean.
//   - The mount has no user_auth_path (userLeg): there the challenge is what
//     brings the user's credential in the Basic password.
//   - The certificate is the one implicit auth reads, never a header: the
//     cert forwarding middleware keeps a certificate from the TLS handshake or
//     one a trusted proxy forwarded, and nothing else. A cert mount reads no
//     other credential, so it admits either just as git's retry would. A
//     spiffe mount prefers a JWT-SVID, which git sends only on the retry, so
//     there only a certificate from a handshake counts: one a proxy forwards,
//     usually a mesh sidecar's, never displaces it.
//   - The path is a git smart-HTTP path. A provider's static unauthenticated
//     paths are public, and stay so behind mTLS.
//
// The credential is derived as the login derives it (transparentCredentialOf),
// at the path the login resolves, so the two cannot disagree. The cheap checks
// run first: a request that is not git's, or carries no certificate, costs a
// path match and a context read.
func (c *Core) gitCertAgentReady(ctx context.Context, req *logical.Request, backend logical.Backend, userLeg bool) bool {
	if userLeg || !isGitSmartHTTP(req) || extractTransparentClientCert(req) == nil {
		return false
	}
	if !implicitAuthApplies(req, backend) || explicitProviderRole(req, backend) == "" {
		return false
	}
	mount, ok := strings.CutPrefix(backend.(logical.TransparentModeProvider).GetAutoAuthPath(), authRoutePrefix)
	if !ok {
		return false
	}
	tc, _, err := c.transparentCredentialAt(ctx, req, mount)
	if err != nil || !tc.cert {
		return false
	}
	return tc.kind != "spiffe-cert" || certFromHandshake(req)
}

// authMountRefusal is implicit auth refused at an auth mount. Its message is
// what the caller is told and names no mount: the caller has presented no
// verified credential, so the mount's method and path are for the operator,
// who reads them in the log (authMountFields).
type authMountRefusal struct {
	method, path, msg string
}

func (e *authMountRefusal) Error() string { return e.msg }

// refusedAt is a refusal with the message msg at the auth mount of the given
// method ("" when there is no mount) and path.
func refusedAt(method, path, msg string) error {
	return &authMountRefusal{method: method, path: path, msg: msg}
}

// authMountFields returns the log fields naming the auth mount err refuses at
// (authMountRefusal), or nil when it is no such refusal.
func authMountFields(err error) []logger.TypedField {
	var r *authMountRefusal
	if !errors.As(err, &r) {
		return nil
	}
	fields := []logger.TypedField{logger.String("auth_path", r.path)}
	if r.method != "" {
		fields = append(fields, logger.String("auth_method", r.method))
	}
	return fields
}

// certFingerprintHex is the hex SHA-256 of a certificate's DER bytes.
func certFingerprintHex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
