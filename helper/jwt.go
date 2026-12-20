package helper

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// ParseJWTClaimsUnverified decodes a JWT's payload segment and returns its
// claims as a map. **No signature verification.** Intended for cheap
// shape-sniffing — e.g. distinguishing a Kubernetes SA token (sub starts with
// "system:serviceaccount:") from a generic JWT, pre-filtering by issuer claim,
// or reading the subject of a token warden itself just minted for audit.
//
// Callers must NOT use the returned claims for authorization decisions;
// they have not been cryptographically validated. Use a full validator
// (JWKS, TokenReview, etc.) for any security-relevant check.
//
// Returns an error if the token is not a well-formed JWT (three segments)
// or the payload is not valid base64url JSON.
func ParseJWTClaimsUnverified(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT: expected three dot-separated segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("JWT payload is not valid base64url")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("JWT payload is not valid JSON")
	}
	return claims, nil
}

// JWSHeader is the part of a JWS header an audit entry names.
type JWSHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// ParseJWTUnverified decodes a JWT's header and claims, as
// ParseJWTClaimsUnverified does its claims, for a JWT Warden had signed: its
// audit entry then describes the JWT as it was signed rather than as it was
// asked for. **No signature verification.** A header that names no alg is an
// error: what does not decode as a signed JWT is not one.
func ParseJWTUnverified(token string) (JWSHeader, map[string]any, error) {
	claims, err := ParseJWTClaimsUnverified(token)
	if err != nil {
		return JWSHeader{}, nil, err
	}
	// Three segments, by the parse above.
	segment, _, _ := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return JWSHeader{}, nil, errors.New("JWT header is not valid base64url")
	}
	var header JWSHeader
	if err := json.Unmarshal(raw, &header); err != nil || header.Alg == "" {
		return JWSHeader{}, nil, errors.New("JWT header names no alg")
	}
	return header, claims, nil
}
