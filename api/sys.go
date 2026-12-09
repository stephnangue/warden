package api

import (
	"context"
	"errors"
	"net/http"
)

// Sys is used to perform system-related operations on Warden.
type Sys struct {
	c *Client
}

// Sys is used to return the client for sys-related API calls.
func (c *Client) Sys() *Sys {
	return &Sys{c: c}
}

// InitRequest is the request payload for the init endpoint
type InitRequest struct {
	// PGPKeys specifies an array of PGP public keys used to encrypt the output unseal keys.
	// The keys must be base64-encoded from their original binary representation.
	// The size of this array must be the same as SecretShares.
	PGPKeys []string `json:"pgp_keys,omitempty"`

	// RootTokenPGPKey specifies a PGP public key used to encrypt the initial root token.
	// The key must be base64-encoded from its original binary representation.
	RootTokenPGPKey string `json:"root_token_pgp_key,omitempty"`

	// SecretShares specifies the number of shares to split the root key into.
	SecretShares int `json:"secret_shares,omitempty"`

	// SecretThreshold specifies the number of shares required to reconstruct the root key.
	// This must be less than or equal to SecretShares.
	SecretThreshold int `json:"secret_threshold,omitempty"`

	// StoredShares specifies the number of shares that should be encrypted by the seal and stored for auto-unsealing.
	// Currently must be the same as SecretShares. Only supported when using Auto Unseal.
	StoredShares int `json:"stored_shares,omitempty"`

	// RecoveryShares specifies the number of shares to split the recovery key into.
	// Only available when using Auto Unseal.
	RecoveryShares int `json:"recovery_shares,omitempty"`

	// RecoveryThreshold specifies the number of shares required to reconstruct the recovery key.
	// This must be less than or equal to RecoveryShares. Only available when using Auto Unseal.
	RecoveryThreshold int `json:"recovery_threshold,omitempty"`

	// RecoveryPGPKeys specifies an array of PGP public keys used to encrypt the output recovery keys.
	// The keys must be base64-encoded from their original binary representation.
	// The size of this array must be the same as RecoveryShares. Only available when using Auto Unseal.
	RecoveryPGPKeys []string `json:"recovery_pgp_keys,omitempty"`
}

// InitResponse is the response from the init endpoint
type InitResponse struct {
	// Keys contains the unseal keys (base64-encoded, potentially PGP-encrypted)
	Keys []string `json:"keys,omitempty"`

	// KeysBase64 contains the base64-encoded unseal keys
	KeysBase64 []string `json:"keys_base64,omitempty"`

	// RecoveryKeys contains the recovery keys (for auto-unseal, base64-encoded, potentially PGP-encrypted)
	RecoveryKeys []string `json:"recovery_keys,omitempty"`

	// RecoveryKeysBase64 contains the base64-encoded recovery keys
	RecoveryKeysBase64 []string `json:"recovery_keys_base64,omitempty"`

	// RootToken is the generated root token for system administration
	RootToken string `json:"root_token"`

	// Warnings are the server's warnings about the init: manual init is
	// deprecated. None from a server that gives none.
	Warnings []string `json:"warnings,omitempty"`
}

// Init initializes the Warden server and generates a root token with default parameters.
func (c *Sys) Init() (*InitResponse, error) {
	return c.InitWithRequest(nil)
}

// InitWithRequest initializes the Warden server with custom parameters.
func (c *Sys) InitWithRequest(req *InitRequest) (*InitResponse, error) {
	return c.InitWithRequestAndContext(context.Background(), req)
}

// InitWithContext initializes the Warden server with context and default parameters.
func (c *Sys) InitWithContext(ctx context.Context) (*InitResponse, error) {
	return c.InitWithRequestAndContext(ctx, nil)
}

// InitWithRequestAndContext initializes the Warden server with context and custom parameters.
func (c *Sys) InitWithRequestAndContext(ctx context.Context, initReq *InitRequest) (*InitResponse, error) {
	ctx, cancelFunc := c.c.withConfiguredTimeout(ctx)
	defer cancelFunc()

	r := c.c.NewRequest(http.MethodPost, "/v1/sys/init")

	if initReq == nil {
		initReq = &InitRequest{}
	}

	if err := r.SetJSONBody(initReq); err != nil {
		return nil, err
	}

	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	resource, err := ParseResource(resp.Body)
	if err != nil {
		return nil, err
	}
	if resource == nil || resource.Data == nil {
		return nil, errors.New("data from server response is empty")
	}

	initResp := &InitResponse{Warnings: resource.Warnings}

	// Extract root token
	if rootToken, ok := resource.Data["root_token"].(string); ok {
		initResp.RootToken = rootToken
	}

	// Extract keys
	if keys, ok := resource.Data["keys"].([]interface{}); ok {
		initResp.Keys = make([]string, len(keys))
		for i, k := range keys {
			if keyStr, ok := k.(string); ok {
				initResp.Keys[i] = keyStr
			}
		}
	}

	// Extract keys_base64
	if keysBase64, ok := resource.Data["keys_base64"].([]interface{}); ok {
		initResp.KeysBase64 = make([]string, len(keysBase64))
		for i, k := range keysBase64 {
			if keyStr, ok := k.(string); ok {
				initResp.KeysBase64[i] = keyStr
			}
		}
	}

	// Extract recovery_keys
	if recoveryKeys, ok := resource.Data["recovery_keys"].([]interface{}); ok {
		initResp.RecoveryKeys = make([]string, len(recoveryKeys))
		for i, k := range recoveryKeys {
			if keyStr, ok := k.(string); ok {
				initResp.RecoveryKeys[i] = keyStr
			}
		}
	}

	// Extract recovery_keys_base64
	if recoveryKeysBase64, ok := resource.Data["recovery_keys_base64"].([]interface{}); ok {
		initResp.RecoveryKeysBase64 = make([]string, len(recoveryKeysBase64))
		for i, k := range recoveryKeysBase64 {
			if keyStr, ok := k.(string); ok {
				initResp.RecoveryKeysBase64[i] = keyStr
			}
		}
	}

	return initResp, nil
}

// HealthResponse mirrors the server's /v1/sys/health JSON shape. StatusCode is
// lifted from the HTTP response and is not part of the wire body — callers
// can use it to distinguish active (200) / standby (429) / sealed (503) /
// uninitialized (501) without re-deriving from Sealed/Initialized flags.
type HealthResponse struct {
	Initialized   bool   `json:"initialized"`
	Sealed        bool   `json:"sealed"`
	Standby       bool   `json:"standby"`
	HAEnabled     bool   `json:"ha_enabled"`
	IsLeader      bool   `json:"is_leader"`
	LeaderAddress string `json:"leader_address,omitempty"`
	ActiveTime    string `json:"active_time,omitempty"`
	Version       string `json:"version,omitempty"`
	ServerTime    string `json:"server_time"`
	StatusCode    int    `json:"-"`
}

// Health queries /v1/sys/health.
func (c *Sys) Health() (*HealthResponse, error) {
	return c.HealthWithContext(context.Background())
}

// HealthWithContext queries /v1/sys/health with a caller-supplied context.
// 429/501/503 are not errors here — they are decoded into the response just
// like 200, so callers can render sealed/standby/uninitialized states uniformly.
func (c *Sys) HealthWithContext(ctx context.Context) (*HealthResponse, error) {
	ctx, cancel := c.c.withConfiguredTimeout(ctx)
	defer cancel()

	r := c.c.NewRequest(http.MethodGet, "/v1/sys/health")
	resp, err := c.c.rawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	out := &HealthResponse{StatusCode: resp.StatusCode}
	if err := resp.DecodeJSON(out); err != nil {
		return nil, err
	}
	return out, nil
}

// RootTokenStatus reports whether a root token exists (GET sys/root-token).
func (c *Sys) RootTokenStatus() (bool, error) {
	return c.RootTokenStatusWithContext(context.Background())
}

// RootTokenStatusWithContext reports whether a root token exists, with
// context.
func (c *Sys) RootTokenStatusWithContext(ctx context.Context) (bool, error) {
	ctx, cancel := c.c.withConfiguredTimeout(ctx)
	defer cancel()

	var out struct {
		Data struct {
			Exists bool `json:"exists"`
		} `json:"data"`
	}
	if err := c.rootTokenRequest(ctx, http.MethodGet, "/v1/sys/root-token", &out); err != nil {
		return false, err
	}
	return out.Data.Exists, nil
}

// RevokeRootToken revokes the root token (PUT sys/root-token/revoke) and
// returns how many root tokens were revoked: 0 when none existed. The caller
// must hold warden-admin or warden-root; anyone else, the root token
// included, is refused with 409.
func (c *Sys) RevokeRootToken() (int, error) {
	return c.RevokeRootTokenWithContext(context.Background())
}

// RevokeRootTokenWithContext revokes the root token, with context.
func (c *Sys) RevokeRootTokenWithContext(ctx context.Context) (int, error) {
	ctx, cancel := c.c.withConfiguredTimeout(ctx)
	defer cancel()

	var out struct {
		Data struct {
			Revoked int `json:"revoked"`
		} `json:"data"`
	}
	if err := c.rootTokenRequest(ctx, http.MethodPut, "/v1/sys/root-token/revoke", &out); err != nil {
		return 0, err
	}
	return out.Data.Revoked, nil
}

// rootTokenRequest sends method on path and decodes the response into out.
func (c *Sys) rootTokenRequest(ctx context.Context, method, path string, out any) error {
	resp, err := c.c.rawRequestWithContext(ctx, c.c.NewRequest(method, path))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return resp.DecodeJSON(out)
}
