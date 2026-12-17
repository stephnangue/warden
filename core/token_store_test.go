// Copyright (c) 2024 Warden Project
// SPDX-License-Identifier: MPL-2.0

package core

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdklogical "github.com/openbao/openbao/sdk/v2/logical"
	"github.com/stephnangue/warden/internal/cachesize"
	"github.com/stephnangue/warden/internal/namespace"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTokenStore_GenerateToken tests token generation
func TestTokenStore_GenerateToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		Policies:    []string{"default", "admin"},
		ClientIP:    "192.168.1.100",
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.NotEmpty(t, entry.ID)
	assert.NotEmpty(t, entry.Accessor)
	assert.Equal(t, TypeServiceToken, entry.Type)
	assert.Equal(t, "test-user", entry.PrincipalID)
	assert.Empty(t, entry.RoleName, "no token is issued with a role")
	assert.Empty(t, entry.CredentialSpec, "no token is issued with a spec")
	assert.Equal(t, namespace.RootNamespaceID, entry.NamespaceID)
	assert.Equal(t, []string{"default", "admin"}, entry.Policies)
	assert.Equal(t, "192.168.1.100", entry.CreatedByIP)
}

// TestTokenStore_GenerateToken_DifferentTypes tests token generation for different token types
func TestTokenStore_GenerateToken_DifferentTypes(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	tests := []struct {
		name      string
		tokenType string
	}{
		{"ServiceToken", TypeServiceToken},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authData := &AuthData{
				PrincipalID: "test-user-" + tt.tokenType,
				ExpireAt:    time.Now().Add(24 * time.Hour),
			}

			entry, err := core.tokenStore.GenerateToken(ctx, tt.tokenType, authData)
			require.NoError(t, err)
			require.NotNil(t, entry)
			assert.Equal(t, tt.tokenType, entry.Type)
		})
	}
}

// TestTokenStore_GenerateToken_UnsupportedType tests generating with unsupported token type
func TestTokenStore_GenerateToken_UnsupportedType(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	_, err := core.tokenStore.GenerateToken(ctx, "unsupported_type", authData)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported token type")
}

// TestTokenStore_GenerateToken_NilAuthData tests generating with nil auth data
func TestTokenStore_GenerateToken_NilAuthData(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "authData cannot be nil")
}

// TestTokenStore_GenerateToken_NoNamespace tests generating without namespace in context
func TestTokenStore_GenerateToken_NoNamespace(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	_, err := core.tokenStore.GenerateToken(context.Background(), TypeServiceToken, authData)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "namespace not found")
}

// TestTokenStore_ResolveToken tests token resolution
func TestTokenStore_ResolveToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Get token value
	tokenValue := entry.Data["token"]
	require.NotEmpty(t, tokenValue)

	// Resolve token
	principalID, err := core.tokenStore.ResolveToken(ctx, tokenValue)
	require.NoError(t, err)
	assert.Equal(t, "test-user", principalID)
}

// TestTokenStore_ResolveToken_NotFound tests resolving a non-existent token
func TestTokenStore_ResolveToken_NotFound(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := core.tokenStore.ResolveToken(ctx, "nonexistent_token")
	require.Error(t, err)
}

// TestTokenStore_ResolveToken_Expired tests resolving an expired token
func TestTokenStore_ResolveToken_Expired(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(-1 * time.Hour), // Already expired
	}

	_, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token already expired")
}

// TestTokenStore_LookupToken tests the LookupToken function with security checks
func TestTokenStore_LookupToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		Policies:    []string{"default"},
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]
	require.NotEmpty(t, tokenValue)

	// Lookup token
	lookedUpEntry, err := core.LookupToken(ctx, tokenValue)
	require.NoError(t, err)
	require.NotNil(t, lookedUpEntry)

	assert.Equal(t, entry.ID, lookedUpEntry.ID)
	assert.Equal(t, entry.Accessor, lookedUpEntry.Accessor)
	assert.Equal(t, entry.PrincipalID, lookedUpEntry.PrincipalID)
	assert.Equal(t, entry.RoleName, lookedUpEntry.RoleName)
	assert.Equal(t, entry.Policies, lookedUpEntry.Policies)
}

// TestTokenStore_Metadata_RoundTrip verifies login-derived Metadata is
// persisted onto the token and survives a lookup.
func TestTokenStore_Metadata_RoundTrip(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		Policies:    []string{"default"},
		Metadata:    map[string]string{"env": "prod", "team": "platform-core"},
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	assert.Equal(t, authData.Metadata, entry.Metadata)

	tokenValue := entry.Data["token"]
	require.NotEmpty(t, tokenValue)

	lookedUpEntry, err := core.LookupToken(ctx, tokenValue)
	require.NoError(t, err)
	require.NotNil(t, lookedUpEntry)
	assert.Equal(t, map[string]string{"env": "prod", "team": "platform-core"}, lookedUpEntry.Metadata)
}

// TestTokenStore_MountAccessor_RoundTrip verifies the auth-mount accessor set on
// AuthData is persisted onto the issued TokenEntry and survives a lookup, so a
// federated identity assertion can use it to disambiguate the subject.
func TestTokenStore_MountAccessor_RoundTrip(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID:   "test-user",
		ExpireAt:      time.Now().Add(24 * time.Hour),
		Policies:      []string{"default"},
		MountAccessor: "auth_jwt_abc123",
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	assert.Equal(t, "auth_jwt_abc123", entry.MountAccessor)

	tokenValue := entry.Data["token"]
	require.NotEmpty(t, tokenValue)

	lookedUpEntry, err := core.LookupToken(ctx, tokenValue)
	require.NoError(t, err)
	require.NotNil(t, lookedUpEntry)
	assert.Equal(t, "auth_jwt_abc123", lookedUpEntry.MountAccessor)
}

// TestTokenStore_LookupToken_NotFound tests looking up a non-existent token
func TestTokenStore_LookupToken_NotFound(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := core.LookupToken(ctx, "nonexistent_token")
	require.Error(t, err)
}

// TestTokenStore_LookupToken_Expired tests looking up an expired token
func TestTokenStore_LookupToken_Expired(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(50 * time.Millisecond), // Short expiration
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Wait for token to expire
	time.Sleep(100 * time.Millisecond)

	_, err = core.LookupToken(ctx, tokenValue)
	require.Error(t, err)
	assert.Equal(t, ErrTokenExpired, err)
}

// TestTokenStore_LookupToken_SameOriginViolation tests same-origin policy enforcement
func TestTokenStore_LookupToken_SameOriginViolation(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		ClientIP:    "192.168.1.100",
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Lookup with different IP
	ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.200")
	_, err = core.LookupToken(ctxWithIP, tokenValue)
	require.Error(t, err)
	assert.Equal(t, ErrOriginViolation, err)
}

// TestTokenStore_LookupToken_SameOriginPass tests same-origin policy with matching IP
func TestTokenStore_LookupToken_SameOriginPass(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		ClientIP:    "192.168.1.100",
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Lookup with same IP
	ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.100")
	lookedUpEntry, err := core.LookupToken(ctxWithIP, tokenValue)
	require.NoError(t, err)
	require.NotNil(t, lookedUpEntry)
}

// TestTokenStore_LookupToken_NoNamespace tests looking up without namespace in context
func TestTokenStore_LookupToken_NoNamespace(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Lookup without namespace
	_, err = core.LookupToken(context.Background(), tokenValue)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "namespace not found")
}

// TestTokenStore_LookupByAccessor tests looking up tokens by accessor
func TestTokenStore_LookupByAccessor(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Lookup by accessor
	lookedUpEntry, err := core.tokenStore.LookupByAccessor(ctx, entry.Accessor)
	require.NoError(t, err)
	require.NotNil(t, lookedUpEntry)

	assert.Equal(t, entry.ID, lookedUpEntry.ID)
	assert.Equal(t, entry.Accessor, lookedUpEntry.Accessor)
	assert.Equal(t, entry.PrincipalID, lookedUpEntry.PrincipalID)
}

// TestTokenStore_LookupByAccessor_NotFound tests looking up with invalid accessor
func TestTokenStore_LookupByAccessor_NotFound(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := core.tokenStore.LookupByAccessor(ctx, "nonexistent_accessor")
	require.Error(t, err)
	assert.Equal(t, ErrAccessorNotFound, err)
}

// TestTokenStore_RevokeByAccessor tests token revocation by accessor
func TestTokenStore_RevokeByAccessor(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Revoke by accessor
	err = core.tokenStore.RevokeByAccessor(ctx, entry.Accessor)
	require.NoError(t, err)

	// Verify token is no longer accessible
	_, err = core.tokenStore.LookupByAccessor(ctx, entry.Accessor)
	require.Error(t, err)
}

// TestTokenStore_GenerateRootToken tests root token generation
func TestTokenStore_GenerateRootToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Generate root token
	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)
	require.NotEmpty(t, rootToken)
}

// TestTokenStore_GenerateRootToken_RevokesPrevious tests that generating a new root token revokes the previous one
func TestTokenStore_GenerateRootToken_RevokesPrevious(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Generate first root token
	rootToken1, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	// Generate second root token (should revoke first)
	rootToken2, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	assert.NotEqual(t, rootToken1, rootToken2)

	// The first is gone from storage, not only from the cache: it does not
	// resolve after a restart either, and only the second is known.
	simulateRestart(t, core.tokenStore)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	_, err = core.LookupToken(ctx, rootToken1)
	assert.ErrorIs(t, err, ErrTokenNotFound)
	_, err = core.LookupToken(ctx, rootToken2)
	require.NoError(t, err)
	assert.Len(t, core.tokenStore.rootTokenManager.IDs(), 1)
}

// TestTokenStore_RevokeRootToken tests root token revocation: it counts what
// it deleted, and a second call deletes nothing and is no error.
func TestTokenStore_RevokeRootToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)

	n, err := core.tokenStore.RevokeRootToken()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.False(t, core.tokenStore.rootTokenManager.Has())
	_, err = core.LookupToken(ctx, rootToken)
	assert.ErrorIs(t, err, ErrTokenNotFound)

	n, err = core.tokenStore.RevokeRootToken()
	require.NoError(t, err, "safe to run twice")
	assert.Zero(t, n)
}

// simulateRestart drops everything the token store holds in memory, the root
// token IDs included, and reloads the persisted tokens, as a fresh process
// does on unseal.
func simulateRestart(t *testing.T, s *TokenStore) {
	t.Helper()
	s.UnloadFromCache()
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	require.NoError(t, s.LoadFromStorage(ctx))
}

// Root recognition at load does not depend on the type name, never takes a
// transparent entry or one an auth mount issued; the earliest releases issued
// the root token to "root".
func TestTokenStore_IsRootTokenEntry(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	tests := []struct {
		name  string
		entry *TokenEntry
		want  bool
	}{
		{"root namespace principal", &TokenEntry{Type: TypeServiceToken, PrincipalID: namespace.RootNamespaceUUID}, true},
		{"earliest releases principal", &TokenEntry{Type: TypeServiceToken, PrincipalID: "root"}, true},
		{"legacy type name", &TokenEntry{Type: "warden_token", PrincipalID: namespace.RootNamespaceUUID}, true},
		{"legacy type name, earliest releases principal", &TokenEntry{Type: "warden_token", PrincipalID: "root"}, true},
		{"independent of the type name", &TokenEntry{Type: "renamed_token", PrincipalID: namespace.RootNamespaceUUID}, true},
		{"issued by an auth mount", &TokenEntry{Type: TypeServiceToken, PrincipalID: namespace.RootNamespaceUUID, MountAccessor: "auth_jwt_1234"}, false},
		{"issued by an auth mount, literal root", &TokenEntry{Type: TypeServiceToken, PrincipalID: "root", MountAccessor: "auth_jwt_1234"}, false},
		{"issued by an auth mount, legacy type name", &TokenEntry{Type: "warden_token", PrincipalID: namespace.RootNamespaceUUID, MountAccessor: "auth_jwt_1234"}, false},
		{"identity token", &TokenEntry{Type: TypeIdentityToken, PrincipalID: namespace.RootNamespaceUUID}, false},
		{"identity token, literal root", &TokenEntry{Type: TypeIdentityToken, PrincipalID: "root"}, false},
		{"other principal", &TokenEntry{Type: TypeServiceToken, PrincipalID: "alice"}, false},
		{"nil entry", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, core.tokenStore.isRootTokenEntry(tt.entry))
		})
	}
}

// The persisted root token is registered with the root token manager again
// after a restart, so it can still be revoked.
func TestTokenStore_RootTokenRecognisedAfterRestart(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore

	rootToken, err := s.GenerateRootToken()
	require.NoError(t, err)
	rootIDs := s.rootTokenManager.IDs()

	simulateRestart(t, s)

	require.True(t, s.rootTokenManager.Has(), "the persisted root must be recognised after a reload")
	assert.Equal(t, rootIDs, s.rootTokenManager.IDs())

	n, err := s.RevokeRootToken()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.False(t, s.rootTokenManager.Has())

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	_, err = s.ResolveToken(ctx, rootToken)
	require.Error(t, err, "the revoked root must no longer resolve")

	// The revocation reached storage: the root does not come back on the
	// next restart.
	simulateRestart(t, s)
	assert.False(t, s.rootTokenManager.Has())
	_, err = s.ResolveToken(ctx, rootToken)
	require.Error(t, err)
}

// A token an auth mount issued is never taken for the root, even when its
// identity provider mapped it to a root-like principal.
func TestTokenStore_MountIssuedTokenNotRootAfterRestart(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	for _, principal := range []string{namespace.RootNamespaceUUID, "root"} {
		_, err := s.GenerateToken(ctx, TypeServiceToken, &AuthData{
			PrincipalID:   principal,
			MountAccessor: "auth_jwt_1234",
			ExpireAt:      time.Now().Add(time.Hour),
		})
		require.NoError(t, err)
	}

	simulateRestart(t, s)

	assert.False(t, s.rootTokenManager.Has())
}

// When storage holds more than one root candidate, the load warns with both
// token IDs and knows both, so one revocation revokes them both.
func TestTokenStore_SecondRootCandidateWarns(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	first, err := s.GenerateRootToken()
	require.NoError(t, err)
	firstID := s.rootTokenManager.IDs()[0]

	second, err := s.GenerateToken(ctx, TypeServiceToken, &AuthData{
		PrincipalID: namespace.RootNamespaceUUID,
		Policies:    []string{"root"},
	})
	require.NoError(t, err)

	var buf bytes.Buffer
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{Underlying: &buf, InitialState: logger.GateOpen})
	s.logger = log

	simulateRestart(t, s)

	out := buf.String()
	require.Contains(t, out, "more than one root token in storage")
	assert.Contains(t, out, firstID)
	assert.Contains(t, out, second.ID)

	assert.ElementsMatch(t, []string{firstID, second.ID}, s.rootTokenManager.IDs())
	assert.Equal(t, 1, strings.Count(out, "more than one root token in storage"))

	n, err := s.RevokeRootToken()
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	for _, value := range []string{first, second.Data["token"]} {
		_, err = core.LookupToken(ctx, value)
		assert.ErrorIs(t, err, ErrTokenNotFound)
	}
	simulateRestart(t, s)
	assert.False(t, s.rootTokenManager.Has(), "neither comes back")
}

// failingTokenStorage is a token store's storage whose Get or Delete of one
// key fails; everything else reaches the storage it wraps. Wrapping hides
// transactions, so a delete goes through Delete.
type failingTokenStorage struct {
	BarrierView
	failGet, failDelete string
}

func (f *failingTokenStorage) Get(ctx context.Context, key string) (*sdklogical.StorageEntry, error) {
	if key == f.failGet {
		return nil, errors.New("storage unavailable")
	}
	return f.BarrierView.Get(ctx, key)
}

func (f *failingTokenStorage) Delete(ctx context.Context, key string) error {
	if key == f.failDelete {
		return errors.New("storage unavailable")
	}
	return f.BarrierView.Delete(ctx, key)
}

// A storage error stops the revocation and is returned: the root token stays
// in storage, valid and known, so a retry revokes it.
func TestTokenStore_RevokeRootTokenStorageError(t *testing.T) {
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	for _, tc := range []struct {
		name string
		fail func(f *failingTokenStorage, id string)
	}{
		{"read", func(f *failingTokenStorage, id string) { f.failGet = tokenIDPrefix + id }},
		{"delete", func(f *failingTokenStorage, id string) { f.failDelete = tokenIDPrefix + id }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := createTestCore(t)
			defer core.tokenStore.Close()
			s := core.tokenStore

			root, err := s.GenerateRootToken()
			require.NoError(t, err)
			id := s.rootTokenManager.IDs()[0]
			healthy := s.storage
			failing := &failingTokenStorage{BarrierView: healthy}
			tc.fail(failing, id)
			s.storage = failing

			n, err := s.RevokeRootToken()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "storage unavailable")
			assert.Zero(t, n)
			assert.Equal(t, []string{id}, s.rootTokenManager.IDs(), "still known")
			_, err = core.LookupToken(ctx, root)
			require.NoError(t, err, "still valid")

			s.storage = healthy
			n, err = s.RevokeRootToken()
			require.NoError(t, err)
			assert.Equal(t, 1, n)
			simulateRestart(t, s)
			_, err = core.LookupToken(ctx, root)
			assert.ErrorIs(t, err, ErrTokenNotFound)
		})
	}
}

// pausingTokenStorage holds the first Get of one key open, after the read,
// until release is closed; read is closed once it has read.
type pausingTokenStorage struct {
	BarrierView
	key           string
	paused        atomic.Bool
	read, release chan struct{}
}

func (p *pausingTokenStorage) Get(ctx context.Context, key string) (*sdklogical.StorageEntry, error) {
	entry, err := p.BarrierView.Get(ctx, key)
	if key == p.key && p.paused.CompareAndSwap(false, true) {
		close(p.read)
		<-p.release
	}
	return entry, err
}

// A lookup that misses the cache reads the root entry from storage, then
// caches it. When the revocation runs between the two, the lookup fails and
// caches nothing: the revoked root does not come back.
func TestTokenStore_RevokeRootTokenRacesLookup(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	root, err := s.GenerateRootToken()
	require.NoError(t, err)
	id := s.rootTokenManager.IDs()[0]
	s.byID.Wait()  // the generation's buffered write lands first
	s.byID.Del(id) // the lookup misses the cache
	paused := &pausingTokenStorage{BarrierView: s.storage, key: tokenIDPrefix + id,
		read: make(chan struct{}), release: make(chan struct{})}
	s.storage = paused

	lookup := make(chan error, 1)
	go func() {
		_, err := core.LookupToken(ctx, root)
		lookup <- err
	}()
	select { // the lookup holds the entry it read
	case <-paused.read:
	case <-time.After(10 * time.Second):
		t.Fatal("the lookup never read storage")
	}

	n, err := s.RevokeRootToken()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	close(paused.release)

	assert.ErrorIs(t, <-lookup, ErrTokenNotFound, "the lookup read the root before the revocation")
	_, found := s.byID.Get(id)
	assert.False(t, found, "the revoked root is not cached")
	_, err = core.LookupToken(ctx, root)
	assert.ErrorIs(t, err, ErrTokenNotFound)
}

// A node that steps down forgets the root token IDs: if another node revokes
// the root meanwhile, this one knows no root once it is active again.
func TestTokenStore_RootTokenForgottenOnUnload(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	_, err := s.GenerateRootToken()
	require.NoError(t, err)
	id := s.rootTokenManager.IDs()[0]

	s.UnloadFromCache()
	assert.False(t, s.rootTokenManager.Has())

	// The other node's revocation reaches storage only.
	entry, err := s.loadToken(id)
	require.NoError(t, err)
	require.NoError(t, s.deleteToken(entry))

	require.NoError(t, s.LoadFromStorage(ctx))
	assert.False(t, s.rootTokenManager.Has())
	assert.False(t, core.operatorGranted(ctx))
}

// The revocation unregisters the non-expiring entry a lookup registered when
// it restored the root from storage.
func TestTokenStore_RevokeRootTokenUnregistersExpiration(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	log, _ := logger.NewGatedLogger(logger.DefaultConfig(), logger.GatedWriterConfig{})
	core.expirationManager = NewExpirationManager(core, log, nil)
	core.expirationManager.Start()
	defer core.expirationManager.Stop()

	root, err := s.GenerateRootToken()
	require.NoError(t, err)
	s.byID.Wait()
	s.byID.Del(s.rootTokenManager.IDs()[0])
	_, err = core.LookupToken(ctx, root)
	require.NoError(t, err)
	require.Equal(t, int64(1), core.expirationManager.GetNonexpiringCount())

	_, err = s.RevokeRootToken()
	require.NoError(t, err)
	assert.Zero(t, core.expirationManager.GetNonexpiringCount())
}

// rootTokenRequest sends method on urlPath through the request path, with
// token as presentCredential sends it, then headers.
func rootTokenRequest(t *testing.T, c *Core, method, urlPath, token string, headers map[string]string) (*logical.Response, error) {
	t.Helper()
	op := logical.UpdateOperation
	if method == http.MethodGet {
		op = logical.ReadOperation
	}
	hr := httptest.NewRequest(method, urlPath, nil)
	for k, v := range headers {
		hr.Header.Set(k, v)
	}
	req := &logical.Request{Path: strings.TrimPrefix(urlPath, "/v1/"), Operation: op, HTTPRequest: hr}
	presentCredential(req, hr, token)
	return c.HandleRequest(context.Background(), req)
}

// sys/root-token/revoke revokes the root token for a caller granted
// warden-admin, and for no one else: the root token itself, an in-process
// root caller and a token with sudo there are refused with 409, and the root
// token keeps working. It is a root path, root namespace only, and safe to
// run twice. GET sys/root-token says whether a root token exists.
func TestSysRootToken_Revoke(t *testing.T) {
	e := newAuthNSEnv(t)
	c := e.c
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	root, err := c.tokenStore.GenerateRootToken()
	require.NoError(t, err)
	admin := map[string]string{"Authorization": "Bearer " + e.jwt, "X-Warden-Role": "warden-admin"}
	const revokePath = "/v1/sys/root-token/revoke"

	exists := func() bool {
		t.Helper()
		resp, err := rootTokenRequest(t, c, http.MethodGet, "/v1/sys/root-token", asRoot, nil)
		require.NoError(t, err)
		require.Nil(t, resp.Err)
		return resp.Data["exists"].(bool)
	}
	require.True(t, exists())

	refused := map[string]string{
		"the root token":            root,
		"an in-process root caller": asRoot,
		"a token with sudo there": serviceTokenWith(t, c, "root-token-sudo",
			`path "sys/root-token/revoke" { capabilities = ["update", "create", "sudo"] }`),
	}
	for name, token := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			resp, _ := rootTokenRequest(t, c, http.MethodPost, revokePath, token, nil)
			require.NotNil(t, resp)
			require.Error(t, resp.Err)
			assert.Equal(t, http.StatusConflict, status(resp))
			assert.Contains(t, resp.Err.Error(), "warden-admin or warden-root")
			assert.True(t, exists())
			_, err := c.LookupToken(ctx, root)
			require.NoError(t, err, "the root token keeps working")
		})
	}

	t.Run("refused: without sudo", func(t *testing.T) {
		token := serviceTokenWith(t, c, "root-token-nosudo", `path "sys/root-token/revoke" { capabilities = ["update", "create"] }`)
		resp, err := rootTokenRequest(t, c, http.MethodPost, revokePath, token, nil)
		assert.True(t, err != nil || status(resp) == http.StatusForbidden, "status %v, err %v", resp, err)
		assert.True(t, exists())
	})

	t.Run("refused: in a namespace", func(t *testing.T) {
		resp, _ := rootTokenRequest(t, c, http.MethodPost, "/v1/acme/sys/root-token/revoke", asRoot, nil)
		require.NotNil(t, resp)
		require.Error(t, resp.Err)
		assert.Equal(t, http.StatusBadRequest, status(resp))
		assert.Contains(t, resp.Err.Error(), "operation unavailable in namespaces")
		assert.True(t, exists())
	})

	t.Run("warden-admin revokes it, twice", func(t *testing.T) {
		resp, err := rootTokenRequest(t, c, http.MethodPost, revokePath, "", admin)
		require.NoError(t, err)
		require.Nil(t, resp.Err)
		assert.Equal(t, 1, resp.Data["revoked"])
		assert.False(t, exists())
		_, err = c.LookupToken(ctx, root)
		assert.ErrorIs(t, err, ErrTokenNotFound)

		resp, err = rootTokenRequest(t, c, http.MethodPut, revokePath, "", admin)
		require.NoError(t, err)
		require.Nil(t, resp.Err)
		assert.Equal(t, 0, resp.Data["revoked"])
		assert.Equal(t, "no root token exists", resp.Data["message"])
	})
}

// TestTokenStore_GetMetrics tests metrics retrieval
func TestTokenStore_GetMetrics(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Generate some tokens
	for i := 0; i < 3; i++ {
		authData := &AuthData{
			PrincipalID: "test-user",
			ExpireAt:    time.Now().Add(24 * time.Hour),
		}
		_, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)
	}

	metrics := core.tokenStore.GetMetrics()
	require.NotNil(t, metrics)

	assert.Equal(t, int64(3), metrics["tokens_generated"])
}

// TestTokenStore_ListTokenTypes tests listing registered token types
func TestTokenStore_ListTokenTypes(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	types := core.tokenStore.ListTokenTypes()
	require.NotEmpty(t, types)

	// Check built-in types are registered
	assert.Contains(t, types, TypeServiceToken)
}

// TestTokenStore_Close tests closing the token store
func TestTokenStore_Close(t *testing.T) {
	core := createTestCore(t)

	core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Attempting to generate after close should fail
	_, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.Error(t, err)
	assert.Equal(t, ErrStoreClosed, err)
}

// TestTokenStore_Sealed tests that LookupToken fails when core is sealed
func TestTokenStore_Sealed(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Seal the core
	err = core.Seal()
	require.NoError(t, err)

	// LookupToken should fail
	_, err = core.LookupToken(ctx, tokenValue)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sealed")
}

// TestTokenStore_WardenToken tests Warden token generation and resolution
func TestTokenStore_WardenToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "warden-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate Warden token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.Equal(t, TypeServiceToken, entry.Type)
	assert.NotEmpty(t, entry.Data["token"])

	// Resolve by token
	token := entry.Data["token"]
	principalID, err := core.tokenStore.ResolveToken(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, "warden-user", principalID)
}

// TestTokenStore_ConcurrentAccess tests thread safety of the token store
func TestTokenStore_ConcurrentAccess(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	const numGoroutines = 10
	const tokensPerGoroutine = 5

	done := make(chan bool)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			for j := 0; j < tokensPerGoroutine; j++ {
				authData := &AuthData{
					PrincipalID: "user",
					ExpireAt:    time.Now().Add(24 * time.Hour),
				}

				entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
				if err != nil {
					t.Errorf("goroutine %d: failed to generate token: %v", id, err)
					done <- false
					return
				}

				tokenValue := entry.Data["token"]
				_, err = core.tokenStore.ResolveToken(ctx, tokenValue)
				if err != nil {
					t.Errorf("goroutine %d: failed to resolve token: %v", id, err)
					done <- false
					return
				}
			}
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < numGoroutines; i++ {
		success := <-done
		assert.True(t, success)
	}

	// Verify metrics
	metrics := core.tokenStore.GetMetrics()
	assert.Equal(t, int64(numGoroutines*tokensPerGoroutine), metrics["tokens_generated"])
}

// TestTokenStore_TokenWithNoExpiration tests tokens without expiration
func TestTokenStore_TokenWithNoExpiration(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		// No ExpireAt - infinite TTL
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	require.NotNil(t, entry)

	assert.True(t, entry.ExpireAt.IsZero())

	// Should still be resolvable
	tokenValue := entry.Data["token"]
	principalID, err := core.tokenStore.ResolveToken(ctx, tokenValue)
	require.NoError(t, err)
	assert.Equal(t, "test-user", principalID)
}

// TestTokenStore_LoadFromStorage tests loading tokens from storage
func TestTokenStore_LoadFromStorage(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Generate a token
	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Unload from cache
	core.tokenStore.UnloadFromCache()

	// Load from storage
	err = core.tokenStore.LoadFromStorage(ctx)
	require.NoError(t, err)

	// Token should still be accessible
	tokenValue := entry.Data["token"]
	principalID, err := core.tokenStore.ResolveToken(ctx, tokenValue)
	require.NoError(t, err)
	assert.Equal(t, "test-user", principalID)
}

// ============================================================================
// Token Revocation Tests (for ExpirationManager integration)
// ============================================================================

// TestTokenStore_RevokeByExpiration tests token revocation by ID
func TestTokenStore_RevokeByExpiration(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Verify token is accessible
	tokenValue := entry.Data["token"]
	_, err = core.tokenStore.ResolveToken(ctx, tokenValue)
	require.NoError(t, err)

	// Revoke by expiration (simulates ExpirationManager callback)
	err = core.tokenStore.RevokeByExpiration(entry.ID)
	require.NoError(t, err)

	// Token should no longer be accessible
	_, err = core.tokenStore.ResolveToken(ctx, tokenValue)
	require.Error(t, err)
	assert.Equal(t, ErrTokenNotFound, err)
}

// TestTokenStore_RevokeByExpiration_NotFound tests revocation of non-existent token
func TestTokenStore_RevokeByExpiration_NotFound(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Revoking a non-existent token should not error
	err := core.tokenStore.RevokeByExpiration("nonexistent-token-id")
	require.NoError(t, err)
}

// TestTokenStore_RevokeByExpiration_CleansAccessor tests that revocation cleans up accessor index
func TestTokenStore_RevokeByExpiration_CleansAccessor(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Verify accessor lookup works
	lookedUp, err := core.tokenStore.LookupByAccessor(ctx, entry.Accessor)
	require.NoError(t, err)
	assert.Equal(t, entry.ID, lookedUp.ID)

	// Revoke by expiration
	err = core.tokenStore.RevokeByExpiration(entry.ID)
	require.NoError(t, err)

	// Accessor should no longer work
	_, err = core.tokenStore.LookupByAccessor(ctx, entry.Accessor)
	require.Error(t, err)
	assert.Equal(t, ErrAccessorNotFound, err)
}

// TestTokenStore_RevokeByExpiration_CleansStorage tests that revocation cleans up persistent storage
func TestTokenStore_RevokeByExpiration_CleansStorage(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)
	tokenValue := entry.Data["token"]

	// Revoke by expiration
	err = core.tokenStore.RevokeByExpiration(entry.ID)
	require.NoError(t, err)

	// Unload cache to force storage lookup
	core.tokenStore.UnloadFromCache()

	// Token should not be found even from storage
	_, err = core.tokenStore.ResolveToken(ctx, tokenValue)
	require.Error(t, err)
}

// TestTokenStore_RevokeByExpiration_MultipleTimes tests idempotency of revocation
func TestTokenStore_RevokeByExpiration_MultipleTimes(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Revoke multiple times - should be idempotent
	for i := 0; i < 3; i++ {
		err = core.tokenStore.RevokeByExpiration(entry.ID)
		require.NoError(t, err, "revocation attempt %d should succeed", i+1)
	}
}

// TestTokenStore_ExpirationManagerRevoker tests the revoker callback format for ExpirationManager
func TestTokenStore_ExpirationManagerRevoker(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	// Generate token
	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	// Create expiration entry as ExpirationManager would
	expEntry := &ExpirationEntry{
		ID:        entry.ID,
		EntryType: ExpirationTypeToken,
		ExpiresAt: entry.ExpireAt,
		IssuedAt:  entry.CreatedAt,
		Namespace: entry.NamespaceID,
	}

	// Simulate what ExpirationManager does - call the revoker function
	revokerFn := func(ctx context.Context, e *ExpirationEntry) error {
		return core.tokenStore.RevokeByExpiration(e.ID)
	}

	err = revokerFn(ctx, expEntry)
	require.NoError(t, err)

	// Verify token is gone
	tokenValue := entry.Data["token"]
	_, err = core.tokenStore.ResolveToken(ctx, tokenValue)
	require.Error(t, err)
}

// TestTokenStore_RevokeByExpiration_JWTToken tests revocation of JWT tokens
func TestTokenStore_RevokeByExpiration_JWTToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create an identity token
	authData := &AuthData{
		PrincipalID: "jwt-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeIdentityToken, authData)
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, TypeIdentityToken, entry.Type)

	// Revoke by expiration
	err = core.tokenStore.RevokeByExpiration(entry.ID)
	require.NoError(t, err)

	// Token should no longer be in cache
	_, found := core.tokenStore.byID.Get(entry.ID)
	assert.False(t, found, "JWT token should be removed from cache after revocation")
}

// TestTokenStore_RevokeByExpiration_ConcurrentRevocation tests concurrent revocation safety
func TestTokenStore_RevokeByExpiration_ConcurrentRevocation(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Generate multiple tokens
	const numTokens = 10
	entries := make([]*TokenEntry, numTokens)

	for i := 0; i < numTokens; i++ {
		authData := &AuthData{
			PrincipalID: "test-user",
			ExpireAt:    time.Now().Add(24 * time.Hour),
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)
		entries[i] = entry
	}

	// Concurrently revoke all tokens
	done := make(chan error, numTokens)
	for _, entry := range entries {
		go func(tokenID string) {
			done <- core.tokenStore.RevokeByExpiration(tokenID)
		}(entry.ID)
	}

	// Wait for all revocations to complete
	for i := 0; i < numTokens; i++ {
		err := <-done
		assert.NoError(t, err)
	}

	// Verify all tokens are revoked
	for _, entry := range entries {
		tokenValue := entry.Data["token"]
		_, err := core.tokenStore.ResolveToken(ctx, tokenValue)
		assert.Error(t, err, "token %s should be revoked", entry.ID)
	}
}

// TestTokenStore_RevokeByExpiration_WithRootToken tests that root token revocation works correctly
func TestTokenStore_RevokeByExpiration_WithRootToken(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Generate root token
	rootToken, err := core.tokenStore.GenerateRootToken()
	require.NoError(t, err)
	require.NotEmpty(t, rootToken)

	// Get root token ID
	require.Len(t, core.tokenStore.rootTokenManager.IDs(), 1)
	rootTokenID := core.tokenStore.rootTokenManager.IDs()[0]

	// Revoke by expiration
	err = core.tokenStore.RevokeByExpiration(rootTokenID)
	require.NoError(t, err)

	// Root token manager should still think it has a root token
	// (RevokeByExpiration doesn't clear the rootTokenManager state - that's expected)
	// The token is gone from cache/storage but manager state is separate
	// This is because ExpirationManager doesn't know about root token semantics

	// Verify token is no longer in cache
	_, found := core.tokenStore.byID.Get(rootTokenID)
	assert.False(t, found, "root token should be removed from cache after revocation")
}

// ============================================================================
// Security Fix Tests
// ============================================================================

// TestGenerateAccessor tests the secure accessor generation function
func TestGenerateAccessor(t *testing.T) {
	// Test successful generation
	accessor, err := generateAccessor()
	require.NoError(t, err)
	assert.NotEmpty(t, accessor)
	assert.Len(t, accessor, 32) // 24 bytes base64 encoded = 32 chars

	// Test uniqueness
	accessor2, err := generateAccessor()
	require.NoError(t, err)
	assert.NotEqual(t, accessor, accessor2, "accessors should be unique")
}

// TestIPBindingPolicy_Disabled tests that disabled policy skips all IP checks
func TestIPBindingPolicy_Disabled(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Set policy to disabled
	core.tokenStore.config.IPBindingPolicy = IPBindingDisabled

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	// Create token with IP binding
	authData := &AuthData{
		PrincipalID: "test-user",
		ExpireAt:    time.Now().Add(24 * time.Hour),
		ClientIP:    "192.168.1.100",
	}

	entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
	require.NoError(t, err)

	tokenValue := entry.Data["token"]

	// Lookup with different IP should succeed when disabled
	ctxWithDifferentIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.200")
	_, err = core.LookupToken(ctxWithDifferentIP, tokenValue)
	require.NoError(t, err, "should succeed when IP binding is disabled")
}

// TestIPBindingPolicy_Optional tests the default optional policy behavior
func TestIPBindingPolicy_Optional(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Default policy is optional
	assert.Equal(t, IPBindingOptional, core.tokenStore.config.IPBindingPolicy)

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("both IPs present and match", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-1",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			ClientIP:    "192.168.1.100",
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.100")
		_, err = core.LookupToken(ctxWithIP, tokenValue)
		require.NoError(t, err)
	})

	t.Run("both IPs present but mismatch", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-2",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			ClientIP:    "192.168.1.100",
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		ctxWithDifferentIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.200")
		_, err = core.LookupToken(ctxWithDifferentIP, tokenValue)
		require.Error(t, err)
		assert.Equal(t, ErrOriginViolation, err)
	})

	t.Run("no creation IP allows any request IP", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-3",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			// No ClientIP
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "10.0.0.1")
		_, err = core.LookupToken(ctxWithIP, tokenValue)
		require.NoError(t, err, "should succeed when token has no creation IP")
	})

	t.Run("no request IP allows access", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-4",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			ClientIP:    "192.168.1.100",
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		// No IP in context
		_, err = core.LookupToken(ctx, tokenValue)
		require.NoError(t, err, "should succeed when request has no client IP")
	})
}

// TestIPBindingPolicy_Required tests the strict required policy behavior
func TestIPBindingPolicy_Required(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Set policy to required
	core.tokenStore.config.IPBindingPolicy = IPBindingRequired

	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	t.Run("both IPs present and match succeeds", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-req-1",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			ClientIP:    "192.168.1.100",
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.100")
		_, err = core.LookupToken(ctxWithIP, tokenValue)
		require.NoError(t, err)
	})

	t.Run("no creation IP fails", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-req-2",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			// No ClientIP
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		ctxWithIP := context.WithValue(ctx, logical.ClientIPKey, "192.168.1.100")
		_, err = core.LookupToken(ctxWithIP, tokenValue)
		require.Error(t, err)
		assert.Equal(t, ErrOriginViolation, err)
	})

	t.Run("no request IP fails", func(t *testing.T) {
		authData := &AuthData{
			PrincipalID: "test-user-req-3",
			ExpireAt:    time.Now().Add(24 * time.Hour),
			ClientIP:    "192.168.1.100",
		}

		entry, err := core.tokenStore.GenerateToken(ctx, TypeServiceToken, authData)
		require.NoError(t, err)

		tokenValue := entry.Data["token"]
		// No IP in context
		_, err = core.LookupToken(ctx, tokenValue)
		require.Error(t, err)
		assert.Equal(t, ErrOriginViolation, err)
	})
}

// TestComputeCacheTTL tests the cache TTL computation logic
func TestComputeCacheTTL(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	minRetention := core.tokenStore.config.CacheMinRetention
	assert.Equal(t, 5*time.Minute, minRetention, "default min retention should be 5 minutes")

	t.Run("non-expiring token cached indefinitely", func(t *testing.T) {
		entry := &TokenEntry{
			ID:       "test-1",
			ExpireAt: time.Time{}, // zero time = no expiration
		}
		ttl := core.tokenStore.computeCacheTTL(entry)
		assert.Equal(t, time.Duration(0), ttl, "non-expiring tokens should have TTL=0 (no eviction)")
	})

	t.Run("expired token returns zero", func(t *testing.T) {
		entry := &TokenEntry{
			ID:       "test-2",
			ExpireAt: time.Now().Add(-1 * time.Hour), // already expired
		}
		ttl := core.tokenStore.computeCacheTTL(entry)
		assert.Equal(t, time.Duration(0), ttl)
	})

	t.Run("token with remaining time > min retention uses remaining time", func(t *testing.T) {
		entry := &TokenEntry{
			ID:       "test-3",
			ExpireAt: time.Now().Add(1 * time.Hour), // 1 hour remaining
		}
		ttl := core.tokenStore.computeCacheTTL(entry)
		assert.True(t, ttl > minRetention, "should use remaining time when greater than min retention")
		assert.True(t, ttl <= 1*time.Hour, "should not exceed remaining time")
	})

	t.Run("token with remaining time < min retention uses min retention", func(t *testing.T) {
		entry := &TokenEntry{
			ID:       "test-4",
			ExpireAt: time.Now().Add(1 * time.Minute), // 1 minute remaining
		}
		ttl := core.tokenStore.computeCacheTTL(entry)
		assert.Equal(t, minRetention, ttl, "should use min retention when remaining time is less")
	})
}

// TestTokenStore_RevokeByNamespace tests revoking all tokens for a namespace
func TestTokenStore_RevokeByNamespace(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	// Create two namespace contexts
	ns1 := &namespace.Namespace{ID: "ns-1", Path: "ns1/", UUID: "ns1-uuid"}
	ns2 := &namespace.Namespace{ID: "ns-2", Path: "ns2/", UUID: "ns2-uuid"}
	ctx1 := namespace.ContextWithNamespace(context.Background(), ns1)
	ctx2 := namespace.ContextWithNamespace(context.Background(), ns2)

	// Generate tokens in ns1
	for i := 0; i < 3; i++ {
		authData := &AuthData{
			PrincipalID: "user",
			ExpireAt:    time.Now().Add(1 * time.Hour),
			Policies:    []string{"default"},
		}
		_, err := core.tokenStore.GenerateToken(ctx1, TypeServiceToken, authData)
		require.NoError(t, err)
	}

	// Generate token in ns2
	authData := &AuthData{
		PrincipalID: "user",
		ExpireAt:    time.Now().Add(1 * time.Hour),
		Policies:    []string{"default"},
	}
	ns2Entry, err := core.tokenStore.GenerateToken(ctx2, TypeServiceToken, authData)
	require.NoError(t, err)

	// Revoke all ns1 tokens
	err = core.tokenStore.RevokeByNamespace("ns-1")
	require.NoError(t, err)

	// ns2 token should still exist
	te, found := core.tokenStore.byID.Get(ns2Entry.ID)
	assert.True(t, found, "ns2 token should still be in cache")
	assert.Equal(t, "ns-2", te.NamespaceID)

	// Verify ns1 tokens are gone from storage
	keys, err := core.tokenStore.storage.List(context.Background(), tokenIDPrefix)
	require.NoError(t, err)
	for _, key := range keys {
		entry, err := core.tokenStore.loadToken(key)
		if err != nil {
			continue
		}
		assert.NotEqual(t, "ns-1", entry.NamespaceID, "no ns1 tokens should remain in storage")
	}
}

// TestTokenStore_RevokeByNamespace_Empty tests revoking tokens for empty namespace
func TestTokenStore_RevokeByNamespace_Empty(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()

	err := core.tokenStore.RevokeByNamespace("nonexistent")
	require.NoError(t, err)
}

// A value with no known prefix is no token: it is refused before the cache
// or storage is read, even when an entry is stored under the ID it would have
// as a service token.
func TestTokenStore_UnknownFormatRefused(t *testing.T) {
	core := createTestCore(t)
	defer core.tokenStore.Close()
	s := core.tokenStore
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)

	value := "my-dev-token"
	entry := &TokenEntry{ID: (&ServiceTokenType{}).ComputeID(value), Type: TypeServiceToken, Accessor: "acc-unknown-format",
		NamespaceID: namespace.RootNamespaceID, NamespacePath: namespace.RootNamespace.Path, Policies: []string{"root"},
		Data: map[string]string{"token": value}, CreatedAt: time.Now()}
	require.NoError(t, s.persistToken(entry))
	s.byID.SetWithTTL(entry.ID, entry, entryCost(entry), 0)
	s.byID.Wait()

	for _, v := range []string{value, "totally-bogus-token"} {
		_, err := core.LookupToken(ctx, v)
		assert.ErrorContains(t, err, "failed to detect token type", v)
		_, err = s.ResolveToken(ctx, v)
		assert.ErrorContains(t, err, "failed to detect token type", v)
	}
}

// TestDefaultTokenStoreConfig tests the default configuration values
func TestDefaultTokenStoreConfig(t *testing.T) {
	config := DefaultTokenStoreConfig()

	assert.Equal(t, int64(100<<20), config.CacheMaxCost, "default cache budget should be 100 MiB")
	assert.Zero(t, config.CacheNumCounters, "counters derived from the entries the cache holds")
	assert.True(t, config.EnableMetrics, "metrics should be enabled by default")
	assert.Equal(t, IPBindingOptional, config.IPBindingPolicy, "default IP binding policy should be optional")
	assert.Equal(t, 5*time.Minute, config.CacheMinRetention, "default cache min retention should be 5 minutes")
}

// The accessor index holds as many entries as the primary cache can, so it
// does not run out of room first.
func TestNewTokenStore_AccessorIndexMatchesThePrimaryCache(t *testing.T) {
	c := createTestCore(t)
	ts := c.tokenStore
	assert.Equal(t, int64(100<<20), ts.byID.MaxCost())
	assert.Equal(t, cachesize.MaxEntries(100<<20, tokenEntryStructBytes), ts.byAccessor.MaxCost())
	t.Logf("100 MiB holds at most %d entries", ts.byAccessor.MaxCost())
}

// benchServiceToken returns a core holding one service token, and its entry.
func benchServiceToken(b *testing.B) (*Core, *TokenEntry) {
	b.Helper()
	c := createTestCore(b)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	entry, err := c.tokenStore.GenerateToken(ctx, TypeServiceToken, &AuthData{
		PrincipalID: "bench-user",
		ExpireAt:    time.Now().Add(time.Hour),
		Policies:    []string{"default"},
	})
	require.NoError(b, err)
	c.tokenStore.byID.Wait()
	return c, entry
}

// A service token found in the cache.
func BenchmarkLookupTokenHit(b *testing.B) {
	c, entry := benchServiceToken(b)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	value := entry.Data["token"]
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.LookupToken(ctx, value); err != nil {
			b.Fatal(err)
		}
	}
}

// A service token missing from the cache, read from storage and cached again:
// the path that charges entryCost on a lookup.
func BenchmarkLookupTokenMiss(b *testing.B) {
	c, entry := benchServiceToken(b)
	ctx := namespace.ContextWithNamespace(context.Background(), namespace.RootNamespace)
	value := entry.Data["token"]
	b.ReportAllocs()
	for b.Loop() {
		c.tokenStore.byID.Del(entry.ID)
		if _, err := c.LookupToken(ctx, value); err != nil {
			b.Fatal(err)
		}
	}
}
