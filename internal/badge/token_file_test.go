package badge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAudience = "https://vault.example.com:8200"

// signedToken returns a token with claims and a signature nobody checks.
func signedToken(tb testing.TB, claims map[string]any) string {
	tb.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(tb, err)
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(payload) + "." + enc.EncodeToString([]byte("sig"))
}

func goodToken(tb testing.TB) string {
	return signedToken(tb, map[string]any{"aud": []string{testAudience}, "exp": time.Now().Add(time.Hour).Unix()})
}

func writeToken(tb testing.TB, path, content string) {
	tb.Helper()
	require.NoError(tb, os.WriteFile(path, []byte(content), 0o600))
}

func TestNewTokenFile(t *testing.T) {
	f, err := NewTokenFile("/var/run/secrets/warden/vault/token", testAudience)
	require.NoError(t, err, "the file need not exist yet")
	assert.Equal(t, "/var/run/secrets/warden/vault/token", f.Path())

	_, err = NewTokenFile("secrets/token", testAudience)
	assert.EqualError(t, err, "token_file: not an absolute path", "the value may be the token itself")
	_, err = NewTokenFile("/token", "")
	assert.EqualError(t, err, "audience is required with token_file")

	for _, path := range []string{
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/run/secrets/kubernetes.io/serviceaccount/..data/token",
		"/var/run/secrets/warden/../kubernetes.io//serviceaccount/token",
	} {
		_, err := NewTokenFile(path, testAudience)
		assert.ErrorContains(t, err, "this is the pod's default token", path)
	}
}

// The token is read afresh each time, through the symlinks the kubelet swaps
// when it replaces it.
func TestTokenFile_Read(t *testing.T) {
	dir := t.TempDir()
	first := goodToken(t)
	second := signedToken(t, map[string]any{"aud": testAudience, "exp": time.Now().Add(2 * time.Hour).Unix()})
	for name, token := range map[string]string{"v1": first, "v2": second} {
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
		writeToken(t, filepath.Join(dir, name, "token"), token+"\n")
	}
	data, path := filepath.Join(dir, "..data"), filepath.Join(dir, "token")
	require.NoError(t, os.Symlink("v1", data))
	require.NoError(t, os.Symlink(filepath.Join("..data", "token"), path))

	f, err := NewTokenFile(path, testAudience)
	require.NoError(t, err)
	token, err := f.Read()
	require.NoError(t, err)
	assert.Equal(t, first, token)

	next := filepath.Join(dir, "..data_tmp")
	require.NoError(t, os.Symlink("v2", next))
	require.NoError(t, os.Rename(next, data))
	token, err = f.Read()
	require.NoError(t, err)
	assert.Equal(t, second, token, "aud may be a plain string")
}

func TestTokenFile_ReadRefuses(t *testing.T) {
	later := time.Now().Add(time.Hour).Unix()
	audienceErr := `the token's audience is not "` + testAudience + `" alone`
	for name, tc := range map[string]struct{ content, want string }{
		"an empty file":            {" \n", "empty"},
		"a token of another kind":  {"hvs.CAESIJ-secret", "want a signed token from the platform (a JWT)"},
		"three segments, no JWT":   {"a-secret.b.c", "want a signed token from the platform (a JWT)"},
		"no expiry":                {signedToken(t, map[string]any{"aud": testAudience}), "the token has no expiry (exp)"},
		"an expiry that is text":   {signedToken(t, map[string]any{"aud": testAudience, "exp": "never"}), "the token has no expiry (exp)"},
		"an expired token":         {signedToken(t, map[string]any{"aud": testAudience, "exp": 1700000000}), "the token expired at 2023-11-14T22:13:20Z"},
		"no audience":              {signedToken(t, map[string]any{"exp": later}), audienceErr},
		"another audience":         {signedToken(t, map[string]any{"exp": later, "aud": "https://kubernetes.default.svc"}), audienceErr},
		"an empty audience list":   {signedToken(t, map[string]any{"exp": later, "aud": []string{}}), audienceErr},
		"one audience too many":    {signedToken(t, map[string]any{"exp": later, "aud": []string{testAudience, "other"}}), audienceErr},
		"an audience off by a bit": {signedToken(t, map[string]any{"exp": later, "aud": testAudience + "/"}), audienceErr},
		"an audience object":       {signedToken(t, map[string]any{"exp": later, "aud": map[string]any{"a": 1}}), audienceErr},
		"a file too large":         {strings.Repeat("a", maxTokenFile+1), "larger than 64 KiB"},
	} {
		path := filepath.Join(t.TempDir(), "token")
		writeToken(t, path, tc.content)
		f, err := NewTokenFile(path, testAudience)
		require.NoError(t, err, name)
		token, err := f.Read()
		require.Error(t, err, name)
		assert.Empty(t, token, name)
		assert.Contains(t, err.Error(), "token_file "+path+": "+tc.want, name)
		assert.NotContains(t, err.Error(), "secret", name)
		assert.Equal(t, strings.Contains(tc.want, "a JWT"), errors.Is(err, ErrNotJWT), name)
	}

	dir := t.TempDir()
	for path, want := range map[string]string{dir: "not a regular file", filepath.Join(dir, "absent"): "no such file"} {
		f, err := NewTokenFile(path, testAudience)
		require.NoError(t, err)
		_, err = f.Read()
		assert.EqualError(t, err, "token_file "+path+": "+want)
	}
}

func BenchmarkTokenFileRead(b *testing.B) {
	path := filepath.Join(b.TempDir(), "token")
	writeToken(b, path, goodToken(b))
	f, err := NewTokenFile(path, testAudience)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Read(); err != nil {
			b.Fatal(err)
		}
	}
}
