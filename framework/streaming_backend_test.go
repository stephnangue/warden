package framework

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsUnauthenticatedPath(t *testing.T) {
	tests := []struct {
		name     string
		paths    []string
		testPath string
		expected bool
	}{
		// Wildcard patterns with +
		{
			name:     "matches PKI issuer pem with wildcard",
			paths:    []string{"v1/+/issuer/+/pem"},
			testPath: "role/terraform/gateway/v1/pki/issuer/abc123/pem",
			expected: true,
		},
		{
			name:     "matches PKI issuer der with wildcard",
			paths:    []string{"v1/+/issuer/+/der"},
			testPath: "role/terraform/gateway/v1/pki/issuer/abc123/der",
			expected: true,
		},
		{
			name:     "matches PKI ca/pem with wildcard",
			paths:    []string{"v1/+/ca/pem"},
			testPath: "role/terraform/gateway/v1/pki/ca/pem",
			expected: true,
		},
		{
			name:     "matches PKI ca with wildcard",
			paths:    []string{"v1/+/ca"},
			testPath: "role/terraform/gateway/v1/pki/ca",
			expected: true,
		},
		{
			name:     "matches PKI cert/ca with wildcard",
			paths:    []string{"v1/+/cert/ca"},
			testPath: "role/terraform/gateway/v1/pki/cert/ca",
			expected: true,
		},
		{
			name:     "does not match different path structure",
			paths:    []string{"v1/+/issuer/+/pem"},
			testPath: "role/terraform/gateway/v1/secret/data/mykey",
			expected: false,
		},
		{
			name:     "does not match partial path",
			paths:    []string{"v1/+/issuer/+/pem"},
			testPath: "role/terraform/gateway/v1/pki/issuer/abc123",
			expected: false,
		},

		// Gateway path without role prefix
		{
			name:     "matches gateway path without role prefix",
			paths:    []string{"v1/+/issuer/+/pem"},
			testPath: "gateway/v1/pki/issuer/abc123/pem",
			expected: true,
		},

		// Exact match patterns (radix tree)
		{
			name:     "matches exact path",
			paths:    []string{"v1/sys/health"},
			testPath: "role/terraform/gateway/v1/sys/health",
			expected: true,
		},
		{
			name:     "does not match partial exact path",
			paths:    []string{"v1/sys/health"},
			testPath: "role/terraform/gateway/v1/sys/health/extra",
			expected: false,
		},

		// Prefix match patterns (with *)
		{
			name:     "matches prefix pattern",
			paths:    []string{"v1/sys/*"},
			testPath: "role/terraform/gateway/v1/sys/health",
			expected: true,
		},
		{
			name:     "matches prefix pattern with deeper path",
			paths:    []string{"v1/sys/*"},
			testPath: "role/terraform/gateway/v1/sys/mounts/pki",
			expected: true,
		},

		// Multiple patterns
		{
			name: "matches one of multiple patterns",
			paths: []string{
				"v1/+/issuer/+/pem",
				"v1/+/ca/pem",
				"v1/+/crl",
			},
			testPath: "role/terraform/gateway/v1/pki/crl",
			expected: true,
		},

		// Empty config
		{
			name:     "returns false for empty paths",
			paths:    []string{},
			testPath: "role/terraform/gateway/v1/pki/issuer/abc/pem",
			expected: false,
		},

		// Nil TransparentConfig
		{
			name:     "returns false for nil config",
			paths:    nil,
			testPath: "role/terraform/gateway/v1/pki/issuer/abc/pem",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &StreamingBackend{
				UnauthenticatedPaths: tt.paths,
			}

			result := b.IsUnauthenticatedPath(nil, tt.testPath)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestIsUnauthenticatedPath_PathsContainingKeywords(t *testing.T) {
	// Test edge cases where the Vault path itself contains keywords like
	// "role/", "gateway/", or "/gateway" that are also used in transparent mode prefixes
	vaultPaths := []string{
		"v1/+/issuer/+/pem",
		"v1/+/issuer/+/der",
		"v1/+/ca/pem",
		"v1/+/ca",
	}

	b := &StreamingBackend{
		UnauthenticatedPaths: vaultPaths,
	}

	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		// Vault mount named "role-secrets" (contains "role")
		{
			name:     "mount named role-secrets with issuer path",
			path:     "role/terraform/gateway/v1/role-secrets/issuer/abc123/pem",
			expected: true,
		},
		{
			name:     "mount named role-secrets with ca path",
			path:     "role/terraform/gateway/v1/role-secrets/ca/pem",
			expected: true,
		},

		// Vault mount named "gateway-pki" (contains "gateway")
		{
			name:     "mount named gateway-pki with issuer path",
			path:     "role/admin/gateway/v1/gateway-pki/issuer/def456/pem",
			expected: true,
		},
		{
			name:     "mount named gateway-pki with ca path",
			path:     "role/admin/gateway/v1/gateway-pki/ca",
			expected: true,
		},

		// Vault mount named "my-gateway" (ends with "gateway")
		{
			name:     "mount named my-gateway with issuer path",
			path:     "role/ops/gateway/v1/my-gateway/issuer/xyz789/der",
			expected: true,
		},

		// Vault mount path containing "/gateway/" segment
		{
			name:     "mount path with gateway segment",
			path:     "role/dev/gateway/v1/pki-gateway-prod/issuer/abc/pem",
			expected: true,
		},

		// Secret path containing "role" keyword
		{
			name:     "issuer ID containing role keyword",
			path:     "role/terraform/gateway/v1/pki/issuer/role-issuer-123/pem",
			expected: true,
		},

		// Secret path containing "gateway" keyword
		{
			name:     "issuer ID containing gateway keyword",
			path:     "role/terraform/gateway/v1/pki/issuer/gateway-issuer/der",
			expected: true,
		},

		// Multiple keywords in path
		{
			name:     "path with multiple keywords - role-gateway mount",
			path:     "role/terraform/gateway/v1/role-gateway/issuer/abc/pem",
			expected: true,
		},
		{
			name:     "path with multiple keywords - gateway in mount and issuer",
			path:     "role/terraform/gateway/v1/gateway-pki/issuer/gateway-root/pem",
			expected: true,
		},

		// Edge case: mount literally named "gateway"
		{
			name:     "mount literally named gateway",
			path:     "role/terraform/gateway/v1/gateway/issuer/abc/pem",
			expected: true,
		},
		{
			name:     "mount literally named gateway with ca",
			path:     "role/terraform/gateway/v1/gateway/ca/pem",
			expected: true,
		},

		// Edge case: mount literally named "role"
		{
			name:     "mount literally named role",
			path:     "role/terraform/gateway/v1/role/issuer/abc/pem",
			expected: true,
		},

		// Should NOT match - different operation even with keywords in path
		{
			name:     "mount named role-secrets but wrong operation",
			path:     "role/terraform/gateway/v1/role-secrets/sign/my-role",
			expected: false,
		},
		{
			name:     "mount named gateway-pki but wrong operation",
			path:     "role/terraform/gateway/v1/gateway-pki/issue/my-role",
			expected: false,
		},

		// Direct gateway paths (no role prefix) with keyword-containing mounts
		{
			name:     "gateway path with role-containing mount",
			path:     "gateway/v1/role-pki/issuer/abc/pem",
			expected: true,
		},
		{
			name:     "gateway path with gateway-containing mount",
			path:     "gateway/v1/gateway-internal/ca/pem",
			expected: true,
		},
		{
			// The routed gateway is the first segment: the upstream is sent
			// /v1/secret/data/gateway/v1/pki/ca/pem, not an unauthenticated path.
			name:     "a later gateway segment in the API path is not the routed one",
			path:     "gateway/v1/secret/data/gateway/v1/pki/ca/pem",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := b.IsUnauthenticatedPath(nil, tt.path)
			assert.Equal(t, tt.expected, result, "path: %s", tt.path)
		})
	}
}

func TestIsUnauthenticatedPath_VaultPKIPaths(t *testing.T) {
	// Test with the actual Vault PKI unauthenticated paths
	vaultPaths := []string{
		"v1/+/issuer/+/pem",
		"v1/+/issuer/+/der",
		"v1/+/issuer/+/json",
		"v1/+/ca/pem",
		"v1/+/ca",
		"v1/+/ca_chain",
		"v1/+/cert/ca",
		"v1/+/cert/ca_chain",
		"v1/+/crl",
		"v1/+/crl/pem",
	}

	b := &StreamingBackend{
		UnauthenticatedPaths: vaultPaths,
	}

	tests := []struct {
		path     string
		expected bool
	}{
		// Should match (unauthenticated)
		{"role/provisionner/gateway/v1/pki/issuer/abc123/pem", true},
		{"role/provisionner/gateway/v1/pki/issuer/abc123/der", true},
		{"role/provisionner/gateway/v1/pki/issuer/abc123/json", true},
		{"role/provisionner/gateway/v1/pki/ca/pem", true},
		{"role/provisionner/gateway/v1/pki/ca", true},
		{"role/provisionner/gateway/v1/pki/ca_chain", true},
		{"role/provisionner/gateway/v1/pki/cert/ca", true},
		{"role/provisionner/gateway/v1/pki/cert/ca_chain", true},
		{"role/provisionner/gateway/v1/pki/crl", true},
		{"role/provisionner/gateway/v1/pki/crl/pem", true},
		// Different mount point should also work
		{"role/terraform/gateway/v1/pki-int/issuer/def456/pem", true},
		{"role/admin/gateway/v1/root-ca/ca/pem", true},

		// Should NOT match (requires authentication)
		{"role/provisionner/gateway/v1/secret/data/mykey", false},
		{"role/provisionner/gateway/v1/pki/issue/my-role", false},
		{"role/provisionner/gateway/v1/pki/sign/my-role", false},
		{"role/provisionner/gateway/v1/sys/mounts", false},
		{"role/provisionner/gateway/v1/auth/token/lookup-self", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := b.IsUnauthenticatedPath(nil, tt.path)
			assert.Equal(t, tt.expected, result, "path: %s", tt.path)
		})
	}
}

func TestIsUnauthenticatedPath_IgnoresRequestShape(t *testing.T) {
	b := &StreamingBackend{UnauthenticatedPaths: []string{"v1/+/ca/pem"}}
	path := "role/test/gateway/v1/pki/ca/pem"

	// Default impl is path-only; request is plumbed for subtypes that override.
	assert.True(t, b.IsUnauthenticatedPath(httptest.NewRequest("GET", "/"+path, nil), path))
	assert.True(t, b.IsUnauthenticatedPath(httptest.NewRequest("POST", "/"+path, nil), path))
	r := httptest.NewRequest("GET", "/"+path, nil)
	r.Header.Set("Authorization", "Bearer xyz")
	assert.True(t, b.IsUnauthenticatedPath(r, path))
	assert.True(t, b.IsUnauthenticatedPath(nil, path),
		"default impl tolerates nil request — subtypes opt in to using it")
}

func TestMatchWildcardSegments(t *testing.T) {
	tests := []struct {
		name         string
		pathParts    []string
		patternParts []string
		isPrefix     bool
		expected     bool
	}{
		{
			name:         "exact match with wildcard",
			pathParts:    []string{"v1", "pki", "issuer", "abc", "pem"},
			patternParts: []string{"v1", "+", "issuer", "+", "pem"},
			isPrefix:     false,
			expected:     true,
		},
		{
			name:         "wildcard matches any segment",
			pathParts:    []string{"v1", "my-custom-mount", "issuer", "12345", "pem"},
			patternParts: []string{"v1", "+", "issuer", "+", "pem"},
			isPrefix:     false,
			expected:     true,
		},
		{
			name:         "length mismatch",
			pathParts:    []string{"v1", "pki", "issuer", "abc"},
			patternParts: []string{"v1", "+", "issuer", "+", "pem"},
			isPrefix:     false,
			expected:     false,
		},
		{
			name:         "segment mismatch",
			pathParts:    []string{"v1", "pki", "sign", "abc", "pem"},
			patternParts: []string{"v1", "+", "issuer", "+", "pem"},
			isPrefix:     false,
			expected:     false,
		},
		{
			name:         "prefix match",
			pathParts:    []string{"v1", "pki", "issuer", "abc", "pem", "extra"},
			patternParts: []string{"v1", "+", "issuer"},
			isPrefix:     true,
			expected:     true,
		},
		{
			name:         "prefix match too short",
			pathParts:    []string{"v1", "pki"},
			patternParts: []string{"v1", "+", "issuer"},
			isPrefix:     true,
			expected:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := matchWildcardSegments(tt.pathParts, tt.patternParts, tt.isPrefix)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestSetUnauthenticatedPaths_ResetsCache(t *testing.T) {
	b := &StreamingBackend{
		UnauthenticatedPaths: []string{"v1/+/ca/pem"},
	}

	// Initialize the unauthPaths by calling IsUnauthenticatedPath
	result1 := b.IsUnauthenticatedPath(nil, "role/test/gateway/v1/pki/ca/pem")
	assert.True(t, result1, "should match initial pattern")

	// This should NOT match with the initial config
	result2 := b.IsUnauthenticatedPath(nil, "role/test/gateway/v1/pki/issuer/abc/pem")
	assert.False(t, result2, "should not match issuer pattern initially")

	// Now update UnauthenticatedPaths directly and call SetTransparentConfig to reset cache
	b.UnauthenticatedPaths = []string{"v1/+/ca/pem", "v1/+/issuer/+/pem"}
	b.SetTransparentConfig(&TransparentConfig{}) // This resets the unauthPaths cache

	// The issuer pattern should now match
	result3 := b.IsUnauthenticatedPath(nil, "role/test/gateway/v1/pki/issuer/abc/pem")
	assert.True(t, result3, "should match issuer pattern after config update")
}

func BenchmarkIsUnauthenticatedPath(b *testing.B) {
	backend := &StreamingBackend{
		UnauthenticatedPaths: []string{
			"v1/+/issuer/+/pem",
			"v1/+/issuer/+/der",
			"v1/+/issuer/+/json",
			"v1/+/ca/pem",
			"v1/+/ca",
			"v1/+/ca_chain",
			"v1/+/cert/ca",
			"v1/+/cert/ca_chain",
			"v1/+/crl",
			"v1/+/crl/pem",
		},
	}

	// Initialize
	backend.IsUnauthenticatedPath(nil, "warmup")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		backend.IsUnauthenticatedPath(nil, "role/provisionner/gateway/v1/pki/issuer/abc123/pem")
	}
}

func BenchmarkIsUnauthenticatedPath_NoMatch(b *testing.B) {
	backend := &StreamingBackend{
		UnauthenticatedPaths: []string{
			"v1/+/issuer/+/pem",
			"v1/+/issuer/+/der",
			"v1/+/issuer/+/json",
			"v1/+/ca/pem",
			"v1/+/ca",
			"v1/+/ca_chain",
			"v1/+/cert/ca",
			"v1/+/cert/ca_chain",
			"v1/+/crl",
			"v1/+/crl/pem",
		},
	}

	// Initialize
	backend.IsUnauthenticatedPath(nil, "warmup")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		backend.IsUnauthenticatedPath(nil, "role/provisionner/gateway/v1/secret/data/mykey")
	}
}

// Only a segment that is exactly "gateway" is the gateway, in an absolute or a
// mount-relative path; a mount, namespace or role whose name starts with it is
// not, and a prefix match would forward the rest of that name upstream.
func TestAfterGatewaySegment(t *testing.T) {
	for _, tc := range []struct {
		path string
		rest string
		ok   bool
	}{
		{"gateway", "", true},
		{"gateway/", "/", true},
		{"gateway/v1/x", "/v1/x", true},
		{"role/r/gateway/v1/x", "/v1/x", true},
		{"/v1/aws/gateway", "", true},
		{"/v1/aws/role/r/gateway/v1/x", "/v1/x", true},
		{"/v1/team/aws/role/r/gateway/v1/x", "/v1/x", true},
		{"/v1/gateway-prod/role/r/gateway/v1/x", "/v1/x", true},
		{"/v1/aws/role/gateways/gateway/v1/x", "/v1/x", true},
		{"/v1/gateways/aws/gateway/v1/x", "/v1/x", true},
		{"role/gateway.v2/gateway/v1/x", "/v1/x", true},
		{"/v1/aws/gateway/v1/gateway/y", "/v1/gateway/y", true},
		{"gateway/x/gateway/y", "/x/gateway/y", true},
		{"gatewayx/gateway/y", "/y", true},
		{"/v1/aws/gateway/", "/", true},
		{"/gateway", "", true},
		{"x/gatewayfoo/gateway", "", true},
		{"gateways", "", false},
		{"gateway-prod/x", "", false},
		{"/v1/aws/gatewayx", "", false},
		{"/v1/aws/config", "", false},
		{"", "", false},
	} {
		rest, ok := AfterGatewaySegment(tc.path)
		assert.Equal(t, tc.ok, ok, tc.path)
		assert.Equal(t, tc.rest, rest, tc.path)
	}

	b := &StreamingBackend{Backend: &Backend{BackendType: "test"}}
	assert.True(t, b.IsTransparentPath("role/r/gateway/v1/x"))
	assert.True(t, b.IsTransparentPath("gateway"))
	assert.False(t, b.IsTransparentPath("gateways/x"), "a name starting with gateway is not a gateway path")
	assert.False(t, b.IsTransparentPath("config/gateway_settings"))

	assert.Zero(t, testing.AllocsPerRun(100, func() {
		_, _ = AfterGatewaySegment("/v1/gateway-prod/role/r/gateway/v1/x")
	}))
}

// gatewayRoutes is a backend with the four gateway patterns the providers
// register.
func gatewayRoutes() *StreamingBackend {
	return &StreamingBackend{StreamingPaths: []*StreamingPath{
		{Pattern: "gateway"},
		{Pattern: "gateway/.*"},
		{Pattern: "role/[^/]+/gateway"},
		{Pattern: "role/[^/]+/gateway/.*"},
	}}
}

// A mount-relative path is read by position, as the routes read it: a role
// named "gateway" is a role, and a role/<role>/gateway in the API path is not
// the request's.
func TestSplitGatewayPath(t *testing.T) {
	routes := gatewayRoutes()
	backend := &StreamingBackend{}
	backend.SetTransparentConfig(&TransparentConfig{})
	for _, tc := range []struct {
		path string
		role string
		tail string
		ok   bool
	}{
		{"gateway", "", "gateway", true},
		{"gateway/", "", "gateway/", true},
		{"gateway/v1/x", "", "gateway/v1/x", true},
		{"gateway//x", "", "gateway//x", true},
		{"gateway/role/r/gateway/x", "", "gateway/role/r/gateway/x", true},
		{"role/r/gateway", "r", "gateway", true},
		{"role/r/gateway/", "r", "gateway/", true},
		{"role/r/gateway/v1/x", "r", "gateway/v1/x", true},
		{"role/gateway/gateway/v1/x", "gateway", "gateway/v1/x", true},
		{"role/role/gateway/v1/x", "role", "gateway/v1/x", true},
		{"role/gateway-prod/gateway", "gateway-prod", "gateway", true},
		{"role/r/gateway/role/s/gateway/x", "r", "gateway/role/s/gateway/x", true},
		{"", "", "", false},
		{"config", "", "", false},
		{"gateways", "", "", false},
		{"gateway-prod/x", "", "", false},
		{"/gateway/x", "", "", false},
		{"role", "", "", false},
		{"role/", "", "", false},
		{"role/r", "", "", false},
		{"role/r/", "", "", false},
		{"role/r/config", "", "", false},
		{"role/gateway/x", "", "", false},
		{"role//gateway/x", "", "", false},
		{"role/a/b/gateway/x", "", "", false},
		{"role/r/gateway-prod/x", "", "", false},
		{"role/r/gateways", "", "", false},
		{"/role/r/gateway/x", "", "", false},
		{"/v1/m/role/r/gateway/x", "", "", false},
		{"myrole/r/gateway/x", "", "", false},
	} {
		role, tail, ok := SplitGatewayPath(tc.path)
		assert.Equal(t, tc.ok, ok, tc.path)
		assert.Equal(t, tc.role, role, tc.path)
		assert.Equal(t, tc.tail, tail, tc.path)

		routed, _ := routes.routeStreaming(tc.path)
		assert.Equal(t, tc.ok, routed != nil, "the routes agree on %q", tc.path)

		assert.Equal(t, tc.role, backend.GetAuthRole(tc.path, nil), tc.path)
		want := tc.path
		if tc.ok {
			want = tc.tail
		}
		assert.Equal(t, want, backend.RewriteTransparentPath(tc.path), tc.path)
	}

	assert.Zero(t, testing.AllocsPerRun(100, func() {
		_ = backend.GetAuthRole("role/release-bot/gateway/v1/x", nil)
		_ = backend.RewriteTransparentPath("role/release-bot/gateway/v1/x")
	}))
}

// SplitGatewayPath accepts exactly the paths the gateway patterns route, and
// what it returns puts the path back together.
func FuzzSplitGatewayPath(f *testing.F) {
	for _, seed := range []string{
		"gateway", "gateway/x", "role/r/gateway", "role/r/gateway/x", "role/gateway/gateway/x",
		"role//gateway", "role/r/gateway-prod/x", "role/a/b/gateway", "/gateway", "config", "",
	} {
		f.Add(seed)
	}
	routes := gatewayRoutes()
	f.Fuzz(func(t *testing.T, path string) {
		if strings.Contains(path, "\n") {
			t.Skip("the patterns' .* stops at a newline, so such a path may not route")
		}
		role, tail, ok := SplitGatewayPath(path)
		routed, _ := routes.routeStreaming(path)
		require.Equal(t, routed != nil, ok, "%q", path)
		switch {
		case !ok:
			require.Empty(t, role+tail, "%q", path)
		case role == "":
			require.Equal(t, path, tail)
		default:
			require.NotContains(t, role, "/")
			require.Equal(t, path, "role/"+role+"/"+tail)
		}
	})
}

// The client's escaping of the tail is kept only when everything before the
// tail is spelled the same escaped and decoded, and the escaped tail decodes
// to exactly the tail; otherwise the caller keeps the decoded path.
func TestEscapedTail(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rawURL  string
		tail    string
		escaped string
		ok      bool
	}{
		{"an escaped slash in the tail",
			"/v1/gitlab/role/r/gateway/api/v4/projects/team%2Fproject",
			"/api/v4/projects/team/project", "/api/v4/projects/team%2Fproject", true},
		{"a mount named gateway",
			"/v1/gateway/role/r/gateway/api/v4/projects/a%2Fb",
			"/api/v4/projects/a/b", "/api/v4/projects/a%2Fb", true},
		{"a Bedrock ARN",
			"/v1/aws/role/r/gateway/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.amazon.nova-lite-v1%3A0/converse",
			"/model/arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.amazon.nova-lite-v1:0/converse",
			"/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.amazon.nova-lite-v1%3A0/converse", true},
		{"no escape", "/v1/gitlab/gateway/api/v4/projects", "/api/v4/projects", "/api/v4/projects", true},
		{"an empty tail", "/v1/gitlab/gateway", "", "", true},
		{"an escape in the prefix",
			"/v1/git%6Cab/role/r/gateway/api/v4/projects/team%2Fproject",
			"/api/v4/projects/team/project", "", false},
		{"a prefix that ends inside an escape",
			"/v1/a/%25/x", "/x", "", false},
		{"not the end of the path",
			"/v1/gitlab/gateway/api/v4/projects/a%2Fb", "/api/v4/projects", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			require.NoError(t, err)
			escaped, ok := EscapedTail(u, tc.tail)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.escaped, escaped)
		})
	}
}

func TestStreamingBackend_StreamBodyLimit(t *testing.T) {
	b := &StreamingBackend{Backend: &Backend{BackendType: "test"}}
	assert.Equal(t, int64(0), b.StreamBodyLimit(nil), "no cap set: core's own applies")
	b.SetMaxBodySize(4096)
	assert.Equal(t, int64(4096), b.StreamBodyLimit(nil))
}

func TestShouldParseStreamBody(t *testing.T) {
	r := httptest.NewRequest("POST", "/v1/test/gateway/foo", nil)

	t.Run("returns false by default", func(t *testing.T) {
		b := &StreamingBackend{
			Backend: &Backend{BackendType: "test"},
		}
		assert.False(t, b.ShouldParseStreamBody(r))
	})

	t.Run("returns true when enabled", func(t *testing.T) {
		b := &StreamingBackend{
			ParseStreamBody: true,
			Backend:         &Backend{BackendType: "test"},
		}
		assert.True(t, b.ShouldParseStreamBody(r))
	})

	t.Run("ignores request shape", func(t *testing.T) {
		b := &StreamingBackend{
			ParseStreamBody: true,
			Backend:         &Backend{BackendType: "test"},
		}
		// Per-request behaviour belongs in subtypes that override the method.
		assert.True(t, b.ShouldParseStreamBody(httptest.NewRequest("GET", "/v1/test/gateway/anything.bin", nil)))
	})
}
