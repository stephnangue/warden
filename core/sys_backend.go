package core

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logger"
	"github.com/stephnangue/warden/logical"
)

// SystemBackend implements logical.Backend using the framework pattern. One
// instance serves root's sys/ and, through nsSystemBackend, every namespace's:
// its handlers take the namespace from the request, so a field added here is
// shared across namespaces.
type SystemBackend struct {
	*framework.Backend
	core   *Core
	logger *logger.GatedLogger

	// mcpHandler is the MCP discovery server (sys/mcp), built once, on first
	// use, by discoveryMCP.
	mcpOnce    sync.Once
	mcpHandler http.Handler
}

// nsSystemBackend is a namespace's handle on the one system backend. Every
// namespace's sys/ mount routes to the same backend, whose handlers take the
// namespace from the request. The handle owns none of the backend's
// lifecycle: setting up, initializing and cleaning up happen once, through
// root's mount. Unmounting a namespace's sys/ must not clean up the backend
// the other namespaces still serve.
type nsSystemBackend struct{ *SystemBackend }

var (
	_ logical.Backend              = nsSystemBackend{}
	_ logical.MCPPolicyEnforced    = nsSystemBackend{}
	_ logical.MCPInProcessServer   = nsSystemBackend{}
	_ logical.GatewayErrorRenderer = nsSystemBackend{}
)

func (nsSystemBackend) Setup(context.Context, *logical.BackendConfig) error { return nil }
func (nsSystemBackend) Initialize(context.Context) error                    { return nil }
func (nsSystemBackend) Cleanup(context.Context)                             {}

// NewSystemBackend creates a new system backend using framework.Backend
func NewSystemBackend(core *Core, log *logger.GatedLogger) *SystemBackend {
	b := &SystemBackend{
		core:   core,
		logger: log,
	}

	b.Backend = &framework.Backend{
		Help:         systemBackendHelp,
		BackendType:  "system",
		BackendClass: logical.ClassSystem,
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{
				"init",
				"health",
			},
			// Discovery: authorized on the presented credential, with no role,
			// under the built-in policies (logical.Paths.Identity).
			Identity: []string{
				"introspect/roles",
				introspectSelfPath,
				"mcp",
				// The sponsor surface: tickets only (isSponsorPath), outside
				// identity/entity/, whose paths are root paths.
				"identity/sponsor/*",
			},
			// The discovery server reads its JSON-RPC body raw, under the MCP
			// gate, and writes its own response, a notification stream
			// included (logical.Paths.Stream). It proxies nothing and, being
			// an identity path, mints nothing.
			Stream: []string{
				"mcp",
			},
			Root: []string{
				"auth/*",
				"cred/*",
				"audit/*",
				"audit-hash/*",
				"dev/*",
				"roles",
				"roles/*",
				// The group, entity and lookup paths: identity/usage is a
				// normal ACL path.
				"identity/group",
				"identity/group/*",
				"identity/entity",
				"identity/entity/*",
				"identity/lookup",
				"identity/config",
				"step-down",
				"root-token",
				"root-token/revoke",
			},
		},
		Paths: b.paths(),
	}

	return b
}

// paths returns all system backend paths
func (b *SystemBackend) paths() []*framework.Path {
	paths := []*framework.Path{}

	// Provider paths
	paths = append(paths, b.pathProviders()...)

	// Auth paths
	paths = append(paths, b.pathAuth()...)

	// Role discovery from admissions and groups
	paths = append(paths, b.pathIntrospectRoles()...)
	paths = append(paths, b.pathIntrospectSelf()...)

	// The MCP discovery server
	paths = append(paths, b.pathMCP()...)

	// Namespace paths
	paths = append(paths, b.pathNamespaces()...)

	// Credential paths
	paths = append(paths, b.pathCredentials()...)

	// OIDC issuer (Workload Identity Federation) — root-namespace-only
	paths = append(paths, b.pathOIDCIssuer()...)

	// RFC 9728 protected resource metadata — root-namespace-only
	paths = append(paths, b.pathProtectedResource()...)

	// Skill registry paths
	paths = append(paths, b.pathSkills()...)

	// Policy paths
	paths = append(paths, b.pathPolicies()...)

	// Namespace roles
	paths = append(paths, b.pathRoles()...)

	// Namespace groups
	paths = append(paths, b.pathIdentityGroups()...)

	// Namespace entities and their native identities
	paths = append(paths, b.pathIdentityEntities()...)

	// The sponsors' own paths on the entities they sponsor
	paths = append(paths, b.pathIdentitySponsor()...)

	// The namespace's identity verdict settings
	paths = append(paths, b.pathIdentityConfig()...)

	// The bootstrap block's status, and its apply
	paths = append(paths, b.pathBootstrap()...)

	// Audit paths
	paths = append(paths, b.pathAudit()...)
	paths = append(paths, b.pathAuditHash()...)

	// OpenAPI / schema endpoint (agent-facing introspection)
	paths = append(paths, b.pathOpenAPI()...)

	// Dev playground: present only on a server started with -dev-playground.
	paths = append(paths, b.pathDev()...)

	// HA leadership
	paths = append(paths, b.pathStepDown()...)

	// The root token a manual init minted
	paths = append(paths, b.pathRootToken()...)

	return paths
}

// respondSuccess creates a success response with data
func (b *SystemBackend) respondSuccess(data map[string]any) *logical.Response {
	return &logical.Response{
		StatusCode: http.StatusOK,
		Data:       data,
	}
}

// respondCreated creates a success response for resource creation
func (b *SystemBackend) respondCreated(data map[string]any) *logical.Response {
	return &logical.Response{
		StatusCode: http.StatusCreated,
		Data:       data,
	}
}

// isRoutingSegment reports whether a name is one of the words that mark a
// gateway request's shape, <namespace>/<mount>/role/<role>/gateway/<api>. A
// namespace, mount or role may not be named either: "gateway" is found by
// searching the path for its first whole segment, so one named that earlier in
// the path would be taken for the gateway, and the upstream would be sent the
// wrong path. "role" is read at a fixed position and is reserved for one rule
// everywhere.
func isRoutingSegment(name string) bool {
	return name == "role" || name == "gateway"
}

// ValidateMountPath performs custom validation for mount paths
func ValidateMountPath(path string) error {
	// Strip trailing slash for validation (paths typically end with /)
	path = strings.TrimSuffix(path, "/")

	// Validate path doesn't contain reserved system patterns
	reservedPaths := []string{"sys", "auth", "audit"}
	for _, reserved := range reservedPaths {
		if strings.HasPrefix(path, reserved) {
			return fmt.Errorf("path cannot start with reserved prefix: %s", reserved)
		}
	}

	// Whole segments only: "myrole" is fine.
	for _, segment := range strings.Split(path, "/") {
		if isRoutingSegment(segment) {
			return fmt.Errorf("path cannot contain reserved transparent mode segment: %s", segment)
		}
	}

	// Ensure path doesn't start with special characters
	if strings.HasPrefix(path, "-") || strings.HasPrefix(path, "_") {
		return fmt.Errorf("path cannot start with hyphen or underscore")
	}

	return nil
}

const systemBackendHelp = `
The system backend provides endpoints for managing Warden's core functionality.

This includes:
- Provider management (enable, disable, configure)
- Auth method management (enable, disable, configure)
- Namespace management (create, list, delete)
- Credential management (sources and specs)
- Policy management (create, list, delete)
- Role management (create, read, update, delete, list)
- Group management (create, read, update, delete, list)
- System initialization and management
`
