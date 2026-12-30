// Package forgejo is the Forgejo provider: the REST API and Git over HTTPS of
// one Forgejo, on one mount, called with the JWT Warden signs for the role or
// with a stored access token.
package forgejo

import (
	"fmt"
	"strings"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
	"github.com/stephnangue/warden/provider/sdk/githttp"
	"github.com/stephnangue/warden/provider/sdk/httpproxy"
)

// urlKey is the mount setting that says where Warden reaches Forgejo.
const urlKey = "forgejo_url"

// checkURL refuses the address of the REST API as forgejo_url: Git is served
// beside the API, not under it, and a request names /api/v1 itself.
func checkURL(raw string) error {
	if strings.HasSuffix(strings.TrimRight(raw, "/"), "/api/v1") {
		return fmt.Errorf("%s is the address of Forgejo itself, without /api/v1", urlKey)
	}
	return nil
}

// Spec defines the Forgejo provider configuration for the httpproxy framework.
var Spec = &httpproxy.ProviderSpec{
	Name:               "forgejo",
	DefaultURL:         "", // each Forgejo has its own address
	URLConfigKey:       urlKey,
	DefaultTimeout:     framework.DefaultTimeout,
	ParseStreamBody:    true,
	UserAgent:          "warden-forgejo-proxy",
	HelpText:           forgejoBackendHelp,
	ExtractCredentials: httpproxy.MultiTypeTokenExtractor(tokenFields, "Authorization", "Bearer "),
	ExtractToken:       githttp.ExtractTokens,
	// Each names a user to Forgejo: a web session, an HTTP signature made with an
	// SSH key and its certificate, and the reverse proxy login under its default
	// header names.
	ExtraHeadersToRemove: []string{
		"Cookie",
		"Signature",
		"X-Ssh-Certificate",
		"X-WEBAUTH-USER",
		"X-WEBAUTH-EMAIL",
		"X-WEBAUTH-FULLNAME",
	},
	ExtraConfigFields: map[string]*framework.FieldSchema{
		"git_max_body_size": githttp.MaxBodySizeField(),
	},
	OnConfigRead: func(state map[string]any) map[string]any {
		return map[string]any{"git_max_body_size": githttp.ReadMaxBodySize(state)}
	},
	OnConfigWrite: func(d *framework.FieldData, state map[string]any) (map[string]any, error) {
		if v, ok := d.GetOk(urlKey); ok {
			addr, _ := v.(string)
			if err := checkURL(addr); err != nil {
				return nil, err
			}
		}
		if err := githttp.WriteMaxBodySize(d, state); err != nil {
			return nil, err
		}
		return state, nil
	},
	OnInitialize: func(config map[string]any, state map[string]any) map[string]any {
		githttp.InitializeMaxBodySize(config, state)
		return state
	},
	ValidateExtraConfig: func(conf map[string]any) error {
		addr, _ := conf[urlKey].(string)
		if addr == "" {
			return fmt.Errorf("%s is required", urlKey)
		}
		return checkURL(addr)
	},
	ResolveUpstream:          gitHooks.ResolveUpstream,
	GetAuthRoleFromRequest:   gitHooks.GetAuthRoleFromRequest,
	IsUnauthenticatedRequest: gitHooks.IsUnauthenticatedRequest,
	GitPush:                  gitHooks.GitPush,
	RenderGatewayError:       githttp.RenderGatewayError,
	RefuseRequest: func(req *logical.Request, _ string, _ map[string]any) (int, error) {
		if status, err := githttp.CheckPushPath(req.HTTPRequest); err != nil {
			return status, err
		}
		return githttp.CheckRequestType(req.HTTPRequest)
	},
}

// Factory creates a new Forgejo provider backend.
var Factory = httpproxy.NewFactory(Spec)

const forgejoBackendHelp = `
The Forgejo provider proxies the Forgejo REST API and Git over HTTPS (clone,
fetch and push) on one mount. Clients present their Warden identity and never
hold a Forgejo credential.

  REST paths (/api/v1/...) go to forgejo_url with Authorization: Bearer.
  Git paths (<owner>/<repo>.git/info/refs, .git/git-upload-pack,
    .git/git-receive-pack) go there with HTTP Basic Auth.

The role's credential is one of:
- the JWT Warden signs for the role, from a warden_assertion source: a Forgejo
  authorized integration accepts it, and there is no stored secret;
- a Forgejo access token kept in a store and read as an api_key.

The REST gateway path format is:
  /forgejo/gateway/api/v1/{api-path}

Examples:
  /forgejo/gateway/api/v1/user
  /forgejo/gateway/api/v1/repos/acme/widgets/issues

The Git clone URL names the Warden role as its username. Git asks for the
password: give it the Warden JWT, and keep it out of the URL, which Git writes
into .git/config:

  git clone https://<role>@<warden-addr>/v1/forgejo/gateway/<owner>/<repo>.git

The role can also be named by the X-Warden-Role header, by the path
(/forgejo/role/{role}/gateway/...) or by default_role. Precedence:
X-Warden-Role > path role > Basic Auth username > default_role.

A git policy can allow the push options Forgejo reads: topic, title,
description, force-push, repo.private and repo.template. Any other is refused.
force-push forces whatever its value, so write a rule on it by name.

Configuration:
- forgejo_url: Address of the Forgejo, without /api/v1 (required, e.g.,
    https://git.example.com)
- git_max_body_size: Cap on Git request bodies in bytes
    (default: 2 GiB, range: 1 MiB to 10 GiB)
- max_body_size: Cap on REST request bodies (default: 10MB, max: 100MB).
    It does not limit Git pushes: git_max_body_size does.
- timeout: Request timeout duration (e.g., '30s', '5m'). Tune up for large
    Git pushes.
- auto_auth_path: Auth mount path for implicit authentication (e.g.,
    'auth/jwt/')
- default_role: Fallback role when not specified by header or URL path
`
