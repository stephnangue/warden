// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

// https://astro.build/config
export default defineConfig({
  site: 'https://wardengateway.com',
  // The Impersonation collection was published as GitLab.
  redirects: {
    '/tutorials/gitlab/': '/tutorials/impersonation/',
  },
  integrations: [
    starlight({
      title: 'Warden',
      description:
        'The enforcement point for AI agents. Warden authorizes every request, governs every agent, and never hands them a credential.',
      logo: {
        light: './src/assets/logo-light.svg',
        dark: './src/assets/logo-dark.svg',
        replacesTitle: true,
      },
      favicon: '/favicon.svg',
      customCss: ['./src/styles/custom.css'],
      // Marks new, updated and deprecated pages in the sidebar, from their
      // frontmatter.
      routeMiddleware: './src/lib/docsBadges.ts',
      // Starlight 0.36 offers no config for arbitrary top-nav links; overriding
      // this leaf component is the supported way to add one. See the component
      // for why SocialIcons and not Header.
      components: {
        SocialIcons: './src/components/HeaderLinks.astro',
        // Draws the sidebar's top-level groups as fixed headings.
        Sidebar: './src/components/DocsSidebar.astro',
      },
      // Starlight emits og:title/type/url per page; add the shared social card.
      head: [
        {
          tag: 'meta',
          attrs: { property: 'og:image', content: 'https://wardengateway.com/og.png' },
        },
        {
          tag: 'meta',
          attrs: { property: 'og:site_name', content: 'Warden' },
        },
        {
          tag: 'meta',
          attrs: { name: 'twitter:card', content: 'summary_large_image' },
        },
        {
          tag: 'meta',
          attrs: { name: 'twitter:image', content: 'https://wardengateway.com/og.png' },
        },
      ],
      // HashiCorp-style: charcoal code blocks in both light and dark themes.
      expressiveCode: {
        themes: ['github-dark'],
        styleOverrides: { borderRadius: '0.6rem' },
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/stephnangue/warden',
        },
      ],
      // Three sections to read first, then five groups of sections. A group is a
      // heading that does not fold (DocsSidebar.astro); a section starts closed,
      // and the one that holds the current page opens by itself.
      sidebar: [
        {
          label: 'Start here',
          items: [
            { slug: 'docs' },
            { slug: 'getting-started' },
            { slug: 'agent-flow' },
            { slug: 'architecture' },
          ],
        },
        {
          label: 'Use cases',
          collapsed: true,
          items: [{ autogenerate: { directory: 'use-cases' } }],
        },
        {
          // Concepts follow the curated reading order from concepts/index.md,
          // not alphabetical.
          label: 'Concepts',
          collapsed: true,
          items: [
            { slug: 'concepts' },
            { slug: 'concepts/dev-server' },
            { slug: 'concepts/credentials' },
            { slug: 'concepts/providers' },
            { slug: 'concepts/mcp' },
            { slug: 'concepts/discovery-and-skills' },
            { slug: 'concepts/delegation' },
            { slug: 'concepts/namespaces' },
            { slug: 'concepts/audit' },
            { slug: 'concepts/seal-unseal' },
            { slug: 'concepts/storage' },
            { slug: 'concepts/high-availability' },
          ],
        },
        {
          label: 'Operations',
          items: [
            {
              // Getting the binary or the image. Running a server that keeps its
              // data is Deploy.
              label: 'Install',
              collapsed: true,
              items: [{ autogenerate: { directory: 'install' } }],
            },
            {
              label: 'Deploy',
              collapsed: true,
              items: [
                { slug: 'deploy' },
                { slug: 'deploy/docker' },
                {
                  label: 'Run on Kubernetes',
                  collapsed: true,
                  items: [{ slug: 'deploy/kubernetes' }, { slug: 'deploy/kubernetes/helm' }],
                },
              ],
            },
            {
              // Two groups: the server's file, and what runs in the server,
              // written through the API with Terraform. Sidebar only: the pages
              // keep their URLs under configuration/.
              label: 'Configure',
              collapsed: true,
              items: [
                {
                  // The server's HCL config reference, in reading order. The
                  // seal subgroup has one page per seal type.
                  label: 'Server file',
                  collapsed: true,
                  items: [
                    { slug: 'configuration' },
                    { slug: 'configuration/bootstrap' },
                    { slug: 'configuration/listener' },
                    { slug: 'configuration/storage' },
                    {
                      label: 'Seal',
                      collapsed: true,
                      items: [
                        { slug: 'configuration/seal' },
                        { slug: 'configuration/seal/shamir' },
                        { slug: 'configuration/seal/awskms' },
                        { slug: 'configuration/seal/azurekeyvault' },
                        { slug: 'configuration/seal/gcpkms' },
                        { slug: 'configuration/seal/transit' },
                        { slug: 'configuration/seal/ocikms' },
                        { slug: 'configuration/seal/kmip' },
                        { slug: 'configuration/seal/static' },
                      ],
                    },
                    { slug: 'configuration/audit' },
                    {
                      label: 'Signer',
                      collapsed: true,
                      items: [
                        { slug: 'configuration/signer' },
                        { slug: 'configuration/signer/transit' },
                      ],
                    },
                  ],
                },
                {
                  label: 'Terraform',
                  collapsed: true,
                  items: [
                    { slug: 'configuration/terraform' },
                    { slug: 'configuration/terraform/pipeline' },
                  ],
                },
              ],
            },
            {
              label: 'Operate',
              collapsed: true,
              items: [
                { slug: 'operate/cluster' },
                { slug: 'operate/operator-access' },
                {
                  label: 'Audit devices',
                  collapsed: true,
                  items: [{ autogenerate: { directory: 'audit-devices' } }],
                },
              ],
            },
            {
              // By hand, to have the newest first: add a release's guide at the top.
              label: 'Upgrade',
              collapsed: true,
              items: [
                { slug: 'upgrade/from-v0-22' },
                { slug: 'upgrade/from-v0-21' },
                { slug: 'upgrade/from-v0-20' },
                { slug: 'upgrade/from-v0-19' },
                { slug: 'upgrade/from-v0-18' },
              ],
            },
          ],
        },
        {
          label: 'Access',
          items: [
            {
              // The identity model, in the order a request meets it. Authenticate:
              // a mount admits a credential and names the facts it verified.
              // Resolve: groups turn facts (or a listed entity) into roles for this
              // one request. Authorize: the role's policies, and their conditions,
              // decide.
              label: 'Identity & policy',
              collapsed: true,
              items: [
                { slug: 'identity' },
                { slug: 'identity/authentication' },
                { slug: 'identity/tokens' },
                { slug: 'identity/groups' },
                { slug: 'identity/entities' },
                { slug: 'identity/sponsors' },
                {
                  // Sidebar only: built-in-roles keeps its URL under identity/.
                  label: 'Roles',
                  collapsed: true,
                  items: [
                    { slug: 'identity/roles' },
                    { slug: 'identity/roles/design' },
                    { slug: 'identity/built-in-roles' },
                  ],
                },
                {
                  // What every type shares, then a page per policy type: a new
                  // type needs a line here. cel-conditions keeps its URL under
                  // identity/.
                  label: 'Policies',
                  collapsed: true,
                  items: [
                    { slug: 'identity/policies' },
                    { slug: 'identity/policies/capability' },
                    { slug: 'identity/policies/mcp' },
                    { slug: 'identity/cel-conditions' },
                  ],
                },
                { slug: 'identity/human-operators' },
              ],
            },
            {
              // Listed by hand so that OIDC's provider pages form a group of
              // their own: a new auth method page needs a line here.
              label: 'Auth methods',
              collapsed: true,
              items: [
                { slug: 'auth-methods' },
                { slug: 'auth-methods/spiffe' },
                { slug: 'auth-methods/jwt' },
                { slug: 'auth-methods/kubernetes' },
                { slug: 'auth-methods/cert' },
                {
                  label: 'OIDC',
                  collapsed: true,
                  items: [
                    { slug: 'auth-methods/oidc' },
                    { slug: 'auth-methods/oidc/entra' },
                    { slug: 'auth-methods/oidc/keycloak' },
                    { slug: 'auth-methods/oidc/cognito' },
                  ],
                },
              ],
            },
          ],
        },
        {
          label: 'Upstreams',
          items: [
            {
              // Grouped by upstream theme, mirroring the README "Supported
              // systems" table.
              label: 'Providers',
              collapsed: true,
              items: [
                { slug: 'provider-backends' },
                { slug: 'provider-backends/local-dev-setup' },
                { slug: 'provider-backends/configuration' },
                {
                  label: 'MCP',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/mcp' },
                    { slug: 'provider-backends/mcp_aws' },
                    { slug: 'provider-backends/mcp-github' },
                    { slug: 'provider-backends/mcp-slack' },
                  ],
                },
                {
                  label: 'LLM',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/anthropic' },
                    { slug: 'provider-backends/openai' },
                    { slug: 'provider-backends/mistral' },
                    { slug: 'provider-backends/cohere' },
                    { slug: 'provider-backends/generic-llm' },
                  ],
                },
                {
                  label: 'Cloud',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/aws' },
                    { slug: 'provider-backends/azure' },
                    { slug: 'provider-backends/msgraph' },
                    { slug: 'provider-backends/gcp' },
                    { slug: 'provider-backends/gws' },
                    { slug: 'provider-backends/alicloud' },
                    { slug: 'provider-backends/ibmcloud' },
                    { slug: 'provider-backends/ovh' },
                    { slug: 'provider-backends/scaleway' },
                    { slug: 'provider-backends/cloudflare' },
                  ],
                },
                {
                  label: 'CI/CD',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/github' },
                    { slug: 'provider-backends/gitlab' },
                    { slug: 'provider-backends/atlassian' },
                    { slug: 'provider-backends/ansible_tower' },
                    { slug: 'provider-backends/tfe' },
                  ],
                },
                {
                  label: 'Observability',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/datadog' },
                    { slug: 'provider-backends/dynatrace' },
                    { slug: 'provider-backends/elastic' },
                    { slug: 'provider-backends/grafana' },
                    { slug: 'provider-backends/honeycomb' },
                    { slug: 'provider-backends/newrelic' },
                    { slug: 'provider-backends/prometheus' },
                    { slug: 'provider-backends/sentry' },
                    { slug: 'provider-backends/splunk' },
                  ],
                },
                {
                  label: 'ITSM',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/pagerduty' },
                    { slug: 'provider-backends/servicenow' },
                    { slug: 'provider-backends/slack' },
                  ],
                },
                {
                  // Kubernetes, the Vault secrets backend, and databases.
                  label: 'Infrastructure',
                  collapsed: true,
                  items: [
                    { slug: 'provider-backends/kubernetes' },
                    { slug: 'provider-backends/vault' },
                    { slug: 'provider-backends/rds' },
                    { slug: 'provider-backends/redshift' },
                  ],
                },
                {
                  label: 'Generic',
                  collapsed: true,
                  items: [{ slug: 'provider-backends/rest' }],
                },
              ],
            },
            {
              // The credential drivers. A flat A–Z list: drivers are multi-mode, so
              // the index page's capability matrix — not the sidebar — is the real
              // map.
              label: 'Credentials',
              collapsed: true,
              items: [
                { slug: 'credential-drivers' },
                { slug: 'credential-drivers/alicloud' },
                { slug: 'credential-drivers/anthropic' },
                { slug: 'credential-drivers/aws' },
                { slug: 'credential-drivers/azure' },
                { slug: 'credential-drivers/cloudflare' },
                { slug: 'credential-drivers/elastic' },
                { slug: 'credential-drivers/gcp' },
                { slug: 'credential-drivers/github' },
                { slug: 'credential-drivers/gitlab' },
                { slug: 'credential-drivers/grafana' },
                { slug: 'credential-drivers/vault' },
                { slug: 'credential-drivers/ibm' },
                { slug: 'credential-drivers/kubernetes' },
                { slug: 'credential-drivers/local' },
                { slug: 'credential-drivers/oauth2' },
                { slug: 'credential-drivers/openai' },
                { slug: 'credential-drivers/ovh' },
                { slug: 'credential-drivers/scaleway' },
                { slug: 'credential-drivers/apikey' },
                { slug: 'credential-drivers/token-exchange' },
              ],
            },
            {
              // The OIDC issuer and the keyless credential story that builds on it.
              // Curated reading order. The issuer's KMS signer is a server-config
              // stanza, so it is listed under Configure.
              label: 'Federation',
              collapsed: true,
              items: [
                { slug: 'federation' },
                { slug: 'federation/oidc-issuer' },
                { slug: 'federation/keyless-credentials' },
                { slug: 'federation/keyless-model-access' },
                { slug: 'federation/assertion-claims' },
                { slug: 'federation/credential-chaining' },
                { slug: 'federation/oauth-3lo-store' },
                {
                  // Push the issuer's public keys to a bucket/CDN (runtime config).
                  label: 'Publishers',
                  collapsed: true,
                  items: [
                    { slug: 'federation/publishers' },
                    { slug: 'federation/publishers/s3' },
                    { slug: 'federation/publishers/gcs' },
                    { slug: 'federation/publishers/azure-blob' },
                    { slug: 'federation/publishers/http-put' },
                    { slug: 'federation/publishers/local-file' },
                  ],
                },
              ],
            },
          ],
        },
        {
          label: 'Reference',
          items: [
            {
              label: 'CLI',
              collapsed: true,
              items: [{ autogenerate: { directory: 'cli' } }],
            },
          ],
        },
        {
          label: 'Resources',
          items: [
            {
              // Listed one by one: autogenerate would add a folder per directory.
              // One group per collection of the tutorials page, in its order:
              // the collection's page, then its tutorials. Folded, like the other
              // groups: the one holding the current page opens.
              label: 'Tutorials',
              collapsed: true,
              items: [
                { slug: 'tutorials' },
                {
                  label: 'Playground',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/playground' },
                    { slug: 'tutorials/identity/govern-an-agent' },
                  ],
                },
                {
                  label: 'Delegation',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/delegation' },
                    { slug: 'tutorials/access/github-act-with-consent' },
                  ],
                },
                {
                  label: 'Impersonation',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/impersonation' },
                    { slug: 'tutorials/access/gitlab-act-for-user' },
                  ],
                },
                {
                  label: 'MCP',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/mcp' },
                    { slug: 'tutorials/policy/mcp-tool-filtering' },
                    { slug: 'tutorials/access/mcp-role-assertion' },
                  ],
                },
                {
                  label: 'Coding agents',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/coding-agents' },
                    { slug: 'tutorials/access/gitlab-ship-a-feature' },
                  ],
                },
                {
                  label: 'LLM',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/llm' },
                    { slug: 'tutorials/access/keyless-claude-api' },
                    { slug: 'tutorials/access/keyless-bedrock' },
                    { slug: 'tutorials/access/llm-key-in-openbao' },
                  ],
                },
                {
                  label: 'REST API',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/rest-api' },
                    { slug: 'tutorials/access/mcp-grade-rest-api' },
                  ],
                },
                {
                  label: 'Cloud',
                  collapsed: true,
                  items: [
                    { slug: 'tutorials/cloud' },
                    { slug: 'tutorials/access/keyless-aws-api' },
                    { slug: 'tutorials/access/keyless-bedrock' },
                  ],
                },
              ],
            },
            { label: 'Blog', link: '/blog/' },
          ],
        },
      ],
    }),
  ],
});
