---
title: "Designing roles"
description: "Decide where one role ends and the next begins: when to split a role, when not to, how to limit it twice, and how to describe it so an agent picks the right one."
sidebar:
  label: Role design
added: v0.24
---

A [role](/identity/roles/) is what a caller acts as on one request. An agent can be
granted several and name a different one on each request, so you don't have to fit
everything it does into one role. This page is about where to draw the lines.

The short version: **one role for one job, with the least access that job needs.**

## Start from the job

Don't start from the provider's API or its list of tools. Write down what the agent
has to get done, one sentence per job:

- Read the code and the pull requests of `webapp`.
- Sort new issues on `webapp`.
- Propose a change to `webapp` as a pull request.

Each sentence is a candidate role, and it is also most of the role's `description`. If a
sentence needs an "and" between two things that could be done separately, it is
probably two roles.

## When to split a role

Split a role in two when the two halves differ in any of these:

| They differ in | Why it takes two roles |
|---|---|
| **The provider or the credential** | A role names one `provider_path` and one `cred_spec_name`. A job that spans GitHub and AWS takes a role for each. |
| **The damage a mistake can do** | Reading, writing and deleting are different risks. An agent that is tricked while it holds a read role can only read. |
| **Who should have it** | A [group](/identity/groups/) grants whole roles. If one agent should get only half of a role, the role is too big. |
| **The protection it needs** | [`governed_only`](/identity/roles/#governed_only-roles) and [`key_proof_only`](/identity/roles/#key_proof_only-roles) apply to the whole role. Keep the sensitive part apart, so that the routine part stays easy to grant. |

## When not to split

More roles are not always safer. Each one is another entry the agent has to choose
from, and another one you have to review.

- **Same job, same risk: one role.** Listing issues and reading one issue belong
  together. Splitting them only makes the agent switch roles for no gain.
- **Not one role per agent.** `billing-agent-role` says who, not what. Name the role after
  the job, and let groups decide which agents get it.
- **Not one role per repository, customer or project**, when a
  [policy condition](/identity/cel-conditions/) can express the limit. The exception is
  a limit you also want on the credential itself: a token that covers one repository
  only is a different credential spec, so it takes its own role.

## Limit it twice

A role carries two limits, and they cover for each other:

1. **Its policies** decide which calls Warden lets through.
2. **Its credential spec** decides what the upstream accepts from the credential
   Warden puts on the call.

Set both. A policy can only check what the call says. A search tool, for example, may
take one free-text `query` and no repository argument, so a condition on the
repository has nothing to read. If the credential itself is limited to one
repository, the search can't reach the others.

It works the other way too. A credential's permissions are often coarser than you
need: permission to write to a repository covers every branch, and a policy condition
can narrow it to some of them.

:::caution[One wide credential behind several narrow roles]
Several roles can share one credential spec, and it is a quick way to start. Then only
the policies separate them. For roles whose risk differs, give each its own spec, with
only the permissions its job needs.
:::

## Describe it for the agent

An agent chooses a role by its `description`, which
[`list_roles`](/concepts/discovery-and-skills/) returns. Write it for that reader:

- Say what the role is for, in the words a task would use.
- Name what it covers: the repository, the account, the environment.
- Say what it can't do, when another role does that.

| Instead of | Write |
|---|---|
| `GitHub access` | `Read the code, commits and pull requests of acme/webapp. Cannot change anything.` |
| `Issue role` | `Read, label, comment on and close issues on acme/webapp. Cannot touch code.` |

Give the role a short name that says the job: `repo-reader`, `issue-triage`. The name
appears in the role's URL and in every audit entry.

The description helps the agent choose. It limits nothing: only the policies and the
credential do.

## Keep MCP roles small

For an MCP provider, the role also decides what the agent sees. Warden
[removes from `tools/list`](/identity/policies/mcp/#filtering-list-responses) every tool the
role's policies don't allow. A small role therefore gives the agent a short list to
choose from, and takes less of its context window.

An MCP client connects to one URL, and the URL holds the role. An agent that needs
three MCP roles connects to three servers, and a client that loads every tool up front
loads all three lists. So:

- **Don't cut MCP roles finer than the job needs.** Each one is a connection to set up.
- **Connect each agent only to the roles it uses.**
- **When one agent needs several, see whether its client can keep them apart.** Claude
  Code, for example, can
  [connect a server for one subagent only](https://code.claude.com/docs/en/sub-agents#scope-mcp-servers-to-a-subagent),
  so each role's tools stay out of the main conversation. This keeps the work tidy, but
  it is not a security boundary: every subagent presents the same identity, so each
  could name any role that identity is granted.

Other providers don't have this cost. The agent calls the URL of the role it wants, and
another role is another URL.

## Example: one GitHub role becomes three

A team starts with one role for its coding agent:

```bash
warden role create github -json '{
  "description": "GitHub access",
  "policies": ["github-all"],
  "cred_spec_name": "github-all",
  "provider_path": "github-mcp/"
}'
```

It works, but every request carries a credential that can do everything: an agent
asked to summarize an issue holds, at that moment, the right to push code. An
instruction hidden in that issue could use it.

The three jobs from the start of this page give three roles:

| Role | Tools | What the token may do on `webapp` |
|---|---|---|
| `repo-reader` | Read files, commits and pull requests | Read contents and pull requests |
| `issue-triage` | Read, change and comment on issues | Write issues |
| `change-proposer` | Create a branch, push to it, open a pull request | Write contents and pull requests |

The commands below assume GitHub's MCP server mounted at `github-mcp/`, and a GitHub App
whose key Warden reads through the credential spec `github-app-key`. See
[GitHub MCP](/provider-backends/mcp-github/) for both.

### The credential specs

One per role, each limited to one repository and to the permissions of its job:

```bash
warden cred spec create github-webapp-read -json '{
  "source": "github-src",
  "config": {
    "mint_method": "app",
    "app_id": "<your-app-id>",
    "installation_id": "<your-installation-id>",
    "secret_spec": "github-app-key",
    "repositories": "webapp",
    "permissions": "contents:read,pull_requests:read"
  }
}'

warden cred spec create github-webapp-issues -json '{
  "source": "github-src",
  "config": {
    "mint_method": "app",
    "app_id": "<your-app-id>",
    "installation_id": "<your-installation-id>",
    "secret_spec": "github-app-key",
    "repositories": "webapp",
    "permissions": "issues:write"
  }
}'

warden cred spec create github-webapp-propose -json '{
  "source": "github-src",
  "config": {
    "mint_method": "app",
    "app_id": "<your-app-id>",
    "installation_id": "<your-installation-id>",
    "secret_spec": "github-app-key",
    "repositories": "webapp",
    "permissions": "contents:write,pull_requests:write"
  }
}'
```

### The policies

All three roles reach the same gateway, so they share the capability policy that opens
it:

```bash
warden policy write github-mcp-access - <<'EOF'
path "github-mcp/role/+/gateway*" {
  capabilities = ["create", "read", "delete"]
}
EOF
```

What sets them apart is their MCP policy. Each allows the tools of one job, on one
repository:

```bash
warden policy write -type mcp repo-reader-calls - <<'EOF'
path "github-mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools   { allowed = ["get_file_contents", "list_commits", "list_pull_requests", "pull_request_read"] }
  condition = <<-CEL
    call.method != 'tools/call' ||
    (call.args.owner == 'acme' && call.args.repo == 'webapp')
  CEL
}
EOF

warden policy write -type mcp issue-triage-calls - <<'EOF'
path "github-mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools   { allowed = ["list_issues", "issue_read", "issue_write", "add_issue_comment"] }
  condition = <<-CEL
    call.method != 'tools/call' ||
    (call.args.owner == 'acme' && call.args.repo == 'webapp')
  CEL
}
EOF
```

`change-proposer` gets one more limit. Its token may write to every branch, so the policy
lets it create and push only to branches under `agent/`:

```bash
warden policy write -type mcp change-proposer-calls - <<'EOF'
path "github-mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools   { allowed = ["create_branch", "push_files", "create_pull_request"] }
  condition = <<-CEL
    call.method != 'tools/call' ||
    (call.args.owner == 'acme' && call.args.repo == 'webapp' &&
     (call.tool == 'create_pull_request' || call.args.branch.startsWith('agent/')))
  CEL
}
EOF
```

A call that leaves out an argument the condition reads is refused.

### The roles

```bash
warden role create repo-reader -json '{
  "description": "Read the code, commits and pull requests of acme/webapp. Cannot change anything.",
  "policies": ["github-mcp-access", "repo-reader-calls"],
  "cred_spec_name": "github-webapp-read",
  "provider_path": "github-mcp/"
}'

warden role create issue-triage -json '{
  "description": "Read, label, comment on and close issues on acme/webapp. Cannot touch code.",
  "policies": ["github-mcp-access", "issue-triage-calls"],
  "cred_spec_name": "github-webapp-issues",
  "provider_path": "github-mcp/"
}'

warden role create change-proposer -json '{
  "description": "Propose a change to acme/webapp: push to a branch under agent/ and open a pull request. Cannot merge.",
  "policies": ["github-mcp-access", "change-proposer-calls"],
  "cred_spec_name": "github-webapp-propose",
  "provider_path": "github-mcp/",
  "governed_only": true
}'
```

`change-proposer` is the only one that can change code, so it is `governed_only`: only a
registered agent with a sponsor can get it.

### The groups

Now the grants can differ by agent. The coding agent reads and proposes, and the support
agent only sorts issues:

```bash
warden identity group create webapp-coding -json '{
  "type": "static",
  "description": "Agents that work on the webapp code",
  "members": ["coding-agent"],
  "roles": ["repo-reader", "change-proposer"]
}'

warden identity group create webapp-support -json '{
  "type": "static",
  "description": "Agents that sort webapp issues",
  "members": ["support-agent"],
  "roles": ["issue-triage"]
}'
```

The members are [entities](/identity/entities/), created first. Neither group grants
anything until the entity is governed, which takes an accepted
[sponsor](/identity/sponsors/). [Governing an agent](/tutorials/identity/govern-an-agent/)
walks through it.

An instruction hidden in an issue now reaches an agent that can change issues on one
repository, and nothing else.

## Adjust from the audit log

You won't get every role right the first time. The [audit log](/concepts/audit/) shows
where to correct them. These commands read a file audit device.

**Which roles are used, and how often?** A role that hasn't appeared for months can
probably go:

```bash
jq -r 'select(.type == "request") | .auth.role_name // empty' audit.log | sort | uniq -c
```

**Which tools does each role call?** A tool that is allowed but never called is access you
can take away:

```bash
jq -r 'select(.type == "request" and .auth.policy_results.allowed)
  | select(.auth.policy_results.mcp_decision.method == "tools/call")
  | "\(.auth.role_name) \(.auth.policy_results.mcp_decision.name)"' audit.log | sort | uniq -c
```

**What was refused?** The same refusal again and again means that the role is missing
something its job needs, or that its description sends agents to the wrong role:

```bash
jq -r 'select(.type == "request" and .auth.role_name and .auth.policy_results.allowed == false)
  | "\(.auth.role_name) \(.auth.policy_results.mcp_decision.name // .request.path) \(.auth.policy_results.mcp_decision.rule_type // "")"' audit.log | sort | uniq -c
```

A call that named a role its caller isn't granted has no `role_name`. Its entry says why in
`role_denied_reason`.

A change to a role, its policies or its groups applies from the caller's next request.
An MCP client may keep the tool list it already read until it reconnects.

## Checklist

Before you grant a role, check that:

- its description is one sentence about one job
- it says what the role can't do, if another role does that
- its policies allow only the calls that job needs
- its credential can do no more than that job needs
- no agent that gets it needs only half of it
- it is `governed_only` if a mistake with it would be hard to undo

## See also

- [Roles](/identity/roles/): the fields, how a request selects a role, and the refusals
- [Groups](/identity/groups/): who gets which role
- [CEL conditions](/identity/cel-conditions/): limits on the values of a request
- [MCP policies](/identity/policies/mcp/): tool rules and conditions in full
- [One role per task](/tutorials/access/mcp-role-assertion/): a hands-on tutorial with an agent that holds three roles
