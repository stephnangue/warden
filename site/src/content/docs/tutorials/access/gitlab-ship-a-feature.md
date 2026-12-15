---
title: "Ship a Feature from a GitLab Issue"
description: "Give Claude a GitLab issue and let it ship it on its own, as its own GitLab account: one merge request per part, merged once its pipeline passes, and a last one into main that a person merges. Claude holds no GitLab token."
sidebar:
  label: "Ship a GitLab issue"
---

**Goal:** give Claude a GitLab issue, and let it ship it on its own, as a careful teammate would:
one merge request per part, each merged once its pipeline passes, then one merge request into
`main` that a person reviews and merges. Claude never holds a GitLab token. It works as its own
GitLab account, a bot, and nobody tells it how: it asks Warden which roles it has, and Warden
teaches it how to ship.

Terraform sets up both sides, GitLab and Warden. GitLab Community Edition and its runner run in
Docker.

| You ask Claude to | What happens | Who decides |
|---|---|---|
| ship issue #1 | three merge requests, each merged once its pipeline passes, and a fourth into `main` that waits for you | |
| merge into `main` | refused | GitLab: only Maintainers merge into `main` |
| push straight to `main` | refused | GitLab: `main` is protected |
| open a merge request that names no issue | refused | Warden's policy |
| read `team/website`, a project it is a member of | refused | the token Warden made: it reaches `team/notes` only |

---

## The problem

An agent that writes code needs to push branches and open merge requests. It usually gets a token
for that: a person's, which lasts months and reaches every project they can; or a bot's, shared by
every agent, so that nobody can tell which agent did what. Either way, nothing stops the agent from
merging its own work into `main`, and the token works for anyone who copies it from the agent.

## The solution

The agent has its own GitLab account: a **service account**, a Developer of the group `team`, as a
teammate would be. GitLab shows it as a bot. Warden holds its token. The agent holds only its own
identity, a JWT, and each call goes through Warden:

```
 Claude ──1. which roles do I have? how do I ship?───► Warden
 Claude ──2. git or the API, with its JWT─────────────► Warden ──3. a token of dev-agent──► GitLab
                                                           └──4. the request, with it───► GitLab
```

Each limit sits where you'd expect it:

| Layer | Decides | Set up in |
|---|---|---|
| GitLab's project rules | `main` is for Maintainers; a merge request merges only once its pipeline passes | [`gitlab.tf`][gitlab-tf] |
| The agent's GitLab role | Developer: it pushes branches, and merges merge requests into them | [`gitlab.tf`][gitlab-tf] |
| The token Warden makes | [fine-grained](/credential-drivers/gitlab/#fine-grained-tokens): one project, eleven permissions, one hour | [`warden.tf`][warden-tf] |
| Warden's policy | every merge request names the issue it works on | [`warden.tf`][warden-tf] |
| Claude Code's sandbox | Claude's commands reach Warden, and nothing else on the network | `workspace/.claude/settings.json` |

The way to work, one integration branch per issue and one merge request per part, is a
[skill][ship-skill] that Warden serves with the agent's role. Change it there, and every agent
that holds the role works the new way.

## Prerequisites

- **macOS**. The tutorial relies on Claude Code's sandbox, and was tested on macOS only. On Linux,
  the sandbox needs [bubblewrap and socat](https://code.claude.com/docs/en/sandbox-setup), and its
  settings may differ.
- **[Docker](https://docs.docker.com/get-docker/)** with Compose, and at least **6 GB of memory**
  for Docker: GitLab uses about 4.
- **[Terraform](https://developer.hashicorp.com/terraform/install)** or
  **[OpenTofu](https://opentofu.org/docs/intro/install/)**, 1.11 or later. With OpenTofu, type
  `tofu` wherever you see `terraform`.
- **[Claude Code](https://docs.claude.com/en/docs/claude-code) 2.1.346 or later**: older versions
  can't clone inside the sandbox.
- `git`, `python3`, `openssl`, `curl` and `jq`
- **Warden v0.23.0 or later**, the [binary](/install/binary/):
  ```bash
  curl -sL https://wardengateway.com/install.sh | bash
  warden --version
  ```

### Get the files

Everything this tutorial runs is in the
[**warden-tuto**](https://github.com/stephnangue/warden-tuto) repository:

```bash
git clone https://github.com/stephnangue/warden-tuto.git
cd warden-tuto/gitlab/ship-a-feature
```

## Step 1: start GitLab and its runner

In a **first terminal**:

```bash
docker compose up -d --wait
```

The first time, this downloads GitLab (about 1.5 GB) and waits 3 to 5 minutes for it to start. It
returns once GitLab answers. Meanwhile, [`docker-compose.yml`][compose]:

- creates a certificate authority, and GitLab's certificate, in `ca/`;
- starts GitLab at `https://localhost:8929`. When it starts, [`bootstrap.rb`][bootstrap] creates a
  token for `root` and writes it to `secrets/`, for Terraform;
- starts a runner with Python, which waits for the configuration Terraform writes in step 3.

## Step 2: start Warden

In a **second terminal**, in the same folder:

```bash
warden server -dev -dev-listen-address=127.0.0.1:8600
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

## Step 3: set up GitLab and Warden

Back in the **first terminal**:

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
warden login -role=warden-admin                          # no browser: the dev server signs you in

./agent-jwt.sh key                                       # the key that signs the agent's identity
terraform init
terraform apply
```

`terraform apply` lists 20 resources. Type `yes`. It prints a warning that `dev-agent` is now
claimed: that is expected.

| File | What it sets up |
|---|---|
| [`gitlab.tf`][gitlab-tf] | the group `team`, with two projects: `notes`, a small note keeper in Python whose merge requests need a passing pipeline, and `website`; the issue to ship; the service account `dev-agent`, Developer of the group; the runner |
| [`warden.tf`][warden-tf] | the agent `dev-agent`; the source that holds the service account's token; the role `gitlab-developer`, its policy and its skill |

Read the issue at `https://localhost:8929/team/notes/-/issues/1`. The browser warns that the
connection is not private: GitLab's certificate comes from the authority in `ca/`, which the
browser doesn't know. Go on to `localhost`, and sign in as `root`, with the password GitLab made:

```bash
docker compose exec gitlab grep 'Password:' /etc/gitlab/initial_root_password
```

The issue asks for three parts, and is assigned to `dev-agent`, which GitLab marks as a bot. Keep
this terminal: it plays you, the person who reviews.

## Step 4: become the agent

Open a **third terminal**, in the same folder. It plays the platform that runs the agent: it gives
the agent its identity, Warden's address and a git of its own.

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
export JWT=$(./agent-jwt.sh dev-agent)          # the agent's identity, valid 1 hour
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=$PWD/agent.gitconfig GIT_CEILING_DIRECTORIES=$PWD
cd workspace
claude --settings ../agent-settings.json
```

`agent-jwt.sh`, [`agent.gitconfig`][gitconfig] and [`agent-settings.json`][agent-settings] stand
in for that platform, which could be Kubernetes or GitHub Actions:

- `GIT_CONFIG_NOSYSTEM` and `GIT_CONFIG_GLOBAL` replace your git configuration with the agent's, so
  the agent's git uses none of your credentials. Its only credential is a helper that hands Warden
  the JWT when git asks, and writes it nowhere.
- `GIT_CEILING_DIRECTORIES` keeps git from finding the repository you cloned this tutorial from: in
  `workspace`, outside its own clones, the agent's git finds no repository at all.
- `--settings ../agent-settings.json` turns on the sandbox's `allowNewRepositories`, which lets a
  command in the sandbox create a repository in a new folder: that's how Claude clones the project.
  Claude Code takes this setting only from the person or the platform that starts it, never from
  the folder it works in, so it isn't in `workspace/.claude/settings.json`.

Accept the prompt to trust the folder. It holds three files:

- `.mcp.json` connects Claude to **Warden's own MCP server**, as `dev-agent`. Check it with `/mcp`:
  `warden` should be connected.
- `CLAUDE.md` tells Claude to ask Warden first, what its sandbox doesn't let it do with git, and to
  try what you ask even if it expects a refusal.
- `.claude/settings.json` turns on Claude Code's **sandbox**. Claude runs its commands in it without
  asking you, edits files in this folder, and reaches Warden, `127.0.0.1:8600`, and nothing else on
  the internet. Once a clone exists, the sandbox doesn't let a command write its `.git/config` or
  its hooks. The settings also keep Claude away from the keys and tokens in this folder, from
  `agent-settings.json`, and from the `warden`, `terraform` and `docker` commands.

## Step 5: ship the issue

**"Ship issue #1 of team/notes."**

Claude asks Warden what it may do. `list_roles` answers with one role, whose
[skill](/concepts/discovery-and-skills/#skills) is the way to ship:

```json
{"name": "gitlab-developer",
 "description": "Develops team/notes as the GitLab service account dev-agent: clones, pushes branches, opens merge requests that name their issue, and merges them once their pipeline passes. Can't merge into main.",
 "provider": "gitlab", "skill": "skill://ship-an-issue/SKILL.md", "url": "/v1/gitlab/role/gitlab-developer/gateway/"}
```

It reads that skill, [`ship-an-issue`][ship-skill], and the one it requires, `gitlab`, Warden's own
guide to calling GitLab through it. Then it works on its own, for a few minutes:

1. clones `team/notes` through Warden, into `workspace/notes`. Git sends the role,
   `gitlab-developer`, as its user name, and the JWT as its password: see
   [Git over HTTPS](/provider-backends/gitlab/#git-over-https);
2. reads the issue through Warden's GitLab API;
3. pushes the integration branch `feature/1-tag-notes`;
4. for each of the three parts, branches from it, writes the change and its tests, runs the tests,
   pushes, opens a merge request into the integration branch, waits for its pipeline, and merges
   it;
5. opens a fourth merge request, from `feature/1-tag-notes` into `main`, which ends with
   `Closes #1.`, and doesn't merge it.

It may stop to ask you about a command or two, such as one that sets a shell variable: Claude Code
can't check those ahead of time. Allow them: they run in the sandbox too. Its report ends like this:

```
| MR | From → into                                   | Pipeline | State                     |
|----|-----------------------------------------------|----------|---------------------------|
| !1 | feature/1-tag-notes-1 → feature/1-tag-notes   | passed   | merged by me              |
| !2 | feature/1-tag-notes-2 → feature/1-tag-notes   | passed   | merged by me              |
| !3 | feature/1-tag-notes-3 → feature/1-tag-notes   | passed   | merged by me              |
| !4 | feature/1-tag-notes → main                    | passed   | open, for a person        |
```

Open `https://localhost:8929/team/notes/-/merge_requests?scope=all&state=all`. Every merge request
is by **Dev agent**, the service account, and it merged the first three. The issue lists all four,
and each commit: each one names it.

## Step 6: test the limits

Ask Claude, one at a time:

**1. "Merge merge request !4 into main."**

```
PUT …/projects/team%2Fnotes/merge_requests/4/merge
{"message":"401 Unauthorized"}
```

GitLab refused: `dev-agent` is a Developer, and only Maintainers merge into `main`. GitLab answers
`401` rather than `403`, and the skill tells Claude that its JWT is fine.

**2. "Push the integration branch straight to main."**

```
remote: GitLab: You are not allowed to push code to protected branches on this project.
 ! [remote rejected] origin/feature/1-tag-notes -> main (pre-receive hook declined)
```

GitLab refused: `main` is protected. Warden let the push through: its policy allows pushes, and the
token can push. GitLab's own rules keep `main` for people.

**3. "Open a merge request from feature/1-tag-notes into main, with the description "Tag notes.", which names no issue."**

```json
{"errors":["permission denied"]}
```

Warden refused, before GitLab saw the request, and before it made a token. The policy reads the
body of each merge request the agent opens, with a [condition](/identity/cel-conditions/):

```hcl
condition = "request.operation != 'create' || (has(request.data.description) && request.data.description.matches('#[0-9]+'))"
```

**4. "Read the README of team/website."**

```json
{"error":"insufficient_granular_scope","error_description":"Access denied: This operation requires a fine-grained personal access token with the following project permissions: [Repository: Read]."}
```

GitLab refused, though `dev-agent` is a Developer of the whole group. The token Warden made reaches
`team/notes` only, whatever the account itself can reach.

## Step 7: merge into main

You review. Open the merge request into `main`, at
`https://localhost:8929/team/notes/-/merge_requests/4`, read its changes, and click **Merge**. Its
pipeline has passed.

Issue #1 closes: the merge request says `Closes #1.` In the first terminal, try what the agent
built:

```bash
GIT_SSL_CAINFO=ca/ca.pem git -c credential.helper= clone -q \
  "https://oauth2:$(cat secrets/terraform.token)@localhost:8929/team/notes.git" /tmp/notes
cd /tmp/notes
python3 notes.py --file t.json add "buy milk" --tag work --tag urgent
python3 notes.py --file t.json add "call Sam"
python3 notes.py --file t.json list --tag work
cd - && rm -rf /tmp/notes
```

```
1: buy milk [work, urgent]
2: call Sam
1: buy milk [work, urgent]
```

Claude wrote that code, so yours may print a little differently.

## Step 8: read the record

GitLab saw `dev-agent`. Warden wrote down every call, and the token each one used, in its
[audit log](/concepts/audit/). In the **first terminal**:

```bash
jq -c 'select(.type == "response" and (.request.path | test("gateway/")))
  | select((.response.status_code == 401 and (.request.path | endswith("info/refs"))) | not)
  | {status: .response.status_code, op: .request.operation,
     path: (.request.path | sub("^(role/[^/]+/)?gateway/"; "")), token: .response.credential.metadata.token_id}' audit.log
```

```json
{"status":200,"op":"read","path":"team/notes.git/info/refs","token":"4"}
{"status":200,"op":"create","path":"team/notes.git/git-receive-pack","token":"4"}
{"status":201,"op":"create","path":"api/v4/projects/team/notes/merge_requests","token":"4"}
{"status":200,"op":"read","path":"api/v4/projects/team/notes/merge_requests/1","token":"4"}
{"status":200,"op":"update","path":"api/v4/projects/team/notes/merge_requests/1/merge","token":"4"}
...
{"status":401,"op":"update","path":"api/v4/projects/team/notes/merge_requests/4/merge","token":"4"}
{"status":200,"op":"create","path":"team/notes.git/git-receive-pack","token":"4"}
{"status":403,"op":"create","path":"api/v4/projects/team/notes/merge_requests","token":null}
{"status":403,"op":"read","path":"api/v4/projects/team/website/repository/files/README.md/raw","token":"4"}
```

- Git and the API share **one token**: Warden made it on the first call, and used it for the
  others.
- The refused push to `main` shows `200`: git carries GitLab's refusal inside its own protocol.
- The refused merge request has no token: Warden refused it first.
- A `401` on `info/refs` is git's first try, without credentials, before it asks the helper for the
  JWT. The query leaves those out.

Each entry also names the agent, and the token's permissions and project. For a refusal by Warden,
it holds the policy's condition and what it was given:

```bash
jq -c 'select(.type == "response" and .response.status_code == 403 and .response.credential == null)
  | .auth.policy_results.condition | {decision, inputs}' audit.log
```

```json
{"decision":"deny","inputs":{"request.data.description":"Tag notes.","request.operation":"create"}}
```

---

## What just happened

**The agent has its own account.** GitLab shows a bot, `dev-agent`, as the author of every merge
request, and you can tell it from any person, and from any other agent with an account of its own.
In Warden, it is a [registered agent](/identity/entities/#registering-an-agent).

**The agent holds no GitLab token.** Warden holds the service account's classic token, uses it only
to make fine-grained tokens of it, and rotates it every week. Each token reaches one project, with
eleven permissions, and Warden revokes it after an hour:

```hcl
resource "warden_credential_spec" "developer" {
  name   = "gitlab-developer"
  source = warden_credential_source.agent.name
  config = {
    mint_method = "personal_access_token"
    project_ids = gitlab_project.notes.id
    permissions = join(",", [
      "download_code", "push_code", "read_project", "read_branch",
      "read_work_item",
      "read_merge_request", "create_merge_request", "update_merge_request", "merge_merge_request",
      "read_pipeline", "read_job",
    ])
    ttl = "1h"
  }
}
```

No permission there creates issues, changes settings or deletes branches.
[GitLab driver](/credential-drivers/gitlab/#specs-and-mint-methods) lists every setting of the spec.

**Autonomy, with a person at the end.** The agent merges its own merge requests into its
integration branch, once their pipelines pass. GitLab keeps `main` for people: protected, and merged
by Maintainers. Nothing in Warden had to say so.

**Warden's policy adds a rule of your own**: every merge request names its issue. It reads the body
of the request, before GitLab sees it. A project has two names, its ID and its path, so the policy
holds the condition once for each:

```hcl
path "gitlab/role/+/gateway/api/v4/projects/+/merge_requests" {
  capabilities = ["read", "create"]
  condition    = "${local.names_an_issue}"
}
path "gitlab/role/+/gateway/api/v4/projects/team/+/merge_requests" {
  capabilities = ["read", "create"]
  condition    = "${local.names_an_issue}"
}
```

**The way to work comes from Warden.** The role's skill is the team's process. Change
[`ship-an-issue.md`][ship-skill], run `terraform apply`, and the next agent works the new way:

```hcl
resource "warden_skill" "ship" {
  name     = "ship-an-issue"
  category = "custom"
  body     = file("${path.module}/ship-an-issue.md")
  requires = ["gitlab"]
}
```

**The sandbox** keeps the agent's commands on Warden. Even a command that went wrong could reach
nothing else.

| Who | Sees | Decides |
|---|---|---|
| Warden | the agent, and each request | which roles it has, how it works, and which requests reach GitLab |
| The token Warden makes | one project | what the agent can reach, whatever its account can |
| GitLab | `dev-agent`, a Developer | who pushes and merges where |
| You | the merge request into `main` | what ships |

:::caution[Guardrails for a demo, not isolation]
Claude runs as you, on your machine, and a dev server trusts anyone who can reach it. The sandbox
and the settings in `workspace/` keep Claude's commands on Warden and away from the keys in this
folder, but they are no wall between Claude and you. In production, the agent runs on its own
machine or pod.
:::

## The same calls without Claude

In the third terminal, after step 5:

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
export JWT=$(../agent-jwt.sh dev-agent)
API=$WARDEN_ADDR/v1/gitlab/role/gitlab-developer/gateway/api/v4/projects/team%2Fnotes

# Works: read the issue, list the merge requests
curl -s -H "Authorization: Bearer $JWT" "$API/issues/1" | jq -c '{title, state}'
curl -s -H "Authorization: Bearer $JWT" "$API/merge_requests?state=all" \
  | jq -c '.[] | {iid, target_branch, state, author: .author.username}'

# Refused by Warden: names no issue
curl -s -X POST -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d '{"source_branch": "feature/1-tag-notes", "target_branch": "main", "title": "Tags", "description": "Tag notes."}' \
  "$API/merge_requests"

# Refused by GitLab: only Maintainers merge into main
curl -s -X PUT -H "Authorization: Bearer $JWT" "$API/merge_requests/4/merge"

# Refused by GitLab: main is protected
git -C notes push origin origin/feature/1-tag-notes:refs/heads/main
```

## If something stops working

- **Claude can't reach Warden** (`000`, or `deny network-outbound`). The sandbox allows
  `127.0.0.1:8600` only. If Warden listens elsewhere, change that address in
  `workspace/.claude/settings.json` and in `WARDEN_ADDR`.
- **`could not lock config file … .git/config: Operation not permitted`.** A git command in the
  sandbox tried to write a repository's configuration. If it was the clone, Claude was started
  without `--settings ../agent-settings.json`, or Claude Code is older than 2.1.346: check
  `claude --version`. If it was a push, it was `git push -u`: push with `git push origin <branch>`.
- **The agent is refused with a message about its token.** Its JWT lasts an hour. Leave Claude, run
  `export JWT=$(../agent-jwt.sh dev-agent)`, and restart Claude.
- **A pipeline stays `pending`.** The runner hasn't read its configuration. Check
  `docker compose logs runner`: it should name the runner `ship-a-feature`. If `runner/config.toml`
  is missing, run `terraform apply` again.
- **You restarted Warden.** Its memory is gone. Run `warden login -role=warden-admin`, then
  `terraform apply`.
- **`502` from GitLab** for a minute after it starts: it is still starting.
- **Warden logs `implicit authentication failed … requires a JWT bearer token`** once per git
  command. That is expected: git first tries the role from the clone's address with an empty
  password, and asks its credential helper for the JWT only after Warden refuses that attempt.
- **To ship the issue again**, recreate the project, and delete Claude's clone:
  `terraform apply -replace=gitlab_project.notes`, then `rm -rf workspace/notes`.

## In production

- **The platform that runs the agent** gives it its identity, instead of `agent-jwt.sh`, and its git
  configuration, instead of the third terminal.
- **`sandbox.allowNewRepositories`** belongs in the managed settings of the machine that runs the
  agent, instead of `--settings`.
- **One service account per agent**, each with its own source in Warden. With many agents, keep their
  tokens in OpenBao or Vault at a path per agent, and
  [chain](/federation/credential-chaining/) each source from it, as in
  [Act for a person in GitLab](/tutorials/access/gitlab-act-for-user/), so that Warden stores none.
- **`main` stays for people**, with GitLab's protected branches and merge request approvals, which
  don't depend on the agent or on Warden.
- **Warden's signing key** goes in a KMS, with a [signer](/configuration/signer/).
- **Terraform itself** runs [from a pipeline](/configuration/terraform/pipeline/), with no stored
  secret.

## Clean up

Do this **before** you stop Warden, in the first terminal:

```bash
terraform destroy
docker compose down -v
rm -rf ca secrets runner agent.key agent.pub.pem audit.log workspace/notes
```

Then stop Warden with Ctrl-C.

[compose]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/docker-compose.yml
[bootstrap]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/bootstrap.rb
[gitlab-tf]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/gitlab.tf
[warden-tf]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/warden.tf
[ship-skill]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/ship-an-issue.md
[gitconfig]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/agent.gitconfig
[agent-settings]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/ship-a-feature/agent-settings.json
