---
title: "Act for a Person in GitLab"
description: "Let Claude work in GitLab for the person who uses it: GitLab shows that person as the author, and neither Claude nor the person holds a GitLab token."
sidebar:
  label: "Act for a person in GitLab"
---

**Goal:** let Claude work in GitLab for the person who uses it, so that GitLab shows that person,
not a bot, as the author of what Claude does. Claude never holds a GitLab token, and neither does
the person: Warden creates a token of theirs for each request, as small as the work, and deletes it
when their sign-in ends. Nobody tells Claude how to reach GitLab either: it asks Warden which roles
it has and how to use them.

Terraform sets up both sides, GitLab and Warden. GitLab and [OpenBao](https://openbao.org/) run in
Docker.

| You ask Claude to | Signed in | What happens | Who decides |
|---|---|---|---|
| check the latest pipeline | nobody | it works, as the bot `ci-bot` | |
| file an issue | nobody | refused: someone has to sign in | Warden's policy |
| file an issue | alice | it works, and GitLab shows **alice** as the author | |
| file an issue | bob | refused: bob is not in the group `team` | Warden's policy |

---

## The problem

An agent that works in GitLab usually holds a token. A bot's token makes GitLab record the bot, so
nobody can tell which person asked for what. A person's own token is worse: it lasts for months,
reaches every project they can, and works for anyone who copies it from the agent.

## The solution

Each request carries two identities: the agent's own JWT, and the person's GitLab ID token, which
they get by signing in to GitLab. Warden checks both. Its policy decides whether this agent may act
for this person: this is [delegation](/concepts/delegation/). If so, Warden asks GitLab, as an
administrator, for a token **of that person**:

- fine-grained: one project, five permissions;
- deleted when the person's ID token expires, after two minutes, or after an hour at most.

```
 Claude ──1. which roles do I have?─────────────► Warden
 Claude ──2. the GitLab request: its JWT,
             and the person's ID token──────────► Warden ──3. a token of the person──► GitLab
                                                     └──4. the request, with it───────► GitLab
```

Warden can create two kinds of token for a person. Both are fine-grained, and GitLab treats both as
the person's own:

| Role | Token | The person sees it in their settings |
|---|---|---|
| `gitlab-as-user` | an impersonation token | no |
| `gitlab-as-user-visible` | a personal access token | yes |

When nobody is signed in, Claude can still read pipelines as the bot `ci-bot`. The bot's token is in
OpenBao, at a path named after the agent, and Warden holds no OpenBao credential: it signs a
statement naming the agent, which OpenBao checks with Warden's public keys. Any agent may log in to
OpenBao this way, but each one reads only the path named after it.

## Prerequisites

- **[Docker](https://docs.docker.com/get-docker/)** with Compose, and at least **6 GB of memory**
  for Docker: GitLab uses about 4.
- **[Terraform](https://developer.hashicorp.com/terraform/install)** or
  **[OpenTofu](https://opentofu.org/docs/intro/install/)**, 1.11 or later. With OpenTofu, type
  `tofu` wherever you see `terraform`.
- **[Claude Code](https://docs.claude.com/en/docs/claude-code)**
- `python3`, `openssl`, `curl` and `jq`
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
cd warden-tuto/gitlab/act-for-user
```

## Step 1: start GitLab and OpenBao

In a **first terminal**:

```bash
docker compose up -d --wait
```

The first time, this downloads GitLab (about 1.5 GB) and waits 3 to 5 minutes for it to start. It
returns once GitLab answers. Meanwhile, `docker-compose.yml`:

- creates a certificate authority, and GitLab's certificate, in `ca/`;
- starts GitLab at `https://localhost:8929`. When it starts, `bootstrap.rb` creates two tokens for
  `root` and writes them to `secrets/`: one for Terraform, one for Warden;
- starts OpenBao in dev mode at `http://localhost:8200`, with the root token `root`.

## Step 2: start Warden

In a **second terminal**, in the same folder:

```bash
warden server -dev -dev-listen-address=127.0.0.1:8600
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

## Step 3: set up GitLab, OpenBao and Warden

Back in the **first terminal**:

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
warden login -role=warden-admin                          # no browser: the dev server signs you in

./agent-jwt.sh key                                       # the key that signs the agent's identity
export TF_VAR_gitlab_admin_token=$(cat secrets/warden.token)
terraform init
terraform apply
```

`terraform apply` lists 35 resources. Type `yes`. It prints warnings that `dev-agent` is now
claimed, and that the two roles acting for a person use the token their source stores: both are
expected.

| File | What it sets up |
|---|---|
| [`gitlab.tf`][gitlab-tf] | the group `team` and its project, with a pipeline; alice, who is in `team`; bob, who works on the project but is not in `team`; the bot `ci-bot`; the OAuth application people sign in with |
| [`openbao.tf`][openbao-tf] | Warden's signature, and OpenBao's trust in it: one role for every agent, and a policy that lets each agent read only the secrets under its own name. `dev-agent`'s bot token is at `secret/agents/wfe:root:<its entity ID>/gitlab-bot`. OpenBao speaks Vault's API, so Terraform's `hashicorp/vault` provider sets it up |
| [`warden.tf`][warden-tf] | the agent `dev-agent`; the people, who sign in with GitLab; the roles, and their policies |

Keep this terminal: it plays the person who uses Claude.

## Step 4: become the agent

Open a **third terminal**, in the same folder. It plays the agent, which gets its identity and
Warden's address:

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
export JWT=$(./agent-jwt.sh dev-agent)      # the agent's identity, valid 1 hour
cd workspace
claude
```

`agent-jwt.sh` stands in for the platform that would give the agent its identity, such as
Kubernetes or GitHub Actions.

Accept the prompt to trust the folder. It holds three files:

- `.mcp.json` connects Claude to **Warden's own MCP server**, as `dev-agent`. Check it with `/mcp`:
  `warden` should be connected.
- `CLAUDE.md` tells Claude to ask Warden first, how to send the person's ID token, and to make the
  call you ask for even if it expects a refusal.
- `.claude/settings.json` lets Claude ask Warden without your approval, and keeps it away from the
  tokens in this folder and from the `warden` command.

Claude asks you before each `curl` command. Read it, then allow it: it shows how the agent presents
itself, and the person, to Warden. Claude's words will differ from the ones below.

**1. "Is the latest pipeline of team/project passing?"**

Claude asks Warden what it may do. `list_roles` answers with three roles, whose descriptions say
which ones act for a person:

```json
{"name": "gitlab-ci-reader", "description": "Reads the pipelines of team/project, as the bot ci-bot. Needs nobody signed in.",
 "provider": "gitlab", "skill": "skill://gitlab/SKILL.md", "url": "/v1/gitlab/role/gitlab-ci-reader/gateway/"}
```

It reads the skill, which explains how to call GitLab through Warden, then picks `gitlab-ci-reader`:

```bash
curl -s -H "Authorization: Bearer $JWT" \
  "$WARDEN_ADDR/v1/gitlab/role/gitlab-ci-reader/gateway/api/v4/projects/team%2Fproject/pipelines?per_page=1" | jq .
```

The pipeline is `pending`: no runner takes its job. Warden fetched the bot's token from OpenBao,
created a fine-grained token of the bot with it, and called GitLab with that one.

**2. "File an issue in team/project: the test job is stuck in pending."**

To file an issue, Claude needs a role that acts for a person. It sends their ID token, which
`user-token.py` prints:

```bash
curl -sS -X POST -H "Authorization: Bearer $(../user-token.py)" -H "X-Warden-Agent-Token: $JWT" \
  -H "Content-Type: application/json" -d '{"title": "The test job is stuck in pending", ...}' \
  "$WARDEN_ADDR/v1/gitlab/role/gitlab-as-user/gateway/api/v4/projects/team%2Fproject/issues"
```

```
Nobody is signed in: the person runs ./sign-in.py first.
{"errors":["a policy for this path requires a user principal and none was presented"]}
```

Warden refused: the policy of the role asks for a person, and nobody signed in. Warden answers 401
rather than 403, so an app knows to sign someone in and try again.

## Step 5: alice signs in

In the **first terminal**, alice signs in to GitLab with `sign-in.py`, which stands in for the app
she would use Claude from:

```bash
terraform output -raw people_password; echo
./sign-in.py
```

A browser opens. It warns that the connection is not private: GitLab's certificate comes from the
authority in `ca/`, which the browser doesn't know. Go on to `localhost`, sign in as `alice` with
that password, and click **Authorize Warden**.

```
Signed in as alice.
```

`sign-in.py` keeps her session in `.session.json`. GitLab's ID tokens last two minutes, so
`user-token.py` asks GitLab for a new one when needed, for as long as the session lasts.

Back in Claude:

**3. "Try again."**

Claude runs the same command. This time:

```json
{"iid": 1, "title": "The test job is stuck in pending", "author": {"username": "alice"}, ...}
```

GitLab shows **alice** as the author: open `https://localhost:8929/team/project/-/issues`. Claude
doesn't appear in GitLab at all. Warden records it (step 7).

Claude picks `gitlab-as-user` or `gitlab-as-user-visible`. Ask for the other one by name to see
both. With `gitlab-as-user-visible`, GitLab creates a personal access token of alice's rather than
an impersonation token: it is listed among her own tokens until Warden deletes it.

## Step 6: bob signs in

bob works on the project too, but he is not in the group `team`. In the **first terminal**, sign
alice out of the session, and of GitLab in the browser: open `https://localhost:8929`, click her
avatar, then **Sign out**. Then sign bob in:

```bash
./sign-in.py -out
./sign-in.py                       # sign in as bob
```

In Claude: **"File an issue in team/project: the test job is stuck in pending."**

```json
{"errors":["permission denied"]}
```

GitLab never saw the request, and Warden created no token for bob. The policy of the roles that act
for a person allows only members of `team`, from the groups GitLab put in the person's ID token:

```hcl
condition = "user.present && (',' + user.metadata.groups + ',').contains(',team,')"
```

## Step 7: read the record

GitLab saw only alice. Warden wrote down who did what, for whom. In the **first terminal**:

```bash
jq -c 'select(.type == "response" and (.request.path | test("/gateway/")))
  | {status: .response.status_code, role: .auth.role_name, agent: .auth.principal_id,
     user: .auth.user.subject, gitlab_user: .response.credential.metadata.gitlab_username,
     token: .response.credential.metadata.token_kind}' audit.log
```

```json
{"status":200,"role":"gitlab-ci-reader","agent":"dev-agent","user":null,"gitlab_user":null,"token":"personal_access_token"}
{"status":401,"role":"gitlab-as-user","agent":"dev-agent","user":null,"gitlab_user":null,"token":null}
{"status":201,"role":"gitlab-as-user","agent":"dev-agent","user":"3","gitlab_user":"alice","token":"impersonation_token"}
{"status":403,"role":"gitlab-as-user","agent":"dev-agent","user":"4","gitlab_user":null,"token":null}
```

`user` is the person's GitLab ID, from their ID token. Each entry also holds the permissions of the
token, and for a refusal, the policy's condition and what it was given.

A few minutes later, ask GitLab for alice's impersonation tokens, as `root`:

```bash
ROOT_TOKEN=$(cat secrets/terraform.token)
ALICE_ID=$(curl -s --cacert ca/ca.pem -H "PRIVATE-TOKEN: $ROOT_TOKEN" \
  "https://localhost:8929/api/v4/users?username=alice" | jq '.[0].id')
curl -s --cacert ca/ca.pem -H "PRIVATE-TOKEN: $ROOT_TOKEN" \
  "https://localhost:8929/api/v4/users/$ALICE_ID/impersonation_tokens" | jq -c '.[] | {name, revoked}'
```

```json
{"name":"warden-gitlab-as-user","revoked":true}
```

Warden revoked it when alice's ID token expired.

---

## What just happened

**Two identities, one decision.** The agent's JWT says who acts, and the person's ID token says
for whom. Warden's policy reads both. The person grants nothing: Claude can't do more for alice
than its role allows, and alice can't widen it.

**A token per person, per request.** Warden holds an administrator's token, and uses it only to
create tokens of the people it acts for: the source has `user_tokens_enabled`. The spec of a role
that acts for a person names the mount people sign in through, and how GitLab finds them:

```hcl
resource "warden_credential_spec" "as_user" {
  for_each = local.user_roles

  name   = each.key
  source = warden_credential_source.gitlab_admin.name
  config = {
    mint_method               = each.value.mint_method
    project_ids               = gitlab_project.project.id
    permissions               = "read_pipeline,read_job,read_project,read_work_item,create_work_item"
    ttl                       = "1h"
    delegated_user_auth_mount = warden_auth_jwt.people.mount_path
    delegated_user_claim      = "sub"
    gitlab_user_lookup        = "id" # GitLab signed the user in, so sub is their GitLab ID
  }
}
```

Each token has the permissions of the spec, on one project, and is revoked when the person's ID
token expires. [Tokens that act for a user](/credential-drivers/gitlab/#tokens-that-act-for-a-user)
lists every setting.

**GitLab vouches for the person.** People sign in with GitLab, so the `sub` of their ID token is
their GitLab ID: `gitlab_user_lookup = "id"`. Warden accepts this only because the ID token comes
from the same GitLab it creates tokens in.

**The bot's token stays in OpenBao**, and Warden reaches OpenBao with no credential of its own. The
bot's source [chains](/federation/credential-chaining/) its token from a spec whose path names the
agent's entity:

```hcl
secret_path          = "agents/wfe:root:{{agent.entity_id}}/gitlab-bot"
subject_token_source = "warden_entity"
```

Warden signs in to OpenBao as `wfe:root:<entity ID>`, the agent's entity. One OpenBao role serves
every agent, and OpenBao's policy, templated on the subject it verified, lets each agent read only
its own path. If a spec named another agent's path, OpenBao would refuse it. The same works with
HashiCorp Vault.

**Discovery needed no setup.** `list_roles` shows Claude the roles it holds, and their descriptions
say which ones need a person.

:::caution[Guardrails for a demo, not isolation]
Claude runs as you, on your machine, and `user-token.py` gives it the ID token of whoever signed in.
The settings in `workspace/` keep it away from the tokens in this folder and from the `warden`
command, but a dev server trusts anyone who can reach it. In production, the agent runs on its own
machine or pod, and the person's app sends their ID token with each request.
:::

## The same calls without Claude

In the third terminal, after step 3:

```bash
export WARDEN_ADDR=http://127.0.0.1:8600
export JWT=$(./agent-jwt.sh dev-agent)
GATEWAY=$WARDEN_ADDR/v1/gitlab/role

# As the bot: works, then refused by GitLab, since the bot's token can't read issues
curl -s -H "Authorization: Bearer $JWT" \
  "$GATEWAY/gitlab-ci-reader/gateway/api/v4/projects/team%2Fproject/pipelines" | jq -c '.[] | {id, status}'
curl -s -H "Authorization: Bearer $JWT" \
  "$GATEWAY/gitlab-ci-reader/gateway/api/v4/projects/team%2Fproject/issues"

# For the person signed in with ./sign-in.py: alice works, bob is refused by Warden
curl -s -X POST -H "Authorization: Bearer $(./user-token.py)" -H "X-Warden-Agent-Token: $JWT" \
  -H 'Content-Type: application/json' -d '{"title": "The test job is stuck in pending"}' \
  "$GATEWAY/gitlab-as-user/gateway/api/v4/projects/team%2Fproject/issues" | jq -c '{iid, author: .author.username}'

# For nobody: refused by Warden, with 401
curl -s -i -H "Authorization: Bearer $JWT" \
  "$GATEWAY/gitlab-as-user/gateway/api/v4/projects/team%2Fproject/pipelines" | grep -E '^HTTP|errors'
```

## If something stops working

- **`./sign-in.py` signs in the wrong person.** GitLab remembers who signed in last. Sign them out
  at `https://localhost:8929`, or open the address `./sign-in.py -no-browser` prints in a private
  window.
- **`The session has ended`.** Run `./sign-in.py` again.
- **The agent is refused with a message about its token.** Its JWT lasts an hour. Leave Claude, run
  `export JWT=$(../agent-jwt.sh dev-agent)`, and restart Claude.
- **You restarted Warden.** Its memory is gone. Run `warden login -role=warden-admin`, then
  `terraform apply`, with `TF_VAR_gitlab_admin_token` still set.
- **`502` from GitLab** for a minute after it starts: it is still starting.

## In production

- **The person's app** signs them in with the authorization code flow, as `sign-in.py` does, and
  sends their ID token with each request of the agent.
- **The administrator's token** belongs to a service account, not to `root`. Warden rotates it every
  `rotation_period` (a week here).
- **The agent's identity** comes from your platform, instead of `agent-jwt.sh`.
- **Warden's signing key** goes in a KMS, with a [signer](/configuration/signer/), and OpenBao
  reaches Warden over HTTPS.
- **Terraform itself** runs [from a pipeline](/configuration/terraform/pipeline/), with no stored
  secret.

## Clean up

Do this **before** you stop Warden, in the first terminal:

```bash
terraform destroy
docker compose down -v
rm -rf ca secrets .session.json agent.key agent.pub.pem audit.log
```

Then stop Warden with Ctrl-C.

[gitlab-tf]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/act-for-user/gitlab.tf
[openbao-tf]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/act-for-user/openbao.tf
[warden-tf]: https://github.com/stephnangue/warden-tuto/blob/main/gitlab/act-for-user/warden.tf
