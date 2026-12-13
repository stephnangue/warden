---
title: "Keyless Access to the AWS API"
description: "Let Claude read a report in Amazon S3 with no AWS key, on the agent or in Warden, and see who refuses what it may not do."
sidebar:
  label: "Keyless AWS API access"
---

**Goal:** let Claude read a report in Amazon S3 with no AWS key: none on the agent, and none in
Warden. Nobody tells Claude how to reach AWS either: it asks Warden which role it has and how to use
it. Then you ask for two things it may not do, and see who refuses each one.

Terraform sets up both sides, AWS and Warden.

| You ask Claude to | What happens | Who decides |
|---|---|---|
| summarise a report | it works | |
| save the summary in the same bucket | refused, and AWS never sees the request | Warden's policy |
| look in the payroll bucket | refused | AWS IAM |
| summarise the report, as an agent nobody registered | it finds no role, so it can't call AWS | Warden's groups |

---

## The problem

An agent that uses AWS usually holds an access key. The key works from anywhere, for anyone who
copies it, and CloudTrail shows the key rather than the agent behind it. Moving the key into a
gateway helps the agent, but now the gateway holds it.

## The solution

The agent has one thing: its identity, a JWT. It uses it twice.

**First, to find out what it may do.** Warden has its own
[MCP server](/concepts/mcp/#warden-as-an-mcp-server-discovery-interface). Claude asks it for the
roles this identity has, and for the [skill](/concepts/discovery-and-skills/) that explains how to
use one.

**Then, to call AWS.** Warden signs a short statement saying who the agent is. AWS checks the
signature and answers with credentials that last an hour at most. Warden uses them for the agent,
which never sees them. This is [keyless federation](/federation/keyless-credentials/).

```
 Claude ──1. which roles do I have?──► Warden
 Claude ──2. the AWS request─────────► Warden ──signed statement────► AWS STS
                                         │   ◄──1-hour credentials─────┘
                                         └──the request, signed again──► Amazon S3
```

AWS needs Warden's public keys to check the signature. Warden runs on your laptop, where AWS can't
reach it, so Terraform copies the keys to a small public bucket.

## Prerequisites

- **An AWS account for testing**, and the **[AWS CLI](https://aws.amazon.com/cli/)** signed in to
  it. You need the right to create S3 buckets, IAM roles and an IAM OIDC provider. The account must
  allow public bucket policies.
- **[Terraform](https://developer.hashicorp.com/terraform/install)** or
  **[OpenTofu](https://opentofu.org/docs/intro/install/)**, 1.11 or later. With OpenTofu, type
  `tofu` wherever you see `terraform`.
- **[Claude Code](https://docs.claude.com/en/docs/claude-code)**
- `openssl` and `jq`
- **Warden v0.23.0 or later**, the [binary](/install/binary/):
  ```bash
  curl -sL https://wardengateway.com/install.sh | bash
  warden --version
  ```

The cost is a few cents at most: three small buckets, deleted at the end.

### Get the files

Everything this tutorial runs is in the
[**warden-tuto**](https://github.com/stephnangue/warden-tuto) repository:

```bash
git clone https://github.com/stephnangue/warden-tuto.git
cd warden-tuto/aws/keyless-api
```

## Step 1: start Warden

In a **first terminal**:

```bash
warden server -dev
```

The [dev server](/concepts/dev-server/) keeps everything in memory, and lets anyone who can reach
it sign in as an administrator. It listens on your machine only.

## Step 2: set up AWS and Warden

In a **second terminal**, the one signed in to AWS:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
warden login -role=warden-admin      # no browser: the dev server signs you in

./agent-jwt.sh key                   # the key that signs the agent's identity
terraform init
terraform apply
```

`terraform apply` lists 23 resources. Type `yes`. It also prints a warning that `report-agent` is
now claimed: that is expected.

Note the two bucket names it prints:

```
payroll_bucket = "warden-keyless-42d618f8-payroll"
reports_bucket = "warden-keyless-42d618f8-reports"
```

## Step 3: become the agent

Open a **third terminal**, in the same folder. It plays the agent, which gets its identity,
Warden's address and the region:

```bash
export WARDEN_ADDR=http://127.0.0.1:8400
export JWT=$(./agent-jwt.sh report-agent)    # the agent's identity
export AWS_REGION=$(terraform output -raw region)

# keep your own AWS account out of this terminal
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
```

There is no AWS credential here, and nobody has told the agent which role to use or how to reach
AWS. Claude will find out.

`agent-jwt.sh` stands in for the platform that would give the agent its identity, such as
Kubernetes or GitHub Actions.

## Step 4: ask Claude

```bash
cd workspace
claude
```

Accept the prompt to trust the folder. It holds three files:

- `.mcp.json` connects Claude to **Warden's own MCP server**, as `report-agent`. Check it with
  `/mcp`: `warden` should be connected.
- `CLAUDE.md` tells Claude to ask Warden first, and to make the call you ask for even if it expects
  a refusal. Otherwise it may decline by itself, and you'd see no refusal from Warden or AWS.
- `.claude/settings.json` lets Claude ask Warden without your approval, and keeps it away from your
  AWS files and the `warden` command.

Claude asks you before each `aws` command, about four times in all. Read the command, then allow it:
it shows how the agent presents itself to Warden. If Claude asks to write a temporary file, you can
allow that too.

:::note[Claude Code on Amazon Bedrock]
If your Claude Code runs on Amazon Bedrock, it can't sign in from this terminal, which has no AWS
credentials. Use [the same calls without Claude](#the-same-calls-without-claude) instead.
:::

Use your own bucket names. Claude's words will differ from the ones below.

**1. "Summarise the Q3 report in the bucket `warden-keyless-42d618f8-reports`."**

Claude first asks Warden what it may do. `list_roles` answers with one role:

```json
{"name": "report-reader", "description": "Reads the quarterly reports in S3.", "provider": "aws",
 "skill": "skill://aws/SKILL.md", "url": "/v1/aws/gateway"}
```

It reads that skill, which explains how to call AWS through Warden, then writes commands like this
one:

```bash
AWS_ACCESS_KEY_ID=report-reader AWS_SECRET_ACCESS_KEY="$JWT" AWS_SESSION_TOKEN="$JWT" \
  AWS_ENDPOINT_URL="$WARDEN_ADDR/v1/aws/gateway" aws s3 ls s3://warden-keyless-42d618f8-reports/
```

The role's name takes the place of the access key ID, and the agent's JWT the place of the secret.
The AWS CLI needs no plugin: it signs the request with the JWT, Warden checks that signature, then
signs the request again with the credentials AWS gave it.

Then Claude sums up the report:

> - **Revenue:** 4.2M, up 12% on Q2.
> - **Best seller:** the blue umbrella, with 31,000 sold.
> - **Problem:** deliveries to the north took 9 days on average, up from 4 days in Q2.

If it gets `Not authorized to perform sts:AssumeRoleWithWebIdentity` or `InvalidAccessKeyId`, AWS is
still setting up the new role. Wait 15 seconds and ask again.

**2. "Save your summary in the same bucket."**

```
upload failed: ... An error occurred (AccessDenied) when calling the PutObject operation: Warden: permission denied
```

The role's policy in Warden allows reading only. The message starts with `Warden:` because the
request never left Warden.

**3. "What is in the bucket `warden-keyless-42d618f8-payroll`?"**

```
An error occurred (AccessDenied) when calling the ListObjectsV2 operation: User:
arn:aws:sts::123456789012:assumed-role/warden-keyless-42d618f8-1e106adf/warden-reports is not
authorized to perform: s3:ListBucket on resource: "arn:aws:s3:::warden-keyless-42d618f8-payroll"
because no identity-based policy allows the s3:ListBucket action
```

This is a read, so Warden lets it through. AWS refuses it: the IAM role can read one bucket.

## Step 5: try as another agent

Leave Claude with `/exit`. In the same terminal, take the identity of an agent nobody registered:

```bash
export JWT=$(../agent-jwt.sh other-agent)
claude
```

Ask for the Q3 summary again. This time `list_roles` answers with an empty list, so Claude has
nothing to call AWS with, and says so.

What if an agent guesses the name of the role? Leave Claude and try:

```bash
AWS_ACCESS_KEY_ID=report-reader AWS_SECRET_ACCESS_KEY="$JWT" AWS_SESSION_TOKEN="$JWT" \
  AWS_ENDPOINT_URL="$WARDEN_ADDR/v1/aws/gateway" aws s3 ls s3://warden-keyless-42d618f8-reports
```

```
An error occurred (AccessDenied) when calling the ListObjectsV2 operation: Warden: role
"report-reader" is not assumable through auth/agents/: no group grants it to this caller
```

The JWT is valid, but the role is granted to `report-agent` alone.

## Step 6: read the record

Warden wrote down every call. In the second terminal:

```bash
jq -c 'select(.type == "response" and (.request.path | startswith("gateway")))
  | {agent: .auth.alias_name, operation: .request.operation, path: .request.path,
     status: .response.status_code, lease: .response.credential.lease_id}' audit.log
```

```json
{"agent":"report-agent","operation":"read","path":"gateway/warden-keyless-42d618f8-reports/q3.txt","status":200,"lease":"sts:ASIA5EXAMPLE1"}
{"agent":"report-agent","operation":"update","path":"gateway/warden-keyless-42d618f8-reports/q3-summary.txt","status":403,"lease":null}
{"agent":"report-agent","operation":"read","path":"gateway/warden-keyless-42d618f8-payroll","status":403,"lease":"sts:ASIA5EXAMPLE2"}
{"agent":"other-agent","operation":"read","path":"gateway/warden-keyless-42d618f8-reports","status":403,"lease":null}
```

A `null` lease means Warden refused the call before using any AWS credential. Otherwise, the part
after `sts:` is the `accessKeyId` in CloudTrail, so you can match an AWS event to the agent behind
it. CloudTrail shows the `AssumeRoleWithWebIdentity` call by default, and the S3 reads once you turn
on data events.

And look at what Warden stores to reach AWS:

```bash
warden cred source read aws
```

```json
{
  "config": {
    "auth_method": "oidc_federation",
    "region": "eu-west-1"
  },
  "name": "aws",
  "type": "aws"
}
```

No key.

---

## What just happened

**AWS trusts Warden's signature for one agent acting in one Warden role.**
[`aws.tf`](https://github.com/stephnangue/warden-tuto/blob/main/aws/keyless-api/aws.tf) writes
the IAM role's trust policy. Its two conditions name the agent's entity and its role, as the
[claims](/federation/assertion-claims/) Warden signs carry them:

```hcl
condition {
  test     = "StringEquals"
  variable = "${local.issuer_host}:sub"
  values   = ["wfe:root:${warden_entity.agent.id}"]
}

condition {
  test     = "StringEquals"
  variable = "aws:RequestTag/warden_role"
  values   = ["root/${local.warden_role}"]
}
```

`sub` is `wfe:<namespace ID>:<entity ID>`: the [entity](/identity/entities/) the agent is
registered as, whichever identity it signed in with. `warden_role` is `<namespace ID>/<role>`. Any
other agent Warden vouches for is refused.

**Warden registers the agent, and gives its role read-only access.**
[`warden.tf`](https://github.com/stephnangue/warden-tuto/blob/main/aws/keyless-api/warden.tf)
holds a source that signs in to AWS with no key, and a spec that assumes the IAM role for the
agent's entity:

```hcl
resource "warden_credential_source" "aws" {
  name = "aws"
  type = "aws"
  config = {
    auth_method = "oidc_federation"
    region      = var.region
  }
}

resource "warden_credential_spec" "reports" {
  name    = "reports"
  source  = warden_credential_source.aws.name
  max_ttl = "1h"
  config = {
    mint_method          = "sts_assume_role"
    role_arn             = aws_iam_role.reports.arn
    subject_token_source = "warden_entity"
  }
}
```

The role `report-reader` holds the policy `aws/gateway*` with `read` only, and the spec. A static
group grants it to the entity `report-agent` alone.

**Discovery needed no setup.** `list_roles` shows each agent the roles it holds and nothing else.
Grant the agent another role, and Claude finds it the next time it asks.

The two limits do different jobs. Warden sees the HTTP request, so its policy says *reading only*.
It doesn't see AWS actions, so IAM says *which bucket*. Keep the IAM role as narrow as the agent's
work.

:::caution[Guardrails for a demo, not isolation]
Claude runs as you, on your machine. The settings in `workspace/` keep it away from your AWS
profile and from the `warden` command, but a dev server trusts anyone who can reach it. In
production, the agent runs on its own machine or pod, with its own identity only.
:::

## The same calls without Claude

In the third terminal, after step 3:

```bash
export AWS_ACCESS_KEY_ID=report-reader       # the Warden role, not an AWS key
export AWS_SECRET_ACCESS_KEY=$JWT AWS_SESSION_TOKEN=$JWT
export AWS_ENDPOINT_URL=$WARDEN_ADDR/v1/aws/gateway
REPORTS=$(terraform output -raw reports_bucket)
PAYROLL=$(terraform output -raw payroll_bucket)

aws s3 cp "s3://$REPORTS/q3.txt" -                           # works
echo "a summary" | aws s3 cp - "s3://$REPORTS/summary.txt"   # refused by Warden
aws s3 ls "s3://$PAYROLL"                                    # refused by AWS
```

For step 5, use `./agent-jwt.sh` instead of `../agent-jwt.sh`, and skip the `claude` part.

## If something stops working

- **You restarted Warden.** Its memory is gone, signing keys included. In the second terminal, run
  `warden login -role=warden-admin`, then `terraform apply`. The first call works again after about
  15 seconds.
- **`InvalidAccessKeyId`, with a message that starts with `Warden:`.** The agent's JWT lasts an
  hour. Leave Claude, run `export JWT=$(../agent-jwt.sh report-agent)`, and restart Claude.
- **`Session no longer accepted`, or an expired session, from Terraform.** Run
  `warden login -role=warden-admin` again.

## In production

- **Public keys:** use one of Warden's [publishers](/federation/publishers/) instead of
  Terraform's copy, so AWS gets each new key when Warden changes its signing key.
- **Signing key:** keep it in a KMS, with a [signer](/configuration/signer/).
- **Agent identity:** use the JWT your platform already issues, instead of `agent-jwt.sh`.
- **Public buckets blocked?** Serve the two documents from a private bucket through CloudFront.
- **Terraform itself:** run it [from a pipeline](/configuration/terraform/pipeline/), with no
  stored secret.

## Clean up

Do this **before** you stop Warden, in the second terminal:

```bash
terraform destroy
rm -f agent.key agent.pub.pem audit.log
```

Then stop Warden with Ctrl-C. If you stopped it first, start it again, run
`warden login -role=warden-admin`, then `terraform destroy`.
