---
title: "Run Warden with no root token"
description: "Warden v0.23.0 lets a cluster start with no root token: the server's configuration says who may operate it, people sign in as themselves with a ticket bound to a key, and emergency access ends by itself."
publishDate: 2026-12-12
tags: [release, operators, bootstrap]
---

Most secrets systems begin the same way. You initialize the cluster, it prints a root
token, and that token can do anything, for ever, for whoever holds it. The audit log
records `root`, with no name. So the token goes into a password manager or a CI secret,
someone copies it to fix an outage at night, and a year later nobody knows how many
copies exist.

Warden v0.22.0 made every agent answer to a team. v0.23.0 does the same for the people
who run Warden: a new cluster starts with no root token, operators sign in as
themselves, and the root token of an older cluster can be revoked.

## Say who operates Warden, in the server's configuration

A new `bootstrap` block in the server's configuration declares the auth mounts that
operators come in through, and the groups that grant them Warden's built-in roles:

```hcl
bootstrap {
  auth "oidc" "operators" {
    config = {
      oidc_discovery_url    = "https://login.example.com"
      client_id             = "warden"
      client_auth           = "none"
      allowed_redirect_uris = ["http://localhost/oidc/callback"]
      facts                 = { groups = "idp_groups" }
    }
  }

  group "platform-admins" {
    description = "The platform team administers Warden"
    roles       = ["warden-admin"]
    rules       = [{ mount = ["auth/operators/"], idp_groups = ["platform"] }]
  }
}
```

With the block, a new cluster initializes itself at its first start. It mints no root
token and prints no unseal key, so there is nothing to store or lose. Warden applies the
block every time a node becomes active, and the API refuses to change or delete what it
declares, whoever asks. The grant that makes someone an administrator can't be removed
by an administrator, nor by whoever steals their sign-in. To change it, edit the file
and restart.

Check the file before a start, in CI if you like. The check needs no storage, no network
and no secret, and prints every mistake at once:

```bash
warden server --config=warden.hcl -validate-config
```

The same block works on one node and on ten, and people without an identity provider
can come in with a client certificate instead. [Set up your first
server](/deploy/) walks through four setups, from a laptop to a cluster that a pipeline
manages.

## Sign in as yourself

```bash
warden login
```

The identity provider's groups decide which roles you hold, and the audit log names you,
not `root`. The ticket Warden gives you is bound to a key that the CLI keeps for that
sign-in, and every request carries a proof made with it. A ticket copied from your
machine is refused without the key. A role can be marked `key_proof_only`, so it is
granted only to a caller who proves its key, and an `oidc` mount can
[require MFA](/auth-methods/oidc/#require-mfa), and a recent one.

## Leave the root token behind

A cluster that was started with `warden operator init` still has its root token. Add a
`bootstrap` block on a mount path of its own, restart the nodes one at a time, sign in
through it, and revoke the token:

```bash
unset WARDEN_TOKEN
warden login -path=operators -role=warden-admin
warden operator root-token revoke
warden operator root-token status
```

The root token can't revoke itself. Only someone granted `warden-admin` or
`warden-root` can, so nobody drops it before another way in works.
[Operator access](/operate/operator-access/#leave-the-root-token-behind) has the steps.

## When nobody can get in

Someone deletes the identity provider's application, or a policy denies everyone. The
answer used to be the root token. Now it is `warden-root`, a role that only a group of
the `bootstrap` block can grant, for seven days at most:

| | `warden-admin` | `warden-root` | The root token |
|---|---|---|---|
| For | every day | emergencies | nothing any more |
| How long | while a group grants it | 7 days at most, then it ends by itself | until it is revoked |
| What can refuse it | a policy that denies | no policy | no policy |
| In the audit log | the person | the person | `root`, with no name |

The group carries its own end date, so the emergency access ends even if nobody
remembers to take it back. [Get back in](/operate/operator-access/#get-back-in) covers
the cases, a cluster with no identity provider included.

## Dev mode, too

The dev server no longer mints a root token either. It serves an identity provider of
its own, and `warden login` signs you in at once, with no browser:

```bash
docker run --rm -p 127.0.0.1:8400:8400 \
  ghcr.io/stephnangue/warden:latest -dev
export WARDEN_ADDR='http://127.0.0.1:8400'
warden login
```

No flag sets a root token any more, and the [playground](/getting-started/) signs you in
the same way.

## The rest of the release

- **Google Workspace**: agents reach Gmail, Drive, Calendar and the rest as the person
  they act for, with no service account key. See [Google
  Workspace](/provider-backends/gws/).
- **GitLab**: fine-grained personal access tokens, also minted for the person a request
  acts for, and `team%2Fproject` paths kept as sent. That work began as the project's
  first outside contribution. Thank you, [superbiche](https://github.com/superbiche).
- **`warden_entity`**: an agent is one subject at the upstream, however it signs in.
- **Storage with no database**: PebbleDB keeps a single node's data on a local disk, and
  the Helm chart can install one pod on it.
- **Faster audit**: recording a gateway request takes about 2.3 µs, down from 12.5 µs.
- **A Go client module**, `github.com/stephnangue/warden/api`. The Terraform provider is
  built on it, and its version 0.1.0 follows this release.
- **Signed releases**, with SBOMs and build provenance.
- **Deprecated**: manual init and the root token it mints, and the Shamir seal. v0.24.0
  removes both.
- **Three breaking changes**: a policy `deny` applies on every path it matches;
  `warden_role` in the assertions Warden signs names its namespace; and every `oidc`
  mount binds its tickets to a key. Read the upgrade guide before you upgrade.

## Read next

- [Set up your first server](/deploy/): four setups, none with a root token.
- [Bootstrap](/configuration/bootstrap/): every setting of the block.
- [Operator access](/operate/operator-access/): leave the root token behind, and get back
  in.
- [Upgrading from v0.22.0](/upgrade/from-v0-22/).
- [Release notes](https://github.com/stephnangue/warden/releases/tag/v0.23.0).
