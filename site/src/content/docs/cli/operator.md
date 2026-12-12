---
title: "operator"
updated: v0.23
---

Administrative operations on a Warden server: check or revoke the root token, and initialize
a server by hand, which is deprecated.

## Usage

```text
warden operator <subcommand> [options]
```

Global flags apply — see the [CLI overview](/cli/#global-flags).

| Subcommand | What it does |
|---|---|
| [`root-token status`](#operator-root-token) | Says whether a root token exists. |
| [`root-token revoke`](#operator-root-token) | Revokes it. |
| [`init`](#operator-init) | Initializes a server by hand. **Deprecated.** |

## `operator root-token`

A cluster that was started with `operator init` has a root token that never expires. These
commands end it. [Operator access](/operate/operator-access/#leave-the-root-token-behind) has
the whole path, from the other way in to the revocation.

**Examples:**

```bash
unset WARDEN_TOKEN
warden login

# Is there one?
warden -role=warden-viewer operator root-token status

# Revoke it
warden -role=warden-admin operator root-token revoke

# In a script
warden -role=warden-admin operator root-token revoke -force -o json
```

- **Revoking takes `warden-admin` or `warden-root`**, and the root token itself is refused.
  So the token is dropped only by someone who has shown that another way in works.
- **It asks for confirmation.** `-force` skips the question, and is required when the input is
  not a terminal.
- **It is safe to run twice.** A server whose configuration holds a
  [`bootstrap` block](/configuration/bootstrap/) never mints another one.

## `operator init`

:::caution[Deprecated, removed in v0.24.0]
Declare a [`bootstrap` block](/configuration/bootstrap/) instead: the server then initializes
itself and mints no root token. A server that has the block refuses `init`.
:::

Initialize a new server by hand. It prints the **root token** and the recovery keys once, and
never again.

**Usage:** `warden operator init [options]`

**Examples:**

```bash
warden operator init

# Machine-readable output
warden operator init -o json
```

**Flags:**

| Flag | Default | Description |
|---|---|---|
| `--recovery-shares` | `5` | Number of recovery key shares. |
| `--recovery-threshold` | `3` | Recovery shares required. |
| `--recovery-pgp-keys` | *(none)* | PGP keys to encrypt the recovery keys. |
| `--root-token-pgp-key` | *(none)* | PGP public key to encrypt the root token. |
| `--stored-shares` | `0` | Shares to store. |
| `--secret-shares` | `5` | Unseal key shares, with the deprecated [Shamir seal](/configuration/seal/shamir/) only. |
| `--secret-threshold` | `3` | Unseal shares required, with the Shamir seal only. |
| `--pgp-keys` | *(none)* | PGP public keys (base64 or `keybase:user`) to encrypt the unseal keys, with the Shamir seal only. |

Use the printed token only to set up another way in, then revoke it:

```bash
export WARDEN_TOKEN=<root-token>
warden status
```

## See Also

- [Operator access](/operate/operator-access/) — who can get in, and what to do when nobody can.
- [Bootstrap](/configuration/bootstrap/) — the block that replaces `init`.
- [Seal / Unseal](/concepts/seal-unseal/) — the seal model.
- [`warden status`](/cli/status/) — check initialization and seal state.
- [CLI overview](/cli/) — global flags, output formats, exit codes.
