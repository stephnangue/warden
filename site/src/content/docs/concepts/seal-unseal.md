---
title: "Seal and Unseal"
updated: v0.23
---

Everything Warden persists is encrypted at rest behind a **barrier**. When Warden
is **sealed**, the key that decrypts that storage is not in memory — the data on
disk is unreadable, even to Warden itself. **Unsealing** is the act of
reconstructing that key in memory so the server can operate. A freshly started or
restarted Warden begins sealed and must be unsealed before it serves any request.

## The Barrier

The barrier is envelope encryption in three layers:

```
seal  ──protects──▶  root key  ──encrypts──▶  keyring  ──encrypts──▶  storage
```

- **Storage** — every value written to the backend is encrypted with the active
  data-encryption key.
- **The keyring** — the set of data-encryption keys. Rotating the keyring adds a
  new active key while keeping old keys to decrypt historical data; the keyring
  itself is encrypted by the root key.
- **The root key** — the master key that unlocks the keyring. It is never stored
  in the clear; it is protected by the **seal**.

Unsealing is therefore "obtain the root key, decrypt the keyring, and the barrier
is open." Sealing is the reverse: the root key (and keyring) are wiped from
memory, and storage goes dark again.

## Sealed vs. Unsealed

While **sealed**, the root key is absent and every barrier operation fails with
*"Warden is sealed."* No auth methods, provider mounts, or token operations work;
only a few read-only endpoints — seal status and init status — respond. While
**unsealed**, the root key lives in memory and the server operates normally.

Check the state at any time:

```bash
warden status              # exit 0 = unsealed, non-zero = sealed/uninitialized
```

backed by the `sys/seal-status` endpoint, which reports `sealed`, `initialized`,
and `ha_enabled`.

## The Seal

The **seal** is the mechanism that guards the root key. For any real deployment
Warden runs with an **auto-unseal** seal: the root key is stored encrypted by an
external **key-management service or HSM**, and at startup Warden asks that
service to decrypt it — no human in the loop. A restarted node recovers on its
own. The one exception is the deprecated [`shamir`](#the-shamir-seal) seal, which a server
uses when no seal stanza is configured.

The server drives this at boot in a retry loop: it repeatedly asks its configured
seal for the stored root key until the KMS responds, then opens the barrier. A
KMS that is briefly unreachable just delays unseal; the node keeps trying rather
than failing.

> **Choose the seal before the first start.** The seal of a running cluster can't be
> changed. Its key can be rotated, at the KMS or in the [`static`](/configuration/seal/static/)
> stanza.

Supported seal types (the `type` label of the [seal stanza](#configuring-the-seal)):

| `type` | Backing service |
|--------|-----------------|
| `transit` | A Vault/OpenBao Transit mount, whose key an HSM can back ([A key held in an HSM](/configuration/seal/transit/#a-key-held-in-an-hsm)) |
| `awskms` | AWS KMS |
| `gcpckms` | Google Cloud KMS |
| `azurekeyvault` | Azure Key Vault |
| `ocikms` | Oracle Cloud KMS |
| `kmip` | A KMIP server |
| `static` | A key you keep yourself, read from a file or the environment (`current_key` / `current_key_id`, with optional `previous_*` for rotation) |
| `shamir` | Shamir secret sharing. Deprecated — see below |

## Initialization

A new cluster is **initialized once**: the root key is generated, encrypted by the seal and
stored, and the barrier is set up.

With a [`bootstrap` block](/configuration/bootstrap/) in its configuration, a server does this
by itself at its first start. Nobody runs a command, and it mints no root token and no
recovery key. The block says who may operate Warden, and they sign in. In a cluster, one node
initializes the storage and the others join it, whatever the order they start in.

Without the block, the server waits for someone to run
[`warden operator init`](/cli/operator/#operator-init), which prints a
[root token](/identity/tokens/#the-root-token) and recovery keys. This is **deprecated**, and
v0.24.0 removes it.

## The Shamir Seal

`shamir` is what a server uses when its configuration declares no `seal` stanza. It is
**deprecated**, and v0.24.0 refuses to start without a `seal` stanza.

It splits the root key into shares for several people to hold, but Warden has no call that
takes the shares back. A server on this seal stays sealed after its first restart. See
[Shamir](/configuration/seal/shamir/) for how to leave it.

## Sealing

Sealing wipes the root key and keyring from memory; the server returns to the
sealed state and storage is unreadable until the next unseal. Warden seals itself
on shutdown and on a fatal error during unseal, so a failed startup never leaves
the barrier half-open. To keep a node sealed, stop it: with an auto-unseal seal, a restart
opens it again.

## Configuring the Seal

The seal is declared in the server's HCL configuration with a `seal "<type>"`
stanza. For example, AWS KMS:

```hcl
seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/<id>"
}
```

Each type takes its own connection and credential keys (endpoints, key
identifiers, TLS material). For every
seal type and its keys, see [Configuration → Seal](/configuration/seal/).

## Dev Mode

The [dev server](/concepts/dev-server/) sidesteps all of this. It uses an in-memory test
seal and **auto-initializes and auto-unseals** on startup, with no unseal key to keep
and no root token. Everything lives in memory and is lost on restart — which is
exactly why dev mode is never for production.

## See Also

- [Storage](/concepts/storage/) — the backend the barrier encrypts.
- [High Availability](/concepts/high-availability/) — why auto-unseal matters for a cluster.
- [Bootstrap](/configuration/bootstrap/) — the block a new cluster initializes itself from.
- [Operator access](/operate/operator-access/) — leaving the root token behind.
- [Dev Server](/concepts/dev-server/) — auto-init and auto-unseal for local work.
