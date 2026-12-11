---
title: "Seal"
updated: v0.23
---

> Server config stanza: `seal "<type>"`

The `seal` stanza selects the mechanism that guards the barrier's **root key** —
the master key that unlocks everything Warden persists. Declare an **auto-unseal** seal, any
type below but `shamir`: a node then decrypts its root key at each start, with no human in
the loop. See [Seal and Unseal](/concepts/seal-unseal/) for the barrier model
and initialization.

:::caution[Choose it before the first start]
The seal of a running cluster can't be changed. With no `seal` stanza the server uses the
deprecated [`shamir`](/configuration/seal/shamir/) seal, which never unseals after a restart.
:::

```hcl
seal "awskms" {
  region     = "us-east-1"
  kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/<id>"
}
```

## Seal types

| Type | Backing service | Auto-unseal |
|------|-----------------|-------------|
| [`awskms`](/configuration/seal/awskms/) | AWS KMS | yes |
| [`azurekeyvault`](/configuration/seal/azurekeyvault/) | Azure Key Vault | yes |
| [`gcpckms`](/configuration/seal/gcpkms/) | Google Cloud KMS | yes |
| [`transit`](/configuration/seal/transit/) | Vault / OpenBao Transit | yes |
| [`ocikms`](/configuration/seal/ocikms/) | Oracle Cloud KMS | yes |
| [`kmip`](/configuration/seal/kmip/) | KMIP server | yes |
| [`static`](/configuration/seal/static/) | A key from a file or the environment | yes |
| [`shamir`](/configuration/seal/shamir/) | Shamir secret sharing. Deprecated, removed in v0.24.0 | no |

To keep the root key's wrapping key in an HSM, use the
[`transit`](/configuration/seal/transit/#a-key-held-in-an-hsm) seal against a Transit
key backed by the HSM. There is no PKCS#11 seal: a `seal "pkcs11"` stanza fails at
startup.

## Credentials

Where a seal needs a credential, such as a token or a client secret, give a
[reference](/configuration/#secrets) instead of the value:

```hcl
seal "transit" {
  address    = "https://kms.example.com:8200"
  token      = "env://WARDEN_SEAL_TOKEN"
  key_name   = "warden-unseal"
  mount_path = "transit/"
}
```

A variable that isn't set, a missing file and an empty one stop the start, and the message
names them. In a cluster, give every node the same seal.

## See Also

- [Seal and Unseal](/concepts/seal-unseal/) — the barrier, initialization, and why auto-unseal matters.
- [High Availability](/concepts/high-availability/) — why an unattended cluster needs auto-unseal.
- [Storage](/configuration/storage/) — the backend the barrier encrypts into.
