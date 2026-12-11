---
title: "Static Seal"
updated: v0.23
---

> `seal "static"`

A `static` seal wraps the root key with a key that you keep yourself. It unseals at each
start like the KMS types, but the key is on the same machine as Warden. Use it for a server
of your own, or where no external KMS is available.

```hcl
seal "static" {
  current_key_id = "1"
  current_key    = "env://WARDEN_STATIC_SEAL_KEY"
}
```

Make the key once, and keep a copy somewhere else. Without it, the data can't be read again:

```bash
openssl rand -hex 32
```

The key can come from a file instead, with `current_key = "file:///seal/key"`:

```bash
openssl rand -out key 32
```

A key file is read byte for byte, so it must not end with a line break. The command above
adds none. A key is 32 bytes: raw, or written in hex or base64.

To rotate it, move the old values to `previous_key` and `previous_key_id`, set a new
`current_key` with another `current_key_id`, and restart. Warden encrypts its stored keys
again under the new one.

## Parameters

| Key | Default | Description |
|-----|---------|-------------|
| `current_key` | *(required)* | The current wrapping key: an `env://` or `file://` reference. |
| `current_key_id` | *(required)* | Identifier for the current key. |
| `previous_key` | *(none)* | The prior wrapping key, kept for rotation. |
| `previous_key_id` | *(none)* | Identifier for the prior key. |

## See Also

- [Run Warden on Docker](/deploy/docker/) — a server on this seal, from start to backup.
- [Seal and Unseal](/concepts/seal-unseal/) — the barrier model and initialization.
- [Seal configuration](/configuration/seal/) — the other seal types.
