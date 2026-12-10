## Warden v0.23.0-rc.1

**This is a release candidate. Do not run it in production.** It carries everything planned for v0.23.0, so you can try it before the release. The full notes, the changelog and the upgrade guide come with v0.23.0. Report what breaks at https://github.com/stephnangue/warden/issues.

v0.23.0 is the **no root token** release. A new cluster initializes itself from a **`bootstrap` block** in its server config, and you sign in as yourself. A root token minted by hand can now be revoked, and dev mode no longer mints one.

### Try it

```bash
docker run --rm --name warden-playground -p 127.0.0.1:8400:8400 \
  ghcr.io/stephnangue/warden:v0.23.0-rc.1 -dev-playground
```

Then sign in with `warden login`. Dev mode serves its own identity provider and signs you in without a browser. `-dev-root-token` is gone.

The Helm chart is `0.4.0-rc.1`. Helm skips a release candidate unless you name its version:

```bash
helm install warden oci://ghcr.io/stephnangue/charts/warden --version 0.4.0-rc.1 -f values.yaml
```

### What's new

- **The `bootstrap` block.** The server config declares the auth mounts, groups and roles a cluster starts with. The active node applies the block every time it takes over, and a new cluster initializes itself with no root token. `warden operator init` is no longer needed.
- **Revoke the root token.** Sign in through a group that grants `warden-admin` or `warden-root`, then run `warden operator root-token revoke`. `warden operator root-token status` tells you whether one is left.
- **The `warden-root` role.** Only a group the bootstrap block declares can grant it, for seven days at most.
- **Tickets bound to a key.** `warden login` keeps a key per sign-in and signs every request with it (DPoP), and the `oidc` auth method binds the tickets it issues to that key by default. A role can be set to `key_proof_only`, so it is granted only to a credential that proves its key.
- **MFA for people.** The `oidc` auth method takes `mfa_options`.
- **PebbleDB storage** for a single node, and a chart that installs one pod on it.
- **GitLab fine-grained personal access tokens**, and tokens minted for the verified user of a request.
- **Google Workspace**: the new `gws` provider, through domain-wide delegation.
- **`warden_entity`** in the assertions Warden signs, and cached credentials scoped to the caller's entity.
- **The Go API client is a module of its own**: `github.com/stephnangue/warden/api@v0.23.0-rc.1`. Responses carry the warnings a request raised. The upcoming [Terraform provider](https://github.com/WardenGateway/terraform-provider-warden) is built on it; its first release candidate follows this one.
- **Faster audit**: entries are encoded without reflection, redacted as they are written, and flushed to their file in one write.

### Deprecated

Both go in the next release.

- **Manual init and the root token it mints.** To leave it behind: declare a `bootstrap` block, sign in through it, then run `warden operator root-token revoke`.
- **The Shamir seal**, which a server uses when its config has no `seal` block. A Shamir cluster never unseals: Warden has no unseal call. Declare an auto-unseal `seal` (`static`, `transit` or a cloud KMS) on a new cluster. Changing the seal of an existing cluster is not supported.

### Breaking changes

- **Policies:** a deny applies on every path it matches, and beats a more specific grant. A condition gates only its own stanza. An MCP denied list can't be re-allowed by another contract.
- **`warden_role`** in the assertions Warden signs is now `<namespace ID>/<role>`.
- **The operator roles** `warden-admin`, `warden-provider-admin` and `warden-security-admin` need a key proof (DPoP) when granted to a ticket.
- **A namespace's `auto_auth_path`** moves from its `custom_metadata` to `sys/identity/config`. A value that names a valid auth mount is moved for you at unseal.

### Behavior changes

- New auth mounts' accessors are `auth_<type>_<hex>`; existing ones are kept.
- `role` and `gateway` are reserved names, and a gateway path matches only the whole `gateway` segment.
- A JSON body that repeats a key is refused, and so is a forwarded request that carries one field in both its URL and its body.
- Creating a namespace that exists answers `409`; updating one that doesn't exist answers `404`.
- Dev mode refuses `-dev-root-token`.

### Before you upgrade

**Postgres now reads `ha_table`**, which was ignored: every cluster locked in `warden_ha_locks`. If your config sets `ha_table` to another name, remove it before you upgrade, or stop every node and then upgrade. During a rolling upgrade, old and new nodes would lock in different tables.

### Verify this release

The checksums, images and chart are signed with keyless cosign (v3.1.6 or later) and carry build provenance:

```bash
ID=https://github.com/stephnangue/warden/.github/workflows/release.yml@refs/tags/v0.23.0-rc.1
ISS=https://token.actions.githubusercontent.com

cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
shasum -a 256 -c checksums.txt --ignore-missing

cosign verify ghcr.io/stephnangue/warden:v0.23.0-rc.1 \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
gh attestation verify oci://ghcr.io/stephnangue/warden:v0.23.0-rc.1 -R stephnangue/warden

cosign verify ghcr.io/stephnangue/charts/warden:0.4.0-rc.1 \
  --certificate-identity "$ID" --certificate-oidc-issuer "$ISS"
```
