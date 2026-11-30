# The smoke test's bootstrap block body, passed with
# --set-file bootstrap.hcl=deploy/helm/warden/ci/smoke-bootstrap.hcl.
#
# A client certificate, CN=smoke, signed by the smoke CA, reads as
# warden-viewer, checked through the cert mount root's auto_auth_path names.
# No IdP: preflight refuses a group trusting an oidc mount whose IdP is
# reached over plain http other than loopback, and a certificate needs none.
# The CA comes from bootstrap.files (name client-ca).
auto_auth_path = "auth/smoke/"

auth "cert" "smoke" {
  config = { trusted_ca_pem = "file:///bootstrap/client-ca/ca.crt" }
}

group "smoke-viewers" {
  roles = ["warden-viewer"]
  rules = [{ mount = ["auth/smoke/"], cn = ["smoke"] }]
}
