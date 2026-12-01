
# Test operations against a dev server (./warden server -dev), as its
# warden-admin: dev mode signs you in at once, with no browser.

export WARDEN_ADDR=http://127.0.0.1:8400
./warden login

# test namespace management 

./warden namespace list
./warden namespace create test
./warden namespace read test
./warden namespace update test --metadata=env=dev --metadata=team=devops
./warden namespace delete test -f

./warden write sys/namespaces/child
./warden list sys/namespaces
./warden read sys/namespaces/child
./warden write sys/namespaces/child custom_metadata='{"env":"dev","team":"devops"}'
./warden delete sys/namespaces/child -f

# test policy management

./warden policy write auth-admin - <<EOF
path "sys/auth/*" {
  capabilities = ["read", "delete", "create", "update", "sudo"]
}

path "sys/auth" {
  capabilities = ["list"]
}
EOF
./warden policy write auth-reader - <<EOF
    path "sys/auth" {
        capabilities = ["list"]
    }
EOF
./warden policy write admin-policy - <<EOF
path "sys/auth/*" {
  capabilities = ["read", "delete", "create", "update", "sudo"]
}
path "sys/auth" {
  capabilities = ["list"]
}
path "auth/*" {
  capabilities = ["read", "delete", "create", "update"]
}
path "sys/namespaces/*" {
  capabilities = ["read", "delete", "create", "update"]
}
path "sys/namespaces" {
  capabilities = ["list"]
}
path "sys/providers/*" {
  capabilities = ["read", "delete", "create", "update"]
}
path "sys/providers" {
  capabilities = ["list"]
}
path "aws/config" {
  capabilities = ["read", "delete", "create", "update", "list"]
}
path "sys/cred/*" {
  capabilities = ["read", "delete", "create", "update", "list", "sudo"]
}
path "sys/policies/*" {
  capabilities = ["read", "delete", "create", "update", "list"]
}
EOF
./warden policy write reader-policy - <<EOF
path "sys/auth/*" {
  capabilities = ["read", "sudo"]
}
path "sys/auth" {
  capabilities = ["list"]
}
path "sys/providers/*" {
  capabilities = ["read"]
}
path "sys/providers" {
  capabilities = ["list"]
}
path "sys/cred/*" {
  capabilities = ["read", "list", "sudo"]
}
path "sys/policy/*" {
  capabilities = ["read", "list"]
}
EOF
./warden policy write aws-streaming - <<EOF
path "aws/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF
./warden policy list
./warden policy read auth-admin
./warden policy delete auth-admin -f

# test credential source management

./warden cred source create vault \
  --type hvault \
  --config vault_address=http://127.0.0.1:8200 \
  --config auth_method=approle \
  --config role_id=c0ae884e-b55e-1736-3710-bb1d88d76182 \
  --config secret_id=e0b8f9b8-6b32-5478-9a73-196e50734c2f \
  --config approle_mount=warden_approle 
./warden cred source list
./warden cred source read vault
./warden cred source update vault --config secret_id=e0b8f9b8-6b32-5478-9a73-196e50734c2f
./warden cred source delete -f

# test credential spec management

./warden cred spec create aws_local \
  --type aws_access_keys \
  --source local \
  --config access_key_id=test \
  --config secret_access_key=test
./warden cred spec create aws_static \
  --type aws_access_keys \
  --source vault \
  --config mint_method=static_aws \
  --config kv2_mount=kv_static_secret \
  --config secret_path=aws/prod
./warden cred spec create aws_dynamic \
  --type aws_access_keys \
  --source vault \
  --config mint_method=dynamic_aws \
  --config aws_mount=aws \
  --config role_name=terraform \
  --config ttl=900s \
  --config role_session_name=warden \
  --config role_arn=arn:aws:iam::905418489750:role/terraform-role-warden \
  --min-ttl 600s \
  --max-ttl 8h
./warden cred spec read aws_test
./warden cred spec list
./warden cred spec delete aws_test -f
./warden cred spec update aws_local \
  --config access_key_id=test123
./warden cred spec update aws_dynamic \
  --max-ttl 8h

# test auth methods managment

# The jwt mount admits a caller (issuer, audience, token TTL); roles name what
# a caller may do; a virtual group grants roles to the callers its rules match.
# Hydra tokens must carry the "warden" audience (request it with audience=warden).

./warden auth enable --type=jwt --description="jwt test auth method"
./warden write auth/jwt/config \
    jwks_url=http://localhost:4444/.well-known/jwks.json \
    bound_issuer=http://localhost:4444 \
    bound_audiences=warden \
    user_claim=sub \
    token_ttl=1h
./warden read auth/jwt/config
./warden auth enable --type=jwt test-jwt --description="test auth method"
./warden write auth/test-jwt/config \
    jwks_url=http://localhost:4444/.well-known/jwks.json \
    bound_audiences=warden
./warden read auth/test-jwt/config
./warden auth disable test-jwt

./warden role create admin -json '{
    "policies": ["admin-policy", "auth-admin"]
  }'
./warden role create reader -json '{
    "policies": ["reader-policy"]
  }'
./warden role create aws-streamer -json '{
    "policies": ["aws-streaming"],
    "cred_spec_name": "aws_local"
  }'
./warden role create aws-kv -json '{
    "policies": ["aws-streaming"],
    "cred_spec_name": "aws_static"
  }'
./warden role create aws-dynamic -json '{
    "policies": ["aws-streaming"],
    "cred_spec_name": "aws_dynamic"
  }'
./warden identity group create hydra-clients -json '{
    "type": "virtual",
    "description": "Callers holding a Hydra token",
    "roles": ["admin", "reader", "aws-streamer", "aws-kv", "aws-dynamic"],
    "rules": [
      {
        "mount": ["auth/jwt/"],
        "iss": ["http://localhost:4444"]
      }
    ]
  }'
./warden role list
./warden role read admin
./warden role read reader
./warden role delete reader -f
./warden identity group read hydra-clients

# test providers management

./warden provider list
./warden provider enable --type=aws --description="aws provider"
./warden provider read aws
./warden write aws/config proxy_domains="localhost,warden"
./warden read aws/config
./warden provider disable aws

# test legacy streaming 

# test transparent streaming

# test in chid namespace

./warden namespace create PROD
./warden namespace create SEC -n PROD
./warden -n PROD/SEC policy write aws-streaming - <<EOF
path "aws/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF
./warden -n PROD/SEC cred source create vault \
  --type hvault \
  --config vault_address=http://127.0.0.1:8200 \
  --config auth_method=approle \
  --config role_id=c0ae884e-b55e-1736-3710-bb1d88d76182 \
  --config secret_id=e0b8f9b8-6b32-5478-9a73-196e50734c2f \
  --config approle_mount=warden_approle

./warden -n PROD/SEC cred spec create aws_local \
  --type aws_access_keys \
  --source local \
  --config access_key_id=test \
  --config secret_access_key=test
./warden -n PROD/SEC cred spec create aws_static \
  --type aws_access_keys \
  --source vault \
  --config mint_method=static_aws \
  --config kv2_mount=kv_static_secret \
  --config secret_path=aws/prod
./warden -n PROD/SEC cred spec create aws_dynamic \
  --type aws_access_keys \
  --source vault \
  --config mint_method=dynamic_aws \
  --config aws_mount=aws \
  --config role_name=terraform \
  --config ttl=900s \
  --config role_session_name=warden \
  --config role_arn=arn:aws:iam::905418489750:role/terraform-role-warden \
  --min-ttl 600s \
  --max-ttl 8h

./warden -n PROD/SEC auth enable --type=jwt --description="jwt test auth method"
./warden -n PROD/SEC write auth/jwt/config \
    jwks_url=http://localhost:4444/.well-known/jwks.json \
    bound_issuer=http://localhost:4444 \
    bound_audiences=warden \
    user_claim=sub \
    token_ttl=1h

./warden -n PROD/SEC role create aws-streamer -json '{
    "policies": ["aws-streaming"],
    "cred_spec_name": "aws_local"
  }'
./warden -n PROD/SEC role create aws-kv -json '{
    "policies": ["aws-streaming"],
    "cred_spec_name": "aws_static"
  }'

./warden -n PROD/SEC provider enable --type=aws --description="aws provider"
./warden -n PROD/SEC write aws/config proxy_domains="localhost,warden"

# test vault streaming

./warden -n PROD/SEC policy write vault-streaming - <<EOF
path "+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
path "+/role/+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF

./warden -n PROD/SEC cred spec create vault_reader \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=reader \
  --min-ttl 600s \
  --max-ttl 2h

./warden -n PROD/SEC role create vault-reader -json '{
    "policies": ["vault-streaming"],
    "cred_spec_name": "vault_reader"
  }'

./warden -n PROD/SEC cred spec create full_access \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=full-access \
  --min-ttl 600s \
  --max-ttl 2h

./warden -n PROD/SEC role create full-access -json '{
    "policies": ["vault-streaming"],
    "cred_spec_name": "full_access"
  }'

./warden -n PROD/SEC cred spec create terraform \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=terraform-admin \
  --min-ttl 600s \
  --max-ttl 2h

./warden -n PROD/SEC role create terraform -json '{
    "policies": ["vault-streaming"],
    "cred_spec_name": "terraform"
  }'

  ./warden -n PROD/SEC provider enable --type=vault --description="vault provider"
  ./warden -n PROD/SEC write vault/config vault_address="http://127.0.0.1:8200" tls_skip_verify=true

# test vault streaming in transparent mode

./warden -n PROD/SEC provider enable --type=vault --description="vault provider with transparent auth" vault-auto 
./warden -n PROD/SEC write vault-auto/config vault_address="http://127.0.0.1:8200" transparent_mode=true auto_auth_path=auth/jwt tls_skip_verify=true default_role=ephemeral

./warden -n PROD/SEC cred spec create provisionner \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=terraform-admin \
  --config ttl=15m \
  --min-ttl 600s \
  --max-ttl 1h

./warden -n PROD/SEC role create provisionner -json '{
    "policies": ["vault-streaming"],
    "cred_spec_name": "provisionner",
    "provider_path": "vault-auto/"
  }'

./warden -n PROD/SEC role create ephemeral -json '{
    "policies": ["vault-streaming"],
    "cred_spec_name": "ephemeral",
    "provider_path": "vault-auto/"
  }'

./warden -n PROD/SEC identity group create hydra-clients -json '{
    "type": "virtual",
    "description": "Callers holding a Hydra token",
    "roles": ["aws-streamer", "aws-kv", "vault-reader", "full-access", "terraform", "provisionner", "ephemeral"],
    "rules": [
      {
        "mount": ["auth/jwt/"],
        "iss": ["http://localhost:4444"]
      }
    ]
  }'

export VAULT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=agent&client_secret=test@agent&scope=api:read api:write&audience=warden' \
  | jq -r '.access_token')
export VAULT_ADDR=http://localhost:8400/v1/PROD/SEC/vault-auto/role/provisionner/gateway


./warden -n PROD/SEC cred spec create ephemeral \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=ephemeral-admin \
  --config ttl=20m \
  --min-ttl 600s \
  --max-ttl 1h

export VAULT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=agent&client_secret=test@agent&scope=api:read api:write&audience=warden' \
  | jq -r '.access_token')
export VAULT_ADDR=http://localhost:8400/v1/PROD/SEC/vault-auto/role/ephemeral/gateway

export VAULT_ADDR=http://localhost:8400/v1/PROD/SEC/vault-auto/gateway

export VAULT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=gilab-job&client_secret=test@gilab-job&scope=api:read api:write&audience=warden' \
  | jq -r '.access_token')
export VAULT_ADDR=http://localhost:8400/v1/PROD/SEC/vault-auto/role/ephemeral/gateway

./warden namespace create DEV -n PROD

./warden -n PROD/DEV policy write streaming - <<EOF
path "+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
path "+/role/+/gateway*" {
  capabilities = ["read", "create", "update", "delete", "patch"]
}
EOF

./warden -n PROD/DEV auth enable --type=jwt --description="jwt test auth method"
./warden -n PROD/DEV write auth/jwt/config \
    jwks_url=http://localhost:4444/.well-known/jwks.json \
    bound_issuer=http://localhost:4444 \
    bound_audiences=warden \
    user_claim=sub \
    token_ttl=1h

./warden -n PROD/DEV cred spec create provisionner \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=terraform-admin \
  --config ttl=15m \
  --min-ttl 600s \
  --max-ttl 1h

./warden -n PROD/DEV role create provisionner -json '{
    "policies": ["streaming"],
    "cred_spec_name": "provisionner",
    "provider_path": "vault/"
  }'

./warden -n PROD/DEV provider enable --type=vault --description="vault provider with transparent auth"
./warden -n PROD/DEV write vault/config vault_address="http://127.0.0.1:8200" transparent_mode=true auto_auth_path=auth/jwt tls_skip_verify=true default_role=provisionner

export VAULT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=agent&client_secret=test@agent&scope=api:read api:write&audience=warden' \
  | jq -r '.access_token')
export VAULT_ADDR=http://localhost:8400/v1/PROD/DEV/vault/role/provisionner/gateway

./warden -n PROD/DEV cred spec create aws_static \
  --type aws_access_keys \
  --source vault \
  --config mint_method=static_aws \
  --config kv2_mount=kv_static_secret \
  --config secret_path=aws/prod

./warden -n PROD/DEV role create aws-streamer -json '{
    "policies": ["streaming"],
    "cred_spec_name": "aws_local"
  }'
./warden -n PROD/DEV role create aws-kv -json '{
    "policies": ["streaming"],
    "cred_spec_name": "aws_static"
  }'

./warden -n PROD/DEV provider enable --type=aws --description="aws provider"
./warden -n PROD/DEV write aws/config proxy_domains="localhost,warden"

./warden -n PROD/DEV cred source create vault \
  --type hvault \
  --config vault_address=http://127.0.0.1:8200 \
  --config auth_method=approle \
  --config role_id=tf-role-id-1234-5678-90ab-cdef12345678 \
  --config secret_id=e9f93d4f-8806-c318-c265-d1a57f0cc27a \
  --config secret_id_accessor=555b8de7-e434-7c81-cb34-1ffce5ab849b \
  --config approle_mount=warden_approle \
  --config role_name=terraform_role \
  --rotation-period 15m

./warden -n PROD/DEV cred spec create operator \
  --type vault_token \
  --source vault \
  --config mint_method=vault_token \
  --config token_role=terraform-admin \
  --config ttl=15m \
  --min-ttl 600s \
  --max-ttl 1h

./warden -n PROD/DEV cred spec create performer \
  --type aws_access_keys \
  --source my-aws-source \
  --config mint_method=sts_assume_role \
  --config role_arn=arn:aws:iam::905418489750:role/devops-warden-role \
  --config ttl=15m \
  --min-ttl 600s \
  --max-ttl 1h

./warden -n PROD/DEV role create operator -json '{
    "policies": ["streaming"],
    "cred_spec_name": "operator",
    "provider_path": "vault/"
  }'

./warden -n PROD/DEV role create performer -json '{
    "policies": ["streaming"],
    "cred_spec_name": "performer",
    "provider_path": "aws/"
  }'

./warden -n PROD/DEV role create github-pat -json '{
    "policies": ["streaming"],
    "cred_spec_name": "github-pat",
    "provider_path": "github/"
  }'

./warden -n PROD/DEV role create github-app -json '{
    "policies": ["streaming"],
    "cred_spec_name": "github-app",
    "provider_path": "github/"
  }'

./warden -n PROD/DEV identity group create hydra-clients -json '{
    "type": "virtual",
    "description": "Callers holding a Hydra token",
    "roles": ["provisionner", "aws-streamer", "aws-kv", "operator", "performer", "github-pat", "github-app"],
    "rules": [
      {
        "mount": ["auth/jwt/"],
        "iss": ["http://localhost:4444"]
      }
    ]
  }'

export VAULT_TOKEN=$(curl -s -X POST http://localhost:4444/oauth2/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=agent&client_secret=test@agent&scope=api:read api:write&audience=warden' \
  | jq -r '.access_token')
export VAULT_ADDR=http://localhost:8400/v1/PROD/DEV/vault/role/operator/gateway

export WARDEN_ADDR="http://127.0.0.1:8400/v1/PROD/DEV/github/role/github-pat/gateway"
curl "${WARDEN_ADDR}/user/repos" -H "Authorization: Bearer ${JWT_TOKEN}"

curl "${WARDEN_ADDR}/user/repos" -H "Authorization: Bearer ${JWT_TOKEN}"