# Temporary installation privileges. Remove the account and policy after use.
path "sys/mounts" { capabilities = ["read"] }
path "sys/auth" { capabilities = ["read"] }
path "sys/mounts/baogate-ssh" { capabilities = ["create", "update", "sudo"] }
path "sys/auth/baogate" { capabilities = ["create", "update", "sudo"] }
path "baogate-ssh/issuers" { capabilities = ["list"] }
path "baogate-ssh/roles" { capabilities = ["list"] }
path "baogate-ssh/config/ca" { capabilities = ["read", "create", "update"] }
path "baogate-ssh/roles/device" { capabilities = ["read", "create", "update"] }
path "auth/baogate/config" { capabilities = ["read", "create", "update"] }
path "auth/baogate/role" { capabilities = ["list"] }
path "auth/baogate/role/broker" { capabilities = ["read", "create", "update"] }
path "sys/policies/acl/baogate-issuer" { capabilities = ["read", "create", "update"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
