# 独立 OpenBao 2.7.3 参考配置（Raft 集成存储 + 内部 TLS）
# 配套挂载：
#   ./openbao/config.hcl -> /etc/bao/config.hcl (只读)
#   ./openbao/tls/       -> /etc/bao/tls/       (只读)
#   ./openbao/data/      -> /openbao/data/      (持久化，属主 100:1000)

ui            = true
disable_mlock = true

# 替换为你的受信任网关 OpenBao 域名（供 OIDC 发现与客户端地址对齐）
api_addr     = "https://bao.home.example.com"
cluster_addr = "https://127.0.0.1:8201"

storage "raft" {
  path    = "/openbao/data"
  node_id = "nas-node-1"
}

# 即便在内部隔离 Docker 网络中，也强制启用 TLS
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "127.0.0.1:8201"
  tls_min_version = "tls12"
  tls_cert_file   = "/etc/bao/tls/server.crt"
  tls_key_file    = "/etc/bao/tls/server.key"
}
