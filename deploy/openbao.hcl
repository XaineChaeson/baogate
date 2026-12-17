disable_mlock = true
api_addr = "https://openbao:8200"
cluster_addr = "https://127.0.0.1:8201"

storage "raft" {
  path = "/data"
  node_id = "single"
}

listener "tcp" {
  address = "0.0.0.0:8200"
  cluster_address = "127.0.0.1:8201"
  tls_min_version = "tls12"
  tls_cert_file = "/etc/bao/server.crt"
  tls_key_file = "/etc/bao/server.key"
}
