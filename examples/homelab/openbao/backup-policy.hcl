# 每日定时存档用的最小权限 Raft 快照策略
# 使用方式（在已解封的管理员会话中）：
#   bao policy write raft-backup /etc/bao/backup-policy.hcl
# 然后为定时备份脚本签发仅绑定该策略的独立低权限凭据，
# 严禁在定时任务中使用 Root Token 或管理员账号。

path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
