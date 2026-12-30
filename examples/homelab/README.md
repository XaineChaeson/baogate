# 家庭网络 + OpenBao + BaoGate 分阶段参考部署方案

本目录提供一套**完全脱敏、可分阶段落地**的家庭网络参考模板，对应公众号文章中的四层架构拼图：

1. **私有加密组网**（Tailscale / EasyTier / ZeroTier / WireGuard 均可）
2. **统一反代网关与导航页**（子域分流 + 自动续期通配 HTTPS 证书 + 未授权隐身）
3. **中心凭据与发证节点**（OpenBao，容器内网隔离、零宿主机端口暴露）
4. **多设备审批与权限控制面**（BaoGate，负责审批、方向权限边界与签发流水）

> **阅读与安全提示**
> - 本目录所有域名（`home.example.com`）与网段（`192.168.10.0/24`、`10.144.0.0/24`）均为占位示例，部署前请替换为你的实际环境。
> - 请先在非关键测试机上走通全流程，**全程保留一条独立的应急登录途径**（物理控制台、云厂商 VNC 或离线封存的应急密钥），避免 NAS 断电或 OpenBao 落锁时无法救火。
> - 切勿将证书私钥、OpenBao 解封密钥（unseal shares）、Raft 快照或站点数据目录提交到任何 Git 仓库。
> - BaoGate 自身的安全边界与部署规范请以主文档为准：[Linux 独立部署指南](../../docs/standalone.md)、[OpenBao OIDC 单点登录](../../docs/oidc.md)、[客户端接入指南](../../client/README.md)、[安全模型](../../SECURITY.md)。

---

## 目录一览

```text
examples/homelab/
├── README.md                  # 本指南（三阶段落地路线与关键命令）
├── compose.yaml               # 统一 Nginx 网关 + 独立 OpenBao（零宿主机端口暴露）编排参考
├── nginx/
│   └── home-gateway.conf      # 两档来源白名单、高敏入口阻断、未授权隐藏敏感卡片与 404 引导页
├── openbao/
│   ├── config.hcl             # OpenBao 2.7.3 Raft 集成存储与内部 TLS 监听配置
│   └── backup-policy.hcl      # 每日定时快照用的最小只读备份策略
└── portal/
    ├── public/                # 普通/未放行通道可见的导航页与 404 引导页（不含高敏卡片）
    │   ├── index.html
    │   └── 404.html
    └── trusted/               # 受信任核心内网可见的完整导航页与 404 引导页
        ├── index.html
        └── 404.html
```

---

## 前期准备与两档组合建议

你需要准备：

- **一台常开且支持 Docker Compose v2 的 NAS 或小主机**（示例局域网 IP：`192.168.10.10`）
- **一个支持 DNS API 自动续签证书的个人域名**（示例：`home.example.com`）
- **一套私有加密组网工具**

按投入精力选一档即可，底层职责完全一致：

| 层级 | 省心上手版（推荐新手） | 精细可控版（与本文同款） |
| --- | --- | --- |
| 私有加密组网 | Tailscale（开启 NAS 子网转发） | EasyTier（自建或中继 + 子网转发） |
| 反代与通配证书 | Caddy（DNS 插件）或 Nginx Proxy Manager | Nginx + `acme.sh`（DNS-01）+ 两档白名单 |
| 凭据与 SSH CA | BaoGate 内置 OpenBao（`deploy/site.py` 一键拉起） | 独立部署 OpenBao（复用统一网关与内网隔离） |
| 多设备审批后台 | BaoGate（本机 Passkey 管理员登录） | BaoGate（接入现有 OpenBao 账号 OIDC 登录） |

---

## 阶段一：私有组网 + 统一绿锁入口与导航页（可独立上线）

做到这一步，就已经彻底告别“背端口、公网裸奔和浏览器红锁警告”。

### 1.1 打通私有组网并开启 NAS 子网转发

在 NAS 上接入私有组网，将家里局域网段（示例 `192.168.10.0/24`）广播给外部设备：

```sh
# 方案 A：Tailscale 示例
sudo tailscale up --advertise-routes=192.168.10.0/24
# 随后在 Tailscale 管理台批准该子网路由

# 方案 B：EasyTier 示例（按你的网络名与节点参数调整）
# easytier-core --network-name <name> --network-secret <secret> \
#   --proxy-networks 192.168.10.0/24
```

### 1.2 配置内网泛域名解析

把 `home.example.com` 和 `*.home.example.com` 指向 NAS 的局域网 IP（`192.168.10.10`）：

- **省事做法**：直接在公网 DNS 服务商添加两条 A 记录指向 `192.168.10.10`（不经过公网转发，只有连入家庭局域网或私有组网时才会连通）。
- **更隐私做法**：在家庭路由器、AdGuard Home 或私有 DNS 中添加本地泛域名解析，公网 DNS 中不暴露内网记录。

### 1.3 不开公网端口签发通配 HTTPS 证书（ACME DNS-01）

使用 DNS API 校验域所有权，全程无需开放公网 `80/443` 端口。以 `acme.sh` + Cloudflare 为例（其他 DNS 服务商请替换为对应 `dns_*` 插件）：

```sh
# 签发 *.home.example.com 与 home.example.com 通配证书
export CF_Token="<你的最小权限 DNS 编辑 Token>"
acme.sh --issue --dns dns_cf \
  -d home.example.com \
  -d '*.home.example.com'

# 安装证书到站点目录，并在每次自动续期后无感重载网关
mkdir -p /srv/homelab-gateway/tls
acme.sh --install-cert -d home.example.com \
  --fullchain-file /srv/homelab-gateway/tls/fullchain.pem \
  --key-file       /srv/homelab-gateway/tls/privkey.pem \
  --reloadcmd      "chown root:101 /srv/homelab-gateway/tls/*.pem && chmod 0440 /srv/homelab-gateway/tls/*.pem && docker compose -f /srv/homelab-gateway/compose.yaml exec -T gateway nginx -s reload"
```

### 1.4 启动统一网关并验证“未授权隐身”

本目录的 `nginx/home-gateway.conf` 使用 `geo` + `map` 将访问来源切为两档：

- **受信任核心通道**（`$is_trusted_core = 1`）：家里受信任局域网 + 经 NAS 转发的私有网段。
  - 首页与 404 页使用 `portal/trusted/`（展示全部卡片，含 OpenBao 与 BaoGate）。
  - 放行 `bao.home.example.com` 和 `devices.home.example.com`。
- **普通/未放行通道**（`$is_trusted_core = 0`）：
  - 首页与 404 页的 `root` 直接切到 `portal/public/`，**响应 HTML 里根本不包含高敏卡片名称与地址**。
  - 访问 `bao.home.example.com`、`devices.home.example.com` 或任意猜测子域名，统一返回无高敏卡片的 `404` 引导页。

---

## 阶段二：部署 OpenBao 与 BaoGate 控制面

根据你的需求选择一条路线即可：

### 路线 A：一键内置 OpenBao（推荐新手，最省心）

如果 NAS 上还没有 OpenBao，**直接复用仓库自带的 `deploy/site.py`**，一次拉起内置 OpenBao 2.7.3 + BaoGate + 内置 Nginx 网关（默认使用本机 Passkey 登录后台），无需手动拼装 OpenBao 容器：

1. 完整按 [docs/standalone.md](../../docs/standalone.md) 执行 `init-site` → 安装通配证书 → `prepare` → `bao operator init/unseal` → `provision --apply` → `setup-code` → `up` → `check`。
2. 如果 NAS 的 `192.168.10.10:443` 已被阶段一的统一网关占用，可以在 `init-site` 时给 BaoGate 绑定一个专用内网地址（例如单独的局域网辅助 IP 或独立网卡），或者让统一网关把 `devices.home.example.com` 反向代理至 BaoGate 网关（详见 `nginx/home-gateway.conf` 注释）。

### 路线 B：独立 OpenBao + 统一网关 + OIDC 登录（与本文同款）

如果你希望 OpenBao 同时保管家庭其他凭据、并让 BaoGate 复用现有 OpenBao 账号单点登录：

1. **为 OpenBao 生成内部自签 TLS 证书**（即使走 Docker 内部隔离网络也保持传输加密）：

```sh
mkdir -p /srv/homelab-gateway/openbao/tls /srv/homelab-gateway/openbao/data
openssl req -x509 -newkey ed25519 -nodes -days 365 \
  -keyout /srv/homelab-gateway/openbao/tls/server.key \
  -out    /srv/homelab-gateway/openbao/tls/server.crt \
  -subj "/CN=openbao" \
  -addext "subjectAltName=DNS:openbao"
chown -R 100:1000 /srv/homelab-gateway/openbao/tls /srv/homelab-gateway/openbao/data
chmod 0600 /srv/homelab-gateway/openbao/tls/server.key
```

2. **拉起统一网关与独立 OpenBao**（注意检查并替换 `compose.yaml` 与 `nginx/home-gateway.conf` 中的占位 IP 与路径）：

```sh
docker compose -f compose.yaml up -d
```

3. **首次初始化与解封 OpenBao**（在私密、不留录屏与命令历史的终端执行；妥善分开保管解封分片与初始 Root Token）：

```sh
docker compose -f compose.yaml exec openbao bao status
docker compose -f compose.yaml exec openbao bao operator init -key-shares=5 -key-threshold=3
# 按提示依次输入 3 份不同分片完成解封
docker compose -f compose.yaml exec openbao bao operator unseal
docker compose -f compose.yaml exec openbao bao operator unseal
docker compose -f compose.yaml exec openbao bao operator unseal
```

> **切记**：以后 NAS 重启后 OpenBao 默认处于 `Sealed` 锁定状态，只需执行 `bao operator unseal` 解锁。如果已初始化的库意外提示 `Initialized: false`，请立即排查数据卷挂载，**绝对不要再次执行 `bao operator init`**。

4. **可选：配置每日自动 Raft 快照的独立小号**  
   参考 `openbao/backup-policy.hcl`，为定时备份任务创建只拥有 `sys/storage/raft/snapshot` `read` 权限的最小账号，将快照定时落盘并同步加密异地备份（与解封密钥分开存放）。

5. **将 BaoGate 接入这台现有 OpenBao 并开启 OIDC 单点登录**  
   严格按仓库现有文档完成：
   - [docs/standalone.md](../../docs/standalone.md)（选择“existing OpenBao”分支，传入 `--bao-url https://bao.home.example.com --source <broker-ip>/32`）
   - [docs/oidc.md](../../docs/oidc.md)（为管理员实体注册独立的 PKCE 公共客户端，导入 `configure-oidc`，再用 `gate up` 与 `gate check` 验证）

---

## 阶段三：接入日常电脑、Linux 与 Windows 主机

控制面就绪后，各端只需按需安装客户端（Python 3.9+、`cryptography>=41`、OpenSSH 8.5+，完整说明见 [client/README.md](../../client/README.md)）：

### 1. 仅发起连接的设备（个人电脑 / 办公机 / 本机 AI 运行环境）

```sh
python3 -m pip install "cryptography>=41"
python3 client/baogate.py --server https://devices.home.example.com join --name work-laptop
```

本地会自动生成独立身份密钥（Windows 优先绑定本机硬件安全芯片 TPM），不触碰管理员密码，也不跨机拷贝私钥。在网页后台核对指纹点“批准”并勾选允许访问的目标主机即可。

### 2. 接收连接的 Linux 主机（NAS / 虚拟机 / 云主机）

在保留独立应急终端的前提下，使用目标账号通过 `sudo -H` 登记（默认登记当前 `SUDO_USER`，也可用 `--user` 指定其他系统账号；请谨慎评估是否授予 `root`）：

```sh
sudo -H python3 client/baogate.py \
  --server https://devices.home.example.com \
  join --name home-nas --address 192.168.10.10
```

在后台核对设备指纹、主机指纹与目标账号并批准后，安装器会自动向该账号的 `~/.ssh/authorized_keys` 写入一条受限的 `cert-authority` 信任规则，**不修改全局 `sshd_config`，也不覆盖原有密钥**。默认初始角色为“仅接收（`target`）”，不会顺手获得向外连其他机器的权限。

### 3. 需要被连的 Windows 主机

已批准的 Windows 发起端如需反向接收 SSH 连接，可按 [client/README.md#add-a-windows-ssh-listener](../../client/README.md#add-a-windows-ssh-listener) 启用独立的证书专用 `BaoGateSSH` 服务，并在后台按需切为双向（`both`）与授权特定来源。

### 4. 日常连接与验收

```sh
python3 client/baogate.py status
python3 client/baogate.py list
python3 client/baogate.py doctor home-nas
python3 client/baogate.py go home-nas df -h
```

每次连接现场签发约 5 分钟有效期的临时 SSH 证书，拿到证书后通过局域网或私有组网**直连目标主机**，不经过 BaoGate 中转流量，且签发记录全程留痕。

---

## 运维与安全自检清单

- [ ] **独立应急入口已验证**：NAS 断电、OpenBao 落锁或 BaoGate 停机时，仍能通过控制台 / 离线应急通道恢复关键主机。
- [ ] **高敏容器零宿主机端口暴露**：用 `ss -tulpn` 确认 `8200` 未监听在宿主机网卡上，仅统一网关在受信任内网 IP 上暴露 `443`。
- [ ] **未授权通道已实测隔离**：从未放行来源访问 `home.example.com`、`bao.home.example.com`、`devices.home.example.com`，确认无法访问高敏入口且首页/404 不泄露敏感卡片。
- [ ] **权限撤回已实测**：在后台暂停或移除某设备对某主机的授权后，确认 `doctor`/`go` 立刻被拒；注意撤销不中断已建立的长连接，应急处置请参考 [SECURITY.md](../../SECURITY.md#incident-response)。
- [ ] **备份与解封材料分离**：OpenBao Raft 快照、BaoGate SQLite 数据与解封分片分开加密保存，并演练过离线恢复（见 [docs/recovery.md](../../docs/recovery.md)）。
