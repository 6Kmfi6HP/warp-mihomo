# 部署文档

本文档说明如何在生产或测试环境中使用 Docker Compose 部署 `warp-mihomo`，使其作为同网络命名空间内业务容器的透明 WARP 出口网关。

## 1. 架构与工作原理

`warp-mihomo` 在单个容器中运行内置 mihomo 与 TUN 网关，核心数据流如下：

1. **网络共享**：业务容器通过 `network_mode: "service:warp-mihomo"` 共享 `warp-mihomo` 的网络命名空间。
2. **透明劫持**：mihomo 启用 `tun`（`stack: mips`、`auto-route: true`、`auto-redirect: true`），在 Linux 下使用 mark 模式接管容器内的公网出站流量及端口 53 的 DNS 请求（`dns-hijack`）。
3. **直连绕行**：容器内网及保留地址段（`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`198.18.0.0/15`、`224.0.0.0/4`、`::/127`、`fc00::/7`、`fe80::/10`）保持直连，不进入 WARP。
4. **入站代理**：`WARP_MIXED_PORT`（默认 `1080`）在容器所有接口上提供无认证的 HTTP/SOCKS5。能连上的客户端也可以通过现有 `DIRECT` 规则访问内网地址。共享网络命名空间的容器用 `127.0.0.1`。宿主机默认只发布到本机回环；同一 Docker 网络里的其他容器不必发布端口，直接连容器地址即可。设为 `0` 则不监听，并删掉 `ports`，不要把发布规格写成 `0`。
5. **双协议同池架构与轮换**：
   - 池内部按协议分轨：H3（QUIC + `bbr`）前置组成 `warp-front-h3-pool`（轮换代为 `warp-front-h3-pool-g<N>`），供 H3 出口（使用 `162.159.198.1` / `.2` 搭配不同端口）拨号；H2（`network: h2`）前置组成 `warp-front-h2-pool`（轮换代为 `warp-front-h2-pool-g<N>`），供 H2 出口（使用 `162.159.198.3`–`254` 独立 IP）拨号。
   - 全部 H3 与 H2 出口统一汇入单一 `warp-pool`（`round-robin`）对外负载均衡；目标服务器看到的是出口节点 IP，而非前置节点 IP；同一接入点下 IPv4 仍可能碰撞，IPv6 按设备独立分配。
   - `WARP_ROTATE` 将轮换槽位均匀分布在一个周期内，正常情况下先 H2 后 H3。两轨分别维护进度与退避。后台注册的官方和备用请求都通过 mihomo 带 routing mark 的直连拨号离开 TUN。失败按 `1m → 2m → 5m → 15m → 30m` 退避，以轮换周期为上限，已注册的候选凭证留在内存重试。
   - 多前置轨先逐个换前置，再逐个换出口。单前置轨把新前置和第一个新出口作为一个微批次，通过探活后一起发布，剩余出口逐个滚动。旧出口始终绑定原来的版本化前置组。每个新前置必须直连通过 HTTP 204 探测，每个新出口必须通过其目标前置组完成端到端 HTTP 204 探测。
   - 新出口首测通过后加入观察池，原有出口继续承载业务。观察窗口结束后复测成功才替换旧出口。失败时撤回候选，保留旧出口和健康检查。切流后再保存 `devices.json` 和 `mihomo.yaml`，写盘失败时继续使用线上状态。重启以已保存的 `devices.json` 为准，释放残留排空凭证。
   - 后台独立回收空闲出口。排空窗口为 5 分钟，较短周期取 `WARP_ROTATE` 的一半，最短 1 秒。窗口内连接自然结束。到期后回收任务取消已退场出口的在途拨号并关闭其残留 TCP/UDP 会话，使同轨轮换继续推进。前置和前置组保留到所有依赖它们的出口关闭。默认 H3 的端点峰值为 8 个，包含 5 个活动槽位、最多 2 个仍被旧出口依赖的前置和 1 个候选出口。

---

## 2. 环境要求

- **宿主机系统**：Linux（需内核支持 `/dev/net/tun` 及 `nftables`/`iptables` mark 路由）。
- **容器运行时**：Docker Engine + Docker Compose v2。
- **网络连通性**：宿主机出站需允许访问 Cloudflare WARP 注册接口、MASQUE 服务（`162.159.198.x` 的 `443` / `500` / `1701` / `4443` / `4500` / `8095` / `8443` 端口，`consumer-masque.cloudflareclient.com`）以及 `1.1.1.1:443`。
- **镜像拉取权限**：镜像发布在 `ghcr.io/6kmfi6hp/warp-mihomo`。如果仓库的 GHCR Package 仍为 Private，需先在宿主机执行 `docker login ghcr.io`，或在 GitHub Package 设置中将其改为 Public。

---

## 3. 快速部署（Docker Compose）

新建 `compose.yaml`（生产环境建议固定包含该监听的版本标签。`0.1.0` 还没有 `mixed-port`，下面用 `edge` 表示当前主线）：

```yaml
services:
  warp-mihomo:
    image: ghcr.io/6kmfi6hp/warp-mihomo:edge
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    environment:
      WARP_FRONTS_H3: "2"
      WARP_EXITS_H3: "3"
      WARP_FRONTS_H2: "1"
      WARP_EXITS_H2: "1"
      WARP_ROTATE: "1h"
      WARP_MIXED_PORT: "1080"
      SKIP_SYSTEM_IPV6_CHECK: "1"
    dns:
      - 1.1.1.1
      - 1.0.0.1
    volumes:
      - warp-data:/data
    # 所有业务容器对外暴露的端口都必须写在这里，不能写在业务容器上。
    # 默认只发给宿主机回环。改成 "1080:1080" 会暴露到宿主机所有接口。
    # WARP_MIXED_PORT=0 时删掉这一项，不要写成 "0:0"。
    ports:
      - "127.0.0.1:1080:1080"
    healthcheck:
      test: ["CMD", "warp-mihomo", "health"]
      interval: 30s
      timeout: 20s
      retries: 5
      start_period: 90s
    restart: unless-stopped

  app:
    image: alpine:3.21
    network_mode: "service:warp-mihomo"
    depends_on:
      warp-mihomo:
        condition: service_healthy
    command: ["sleep", "infinity"]
    restart: unless-stopped

volumes:
  warp-data:
```

启动服务：

```sh
docker compose up -d
```

### 关键配置说明

- **`cap_add: [NET_ADMIN]` 与 `/dev/net/tun`**：创建和配置 TUN 接口与路由规则所必需。
- **`dns: [1.1.1.1, 1.0.0.1]`**：必须显式指定公共 DNS，使业务容器的解析请求发往 53 端口从而被 TUN 的 `dns-hijack` 劫持；若不设置，Docker 默认使用 `127.0.0.11`，本地回环流量不会经过 TUN。
- **`volumes: [warp-data:/data]`**：持久化已注册的设备凭证（`devices.json`）与生成配置（`mihomo.yaml`）。重启容器时会复用当前活跃代设备，不会重复向 Cloudflare 注册。
- **`ports` 声明位置**：使用 `network_mode: "service:warp-mihomo"` 的业务容器不能单独声明 `ports`，必须全部配置在 `warp-mihomo` 服务下。
- **使用条款**：首次启动注册设备即代表接受 Cloudflare WARP 服务条款。

---

## 4. 配置参考

### 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `WARP_DATA` | `/data`（容器内） / `data`（本地） | 状态与配置文件目录 |
| `WARP_FRONTS_H3` | `2` | H3 前置设备数量（进入 `warp-front-h3-pool`）；与 `WARP_EXITS_H3` 均设为 `0` 可关闭 H3 轨道 |
| `WARP_EXITS_H3` | `3` | H3 出口设备数量（进入 `warp-pool`），需满足 `2 * WARP_FRONTS_H3 + WARP_EXITS_H3 + 1 <= 14` |
| `WARP_FRONTS_H2` | `1` | H2 前置设备数量（进入 `warp-front-h2-pool`）；与 `WARP_EXITS_H2` 均设为 `0` 可关闭 H2 轨道 |
| `WARP_EXITS_H2` | `1` | H2 出口设备数量（进入 `warp-pool`），合法范围 `0`–`16`（至少保留一条轨道启用） |
| `WARP_FALLBACK_REG_URL` | `https://usque-register-server.pages.dev/0906?raw=true` | 备用注册端点（m2c.pages.dev 背后的服务）；官方 API 返回 429 限流时，以模拟浏览器（携带该前端 `Origin`/`Referer`）的 GET 方式注册设备；设为 `off` 关闭备用注册 |
| `WARP_ROTATE` | `1h` | 自动轮换间隔（Go duration 格式，如 `30m`、`2h`）；设为 `0` 关闭轮换 |
| `WARP_ROTATE_CANARY` | `15s` | 新出口观察窗口（Go duration 格式），设为 `0` 则首测通过后立即复测 |
| `WARP_TUN` | `true` | 是否启用 TUN；设为 `0`、`false` 或 `no` 可关闭 |
| `WARP_MIXED_PORT` | `1080` | 容器内 HTTP 与 SOCKS5 共用端口，监听所有接口，无认证。`0` 关闭。绑定失败时进程退出，不会带着一个没在听的端口继续跑。共享网络命名空间的容器用 `127.0.0.1`。SOCKS5 的域名由 mihomo 解析，客户端要用 `socks5h` |
| `WARP_MIXED_PUBLISH` | `127.0.0.1:1080:1080` | 只用于 Compose 端口发布，不传给进程。默认限宿主机回环。`1080:1080` 开放宿主机所有接口。监听端口改了，容器侧也要改。`WARP_MIXED_PORT=0` 时删掉 `ports`，不要设成 `0` 或 `0:0` |
| `WARP_DIRECT` | 空 | 逗号分隔的直连绕过列表（支持域名、`.后缀`/`*.后缀`、IP/CIDR），命中后走 `DIRECT` |
| `WARP_DIRECT_FILE` | `<WARP_DATA>/direct.yaml` | 直连绕过 YAML 配置文件路径；未显式设置时若默认文件存在则自动加载，显式设置时文件必须存在 |
| `SKIP_SYSTEM_IPV6_CHECK` | `1`（容器内） | 跳过系统 IPv6 检查，`run` 启动时若为空也会默认设为 `1` |

### 网站/网段直连绕过（`WARP_DIRECT` / `direct.yaml`）

可将指定网站或网段配置为不经过 WARP（走 `DIRECT` 出站），支持与 `WARP_ROTATE` 轮换共存（每次生成 `mihomo.yaml` 时自动注入）：

1. **环境变量方式**（适合少量条目）：

```yaml
environment:
  WARP_DIRECT: "www.googleapis.com,drive.googleapis.com,.googleusercontent.com,oauth2.googleapis.com,accounts.google.com"
```

2. **挂载 YAML 配置文件方式**（推荐用于较多规则，与 `WARP_DIRECT` 可同时叠加）：

新建 `direct.yaml` 并挂载到 `/data/direct.yaml`（或通过 `WARP_DIRECT_FILE` 指定路径）：

```yaml
# 域名列表：普通域名按精确匹配，. 或 *. 或 +. 开头按后缀匹配（包含主域名与所有子域名）
# 这里的域名同时会自动配置 dns.nameserver-policy 直连 DoH 解析，不经 warp-pool
domains:
  - www.googleapis.com
  - drive.googleapis.com
  - .googleusercontent.com
  - oauth2.googleapis.com
  - accounts.google.com

# 可选：直连 IP 或 CIDR 网段（生成 IP-CIDR/IP-CIDR6,...,DIRECT,no-resolve）
cidrs:
  - 203.0.113.0/24

# 可选：原生 mihomo 规则（无需或仅可填写 DIRECT 作为目标策略，支持 no-resolve）
rules:
  - DOMAIN-KEYWORD,example
```

在 `compose.yaml` 中挂载：

```yaml
    volumes:
      - warp-data:/data
      - ./direct.yaml:/data/direct.yaml:ro
```

### 镜像标签策略

- `0.1.0`：固定到具体发布版本（生产环境推荐）。
- `0.1`：跟踪 `0.1.x` 最新补丁版本。
- `latest`：跟踪最新稳定版（不含预发布版本与 `edge`）。
- `edge`：跟踪 `main` 分支最新构建。
- `sha-<commit>`：固定到某次发布提交的不可变镜像。

### 常用子命令

```sh
# 查看当前镜像版本、提交哈希与构建时间
docker compose exec warp-mihomo warp-mihomo version

# 手动执行一次连通性与 WARP 状态检查
docker compose exec warp-mihomo warp-mihomo health

# 仅预先注册设备到数据目录，不启动代理
docker compose run --rm warp-mihomo enroll -data /data -fronts-h3 2 -exits-h3 3 -fronts-h2 1 -exits-h2 1
```

---

## 5. 部署验证

1. **查看容器状态与日志**：

```sh
docker compose ps
docker compose logs -f warp-mihomo
```

正常启动后日志会输出类似信息：

```text
mihomo ... devices 4 tun true
rotate every 1h0m0s (slot spacing 10m0s, canary 15s)
```

2. **验证健康检查**：

```sh
docker compose exec warp-mihomo warp-mihomo health
```

预期输出包含 `warp=on ip=<exit_ip>`。

3. **验证业务容器出站流量**：

```sh
docker compose exec app wget -qO- https://1.1.1.1/cdn-cgi/trace
```

确认返回结果中包含 `warp=on`，且多次请求或轮换后出口 IP 来自 Cloudflare WARP。

---

## 6. 日常运维与升级

### 升级镜像

```sh
# 修改 compose.yaml 中的版本标签后执行
docker compose pull warp-mihomo
docker compose up -d
```

### 调整设备数量（`WARP_FRONTS_H3` / `WARP_EXITS_H3` / `WARP_FRONTS_H2` / `WARP_EXITS_H2`）

- 修改对应环境变量并执行 `docker compose up -d` 即可生效。
- 调大数量时会自动补齐注册缺少的设备；调小数量时会复用已有活跃设备（也可将其中一条轨道的 fronts/exits 同时设为 `0` 以关闭该轨道）。

### 重置设备状态

如需强制重新注册全部设备，可停止服务并清理数据卷中的状态文件后重启：

```sh
docker compose down
docker volume rm <project>_warp-data
docker compose up -d
```

> 注意：`/data` 目录下通过 `devices.lock` 保证同一时间只有一个 `warp-mihomo` 进程操作状态文件，请勿将同一数据卷挂载给多个同时运行的实例。

---

## 7. 常见问题排查

1. **拉取镜像报 `unauthorized` / `denied`**
   - 原因：GHCR 首次推送的镜像包默认为私有。
   - 处理：在 GitHub 仓库右侧 Packages 页面将该包可见性修改为 Public，或在宿主机使用具备 `read:packages` 权限的 Token 执行 `docker login ghcr.io`。

2. **启动报 `/dev/net/tun` 打开失败或权限错误**
   - 原因：宿主机未加载 `tun` 内核模块，或容器缺少 `NET_ADMIN` 权限与设备映射。
   - 处理：在宿主机执行 `sudo modprobe tun` 并确认 `/dev/net/tun` 存在，同时核对 Compose 中的 `cap_add` 与 `devices` 配置。

3. **健康检查一直处于 `starting` 或 `unhealthy`**
   - 原因：首次启动需要向 Cloudflare 注册全部前置与出口设备并探测连通性；或宿主机无法直连 Cloudflare MASQUE 端口。
   - 处理：查看 `docker compose logs warp-mihomo` 报错详情；确认宿主机防火墙放行 UDP/TCP 出站 `443, 500, 1701, 4443, 4500, 8095, 8443`，并适当保留 `start_period: 90s`。

4. **业务容器 DNS 解析异常或未走 WARP**
   - 原因：业务容器未正确配置 `network_mode: "service:warp-mihomo"`，或未在 `warp-mihomo` 上配置 `dns: [1.1.1.1, 1.0.0.1]`。
   - 处理：检查业务容器内的 `/etc/resolv.conf` 是否指向 `1.1.1.1` / `1.0.0.1`，而非 `127.0.0.11`。
