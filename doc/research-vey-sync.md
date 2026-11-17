# VEY-OSS/vey 同步可行性研究报告

> 调研日期：2026-11-11
> 调研对象：本地 fork `/data/zf2zf/g3`（分支 `local/work-v113`）与 [VEY-OSS/vey](https://github.com/VEY-OSS/vey)
> 性质：纯调研，未改动任何项目源码。

---

## 1. 执行摘要（改动量评估）

**结论：同步属于"大型"工程（预估 3–5 人周），但方向明确、路径可行，建议尽快启动。**

核心事实：

1. **bytedance/g3 已停止活跃开发**。上游在 commit `624be5b1`（2026-07-14）明确宣布进入维护模式，活跃开发转移到原作者维护的 VEY 项目。本地 master 基点 `b4d6c44f`（2026-10-04）之后，bytedance/g3 只多了 1 个 dependabot 提交（`85e35ade`，bump rustls）。**继续留在 g3 上意味着不再有安全修复。**
2. **VEY 与 g3 共享 git 历史，但分叉点比本地基点早 7 个月**。VEY 于 2026-02-26 从 g3 的 `d196f19f` 分叉（经二分搜索验证），而本地 fork 基于 2026-10-04 的 `b4d6c44f`。两者之间隔着 66 个 g3 提交（主要是依赖升级）和约 **1089 个 VEY 独有提交**。
3. **VEY 做了全量改名**：所有应用与 lib crate 从 `g3*` 改为 `vey*`（如 `g3proxy`→`vey-proxy`、`g3tiles`→`vey-gateway`），并伴随配置目录、systemd 单元、metrics 前缀、自定义 HTTP 头（`X-BD-*`→`X-VEY-*`）的改名。官方提供迁移指南 `doc/migrate_from_g3_to_vey.md`，支持**符号链接兼容模式**（二进制按运行名自动适配旧 g3 行为）。
4. **代码内容分叉巨大**：以共同祖先 `d196f19f` 为基准做全树归一化对比，2677 个基线文件中 **1714 个（64%）被 VEY 修改**，834 个新增，324 个删除/重组，累计约 9.4 万行差异。
5. **本地改动与 VEY 改动高度重叠**：本地修改的 215 个源码文件中，37 个在 VEY 侧也有 ≥100 行的改动，其中 **20 个是"双方都大改"的高危冲突文件**（集中在 ICAP client、HTTP forward/inspect、IMAP/SMTP inspect）。
6. **本地核心功能在 VEY 中不存在**（旁路上传审计管线、FTP/FTPS 代理、TLS keylog 审计、g3icap 回声服务器、run 包部署），属于"纯新增"，可移植但需适配 VEY 的 API 变化（`chrono`→`jiff`、`yaml-rust2`→`saphyr`、ICAP service/pool 重写等）。
7. **推荐策略：不做 git merge/rebase，而是"以 VEY 为新基线，按功能模块移植本地特性"**。目标分支二选一：求稳选 LTS `lts/vey-proxy/1.14/default`（v1.14.4，MSRV 1.94），求新选 `main`（v1.15.2，MSRV 1.95，本机 rustc 1.95.0 已满足）。

---

## 2. 当前 fork 的本地改动

### 2.1 仓库与分支状态

| 项目 | 值 | 来源 |
|---|---|---|
| origin | `git@github.com:zf2zf/g3.git` | `git remote -v` |
| 当前分支 | `local/work-v113`（master + 38 个本地提交） | `git rev-list --count master..local/work-v113` = 38 |
| master | 与 bytedance/g3 的 `b4d6c44f`（2026-10-04，g3proxy v1.13.0）完全一致 | `gh api repos/bytedance/g3/commits/b4d6c44f...` 验证存在；`g3proxy/Cargo.toml` version = "1.13.0" |
| 归档分支 | `local/v1.12-fork`：rebase 到 v1.13.0 之前的工作状态快照（`b0b4ffb3` + `f1253426`） | `git log local/v1.12-fork` |
| 总提交数 | 3042（所有 ref）；master 2999 | `git log --oneline --all \| wc -l` |
| 本地总 diff | **318 文件，+29489 / -792 行** | `git diff --stat master..local/work-v113` |

本地工作分两个阶段：

- **阶段一**：`95787874` "g3proxy: port local feature set onto upstream v1.13.0"（2026-10-27），把 v1.11.10/v1.12 时代开发的本地特性整体移植到上游 v1.13.0，105 文件 +10345/-133。提交说明记录了当时已处理过的 API 偏移：`arcstr::ArcStr`、`g3_types::net::Host`、重复 auth 模块导致的 E0761。**这说明团队已经成功做过一次跨版本移植。**
- **阶段二**：其后 37 个提交（至 `ae7ec3e6`，2026-11-10），270 文件 +20604/-2119，主要是 HTTP 旁路上传审计、审计头整形、run 包部署。

### 2.2 本地功能清单（按代码区域）

| 功能 | 关键路径 | 规模/性质 |
|---|---|---|
| **协议无关 ICAP 旁路上传审计管线** | `lib/g3-icap-client/src/reqmod/bypass/`（mod.rs 2066 行） | 纯新增；fail-open、只采集不拦截、`Allow: 204`、并发 permit、截断检测 |
| **HTTP 三入口上传审计接入** | `g3proxy/src/serve/http_proxy/task/forward/task.rs`、`g3proxy/src/inspect/http/v1/forward/mod.rs`、`g3proxy/src/inspect/http/v2/forward/mod.rs`、`g3proxy/src/inspect/http/upload_audit.rs`（新） | 深度修改既有转发路径；统一开关链、`X-Transformed-From`/`X-Http-Version`/`X-Body-Framing` 协议标签 |
| **FTP/FTPS 代理 + ICAP FTP 上传审计** | `g3proxy/src/serve/ftp_proxy/`（7 个文件，全新）、`lib/g3-icap-client/src/reqmod/ftp/`（新）、`g3proxy/src/inspect/ftp/`（新）、`g3proxy/src/serve/audit_bridge.rs`（449 行，新） | 纯新增服务；FTPS 数据通道 TLS 会话复用（vsftpd require_ssl_reuse）；`TlsServiceType::Ftp` 扩展 |
| **TLS keylog 审计** | `lib/g3-types/src/net/tls/keylog.rs`（331 行，新）、`g3proxy/src/audit/detour/`、`g3proxy/src/inspect/tls/` | 纯新增 auditor 类型 `tls_keylog`；握手元数据记录、keylog 向内层拦截传递 |
| **ICAP 审计头整形** | `lib/g3-icap-client/src/serialize/header.rs`、`reqmod/h1/mod.rs`、`reqmod/h2/mod.rs` | `X-Client-Session-ID` 等新头；`log_audit_header` 选项（`47132309`、`176d5b05`、`fee9bf74`、`ae7ec3e6`） |
| **g3-dpi TLS/QUIC 解析与 auth 配置改造** | `lib/g3-dpi/src/protocol/`（20 文件）、`lib/g3-dpi/src/config/` | +1394/-0，纯增量 |
| **g3-h2 body 扩展** | `lib/g3-h2/src/body/{mod,reader,writer}.rs`、`src/ext/` | 导出 `H2StreamBodyEnd`，支撑 HTTP/2 旁路 tap |
| **g3bench ICAP 压测 target** | `g3bench/src/target/icap/`（新） | 纯新增 |
| **g3icap 回声调试服务器** | `g3icap/`（新 crate，依赖 `icap-rs 0.3`） | 纯新增；run 包独立组件 |
| **run 包部署体系** | `deploy/`（build_run_package.sh、install/uninstall、systemd 单元、Windows CA 导入脚本）、`etc/g3proxy/{ftp,http}/` 示例配置 | 纯新增；`.run` 自解压安装到 `/opt/zf/g3`，监听 3128，支持 `--portable`/`--static`/netns |
| **中文文档** | `doc/*.md`（11+ 篇）、`docs/superpowers/`、`CLAUDE.md` | +10077 行（含 deploy/g3icap/etc） |

本地改动量分布（`git diff --numstat`）：`g3proxy/src` +9417/-734；`lib/g3-icap-client` +5897/-7；`lib/g3-dpi` +1394/-0。

---

## 3. VEY-OSS/vey 概况

### 3.1 项目身份与活跃度

- README 明确："This project is a fork of the G3 project **by its creator**"（`/tmp/vey-research/README.md` L15）。GitHub 仓库创建于 2026-02-27，非 GitHub 级 fork（无 parent），但**完整保留 g3 的 git 历史**（最早提交 `13716f49` "initial commit" 2023-03-09 与本地一致）。
- 总提交 4021（GitHub API Link header），其中约 **1089 个为分叉后独有提交**。月度分布：2026-03 82、04 109、05 77、06 65、07 258、08 88、09 156、10 174、11 前 11 天 78 —— **持续高频活跃**。
- HEAD：`11e966f5`（2026-11-11）。当前版本 **vey-proxy v1.15.2**（tag `vey-proxy-v1.15.2`，2026-11-05 `8e505458`）。
- **LTS 分支**：`lts/vey-proxy/1.14/default`，当前 v1.14.4（`4c9f0267`，2026-11-09），只收 bug/安全修复，MSRV 1.94，支持到下一个 LTS 发布后 6 个月（`doc/long-term_support.md`）。
- 对照：bytedance/g3 自 `624be5b1`（2026-07-14）起在 README 挂维护模式声明，此后仅 dependabot 提交。

### 3.2 分叉点考证（关键结论）

- 本地基点 `b4d6c44f` **不在** VEY 历史中（GitHub API 返回 422）。
- 对本地 master 的 2999 个提交做二分搜索（逐个查询是否存在于 VEY），得到边界：
  - **最新共有提交：`d196f19f`** "Implemented listen_transparent in sni_proxy"（2026-02-26）
  - 最早不共有提交：`3ea5c8ad`（2026-03-01，dependabot）
- `d196f19f..b4d6c44f` 之间的 66 个 g3 提交以 dependabot 依赖升级为主，少量实质修复（`44c644db` fluentd retry_queue_len、`20141d96` ICAP payload 长度解析、`2d876709` egress path、`b38cff31` 跨平台 reload 等）——**其中多数 VEY 已独立修复**（见 vey-proxy CHANGELOG v1.15.0/v1.13.9 对应条目）。
- 含义：本地相对 VEY 的"上游增量"很小（66 个提交、多为依赖 bump），**真正的鸿沟是 VEY 分叉后 1089 个提交的演进**。

### 3.3 改名时间线（VEY 提交）

| 日期 | 提交 | 内容 |
|---|---|---|
| 2026-03-04 | `39745e55` / `b3e5b994` | g3bench→vey-bench、g3mkcert→vey-mkcert |
| 2026-03-05 | `1483f04a` / `fc9f83a3` / `65100078` | g3fcgen→vey-dcgen、g3iploc→vey-iploc、g3keymess→vey-keyless |
| 2026-03-07 | `00ed2e53` / `788c197c` / `85034320` | **g3proxy→vey-proxy**、g3statsd→vey-statsd、g3tiles→vey-gateway |
| 2026-03-07..08 | `a9c8c6d2`、`5cf4ec47`、`9e6e1489` 等 | lib crate 逐个 g3-*→vey-* |
| 2026-03-29 | `2aa20bd7` | 添加 g3→vey 迁移指南 |
| 2026-04-27 | `18100a87` | 自定义 HTTP 头 `X-BD-*`→`X-VEY-*` |
| 2026-05-09 | `93b18950` | `native_tls_port`→`usual_tls_port` |

### 3.4 VEY 相对 g3 的主要演进（据 `vey-proxy/CHANGELOG` v1.13.1→v1.15.2）

- **新应用形态**：`site_group` + `http_guard`（公共边缘 HTTP 反向代理）+ `tls_proxy`（TLS 反向代理）（v1.15.0）；`udp_stream`/`udp_tproxy` 服务器（v1.13.3）；MASQUE CONNECT-UDP（v1.13.5）。`vey-gateway`（原 g3tiles）定位调整为 WIP 通用网关。
- **性能/平台**：eBPF reuseport 选择器（v1.13.6-8）；jemalloc/mimalloc/snmalloc 可选全局分配器（v1.13.5）；Rust PGO 打包支持（v1.15.1）；FreeBSD/OpenBSD/NetBSD 透明代理与 foreign bind 增强（v1.13.10）。
- **安全加固**：密码 zeroize、控制套接字权限（v1.13.2）；大量 HTTP 走私/溢出/panic 修复（v1.13.9、v1.15.2，计数约 120+ 条 BUG FIX）。
- **ICAP 专项修复**（与本地工作直接相关）：
  - v1.13.2：`X-Client-Username` 头 URL 编码；
  - v1.13.9：`Preview: 0` 视为无 preview（REQMOD 不再丢 body）、H2 ICAP idle 计时修复；
  - v1.13.10：ICAP `Host` 带非默认端口/IPv6 括号、OPTIONS 带 `Encapsulated: null-body=0`、ICAPS 默认端口 1344/11344、新增 `tcp_connect_timeout`（默认 1s，黑洞端点快速失败让 bypass 生效）；
  - v1.15.0：RESPMOD 接受 `req-hdr` 起始的 Encapsulated、OPTIONS opt-body 消费以复用连接、适配后的 H2 消息剔除逐跳头；
  - v1.15.2：ICAP 状态行/Encapsulated 解析严格化。
- **依赖/配置破坏性变化**：`chrono`→`jiff`（v1.13.10）；`yaml-rust2`→`saphyr`（v1.15.2，`1e7798df`）；`http_rproxy`→`http_expose`（v1.15.0，旧名仍接受）；TLS `supported-groups`→`key-exchange-groups`（`d591786d`）；默认控制套接字目录改为 `/run/vey-proxy`（v1.15.2）；MSRV 1.90→1.91→1.94→1.95。
- **新增 lib crate**：`vey-crypto-mb`（crypto multi-buffer）、`vey-qat`（Intel QAT 加速）、`vey-jemalloc`、`vey-mimalloc`、`vey-reuseport`（eBPF）、`vey-rustls-provider`（rustls provider 统一安装）。
- **新增工程设施**：`fuzz/`（11 个 fuzz target + corpus）、`scripts/testcases/`（178 个集成测试文件）、`scripts/pgo/`、GHCR 容器镜像、cloudsmith 预编译包。

---

## 4. 结构对比

### 4.1 应用 crate 对照

| 本地（g3） | VEY | 备注 |
|---|---|---|
| g3proxy | vey-proxy | 核心代理；VEY 新增 site/http_guard/tls_proxy/udp_* 模块 |
| g3tiles | vey-gateway | VEY 中为 WIP 网关 |
| g3keymess | vey-keyless | |
| g3fcgen | vey-dcgen | 新增 utils/get |
| g3iploc | vey-iploc | 新增 utils/get、Unix datagram 查询 |
| g3bench | vey-bench | 本地加了 ICAP target，VEY 没有 |
| g3mkcert | vey-mkcert | |
| g3statsd | vey-statsd | |
| **g3icap（本地新增）** | 无对应 | 本地 ICAP 回声服务器，VEY 无此组件 |
| 无 | lib/vey-crypto-mb、vey-qat、vey-jemalloc、vey-mimalloc、vey-reuseport、vey-rustls-provider | VEY 新增 6 个 lib |

lib crate 一一对应改名（`lib/g3-*`→`lib/vey-*`，共 45 个），版本号大多未变（如 vey-icap-client 0.4、vey-types 0.7）。

### 4.2 关键依赖版本对比（workspace Cargo.toml）

| 依赖 | 本地 master/工作分支 | VEY main | 影响 |
|---|---|---|---|
| rust-version (MSRV) | 1.90.0 | **1.95.0** | 本机 rustc 1.95.0 满足；LTS 1.14 为 1.94 |
| openssl (variant-ssl) | 0.17.37 | **0.18.0** | SSL API 可能有偏移 |
| c-ares / c-ares-resolver | 12.0 / 11.0 | **13.1 / 12.1** | resolver 适配 |
| chrono | 0.4.45（本地代码在用） | **移除，改 jiff 0.2** | 本地 keylog/审计时间戳代码需迁移 |
| yaml-rust (yaml-rust2) | 0.11 | **移除，改 saphyr 0.3.3** | g3-yaml/vey-yaml 底层重写 |
| pyo3 | 0.29 | 0.30 | python user-group |
| redis | 1.7 | 1.2 | VEY 分叉早，未跟进 g3 后续 bump |
| tokio | 1.53.1 | 1.51.0 | 同上，semver 兼容 |
| rustls | 0.23.45 | 0.23.40 | 同上 |
| lru | 0.18 | 0.19 | |
| icap-rs | 0.3（g3icap 用） | 无 | 本地独有依赖，移植时保留 |
| 新增 | — | socket2、snmalloc-rs、zeroize、zerocopy、brotli-decompressor、snap、jiff、saphyr | |

注意：部分依赖 VEY 版本反而低于本地 master，因为 g3 在分叉后继续做了 66 个提交的 dependabot 升级而 VEY 走自己的节奏；合并时以 VEY 为准并整体重新 lock。

### 4.3 目录布局差异（与本地改动相关者）

| 区域 | 本地 | VEY |
|---|---|---|
| `g3proxy/src/serve/` | 含 `ftp_proxy/`（本地新增）、`audit_bridge.rs`（本地新增）、`http_rproxy/`、`native_tls_port/` | 无 ftp_proxy/audit_bridge；`http_rproxy`→`http_expose`、`native_tls_port`→`usual_tls_port`；新增 `http_guard/`、`tls_proxy/`、`udp_stream/`、`udp_tproxy/` |
| `g3proxy/src/` 顶层 | — | 新增 `site/` 模块（site_group 反向代理） |
| `g3proxy/src/inspect/` | 含 `ftp/`（本地新增） | 无 ftp；其余子模块同名但内容大改（imap/smtp/http） |
| `lib/g3-icap-client/src/reqmod/` | 含 `bypass/`、`ftp/`（本地新增） | 无 bypass/ftp；**新增 `h2_to_h1/`**（H2→H1 适配新通路） |
| `lib/g3-types/src/net/tls/` | 含 `keylog.rs`（本地新增） | **无 keylog 支持**（全树 grep 无 keylog/KeyLog） |
| 顶层 `etc/` | 本地扩充了 ftp/http 审计示例 | VEY 删除顶层 etc/，示例并入各应用 examples/ |
| `sphinx/` | g3 命名 | 重组：各应用 values 文档合并到 `sphinx/vey-values/` |
| `deploy/`、`g3icap/`、`doc/` 中文文档 | 本地独有 | 无对应 |

### 4.4 全树差异量化（共同祖先 d196f19f → VEY main，名字归一化后）

方法：下载双方快照（g3 base tarball @ `d196f19f`、vey tarball @ `main`），对路径与内容做 g3→vey 归一化（含版权头格式归一），逐文件 diff。

| 指标 | 数值 |
|---|---|
| 基线文件总数 | 2677 |
| 归一化后完全一致 | 639（24%） |
| 内容有差异 | **1714（64%）** |
| VEY 删除/重组 | 324（主要是 sphinx 文档重组、CI workflow、打包文件） |
| VEY 新增 | 834（scripts/testcases 178、vey-proxy/src 136、fuzz 44、新 lib 等） |
| 差异总行数 | ~94,183（含 Cargo.lock 6427 行、生成的 geoip 表 1373 行） |

差异最大的文件（前列）：`Cargo.lock`、`lib/g3-http/src/server/request.rs`（716 行）、`g3proxy/src/inspect/imap/mod.rs`（635）、`lib/g3-io-ext/src/udp/relay/mod.rs`（618）、`g3proxy/src/serve/http_proxy/task/forward/task.rs`（537）、`lib/g3-icap-client/src/service/pool.rs`（383）等。

---

## 5. 冲突分析

### 5.1 逐文件重叠度（本地修改的 215 个源码文件 vs VEY）

对每个本地修改过的源码文件，比较"本地 master 基线版"与"VEY 对应版"（归一化后）：

| VEY 侧差异规模 | 文件数 | 说明 |
|---|---|---|
| ≤4 行（基本只是 SPDX 版权头格式） | 72 | 移植无冲突 |
| <20 行 | 116 | 低冲突 |
| 20–99 行 | 61 | 中等冲突 |
| ≥100 行 | 37 | 高冲突 |
| 文件被移动 | 1 | `serve/http_rproxy/task/forward/task.rs` → `serve/http_expose/...` |

**高危冲突文件（VEY 差异 ≥100 行 且 本地差异 ≥50 行，共 20 个）**：

| VEY 差异行 | 本地差异行 | 文件 |
|---|---|---|
| 634 | 63 | g3proxy/src/inspect/imap/mod.rs |
| 513 | 482 | g3proxy/src/serve/http_proxy/task/forward/task.rs |
| 468 | 62 | g3proxy/src/inspect/smtp/transaction/mod.rs |
| 309 | 52 | lib/g3-icap-client/src/service/pool.rs |
| 273 | 317 | g3proxy/src/inspect/http/v1/forward/mod.rs |
| 263 | 424 | g3proxy/src/inspect/http/v2/forward/mod.rs |
| 261 | 55 | lib/g3-icap-client/src/reqmod/h2/recv_request.rs |
| 244 | 53 | g3proxy/src/serve/http_proxy/task/pipeline/writer.rs |
| 191 | 149 | g3proxy/src/inspect/mod.rs |
| 179 | 57 | lib/g3-icap-client/src/respmod/h2/bidirectional.rs |
| 173 | 53 | lib/g3-icap-client/src/reqmod/h2/bidirectional.rs |
| 163 | 65 | lib/g3-icap-client/src/respmod/h1/bidirectional.rs |
| 154 | 74 | lib/g3-icap-client/src/service/config/mod.rs |
| 141 | 114 | lib/g3-icap-client/src/respmod/h1/preview.rs |
| 134 | 211 | g3proxy/src/serve/http_proxy/task/connect/task.rs |
| 120 | 68 | lib/g3-icap-client/src/service/connection.rs |
| 116 | 63 | lib/g3-dpi/src/protocol/http.rs |
| 107 | 63 | g3proxy/src/serve/http_proxy/server.rs |
| 107 | 52 | lib/g3-icap-client/src/reqmod/response.rs |
| 105 | 151 | g3proxy/src/serve/http_proxy/task/ftp/task.rs |

### 5.2 冲突性质分类

1. **纯新增、VEY 无对应物（移植成本低）**：`reqmod/bypass/`、`reqmod/ftp/`、`serve/ftp_proxy/`、`serve/audit_bridge.rs`、`inspect/ftp/`、`net/tls/keylog.rs`、`g3bench icap target`、`g3icap/`、`deploy/`、中文文档。这些占本地新增代码的大头（icap-client +5897 行几乎全是新增）。主要工作是 crate 改名（`g3_*`→`vey_*`）与依赖 API 适配。
2. **双方都改同一文件（需手工三方合并）**：上表 20 个高危文件 + 61 个中等文件。典型如 `forward/task.rs`（本地 +482 行旁路审计接入，VEY 537 行重构含 reverse-proxy/Keep-Alive/escaper 修复）。
3. **VEY 已独立修复本地也修过的问题（可弃本地补丁）**：ICAP preview/截断、FTP LIST 长行、IMAP/SMTP inspect 状态机、H2 body 零进度写等——VEY v1.13.9/v1.15.2 的修复覆盖面更广，移植时应优先采用 VEY 版本，仅保留本地特有语义（如"截断上传不得报完整"的审计约束需重新验证）。
4. **API/依赖层偏移（横切所有本地代码）**：
   - `chrono`→`jiff`：本地 keylog/审计时间戳、g3proxy Cargo.toml 仍依赖 chrono（VEY 已移除）；
   - `yaml-rust2`→`saphyr`：本地 `lib/g3-yaml` 改动（dpi/http.rs、openssl.rs）需在新 YAML 层重做；
   - ICAP `service/{pool,connection,config}` 重写 + 新增 `tcp_connect_timeout`、`h2_to_h1` 通路：本地 bypass 管线依赖的 `IcapServiceClient`/连接池接口已变化；
   - `X-Client-Username` URL 编码（VEY v1.13.2）与本地 `X-Client-Session-ID` 等审计头整形需对齐；
   - variant-ssl 0.18、c-ares 13 的编译期适配。
5. **部署层**：VEY 改名影响 `deploy/` 全部脚本（二进制名、`/etc/g3proxy`→`/etc/vey-proxy`、metrics 前缀）。**缓解手段**：VEY 官方支持符号链接兼容（`ln -s vey-proxy g3proxy`，守护进程按 argv[0] 自动采用 g3 的配置文件名/metrics 前缀/控制套接字名，见迁移指南 L14-56），可让现有 run 包脚本基本不动。

### 5.3 git merge/rebase 可行性

共同祖先 `d196f19f` 存在，理论上可 `git fetch vey && git merge`。但：目录级改名 + 64% 文件内容变化 + 本地 318 文件改动，预计产生 140+ 内容冲突与大量 rename/rename 冲突，且 Cargo.lock、workspace Cargo.toml、sphinx 重组无法自动合并。**结论：直接 merge 的冲突解决成本不低于按功能移植，且结果难以审查，不推荐。**

---

## 6. 推荐同步策略

### 选项 A：不同步，留在 g3（不推荐）

- 成本：0；风险：上游仅维护模式，安全修复断供（VEY CHANGELOG 中 v1.13.9/v1.15.2 的 120+ 安全/健壮性修复无法获得，其中 HTTP 走私、panic、ICAP 解析类问题直接命中本地在用的代码路径）。
- 仅适合作为过渡期（1–2 个月）状态。

### 选项 B：移植到 VEY LTS 1.14（推荐，求稳）

- 基线：`lts/vey-proxy/1.14/default`（v1.14.4，MSRV 1.94）。只含 bug/安全修复，无 1.15 的反向代理大重构与 saphyr 切换，**与本地 v1.13.0 基线的概念距离最近**。
- 代价：错过 1.15 的 ICAP RESPMOD/OPTIONS 修复与性能特性；LTS 支持窗口到下一个 LTS 后 6 个月，届时仍需一次小版本迁移。
- 注意：LTS 1.14 已含 chrono→jiff（v1.13.10 切入），时间 API 迁移不可回避。

### 选项 C：移植到 VEY main 1.15.x（推荐，求新）

- 基线：`main`（v1.15.2，MSRV 1.95，本机工具链已满足）。获得全部修复与特性，一步到位；后续跟随上游成本低（VEY 月均 ~100 提交，但多为增量）。
- 代价：比选项 B 多承担 http_expose/site 重组、saphyr YAML 切换、控制套接字目录变化等额外适配；上游 main 仍在快速演进，移植期间基线会移动（建议冻结在某个 tag，如 `vey-proxy-v1.15.2`）。

### 选项 D：直接 git merge/rebase（不推荐，见 5.3）

### 推荐执行路线（B/C 通用，"新基线 + 功能移植"）

1. **冻结基线**：fetch VEY 指定 tag/LTS 头到新分支（如 `vey/base-1.15.2`），建立 `vey/sync` 工作分支；保留 `local/work-v113` 不动作为参照。
2. **机械改名移植纯新增模块**（1–2 天）：bypass/、reqmod/ftp/、serve/ftp_proxy/、audit_bridge.rs、inspect/ftp/、keylog.rs、g3bench icap、g3icap/ 整体拷入，批量 `g3_`→`vey_`、`g3-`→`vey-`，补 workspace 成员与依赖（icap-rs、hex 等）。
3. **横切 API 适配**（2–3 天）：chrono→jiff、variant-ssl 0.18、c-ares 13、vey-yaml/saphyr；先让 `cargo check --workspace` 通过。
4. **逐文件移植集成点**（5–8 天）：按 5.1 高危表从大到小处理 20 个文件，每个文件以 VEY 版为底、重放本地语义（旁路 tap、审计开关链、permit、keylog 传递）；61 个中等文件多数可脚本化三方合并后人工复核。ICAP service/pool/config 以 VEY 版为准，把本地 `log_audit_header`、会话 ID、bypass 钩子重新挂上。
5. **部署适配**（2–3 天）：run 包脚本改用 vey 二进制名，或用官方符号链接兼容模式保持 g3 名称；验证 `/opt/zf/g3` 布局、netns、3128 监听、CA 导入脚本。
6. **端到端回归**（3–5 天）：复用 `doc/http-icap-bypass-audit.md` 与 `docs/superpowers/` 中既有验证场景（HTTP 明文/拦截 v1/v2、FTP/FTPS 上传、截断检测、fail-open、审计头 spelling），加跑 VEY 自带 `scripts/testcases/`。
7. **文档与收尾**：更新 CLAUDE.md/doc 中的 crate 名与构建说明；把本地独有的审计约束（如"截断不得报完整"）写成测试固化。

---

## 7. 工作量估算

| 阶段 | 估算 | 依据 |
|---|---|---|
| 机械改名 + 编译通过 | 2–4 天 | 纯新增模块 ~9000 行，改名规则单一；团队有 `95787874` 移植成功经验 |
| 横切 API 适配（jiff/ssl/yaml） | 2–3 天 | 本地直接依赖 chrono 的点集中在 keylog/审计时间戳 |
| 20 个高危文件 + 61 个中等文件集成 | 5–8 天 | 双方差异合计 ~5000 行，需理解 VEY 重构意图 |
| deploy/g3icap/配置/文档 | 2–3 天 | 符号链接兼容可大幅压缩 |
| 端到端回归 + 修复 | 3–5 天 | 审计链路场景已有文档化用例 |
| **合计** | **约 14–23 人天 ≈ 3–5 人周（大型）** | 单人全职；若两人并行（lib 层与应用层分工）可压至 2–3 周 |

后续维持成本：VEY 活跃（~100 提交/月），建议每季度跟一次 tag；因本地特性将集中在少数模块（bypass/ftp_proxy/keylog），跟随成本远低于本次首移。

**风险点**：
- VEY 的 ICAP/HTTP 修复可能改变本地旁路审计依赖的行为细节（如 preview、chunked 成帧、连接复用），回归必须以审计侧抓包为准；
- `h2_to_h1` 新通路与本地 H2 旁路 tap 的交互需要专门验证；
- LTS 与 main 的选择影响 saphyr 迁移是否发生（选项 B 可暂缓）。

---

## 8. 附录：数据来源与方法

- 本地数据：`git log/diff/rev-list`（仓库 `/data/zf2zf/g3`，分支 `local/work-v113`、`master`、`local/v1.12-fork`）。
- 上游验证：GitHub API（`gh api repos/bytedance/g3/...`）确认 `b4d6c44f` 存在、master 仅领先 1 提交、维护模式声明提交 `624be5b1`。
- VEY 源码：`git clone` 因网络 GnuTLS 错误失败，改用 `gh api repos/VEY-OSS/vey/tarball/main` 下载快照（HEAD `11e966f5`，2026-11-11）解压至 `/tmp/vey-research`；提交历史经 `gh api repos/VEY-OSS/vey/commits`（11 页 ×100）获取。
- 分叉点：对 master 2999 个提交二分查询"是否存在于 VEY"，边界 `d196f19f`（存在）/`3ea5c8ad`（不存在）；另抽查中段提交 `050def8e` 确认历史连续。
- 全树对比：g3 基线快照 `gh api repos/bytedance/g3/tarball/d196f19f...` 解压至 `/tmp/g3-base`；Python 脚本做路径/内容 g3→vey 归一化（含 SPDX 版权头格式），逐文件 unified diff 计数。
- 逐文件冲突表：`git diff --numstat master..local/work-v113` 与上述归一化 diff 联接。
- VEY 版本/修复清单：`vey-proxy/CHANGELOG`（v1.13.0→v1.15.2）、`doc/migrate_from_g3_to_vey.md`、`doc/long-term_support.md`、LTS 分支头 `4c9f0267`（v1.14.4）。
- 关键 URL：
  - https://github.com/VEY-OSS/vey
  - https://github.com/VEY-OSS/vey/blob/main/doc/migrate_from_g3_to_vey.md
  - https://github.com/VEY-OSS/vey/tree/lts/vey-proxy/1.14/default
  - https://github.com/bytedance/g3 （维护模式声明见 README）