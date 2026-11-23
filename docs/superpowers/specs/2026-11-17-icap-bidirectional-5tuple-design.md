# ICAP 上报：双向五元组补齐设计

- 日期：2026-11-17
- 分支：`local/work-v113`
- 涉及 crate：`lib/g3-icap-client`、`g3proxy`
- 状态：设计已对齐，待实现

## 1. 背景与问题

ICAP 上报时会附带连接标识头，供审计侧（repid）把一条上报关联回真实网络连接。
现状是**只有半条链**：

| 方向 | 实际两端 | 现有头 | 问题 |
|---|---|---|---|
| 入向（client ↔ proxy 接入侧） | `client_addr` ↔ 监听地址 | 只有 `X-Client-IP` / `X-Client-Port` | **缺 proxy 监听地址**，入向五元组不完整 |
| 出向（proxy ↔ upstream） | 出向本端 ↔ 上游 | `X-Proxy-IP` / `X-Proxy-PORT` / `X-Remote-IP` / `X-Remote-PORT` | 字段语义含糊，导致调用点填错 |

由此产生三类具体缺陷：

1. **入向缺一端**：审计侧拿到 `X-Client-IP:Port` 却不知道客户端连的是代理哪个监听地址。
   多监听端口部署下无法区分流量进入的是哪个 server。
2. **FTP 数据通道上报了错误地址**：`g3proxy/src/inspect/ftp/upload_data.rs:242` 在
   `intercept_pending` 里重新构造了一份局部 `data_channel_tuple`，按名遮蔽了结构体上由
   `inspect/stream/object.rs` / `inspect/tls/mod.rs` 传入的 `self.data_channel_tuple` 字段。
   这份局部值把 `task_notes.client_addr`（客户端地址）填进了
   `ConnectionTuple::server_addr`（本应是代理出向本端地址），与 `X-Client-IP` 重复，
   出向本端因此丢失。
   根因是 `ConnectionTuple::server_addr` 字段名有歧义——它既可能被理解为"代理监听地址"，
   也可能被理解为"本地地址"。
3. **头名大小写不一致**：`X-Client-Port` 小写 `Port`，`X-Proxy-PORT` / `X-Remote-PORT`
   全大写 `PORT`。

## 2. 目标与非目标

### 目标

- 上报**两条完整五元组**：入向（client ↔ proxy 监听）与出向（proxy 出向本端 ↔ upstream），
  各带协议号。
- 修正 FTP 数据通道的地址填错问题。
- 统一 `Port` 的大小写拼写。

### 非目标（本次不做）

- **SMTP / IMAP 通路**：现在只报 `X-Client-IP/Port`，不接五元组。本次不动。
- **RESPMOD 通路**：响应方向不带五元组。本次不动。
- **UDP 通路**：`ConnectionProtocol::Udp` 已定义但无调用点，本次不引入新使用方。
- 不引入 `InboundTuple` / `OutboundTuple` 两套结构体（见 §4 方案对比）。

## 3. 最终上报格式

```
REQMOD icap://<icap-host>:1344/<service> ICAP/1.0
Host: <icap-host>
Allow: 204
X-Transformed-From: HTTPS
X-Http-Version: 1.1
X-Body-Framing: content-length
X-Client-Session-ID: 3cfedfcbdce311f1af9c1db8b9f0da3c

# ── 入向五元组：client ↔ proxy 监听地址 ──
X-Client-IP: 10.0.0.5
X-Client-Port: 52334
X-Proxy-Dst-IP: 192.0.2.1
X-Proxy-Dst-Port: 8080

# ── 出向五元组：proxy 出向本端 ↔ upstream ──
X-Proxy-Src-IP: 192.0.2.1
X-Proxy-Src-Port: 40001
X-Remote-IP: 93.184.216.34
X-Remote-Port: 443

# ── 协议 ──
X-Proto-P: 6

X-TLS-VERSION: TLSv1.3
...
Encapsulated: req-hdr=0, req-body=<offset>
```

### 字段对照表

| 头名 | 取值来源 | 变更 |
|---|---|---|
| `X-Client-IP` | `task_notes.client_addr` | 不变 |
| `X-Client-Port` | `task_notes.client_addr` | 不变 |
| `X-Proxy-Dst-IP` | `task_notes.server_addr()`（监听地址） | **新增** |
| `X-Proxy-Dst-Port` | 同上 | **新增** |
| `X-Proxy-Src-IP` | `tcp_notes.local`（出向本端） | **改名**（原 `X-Proxy-IP`） |
| `X-Proxy-Src-Port` | 同上 | **改名**（原 `X-Proxy-PORT`） |
| `X-Remote-IP` | `tcp_notes.next`（上游） | 不变 |
| `X-Remote-Port` | 同上 | **大小写**（原 `X-Remote-PORT`） |
| `X-Proto-P` | `ConnectionProtocol` | 不变（TCP=6） |

### 兼容性

实现阶段需求方补充：为了兼容只认旧头名的历史审计侧程序，`X-Proxy-IP` /
`X-Proxy-PORT` **冗余保留**，与 `X-Proxy-Src-IP` / `X-Proxy-Src-Port` 同值同发，
待旧审计侧全部升级后再移除。`X-Remote-PORT` 不做兼容，统一改为 `X-Remote-Port`
（大小写修正，审计侧需同步）。

**例外：CONNECT / Upgrade 路径没有出向头。** CONNECT 送检发生在隧道建立之前，
此时出向 socket 尚不存在（`inspect/http/v1/connect`、`v1/upgrade`、`v2/connect`
都没有 `connect_notes`）。这三条路径只发入向五元组（`X-Client-*` + `X-Proxy-Dst-*`）
与 `X-Proto-P`，不发 `X-Proxy-Src-*` / `X-Remote-*`。审计侧必须能接受出向头缺失。

## 4. 方案对比

### 方案 A（选定）：`ConnectionTuple` 语义澄清为出向 + 新增 `set_listen_addr`

- `ConnectionTuple` 的 `server_addr` 字段改名为 `local_addr`，注释写明"出向本端地址"。
  改名本身就是对缺陷 2 根因的修复——字段名不再有歧义，调用点填错会一眼看出。
- 各适配器新增 `set_listen_addr(SocketAddr)`，与既有 `set_client_addr` 配对表示入向两端。
- 序列化层新增 `add_proxy_dst_addr()`，`add_connection_tuple()` 改名输出。

**优点**：改动局部；`set_client_addr` 既有调用点（SMTP/IMAP/RESPMOD）零影响；
入向与出向各自独立可选，CONNECT 缺出向时天然降级。

### 方案 B：引入 `InboundTuple` / `OutboundTuple` 两个结构

语义最清晰，但 `set_client_addr` 的既有用法必须全部改掉（`smtp`/`imap`/`respmod`
都在用），改动面明显更大，收益主要是可读性。本次非目标通路不参与，收益不抵成本。

### 方案 C：单次 `set_connection_tuples(四地址 + protocol)`

调用点最省代码，但与 `set_client_addr` 职责重叠，且 CONNECT 路径出向必然缺失，
要写大量 `Option` 处理。放弃。

## 5. 详细改动

### 5.1 `lib/g3-icap-client`

#### `src/reqmod/mod.rs`

```rust
/// 出向连接五元组：代理出向本端 ↔ 上游服务器。
/// 入向（client ↔ proxy 监听）由各适配器的 `set_client_addr` + `set_listen_addr` 表达。
pub struct ConnectionTuple {
    /// 代理出向本端地址（build 上游连接时绑定的本地 socket 地址）
    pub local_addr: SocketAddr,
    /// 上游服务器地址
    pub remote_addr: SocketAddr,
    pub protocol: ConnectionProtocol,
}
```

字段 `server_addr` → `local_addr` 是纯改名，**语义不变**（原本就应表示这个）。

#### `src/serialize/header.rs`

```rust
/// 入向五元组中代理这一端：X-Proxy-Dst-IP / X-Proxy-Dst-Port
pub(crate) fn add_proxy_dst_addr(buf: &mut Vec<u8>, addr: SocketAddr);

/// 出向五元组：X-Proxy-Src-IP / X-Proxy-Src-Port / X-Remote-IP / X-Remote-Port / X-Proto-P
pub fn add_connection_tuple(buf: &mut Vec<u8>, tuple: &ConnectionTuple);
```

`add_proxy_dst_addr` 用 `pub(crate)`：只有库内适配器需要，不对外暴露。

#### 适配器新增字段与方法

| 文件 | 新增 |
|---|---|
| `src/reqmod/h1/mod.rs` | 字段 `listen_addr: Option<SocketAddr>`、方法 `set_listen_addr()`、`push_extended_headers` 追加 |
| `src/reqmod/h2/mod.rs` | 同上 |
| `src/reqmod/bypass/mod.rs` | 同上 |
| `src/reqmod/ftp/mod.rs` | 薄壳透传 `set_listen_addr()` |

`push_extended_headers` 中入向头的输出顺序固定为
`X-Client-IP` → `X-Client-Port` → `X-Proxy-Dst-IP` → `X-Proxy-Dst-Port`，
再输出出向头，语义上连成两条链。

### 5.2 `g3proxy`

#### `src/serve/audit_bridge.rs`

`UploadAuditContext` 新增 `listen_addr: Option<SocketAddr>` 字段，`audit_and_forward`
中转调 `adapter.set_listen_addr()`。

这是 FTP 数据通道与 TLS 内层流真正上报的唯一出口，必须在这里补上。

#### 调用点补齐

| 调用点 | 改动 |
|---|---|
| `src/inspect/ftp/upload_data.rs` | **主要修复点**。`intercept_pending` 里重新构造了一份局部 `data_channel_tuple`（L242），按名遮蔽了从 `object.rs` / `tls/mod.rs` 传入的 `self.data_channel_tuple` 字段；且其 `server_addr` 误填 `ctx.task_notes.client_addr`。改为 `local_addr: ctx.connect_notes.client_addr`，并补 `UploadAuditContext.listen_addr = ctx.task_notes.server_addr` |
| `src/inspect/stream/object.rs` | 字段改名适配（`server_addr` → `local_addr`）。注意此处构造的 tuple 目前被 `upload_data.rs` 的遮蔽覆盖，实际不生效，仍需一并改正以避免将来解除遮蔽后带 bug |
| `src/inspect/tls/mod.rs` | 同上 |
| `src/serve/http_proxy/task/connect/task.rs` | 字段改名适配；补 `listen_addr = self.task_notes.server_addr()` |
| `src/inspect/http/v1/forward/mod.rs` | 补 `set_listen_addr(ctx.task_notes.server_addr)`；字段改名适配 |
| `src/inspect/http/v2/forward/mod.rs` | 同上（两处 adapter 构造点：`new_bypass_adapter` L366 与 `h2_adapter` L690，另有 4 个 `set_client_addr` 调用位） |
| `src/serve/http_proxy/task/forward/task.rs` | 补 `set_listen_addr(self.task_notes.server_addr())`；字段改名适配 |
| `src/inspect/http/v1/connect/mod.rs` | 补 `set_listen_addr`；**不设出向 tuple**（隧道未建立） |
| `src/inspect/http/v1/upgrade/mod.rs` | 同上 |
| `src/inspect/http/v2/connect/mod.rs` | 同上 |

#### 无需改 `src/serve/http_proxy/task/common.rs`

已核实：`task/forward/task.rs:68` 与 `task/connect/task.rs:54` 各自持有
`task_notes: ServerTaskNotes`，而 `ServerTaskNotes::server_addr()`
（`g3proxy/src/serve/task.rs:107`）已返回监听地址。两处直接取
`self.task_notes.server_addr()` 即可，不必给 `CommonTaskContext` 加 getter。

## 6. 测试

1. **线格式断言**（`lib/g3-icap-client/src/reqmod/bypass/mod.rs` 既有 `mod tests`）：
   把断言列表中的 `X-Proxy-IP` / `X-Proxy-PORT` / `X-Remote-PORT` 换成新名，
   并新增 `X-Proxy-Dst-IP` / `X-Proxy-Dst-Port` 断言。
2. **`serialize/header.rs` 单测**：覆盖 `add_proxy_dst_addr` 与改名后的
   `add_connection_tuple`，验证 IPv4 / IPv6 两种地址族的输出形态。
3. **缺省行为**：`set_listen_addr` 未调用时不得输出 `X-Proxy-Dst-*` 空行。
4. `cargo clippy --tests -- --deny warnings`、`cargo test -p g3-icap-client` 通过。

## 7. 文档同步

- `doc/http-icap-bypass-audit.md`：§4 示例报文与字段含义表。
- `doc/g3-icap-client新手入门.md`：§5.1 线格式、§5.2 字段一览表、§4 采集项表。
- `doc/etc-ftp配置业务流程分析.md`：§五元组相关段落（含 `add_connection_tuple` 行）。
- `lib/g3-icap-client/src/{lib.rs,reqmod/mod.rs}` 模块级 doc comment。

## 8. 风险

| 风险 | 说明 | 缓解 |
|---|---|---|
| 审计侧字段名不兼容 | 旧头直接停发，未同步升级的审计侧会丢字段 | 需求方已确认可改名；上线需与审计侧同步发布 |
| FTP 数据通道地址变化 | 修正后 `X-Proxy-Src-IP` 从"客户端地址"变为真实的出向本端，审计侧看到的值会变 | 这正是本次要修的缺陷，属预期行为变化，需在发布说明中标注 |
| CONNECT 缺出向头 | 审计侧若强依赖出向五元组做关联会拿不到 | 在设计文档与对外文档中明确标注；审计侧需按可选处理 |
