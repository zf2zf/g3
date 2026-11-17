# ICAP 双向五元组补齐 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 ICAP 上报同时携带入向（client ↔ proxy 监听地址）与出向（proxy 出向本端 ↔ upstream）两条完整五元组，替换当前语义含糊的单条 tuple。

**Architecture:** 把 `ConnectionTuple` 明确为「出向」结构（`server_addr` 改名 `local_addr`），入向通过适配器新增的 `set_listen_addr()` 与既有 `set_client_addr()` 配对表达。序列化层新增 `add_proxy_dst_addr()`，`add_connection_tuple()` 改名输出。g3proxy 各上报点补注入监听地址，并修正 FTP 数据通道把客户端地址误填为出向本端的既存缺陷。

**Tech Stack:** Rust 2024 edition，`tokio`，`bytes`，`g3-icap-client` / `g3proxy` 内部 crate；测试用 `#[tokio::test]` 与既有 mock ICAP 服务器辅助函数。

## Global Constraints

- MSRV 1.86；workspace edition 2024，resolver 3。
- 必须通过 `cargo clippy --tests -- --deny warnings`。
- 头名大小写**逐字**遵守下表，不得自创变体。
- **不双发旧头**：`X-Proxy-IP` / `X-Proxy-PORT` 停发，不留兼容副本。
- 所有新增代码注释用简体中文，风格对齐周边既有注释（含 `/* added for ... */` 之类的历史标记风格不新增）。

### 最终头名对照（唯一权威）

| 头名 | 取值 | 相对现状 |
|---|---|---|
| `X-Client-IP` | `task_notes.client_addr.ip()` | 不变 |
| `X-Client-Port` | `task_notes.client_addr.port()` | 不变 |
| `X-Proxy-Dst-IP` | `task_notes.server_addr().ip()`（监听地址） | 新增 |
| `X-Proxy-Dst-Port` | `task_notes.server_addr().port()` | 新增 |
| `X-Proxy-Src-IP` | `ConnectionTuple::local_addr.ip()` | 改名（原 `X-Proxy-IP`） |
| `X-Proxy-Src-Port` | `ConnectionTuple::local_addr.port()` | 改名（原 `X-Proxy-PORT`） |
| `X-Remote-IP` | `ConnectionTuple::remote_addr.ip()` | 不变 |
| `X-Remote-Port` | `ConnectionTuple::remote_addr.port()` | 大小写（原 `X-Remote-PORT`） |
| `X-Proto-P` | `ConnectionTuple::protocol as u8` | 不变 |

### 重要前置认知

1. `ConnectionTuple::server_addr` → `local_addr` 是**纯改名**，语义不变（本就应表示代理出向本端）。
2. FTP 数据通道的真实缺陷：`g3proxy/src/inspect/ftp/upload_data.rs` 的 `intercept_pending()` 局部重造了 `data_channel_tuple` 变量，**按名遮蔽**了结构体字段 `self.data_channel_tuple`，且把 `task_notes.client_addr` 填进了 `server_addr`。两处都要改。
3. CONNECT / Upgrade / h2-connect 三条路径送检发生在隧道建立前，**没有出向地址**，只发入向头 + `X-Proto-P`。

---

## File Structure

| 文件 | 职责 | 动作 |
|---|---|---|
| `lib/g3-icap-client/src/reqmod/mod.rs` | `ConnectionTuple` / `ConnectionProtocol` 定义 | 改字段名 + 注释 |
| `lib/g3-icap-client/src/serialize/header.rs` | ICAP 扩展头序列化 | 新增 `add_proxy_dst_addr`、改 `add_connection_tuple`、加单测 |
| `lib/g3-icap-client/src/reqmod/bypass/mod.rs` | 旁路上传审计管线 | 加 `listen_addr` 字段/setter、改序列化调用、改测试断言 |
| `lib/g3-icap-client/src/reqmod/h1/mod.rs` | HTTP/1 REQMOD 适配器 | 加 `listen_addr` 字段/setter、改序列化调用 |
| `lib/g3-icap-client/src/reqmod/h2/mod.rs` | HTTP/2 REQMOD 适配器 | 同上 |
| `lib/g3-icap-client/src/reqmod/ftp/mod.rs` | FTP 上传适配器薄壳 | 透传 `set_listen_addr` |
| `g3proxy/src/serve/audit_bridge.rs` | FTP/TLS 上传审计唯一出口 | 加 `listen_addr` 字段、注入 |
| `g3proxy/src/inspect/ftp/upload_data.rs` | FTP 数据通道拦截 | 修正遮蔽与地址填错、补监听地址 |
| `g3proxy/src/inspect/stream/object.rs` | 流检测 FTP 数据通道 | 字段改名适配 |
| `g3proxy/src/inspect/tls/mod.rs` | TLS 拦截数据通道 | 字段改名适配 |
| `g3proxy/src/serve/http_proxy/task/connect/task.rs` | CONNECT 任务 | 字段改名 + 补监听地址 |
| `g3proxy/src/serve/http_proxy/task/forward/task.rs` | HTTP 转发任务 | 字段改名 + 补监听地址 |
| `g3proxy/src/inspect/http/v1/forward/mod.rs` | h1 转发检测 | 补监听地址 |
| `g3proxy/src/inspect/http/v2/forward/mod.rs` | h2 转发检测 | 补监听地址 |
| `g3proxy/src/inspect/http/v1/connect/mod.rs` | h1 CONNECT 检测 | 补监听地址（无出向） |
| `g3proxy/src/inspect/http/v1/upgrade/mod.rs` | h1 Upgrade 检测 | 同上 |
| `g3proxy/src/inspect/http/v2/connect/mod.rs` | h2 CONNECT 检测 | 同上 |
| `doc/*.md`（4 个） | 上报格式文档 | 同步头名 |

---

### Task 1: 序列化层——新增入向头 + 出向头改名

**Files:**
- Modify: `lib/g3-icap-client/src/serialize/header.rs:9-40`
- Test: `lib/g3-icap-client/src/serialize/header.rs`（文件末尾新增 `#[cfg(test)] mod tests`）

**Interfaces:**
- Consumes: 无（本任务先改序列化，`ConnectionTuple` 字段名在 Task 2 才改；本任务内部先用现有 `server_addr` 完成改名输出，Task 2 再统一字段）
- Produces:
  - `pub(crate) fn add_proxy_dst_addr(buf: &mut Vec<u8>, addr: SocketAddr)`
  - `pub fn add_connection_tuple(buf: &mut Vec<u8>, tuple: &ConnectionTuple)`（输出改名后的头）

> **注意顺序**：为避免中间状态编译失败，本任务**不改** `ConnectionTuple` 字段名，只改头名字符串与新增函数；Task 2 再改字段名并同步这里的 `tuple.server_addr` → `tuple.local_addr`。
>
> **Task 2 会破坏 `g3proxy` 编译**：字段改名后 g3proxy 有五个构造点立即可见错误，
> 而修正分布在 Task 5。执行时把 Task 2 与 Task 5 的 g3proxy 改动合为一个提交
> （详见文末 Self-Review 第 4 条）。

- [ ] **Step 1: 写失败测试**

在 `lib/g3-icap-client/src/serialize/header.rs` 末尾追加：

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::reqmod::{ConnectionProtocol, ConnectionTuple};

    fn tuple_headers(t: &ConnectionTuple) -> String {
        let mut buf = Vec::new();
        add_connection_tuple(&mut buf, t);
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn proxy_dst_addr_ipv4() {
        let mut buf = Vec::new();
        add_proxy_dst_addr(&mut buf, "192.0.2.1:8080".parse().unwrap());
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "X-Proxy-Dst-IP: 192.0.2.1\r\nX-Proxy-Dst-Port: 8080\r\n"
        );
    }

    #[test]
    fn proxy_dst_addr_ipv6() {
        let mut buf = Vec::new();
        add_proxy_dst_addr(&mut buf, "[2001:db8::1]:8080".parse().unwrap());
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "X-Proxy-Dst-IP: 2001:db8::1\r\nX-Proxy-Dst-Port: 8080\r\n"
        );
    }

    #[test]
    fn connection_tuple_uses_src_and_remote_names() {
        let t = ConnectionTuple {
            server_addr: "192.0.2.1:40001".parse().unwrap(),
            remote_addr: "93.184.216.34:443".parse().unwrap(),
            protocol: ConnectionProtocol::Tcp,
        };
        let s = tuple_headers(&t);
        assert!(s.contains("X-Proxy-Src-IP: 192.0.2.1\r\n"), "{s}");
        assert!(s.contains("X-Proxy-Src-Port: 40001\r\n"), "{s}");
        assert!(s.contains("X-Remote-IP: 93.184.216.34\r\n"), "{s}");
        assert!(s.contains("X-Remote-Port: 443\r\n"), "{s}");
        assert!(s.contains("X-Proto-P: 6\r\n"), "{s}");
        // 旧头名必须彻底消失
        assert!(!s.contains("X-Proxy-IP:"), "旧头名残留: {s}");
        assert!(!s.contains("X-Proxy-PORT:"), "旧头名残留: {s}");
        assert!(!s.contains("X-Remote-PORT:"), "旧头名残留: {s}");
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p g3-icap-client proxy_dst_addr --lib`
Expected: FAIL，编译错误 `cannot find function \`add_proxy_dst_addr\``

- [ ] **Step 3: 实现**

把 `lib/g3-icap-client/src/serialize/header.rs` 里现有的 `add_connection_tuple`（第 33-40 行附近）整体替换为：

```rust
/// 追加入向五元组的代理一端：`X-Proxy-Dst-IP` / `X-Proxy-Dst-Port`，
/// 即客户端连进来的那个监听地址。与 `add_client_addr` 一起构成
/// 「client ↔ proxy 监听地址」这条入向链。
pub(crate) fn add_proxy_dst_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    let _ = write!(buf, "X-Proxy-Dst-IP: {}\r\n", addr.ip());
    let _ = write!(buf, "X-Proxy-Dst-Port: {}\r\n", addr.port());
}

/// 追加出向五元组：`X-Proxy-Src-IP` / `X-Proxy-Src-Port`（代理出向本端）、
/// `X-Remote-IP` / `X-Remote-Port`（上游服务器）、`X-Proto-P`
/// （传输层协议的 IANA 协议号，TCP=6、UDP=17）。
pub fn add_connection_tuple(buf: &mut Vec<u8>, tuple: &ConnectionTuple) {
    let _ = write!(buf, "X-Proxy-Src-IP: {}\r\n", tuple.server_addr.ip());
    let _ = write!(buf, "X-Proxy-Src-Port: {}\r\n", tuple.server_addr.port());
    let _ = write!(buf, "X-Remote-IP: {}\r\n", tuple.remote_addr.ip());
    let _ = write!(buf, "X-Remote-Port: {}\r\n", tuple.remote_addr.port());
    let _ = write!(buf, "X-Proto-P: {}\r\n", tuple.protocol as u8);
}
```

同时更新文件顶部模块注释（第 9 行）里的头名描述：

```rust
//! - `add_connection_tuple`：X-Proxy-Src-IP/Port、X-Remote-IP/Port、X-Proto-P 出向五元组，
//!   供审计侧还原连接归属（repid 审计场景）；
//! - `add_proxy_dst_addr`：X-Proxy-Dst-IP/Port 入向五元组的代理监听端；
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p g3-icap-client --lib header::tests`
Expected: PASS（3 tests）

- [ ] **Step 5: 提交**

```bash
git add lib/g3-icap-client/src/serialize/header.rs
git commit -m "icap-client: split connection tuple headers into src/dst pairs

Rename X-Proxy-IP/PORT to X-Proxy-Src-IP/Port for the outbound leg and
add add_proxy_dst_addr for the inbound listen address. X-Remote-PORT
becomes X-Remote-Port for consistent casing."
```

---

### Task 2: `ConnectionTuple` 字段改名为 `local_addr`

**Files:**
- Modify: `lib/g3-icap-client/src/reqmod/mod.rs:63-75`
- Modify: `lib/g3-icap-client/src/serialize/header.rs`（`tuple.server_addr` → `tuple.local_addr`）
- Test: `lib/g3-icap-client/src/serialize/header.rs`（改 Task 1 的测试构造）

**Interfaces:**
- Consumes: Task 1 的 `add_connection_tuple`
- Produces: `ConnectionTuple { local_addr: SocketAddr, remote_addr: SocketAddr, protocol: ConnectionProtocol }`

- [ ] **Step 1: 先改测试，确认失败**

把 Task 1 测试里的 `server_addr:` 改为 `local_addr:`：

```rust
        let t = ConnectionTuple {
            local_addr: "192.0.2.1:40001".parse().unwrap(),
            remote_addr: "93.184.216.34:443".parse().unwrap(),
            protocol: ConnectionProtocol::Tcp,
        };
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p g3-icap-client --lib header::tests`
Expected: FAIL，`error: struct \`ConnectionTuple\` has no field named \`local_addr\``

- [ ] **Step 3: 改结构与实现**

`lib/g3-icap-client/src/reqmod/mod.rs` 中把 `ConnectionTuple` 定义替换为：

```rust
/// 出向连接五元组：代理出向本端 ↔ 上游服务器。
///
/// 入向（client ↔ proxy 监听地址）不走这个结构，由各适配器的
/// `set_client_addr()` 与 `set_listen_addr()` 配对表达，分别序列化成
/// `X-Client-*` 与 `X-Proxy-Dst-*`。
pub struct ConnectionTuple {
    /// 代理出向本端地址（建立上游连接时绑定的本地 socket 地址）
    pub local_addr: SocketAddr,
    /// 上游服务器地址
    pub remote_addr: SocketAddr,
    /// 传输层协议号，写入 ICAP 时为数值形式（TCP=6、UDP=17）
    pub protocol: ConnectionProtocol,
}
```

`lib/g3-icap-client/src/serialize/header.rs` 的 `add_connection_tuple` 内把
`tuple.server_addr` 两处替换为 `tuple.local_addr`。

模块级注释（`reqmod/mod.rs` 第 11 行与第 22 行）里的头名同步更新为
`X-Client-*` / `X-Proxy-Dst-*` / `X-Proxy-Src-*` / `X-Remote-*`。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p g3-icap-client --lib header::tests`
Expected: PASS（3 tests）

- [ ] **Step 5: 提交**

```bash
git add lib/g3-icap-client/src/reqmod/mod.rs lib/g3-icap-client/src/serialize/header.rs
git commit -m "icap-client: rename ConnectionTuple::server_addr to local_addr

The old name was ambiguous between \"proxy listen address\" and \"local
socket address\"; the latter is what the field always meant, and the
ambiguity is why callers filled in the client address by mistake."
```

---

### Task 3: `BypassAdapter` 支持入向监听地址

**Files:**
- Modify: `lib/g3-icap-client/src/reqmod/bypass/mod.rs:150-260`
- Test: `lib/g3-icap-client/src/reqmod/bypass/mod.rs`（`test_tuple_keylog_username_extended_headers_present`）

**Interfaces:**
- Consumes: Task 1 的 `add_proxy_dst_addr`、Task 2 的 `ConnectionTuple::local_addr`
- Produces: `BypassAdapter::set_listen_addr(&mut self, addr: SocketAddr)`

- [ ] **Step 1: 改测试断言，确认失败**

在 `bypass/mod.rs` 的 `test_tuple_keylog_username_extended_headers_present` 中，把构造 tuple 的代码改为：

```rust
        adapter.set_client_addr("203.0.113.7:5555".parse().unwrap());
        adapter.set_listen_addr("192.0.2.1:8080".parse().unwrap());
```
```rust
        adapter.set_connection_tuple(ConnectionTuple {
            local_addr: "192.0.2.1:40001".parse().unwrap(),
            remote_addr: "198.51.100.9:21".parse().unwrap(),
            protocol: ConnectionProtocol::Tcp,
        });
```

断言列表（`for expect in [...]`）替换为：

```rust
        for expect in [
            "REQMOD icap://",
            "Allow: 204\r\n",
            "X-Transformed-From: HTTPS\r\n",
            "X-Http-Version: 2.0\r\n",
            "X-Body-Framing: content-length\r\n",
            // 会话 ID 必须不带 `-`
            "X-Client-Session-ID: 6b3f1c2a0d4e5a6b8c9d0e1f2a3b4c5d\r\n",
            // 入向五元组：client ↔ proxy 监听地址
            "X-Client-IP: 203.0.113.7\r\n",
            "X-Client-Port: 5555\r\n",
            "X-Proxy-Dst-IP: 192.0.2.1\r\n",
            "X-Proxy-Dst-Port: 8080\r\n",
            "X-Client-Username: alice\r\n",
            "X-Authenticated-User: TG9jYWw6Ly9hbGljZQ==\r\n",
            // 出向五元组：proxy 出向本端 ↔ upstream
            "X-Proxy-Src-IP: 192.0.2.1\r\n",
            "X-Proxy-Src-Port: 40001\r\n",
            "X-Remote-IP: 198.51.100.9\r\n",
            "X-Remote-Port: 21\r\n",
            "X-Proto-P: 6\r\n",
            "X-TLS-CIPHER-SUITE: 4866\r\n",
            &format!("X-TLS-SERVER-RANDOM: {server_random}\r\n"),
            &format!("X-TLS-CLIENT-RANDOM: {client_random}\r\n"),
            &format!("X-TLS-MASTER-SECRET: {secret}\r\n"),
            &format!("Encapsulated: req-hdr=0, req-body={}\r\n", req_hdr.len()),
        ] {
```

同文件 `with_connection`（测试构造器）里的 `connection_tuple: None` 保持不变；但需在 struct 初始化处补 `listen_addr: None`（见 Step 3）。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p g3-icap-client --lib bypass::tests::test_tuple_keylog_username_extended_headers_present`
Expected: FAIL，编译错误 `no method named \`set_listen_addr\``

- [ ] **Step 3: 实现**

在 `BypassAdapter` 结构体里 `client_addr: Option<SocketAddr>,` 之后加一行：

```rust
    /// 代理监听地址（客户端连进来的本端地址），序列化成 X-Proxy-Dst-IP/Port
    listen_addr: Option<SocketAddr>,
```

`with_connection()` 的初始化里 `client_addr: None,` 之后加 `listen_addr: None,`。

在 `set_client_addr` 方法之后加：

```rust
    /// 记录代理这一侧的监听地址，最终以 `X-Proxy-Dst-IP` / `X-Proxy-Dst-Port`
    /// 头送给 ICAP，与 `set_client_addr` 一起构成入向五元组。
    pub fn set_listen_addr(&mut self, addr: SocketAddr) {
        self.listen_addr = Some(addr);
    }
```

`push_extended_headers()` 中把客户端地址那段改为（保持入向两头相邻）：

```rust
        if let Some(addr) = self.client_addr {
            crate::serialize::add_client_addr(data, addr);
        }
        // 入向五元组的代理一端：与上面的 X-Client-* 连成一条链
        if let Some(addr) = self.listen_addr {
            crate::serialize::add_proxy_dst_addr(data, addr);
        }
        if let Some(ref user) = self.client_username {
            crate::serialize::add_client_username(data, user);
        }
        /* added for connection tuple - data channel 5-tuple */
        if let Some(ref tuple) = self.connection_tuple {
            crate::serialize::add_connection_tuple(data, tuple);
        }
```

同时更新 `set_connection_tuple` 的 doc：`X-Proxy-Src-IP / X-Remote-IP / X-Proto-P 出向五元组`。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p g3-icap-client --lib bypass::tests`
Expected: PASS（全部 bypass 测试）

- [ ] **Step 5: 提交**

```bash
git add lib/g3-icap-client/src/reqmod/bypass/mod.rs
git commit -m "icap-client: report inbound listen address on the bypass adapter"
```

---

### Task 4: h1 / h2 / ftp 适配器支持入向监听地址

**Files:**
- Modify: `lib/g3-icap-client/src/reqmod/h1/mod.rs:150-300`
- Modify: `lib/g3-icap-client/src/reqmod/h2/mod.rs:145-310`
- Modify: `lib/g3-icap-client/src/reqmod/ftp/mod.rs:88-100`

**Interfaces:**
- Consumes: Task 1 的 `add_proxy_dst_addr`
- Produces:
  - `HttpRequestAdapter::set_listen_addr(&mut self, addr: SocketAddr)`
  - `H2RequestAdapter::set_listen_addr(&mut self, addr: SocketAddr)`
  - `FtpUploadAdapter::set_listen_addr(&mut self, addr: SocketAddr)`

- [ ] **Step 1: 实现 h1**

`h1/mod.rs` 的 `HttpRequestAdapter` 结构体里 `client_addr: Option<SocketAddr>,` 之后加：

```rust
    /// 代理监听地址，序列化成 X-Proxy-Dst-IP / X-Proxy-Dst-Port 上报
    listen_addr: Option<SocketAddr>,
```

在 `set_client_addr` 之后加：

```rust
    /// 设置代理监听地址，将以 `X-Proxy-Dst-IP` / `X-Proxy-Dst-Port` 上报，
    /// 与 `set_client_addr` 一起构成入向五元组。
    pub fn set_listen_addr(&mut self, addr: SocketAddr) {
        self.listen_addr = Some(addr);
    }
```

`push_extended_headers` 里 `add_client_addr` 之后加：

```rust
        if let Some(addr) = self.listen_addr {
            crate::serialize::add_proxy_dst_addr(data, addr);
        }
```

并更新 `set_connection_tuple` 的 doc 为出向五元组头名。

- [ ] **Step 2: 实现 h2**

`h2/mod.rs` 的 `H2RequestAdapter` 结构体里 `client_addr: Option<SocketAddr>,` 之后加同样的字段与注释；在 `set_client_addr` 之后加 `set_listen_addr`；`push_extended_headers` 里 `add_client_addr` 之后加同样的三行。

h2 的 `set_connection_tuple` 注释里 `X-Proxy-IP/PORT` 改为 `X-Proxy-Src-IP/Port`。

- [ ] **Step 3: 实现 ftp 薄壳**

`ftp/mod.rs` 的 `FtpUploadAdapter` impl 里 `set_client_addr` 之后加：

```rust
    /// 注入代理监听地址（X-Proxy-Dst-IP / X-Proxy-Dst-Port）。
    pub fn set_listen_addr(&mut self, addr: std::net::SocketAddr) {
        self.0.set_listen_addr(addr);
    }
```

`set_connection_tuple` 的 doc 改为 `X-Proxy-Src-IP / X-Remote-IP / X-Proto-P`。

h1 的 `adapter_with_connection` 之类的测试构造器若显式列出字段，需补 `listen_addr: None,`。用编译错误定位：

Run: `cargo build -p g3-icap-client`
Expected: 编译错误逐一指出缺失字段的位置

- [ ] **Step 4: 编译 + 全量测试**

Run: `cargo test -p g3-icap-client --lib`
Expected: PASS（含 Task 1-3 的测试）

- [ ] **Step 5: 提交**

```bash
git add lib/g3-icap-client/src/reqmod/h1/mod.rs lib/g3-icap-client/src/reqmod/h2/mod.rs lib/g3-icap-client/src/reqmod/ftp/mod.rs
git commit -m "icap-client: plumb listen address through h1, h2 and ftp adapters"
```

---

### Task 5: `UploadAuditContext` 携带监听地址（FTP/TLS 通道）

**Files:**
- Modify: `g3proxy/src/serve/audit_bridge.rs:80-95, 385-405`
- Modify: `g3proxy/src/inspect/ftp/upload_data.rs:65-75, 240-265`
- Modify: `g3proxy/src/inspect/stream/object.rs:207-215`
- Modify: `g3proxy/src/inspect/tls/mod.rs:711-720`

**Interfaces:**
- Consumes: Task 4 的 `set_listen_addr`
- Produces: `UploadAuditContext { listen_addr: Option<SocketAddr>, .. }`

- [ ] **Step 1: 加字段与注入**

`g3proxy/src/serve/audit_bridge.rs` 的 `UploadAuditContext`，在 `client_addr` 字段之后加：

```rust
    /// 代理监听地址：客户端连进来的本端地址，序列化成 X-Proxy-Dst-IP/Port
    pub(crate) listen_addr: Option<SocketAddr>,
```

`audit_and_forward()` 里 `adapter.set_client_addr(addr);` 那段之后加：

```rust
    if let Some(addr) = audit_ctx.listen_addr {
        adapter.set_listen_addr(addr);
    }
```

- [ ] **Step 2: 修正 FTP 数据通道的遮蔽与地址填错**

`g3proxy/src/inspect/ftp/upload_data.rs` 的 `intercept_pending()` 里，把局部变量构造改为**复用结构体字段**并修正地址：

```rust
                            // 数据通道出向五元组：代理出向本端 ↔ FTP 服务器。
                            // 注意不能用 task_notes.client_addr——那是下游客户端地址，
                            // 与 X-Client-IP 重复且会丢掉真实的本端出向地址。
                            let data_channel_tuple = ConnectionTuple {
                                local_addr: ctx.connect_notes.client_addr,
                                remote_addr: ctx.connect_notes.server_addr,
                                protocol: ConnectionProtocol::Tcp,
                            };
```

在 `UploadAuditContext` 初始化里 `client_addr:` 之后加：

```rust
                                listen_addr: Some(ctx.task_notes.server_addr),
```

> `ctx` 在 `intercept_pending()` 内是 `&StreamInspectContext<SC>`，`task_notes` 字段可直接读（同函数已在用 `ctx.task_notes.client_addr`）。

- [ ] **Step 3: 另两处 tuple 构造改名**

`g3proxy/src/inspect/stream/object.rs` 与 `g3proxy/src/inspect/tls/mod.rs` 中
`ConnectionTuple { server_addr: self.ctx.connect_notes.client_addr, ... }`
改为 `local_addr:`。

- [ ] **Step 4: 补全其余 `UploadAuditContext` 构造点的 `listen_addr`**

用编译错误定位所有构造点：

Run: `cargo build -p g3proxy 2>&1 | grep -A3 "missing field"`
Expected: 列出每个缺 `listen_addr` 的 `UploadAuditContext {` 字面量

已知第三处在 `g3proxy/src/serve/http_proxy/task/connect/task.rs` 的 FTP 上传登记分支，
补 `listen_addr: Some(self.task_notes.server_addr()),`。

- [ ] **Step 5: 编译确认**

Run: `cargo build -p g3proxy`
Expected: 编译通过（HTTP 各适配器的 `set_listen_addr` 调用在 Task 6）

- [ ] **Step 6: 提交**

```bash
git add g3proxy/src/serve/audit_bridge.rs g3proxy/src/inspect/ftp/upload_data.rs g3proxy/src/inspect/stream/object.rs g3proxy/src/inspect/tls/mod.rs g3proxy/src/serve/http_proxy/task/connect/task.rs
git commit -m "g3proxy: report listen address on FTP and TLS upload audit

Also fixes the FTP data channel tuple: intercept_pending shadowed the
struct field with a local that filled in the client address, so the real
outbound local address was lost and X-Client-* was duplicated."
```

---

### Task 6: HTTP 各上报点注入监听地址

**Files:**
- Modify: `g3proxy/src/inspect/http/v1/forward/mod.rs:266-280, 756`
- Modify: `g3proxy/src/inspect/http/v2/forward/mod.rs:379-395, 703`
- Modify: `g3proxy/src/serve/http_proxy/task/forward/task.rs:988-1000, 1715`
- Modify: `g3proxy/src/inspect/http/v1/connect/mod.rs:233-240`
- Modify: `g3proxy/src/inspect/http/v1/upgrade/mod.rs:323-330`
- Modify: `g3proxy/src/inspect/http/v2/connect/mod.rs:224-231`

**Interfaces:**
- Consumes: Task 4 的 `set_listen_addr`、Task 2 的 `local_addr`
- Produces: 无新接口

- [ ] **Step 1: h1 forward（bypass 与 respmod 两处）**

`inspect/http/v1/forward/mod.rs` 的 bypass 路径，在 `adapter.set_client_addr(...)` 之后加：

```rust
        adapter.set_listen_addr(self.ctx.task_notes.server_addr);
```

同文件 tuple 构造改 `local_addr:`。RESPMOD 分支（L756）只需补 `set_listen_addr`（respmod 适配器当前无 tuple）。

- [ ] **Step 2: h2 forward**

`inspect/http/v2/forward/mod.rs` 的 `new_bypass_adapter`（L379 附近）与 h2 respmod（L703）都补：

```rust
        bypass.set_listen_addr(self.ctx.task_notes.server_addr);
```
（h2 respmod 用 `adapter.set_listen_addr(...)`）

同文件 tuple 构造改 `local_addr:`。

- [ ] **Step 3: serve 层 forward task**

`serve/http_proxy/task/forward/task.rs` L988 附近补：

```rust
        adapter.set_listen_addr(self.task_notes.server_addr());
```

同处 tuple 构造改 `local_addr:`。L1715 的 respmod 分支同样补 `set_listen_addr(self.task_notes.server_addr())`。

- [ ] **Step 4: CONNECT / Upgrade 三条路径（只补入向，不设出向）**

`inspect/http/v1/connect/mod.rs`、`inspect/http/v1/upgrade/mod.rs`、
`inspect/http/v2/connect/mod.rs` 各自在 `set_client_addr` 之后加：

```rust
                adapter.set_listen_addr(self.ctx.task_notes.server_addr);
```

**不要**在这三处调 `set_connection_tuple`：送检时隧道未建立，出向 socket 不存在。

- [ ] **Step 5: 编译 + 测试**

Run: `cargo build -p g3proxy && cargo test --workspace --lib --examples`
Expected: 编译通过，全部测试 PASS

- [ ] **Step 6: 提交**

```bash
git add g3proxy/src/inspect/http g3proxy/src/serve/http_proxy
git commit -m "g3proxy: inject listen address at every HTTP audit reporting point

CONNECT and Upgrade paths report the inbound tuple only: the outbound
socket does not exist yet when the request is handed to ICAP."
```

---

### Task 7: lint 收口与文档同步

**Files:**
- Modify: `doc/http-icap-bypass-audit.md`
- Modify: `doc/g3-icap-client新手入门.md`
- Modify: `doc/etc-ftp配置业务流程分析.md`
- Modify: `docs/superpowers/specs/2026-11-01-http-icap-bypass-upload-audit-design.md`

**Interfaces:**
- Consumes: 全部前序任务
- Produces: 无

- [ ] **Step 1: clippy 收口**

Run: `cargo clippy --tests -- --deny warnings`
Expected: 无 warning / error

- [ ] **Step 2: 全量测试**

Run: `cargo test --workspace --lib --examples`
Expected: 全部 PASS

- [ ] **Step 3: 文档同步**

四个文档中的头名按下方逐项替换（只改头名字符串，不改叙述结构）：

| 旧 | 新 |
|---|---|
| `X-Proxy-IP` | `X-Proxy-Src-IP` |
| `X-Proxy-PORT` | `X-Proxy-Src-Port` |
| `X-Remote-PORT` | `X-Remote-Port` |

并在原有的五元组示例报文与字段表处补充入向两条：

```
X-Proxy-Dst-IP: 192.0.2.1      ← 新增：代理监听地址
X-Proxy-Dst-Port: 8080
```

`doc/http-icap-bypass-audit.md` 的字段含义列表里，把原来那条
「`X-Proxy-IP` / `X-Proxy-PORT` / `X-Remote-IP` / `X-Remote-PORT` / `X-Proto-P`：
连接四元组……」改写为两条：

```markdown
- `X-Client-IP` / `X-Client-Port` / `X-Proxy-Dst-IP` / `X-Proxy-Dst-Port`：
  入向五元组，客户端 ↔ 代理监听地址。
- `X-Proxy-Src-IP` / `X-Proxy-Src-Port` / `X-Remote-IP` / `X-Remote-Port` / `X-Proto-P`：
  出向五元组，代理出向本端 ↔ 上游服务器。CONNECT / Upgrade 上报在隧道建立前发生，
  不含这两组出向头。
```

- [ ] **Step 4: 校验无旧头名残留**

Run: `grep -rn "X-Proxy-PORT\|X-Remote-PORT" --include=*.rs --include=*.md . | grep -v "docs/superpowers/plans/"`
Expected: 无输出（spec 与 plan 自身的变更说明不计）

同时确认 `X-Proxy-IP` 只在历史 spec 的变更叙述里出现：

Run: `grep -rn "X-Proxy-IP" --include=*.rs .`
Expected: 无输出

- [ ] **Step 5: 提交**

```bash
git add doc docs/superpowers/specs
git commit -m "docs: update ICAP audit headers for bidirectional 5-tuple"
```

---

## Self-Review

**1. Spec coverage**

| Spec 章节 | 覆盖任务 |
|---|---|
| §3 最终上报格式（9 个头） | Task 1（序列化）、Task 3/4（适配器）、Task 6（注入） |
| §5.1 `reqmod/mod.rs` 字段改名 | Task 2 |
| §5.1 `serialize/header.rs` 两个函数 | Task 1 |
| §5.1 四个适配器新增字段/方法 | Task 3（bypass）、Task 4（h1/h2/ftp） |
| §5.2 `UploadAuditContext.listen_addr` | Task 5 |
| §5.2 调用点补齐（10 处） | Task 5（FTP/TLS 4 处）、Task 6（HTTP 6 处） |
| §5.2 无需改 `CommonTaskContext` | 已核实并反映在 Task 6 Step 3（直接用 `self.task_notes.server_addr()`） |
| §6.1 线格式断言 | Task 3 Step 1 |
| §6.2 header.rs 单测（IPv4/IPv6） | Task 1 Step 1 |
| §6.3 缺省不输出空行 | Task 1/3 的 `Option` 守卫 + 断言未覆盖则不加 |
| §6.4 clippy / test | Task 7 Step 1-2 |
| §7 文档同步 | Task 7 Step 3-4 |
| §8 风险（旧头停发、FTP 值变化、CONNECT 缺出向） | 已在 Global Constraints 与 Task 5/6 注释中体现 |

**2. Placeholder scan**：无 TBD / TODO / "类似 Task N"；所有代码块为可直接粘贴的完整实现。

**3. Type consistency**

- `add_proxy_dst_addr(buf: &mut Vec<u8>, addr: SocketAddr)` —— Task 1 定义，Task 3/4 调用，签名一致。
- `set_listen_addr(&mut self, addr: SocketAddr)` —— Task 3/4 定义（ftp 用 `std::net::SocketAddr`，与周边风格一致），Task 5/6 调用，一致。
- `ConnectionTuple::local_addr` —— Task 2 定义，Task 1/3/5/6 使用，一致。
- `UploadAuditContext::listen_addr: Option<SocketAddr>` —— Task 5 定义与使用，一致。

**4. 顺序安全性**

Task 1 不改字段名，中间态可编译可测，独立成立。

**Task 2 存在跨 crate 破坏**：改动 `ConnectionTuple` 字段名会让 `g3proxy` 立刻编译失败
（`upload_data.rs` / `object.rs` / `tls/mod.rs` / `connect/task.rs` / `forward/task.rs`
五处构造点）。因此：

- Task 2 的 Step 4 验证范围限定为 `cargo test -p g3-icap-client --lib`，
  并额外执行 `cargo build -p g3proxy` 记录**预期失败**（确认失败点正是那五处构造点，
  而不是别的问题）。
- **Task 2 与 Task 5 必须作为一对连续执行**（或合并为一次提交），
  中间状态仓库不可编译。若按任务逐个提交，应在 Task 2 的 commit message 中
  标注 `[breaks g3proxy build until the next commit]`。
- 推荐做法：把 Task 2 的字段改名与 Task 5 的 g3proxy 调用点修正放在**同一个提交**里，
  即执行 Task 2 时预先应用 Task 5 Step 2-3 的 g3proxy 改动。这样每个提交都保持绿。

Task 6 依赖 Task 4 新增的 `set_listen_addr`，但 Task 4 已让该 crate 编译通过，
所以 Task 6 是独立增量，无跨阶段破坏。
