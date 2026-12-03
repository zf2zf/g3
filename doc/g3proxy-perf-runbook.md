# g3proxy 压测：在新机器上怎么跑

日期：2026-12-02
适用：`scripts/test/` 下的四个工具，可直接拷贝到另一台机器独立运行（不依赖本仓库其它部分，
只需要 `g3bench` / `g3proxy` 两个二进制和 `nginx`）。

## 文件清单（拷这几个就够）

| 文件 | 作用 |
|---|---|
| `scripts/test/g3bench_harness.py` | 公共库：g3bench 输出解析、爬坡、CPU 拓扑、sysctl 建议 |
| `scripts/test/g3perf_preflight.py` | **先跑这个**：检查机器是否够用，生成内核参数 |
| `scripts/test/g3_proxy_ceiling.py` | 上限探测：找"墙"在哪（端口/CPU/内存/accept 队列） |
| `scripts/test/http_proxy_perf_check.py` | 验收脚本：5 项阈值检查（exit 0 = 通过） |
| `scripts/test/cpu_attrib.py` | 逐进程 CPU 归因（辅助排查） |

`g3bench_harness.py` 会被另外三个脚本 import，放在**同一目录**下即可。

## 依赖

```bash
# 二进制（portable 裁剪版：只依赖目标机 glibc，压测包里也能直接搬走）
deploy/build_run_package.sh      # 交互选 g3，顺带编出 portable 的 g3bench/g3proxy
# 或手工按同一套 feature 编：
cargo build --release -p g3bench -p g3proxy --no-default-features \
  --features g3bench/quic,g3bench/rustls-ring,g3bench/vendored-openssl,\
g3proxy/quic,g3proxy/rustls-ring,g3proxy/vendored-openssl,g3proxy/vendored-c-ares
# 源站
sudo apt-get install -y nginx
# Python 3.8+
python3 --version
```

## 四步流程

### 1. 预检（必做）

```bash
scripts/test/g3perf_preflight.py
```

输出机器的物理核数/SMT、内存、ulimit、每个源 IP 的临时端口数，并检查
`127.0.0.x` 能不能 bind。**退出码 0 表示机器可以跑测试**。

它还会列出当前内核参数 vs 建议值。`<- differs` 的就是需要调的。

### 2. 应用内核参数

按新机器的内存/CPU 重新生成一份（不要直接抄旧机器的）：

```bash
scripts/test/g3perf_preflight.py --write-conf --output /tmp/99-g3perf.conf
sudo cp /tmp/99-g3perf.conf /etc/sysctl.d/99-g3perf.conf
sudo sysctl --system
```

再跑一次预检确认全部一致：

```bash
scripts/test/g3perf_preflight.py | sed -n '/kernel settings/,$p'
```

> WSL2 重启会重置 `/proc/sys`，必须走 `/etc/sysctl.d/` 持久化。
> 实体机一般不会重置，但同样建议用 sysctl.d，方便回滚。

### 3. 测上限（找墙）

```bash
# 默认：并发连接 + 新建连接/s + 吞吐
scripts/test/g3_proxy_ceiling.py

# 只测并发，客户端源 IP 数量自动按 --conn-max 推算
scripts/test/g3_proxy_ceiling.py --mode conc --conn-max 200000

# 绑核跑（客户端/代理/源站各占一个物理核）
scripts/test/g3_proxy_ceiling.py --mode conc --conn-max 200000 --pin
```

输出会直接告诉你撞的是哪种墙：

```
### conc
  held 75000 concurrent connections, failed the next step at c=78750
  ephemeral ports: 55296 per source IP; TIME_WAIT peaked at 160688
  likely wall: ephemeral port exhaustion -- closed connections strand ports in
    TIME_WAIT for 60s (tcp_fin_timeout does not shorten TIME_WAIT). Use more
    source IPs (--clients) or widen ip_local_port_range.
  memory pressure: only 190 MiB free at peak (OOM risk; ...)
  likely wall: CPU saturation (the box is shared; ...)
  kernel counters across the ramp: TcpExtListenOverflows=114374, ...
```

### 4. 跑验收

```bash
scripts/test/http_proxy_perf_check.py --clients 4 --conn-max 48000
```

`--clients 4` 是多源 IP，**超过 ~28k 连接必须加**，否则测的是端口上限不是代理上限。

## 参数速查

| 参数 | 含义 | 什么时候调 |
|---|---|---|
| `--clients N` | N 个 g3bench 进程，各用独立源 IP（`127.0.0.x`） | 连接数 > 28000 时必须加 |
| `--conn-max N` | 爬坡上限 | 想找上限就调大 |
| `--conn-start N` | 爬坡起点 | 默认 1000 |
| `--seconds N` | 每级持续秒数 | 默认 10；内存吃紧就调小 |
| `--pin` | 客户端/代理/源站绑到不同物理核 | 想测代理真实能力时开 |
| `--proxy-threads N` | g3proxy 线程数 | 默认 = CPU 数 |
| `--threads N` | 每个 g3bench 线程数 | 默认 = CPU数/clients |
| `--mode` | `conc` / `churn` / `throughput` / `latency` | 逗号分隔 |

## 关键概念（换机器后最容易被坑的地方）

1. **每个连接需要一个临时端口。** 一个源 IP 的端口数 = `ip_local_port_range` 的宽度。
   要压更多连接就**加源 IP**（`--clients`），而不是加宽端口范围。
2. **TIME_WAIT 滞留 60 秒。** 关掉的连接会把端口占住 60 秒（`tcp_fin_timeout` 管不了它）。
   所以爬坡时前一级会"饿死"后一级 —— 这就是为什么验收脚本必须多源 IP。
3. **g3proxy 约占 25–70 KB/连接。** 40k 连接 ≈ 1–1.2 GB。内存不够就是 OOM，
   日志里看 `dmesg | grep -i oom`。
4. **同机三方抢核。** 直连源站的上限约 34k（4 核机器），走代理约 28k。
   这不是代理的能力上限，是压测端自己吃掉了 6/8 核。
   要测真实能力，**要么把源站放到另一台机器，要么 `--pin` 隔离**。
5. **loopback MTU 65536**，测出来的 20+ Gbps 是 memcpy 带宽，不代表网络能力。

## 排障

```bash
# 谁在吃 CPU
scripts/test/cpu_attrib.py 10 <g3proxy_pid> <nginx_pid> <g3bench_pid>

# 内核有没有丢连接
nstat -az | grep -E 'AttemptFails|ListenOverflows|ListenDrops|TCPReqQFullDrop|TCPTimeWaitOverflow'

# 端口够不够
ss -tan state time-wait | wc -l
sysctl net.ipv4.ip_local_port_range

# 被 OOM 杀了？
dmesg | grep -i "oom-kill\|Killed process"
```

## 已知问题

- nginx 用 Debian 打包版时 prefix 编进了 `/var/lib/nginx`，非 root 跑会报
  `mkdir() /var/lib/nginx/tmp/client_body failed`。脚本已在生成的 nginx.conf 里
  把所有 temp path 指到临时目录解决。
- g3bench 在"部分请求失败"时返回退出码 1（`all_succeeded()`，
  `g3bench/src/target/stats.rs:124`）。爬坡时这是"这级没撑住"的正常结果，
  验收脚本已按此处理，不会当成崩溃。
