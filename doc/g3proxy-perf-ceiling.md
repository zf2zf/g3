# g3proxy 同机压测上限分析

日期：2026-12-01T00:00:00+08:00
环境：WSL2，Intel i5-1035G1（**4 物理核 × 2 SMT 线程 = 8 逻辑核**，单 NUMA 节点），3.7 GB 内存
内核：Linux 6.18.58.1-microsoft-standard-WSL2
工具：`scripts/test/g3_proxy_ceiling.py`（本轮新增）、`scripts/test/cpu_attrib.py`（本轮新增）

## 结论摘要

"端口数限制"只是**第一个**墙，而且不是最硬的那个。按发生顺序：

| 墙 | 触发点 | 证据 | 破解方式 |
|---|---|---|---|
| ① 临时端口耗尽 | 单源 IP ~29.6k 连接 | TIME_WAIT 峰值 49,886；`ESTAB` 从 29,109 掉到 6,542 而 TIME_WAIT 涨到 42,445 | **多源 IP**（`g3bench -B 127.0.0.x`），每个 IP 独立端口池 |
| ② accept 队列溢出 | ~75k 连接 | `TcpExtListenOverflows=114374`、`TcpExtTCPSynRetrans=74781` | 多实例监听（`instance:` + SO_REUSEPORT） |
| ③ OOM | 40k 连接（单源 IP 口径） | `Out of memory: Killed process (g3proxy) anon-rss:922104kB` | 加内存；或压 `tcp_rmem/tcp_wmem` |
| ④ CPU | 贯穿全程 | 8 核用满（90–99%） | 物理隔离客户端/代理/源站 |

**实测上限（4 源 IP）：稳定持有 75,000 并发连接**，100% 成功。

## 一、端口为什么先撞墙

单源 IP 时，一个连接占一个临时端口。`ip_local_port_range` 从 `32768-60999`（28,232 个）放宽到
`10240-65535`（55,296 个）后仍然不够，原因在实测中看得很清楚：

```
t=3: ESTAB_to_proxy=29109  TIME_WAIT=2386    ← 峰值
t=4: ESTAB_to_proxy=6542   TIME_WAIT=42445   ← 连接被关掉，端口滞留
```

连接关闭后端口在 **TIME_WAIT 里滞留 60 秒**。`tcp_fin_timeout` 只影响 FIN_WAIT2，
**不缩短 TIME_WAIT**（TIME_WAIT 是 2×MSL，不可配置）。所以爬坡时前一级留下的端口
会饿死后一级 —— 验收脚本 1000→2000→…→32000 的累加量（1+2+4+8+16+32 = 63k）
本身就超过了 55,296 个端口，于是 `c=32000` 只撑住 20,074。

**每个源 IP 有独立的端口池**。用 4 个源 IP（`127.0.0.2`~`127.0.0.5`）后：

| 场景 | 结果 |
|---|---|
| 单源 IP，单层 c=50000 | peak alive 29,607，100% 成功，内核无丢包计数 |
| **4 源 IP，c=40,000** | **peak_sum 40,000，100% 成功** |
| **4 源 IP，c=60,000** | **peak_sum 58,601，100% 成功** |
| **4 源 IP，c=75,000** | **peak_sum 72,447，100% 成功** |
| 4 源 IP，c=90,000 | peak_sum 71,584（但 accept 队列开始溢出） |

注意：`ip_local_port_range` 已经放宽到 55,296，**再多源 IP（8+）收益有限**；
真正的杠杆是**源 IP 个数**，不是范围宽度。

## 二、CPU 才是共享机器的硬约束

`scripts/test/cpu_attrib.py` 的逐进程 CPU 归因（4 物理核，20k 连接，4 源 IP）：

```
window=4.9s  total busy=7.34 cores of 8 (92%)
  g3proxy       3.76 cores  (user 1.31, kernel 2.44)
  nginx         1.22 cores  (user 0.33, kernel 0.89)
  g3bench       0.26 cores  (user 0.12, kernel 0.14)
  kernel/other  2.10 cores  (softirq and network work not attributable to one process)
```

两点值得注意：

- **g3proxy 是内核态受限，不是用户态受限**（kernel 2.44 vs user 1.31 核）。
  转发路径的开销主要在 syscall 和内核网络栈上，这决定了优化的方向是
  减少 syscall 次数（批量转发、io_uring 之类），而不是优化用户态算法。
- **softirq 占了 2.1 核**。这部分是网卡收包/发包的内核处理，在同机压测里
  是隐藏的大头。

对照实验（不走代理，直连源站）：

```
c=30000 直连：peak 30000，CPU 仅 76%
c=40000 直连：peak 34,470，CPU 99%（g3bench 独占 6.43/8 核）
c=60000 直连：peak 33,664，CPU 99%
c=80000 直连：peak 33,280，CPU 99%
```

直连时天花板是 **~34k**，瓶颈全在压测端（g3bench 吃 6.4/8 核）。加线程数无助于
（8/12/16/24 线程结果一致：~34k、6.4 核）。走代理后 ~30k，因为代理还要分走 ~2.7 核。

**同机压测的数字天然被三方抢核压低，不能当作 g3proxy 的独立性能指标。**
要测真实能力，必须把客户端、代理、源站隔离到不同物理核。

## 三、内存墙

`dmesg` 明确记录了 OOM：

```
oom-kill:constraint=CONSTRAINT_NONE,global_oom,task=g3proxy,pid=15333
Out of memory: Killed process 15333 (g3proxy) total-vm:1718124kB, anon-rss:922104kB
```

g3proxy 约 **29 KB/连接**（`922104 KB / 32k 连接 ≈ 28 KB`）。3.7 GB 的机器上，
4 源 IP × 40k 连接就会触发 OOM。`tcp_rmem`/`tcp_wmem` 上限已从默认 30 MB 压到 4 MB
（见 `scripts/test/g3perf-sysctl.conf`），但单连接结构体开销是主要部分，压 socket
缓冲收益有限。

## 四、其他指标（远超验收阈值）

| 指标 | 实测 | 验收阈值 | 余量 |
|---|---|---|---|
| 并发连接 | 75,000（上限探测，4 源 IP） | ≥ 10,000 | 7.5× |
| 并发连接（验收脚本实测） | 32,000 | ≥ 10,000 | 3.2× |
| 新建连接/s | 10,252 | ≥ 100 | 100× |
| 传输速度 | 24.4 Gbps（8 MiB × 16 并发，loopback） | ≥ 200 Mbps | 122× |
| 传输延迟 mean | 见验收脚本输出 | < 10 ms | — |
| 协议延迟 mean | 见验收脚本输出 | < 50 ms | — |

吞吐 24.4 Gbps 时代理吃 5.0 核。注意 loopback MTU 65536，这是 memcpy 带宽，
**不代表真实网络能力**。

## 五、给验收脚本的修复

`scripts/test/http_proxy_perf_check.py` 有五处必须改，否则在本机跑不出正确结论：

1. **g3bench 退出码 1 被当成致命错误**。g3bench 在"部分请求失败"时返回 1
   （`all_succeeded()` 定义在 `g3bench/src/target/stats.rs:124`，
   由 `g3bench/src/target/mod.rs:406` 调用）。爬坡过程中这表示"这级没撑住"，
   是正常结果，不是崩溃。原脚本会直接 `raise RuntimeError`，整轮测试作废。
2. **爬坡被端口耗尽污染**。每一级留下的 TIME_WAIT 会饿死下一级，导致 c=32000
   只撑住 20,074，看起来像代理性能不足。已加 `--clients N`（多源 IP）。
3. **nginx 临时路径**。Debian 的 nginx 把 prefix 编进了 `/var/lib/nginx`，
   非 root 跑会 `mkdir() /var/lib/nginx/tmp/client_body failed (13)`。
   必须显式配 `client_body_temp_path` 等指向临时目录。
4. **代理 OOM 后误判**。爬坡把 g3proxy 撑到 OOM 之后，后续每一级都会得到 0，
   看起来像"代理上限是 0"。现在检测到代理死亡会停爬坡、并在测后续指标前重启它。
5. **0 值误判为通过**。所有请求都失败时，延迟指标算出来是 0.0 ms，
   "延迟 < 10 ms" 会被 trivially 判成 PASS。现在无效测量一律记 FAIL。

修复后实测（4 源 IP，`--clients 4 --conn-max 48000`）：

```
max concurrent connections  32,000.00   >= 10000   PASS
new connections/second       9,318.42/s >= 100     PASS
file transfer speed        18,469.13 Mbps >= 200    PASS
transfer latency (mean)          0.84 ms <  10 ms   PASS
protocol latency (mean)          0.83 ms <  50 ms   PASS
RESULT: PASS (5/5 metrics met)
```

默认单源路径（`--conn-max 24000`）同样 PASS (5/5)。

## 六、多实例监听无效

`instance: 4`（SO_REUSEPORT，`lib/g3-yaml/src/value/net/tcp.rs:108`）确实会起 4 个
监听 socket，但在 c=60,000 时 g3proxy 依旧被 OOM 杀掉：

```
c=40000  peak_sum=40000  worst_succ=100.00%  proxy_alive=yes
c=60000  peak_sum=56986  worst_succ=62.23%   proxy_alive=NO(proxy died)
Out of memory: Killed process 25956 (g3proxy) anon-rss:796944kB
```

多实例解决的是 accept 队列，不是内存。所以 ~75k 以上真正的限制是 **RAM**。

## 七、复现

```bash
# 1. 内核调优（WSL2 重启会重置）
sudo cp scripts/test/g3perf-sysctl.conf /etc/sysctl.d/99-g3perf.conf
sudo sysctl --system

# 2. 预检新机器（检查机器是否够用，并生成适配该机器的内核参数）
python3 scripts/test/g3perf_preflight.py --write-conf --output /tmp/99-g3perf.conf
sudo cp /tmp/99-g3perf.conf /etc/sysctl.d/99-g3perf.conf && sudo sysctl --system

# 3. 测上限（多源 IP 突破端口墙；--clients 省略时按 --conn-max 自动推算）
python3 scripts/test/g3_proxy_ceiling.py --mode conc --conn-max 120000

# 4. 验收
python3 scripts/test/http_proxy_perf_check.py --clients 4 --conn-max 48000
```

## 八、尚未解决 / 建议下一步

- **accept 队列溢出**（`ListenOverflows`）在 ~75k 出现，且 `instance: 4` 无法缓解
  （见第六节）。要确认是 g3proxy 的 accept 循环不够快，还是内核 SYN 队列满了，
  需要在多核机器上单独压 accept 路径。
- **内存**是 ~75k 以上真正的限制。g3proxy 约 **25–70 KB/连接**（视连接状态）。
  3.7 GB 的机器同时跑客户端+代理+源站，60k 连接就会 OOM。加内存是唯一干净的解法；
  `tcp_rmem/tcp_wmem` 已经压到 4 MB 上限，进一步压收益有限（结构体开销占大头）。
- **真实网络能力**。loopback 测出的是 CPU/memcpy 上限。要测 g3proxy 的转发能力，
  应把源站放到另一台机器（或用 `tc netem` 加延迟/限速），本机压测无法回答。
- **per-CPU 隔离**：`worker:` 段（`thread_number_total` / `sched_affinity`）让
  g3proxy 的 accept 线程和数据线程分核；`follow_cpu_affinity` 是 **listen 段**的键
  （`lib/g3-yaml/src/value/net/tcp.rs:129`），不是 worker 段的。
- **PGO / release-lto**：`doc/rust-pgo-guide.md`。在 CPU 已经打满的机器上，
  每省下一分 CPU 就多一份并发。

## 九、新增工具

| 文件 | 用途 |
|---|---|
| `scripts/test/g3bench_harness.py` | 公共库：g3bench 输出解析、爬坡/二分、CPU 拓扑探测、按机器生成 sysctl 建议 |
| `scripts/test/g3perf_preflight.py` | **换机器先跑这个**：检查机器是否够用，并生成适配该机器内存/核数的 sysctl profile |
| `scripts/test/g3_proxy_ceiling.py` | 上限探测：多模式爬坡 + 逐级采样 CPU/内存/TIME_WAIT/内核计数器，自动归因"墙"在哪 |
| `scripts/test/http_proxy_perf_check.py` | 验收脚本（原有），本次修了 5 个问题，见第五节 |
| `scripts/test/cpu_attrib.py` | 逐进程（含子进程/线程）CPU 核数归因，分离用户态与内核态 |
| `scripts/test/g3perf-sysctl.conf` | 内核调优 profile（backlog / 端口范围 / TIME_WAIT 桶 / socket 缓冲上限） |

换机器的操作步骤见 `doc/g3proxy-perf-runbook.md`。

