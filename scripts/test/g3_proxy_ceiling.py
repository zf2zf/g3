#!/usr/bin/env python3
"""g3proxy 同机上限探测。

与 http_proxy_perf_check.py（阈值验收测试）不同，本脚本的职责是找出 *上限
在哪里*：它一次只爬升一个维度，在负载过程中采样系统状态，并报告峰值以及
解释这些峰值的饱和证据。

模式（逗号分隔，默认 "conc,churn,throughput"）：
    conc        并发连接数          （keepalive，爬坡到 --conn-max）
    churn       每秒新建连接数      （高并发，--no-keepalive）
    throughput  总负载带宽          （大文件）
    latency     传输/协议延迟       （低并发）

每个模式都会逐级爬升并发档位，并在第一个撑不住的档位停下。每档运行期间会
采样 CPU 占用、socket 计数、空闲内存、TIME_WAIT 以及若干 nstat 计数器；
这些证据会附在该档的报告里，使「墙」可以被归因到某个具体资源，而不是靠猜。

压测端
    单个 g3bench 进程只能用一个源 IP（-B），因此约 28k 个临时端口。
    --clients N 会启动 N 个 g3bench 进程，各自绑定不同的 127.0.0.<k> 源 IP，
    把并发分摊到它们上面并汇总输出。这才让连接扫描能越过 28k；没有它，
    扫描撞到的是端口上限，而不是代理的上限。

用法：
    scripts/test/g3_proxy_ceiling.py                       # 默认扫描
    scripts/test/g3_proxy_ceiling.py --mode conc --clients 4 --conn-max 120000
    scripts/test/g3_proxy_ceiling.py --threads 4 --pin --keep-temp

依赖：python3、nginx，以及构建好的 g3bench / g3proxy。多源扫描要求
127.0.0.0/8 可绑定（Linux 默认可以；用 `ping -c1 127.0.0.2` 验证）。
"""

import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from g3bench_harness import (  # noqa: E402
    NGINX_CONF,
    BenchResult,
    aggregate_results,
    cleanup_processes,
    count_time_wait,
    cpu_sets_for_roles,
    cpu_topology,
    ephemeral_port_span,
    find_binary,
    free_port,
    install_chinese_argparse,
    ljust_w,
    log,
    merge_durations,
    read_sysctl,
    ramp_to_wall,
    source_ip,
    ss_summary,
    split_int,
    wait_port,
)

install_chinese_argparse()

SMALL_FILE_SIZE = 1024
LARGE_FILE_SIZE = 8 * 1024 * 1024

# 能解释「墙」的内核计数器：backlog 溢出、端口耗尽、建连失败。
NSTAT_KEYS = ("TcpAttemptFails", "TcpExtListenOverflows", "TcpExtListenDrops",
              "TcpExtTCPReqQFullDrop", "TcpExtTCPTimeWaitOverflow",
              "TcpExtTCPSynRetrans", "TcpExtTCPBacklogDrop")


# --------------------------------------------------------------------------- #
# 环境
# --------------------------------------------------------------------------- #

ENV_WARNINGS = [
    # (sysctl 键, 可接受的最小值, 为什么要关注)
    ("net.core.somaxconn", 32768,
     "会截断配置的 listen 队列（测试里要求 65535）"),
    ("net.ipv4.tcp_max_syn_backlog", 32768,
     "突发建连超出队列深度时可能丢 SYN"),
    ("net.core.netdev_max_backlog", 8192,
     "每 CPU 入队队列默认很小（1000）"),
    ("net.ipv4.tcp_max_tw_buckets", 131072,
     "达到该上限后内核会提前回收 TIME_WAIT socket"),
]


def env_report():
    """打印并返回限制本次测试的静态环境信息。"""
    info = {}
    try:
        import resource
        info["ulimit_n"] = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:
        info["ulimit_n"] = None
    info["nproc"] = os.cpu_count() or 1
    info["logical_cpus"], info["physical_cores"] = cpu_topology()
    try:
        mem = Path("/proc/meminfo").read_text()
        info["mem_total_mb"] = int(re.search(r"MemTotal:\s+(\d+) kB", mem).group(1)) // 1024
        info["mem_avail_mb"] = int(re.search(r"MemAvailable:\s+(\d+) kB", mem).group(1)) // 1024
    except Exception:
        info["mem_total_mb"] = info["mem_avail_mb"] = None

    log("== 运行环境 ==")
    log(f"  CPU：{info['logical_cpus']} 逻辑 / {info['physical_cores']} 物理核心"
        + ("  （SMT 已开启）" if info["logical_cpus"] != info["physical_cores"] else ""))
    log(f"  ulimit -n={info['ulimit_n']}  "
        f"内存 可用/总量 {info['mem_avail_mb']}/{info['mem_total_mb']} MiB")
    for key in ("net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog",
                "net.core.netdev_max_backlog", "net.ipv4.tcp_max_tw_buckets",
                "net.ipv4.tcp_tw_reuse", "net.ipv4.ip_local_port_range",
                "net.ipv4.tcp_mem", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem"):
        val = read_sysctl(key)
        info[key] = val
        log(f"  {key} = {val}")

    warn = []
    if info["ulimit_n"] is not None and info["ulimit_n"] < 65536:
        warn.append(f"ulimit -n={info['ulimit_n']} < 65536 "
                    "（用 `ulimit -n` 或 limits.conf 提高）")
    for key, minimum, why in ENV_WARNINGS:
        try:
            value = int(info[key])
        except (TypeError, ValueError):
            continue
        if value < minimum:
            warn.append(f"{key}={value}（< {minimum}）：{why}")
    # tcp_mem：内核的全局 TCP 内存压力阈值，单位为页。
    try:
        low, pressure, high = (int(x) for x in info["net.ipv4.tcp_mem"].split())
        info["tcp_mem_mb"] = (low, pressure, high)
        log(f"  net.ipv4.tcp_mem 低/压力/高 = "
            f"{low * 4 / 1024:.0f}/{pressure * 4 / 1024:.0f}/{high * 4 / 1024:.0f} MiB")
        if high * 4 / 1024 < 512:
            warn.append(f"net.ipv4.tcp_mem high={high * 4 / 1024:.0f} MiB 偏低；"
                        "负载下内核会丢弃 TCP 内存")
    except (AttributeError, ValueError):
        info["tcp_mem_mb"] = None

    span = ephemeral_port_span()
    if span:
        per_ip = span[1] - span[0] + 1
        log(f"  每个源 IP 的临时端口数：{per_ip}")
        if per_ip < 50000:
            warn.append(f"ip_local_port_range 每个源 IP 只有 {per_ip} 个端口；"
                        "单源运行超过这个数就会撞端口上限")

    if warn:
        log("  警告：")
        for w in warn:
            log(f"    - {w}")
    log()
    return info


# --------------------------------------------------------------------------- #
# 采样
# --------------------------------------------------------------------------- #

def nstat_snapshot(keys):
    """返回所请求的 `nstat -az` 计数器 {计数器: 整数}，取不到时返回 None。"""
    exe = shutil.which("nstat")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-az"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return None
    vals = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in keys:
            try:
                vals[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return vals


def cpu_stats():
    """从 /proc/stat 读取各 CPU 的原始 jiffies 计数（忙、总计、softirq）。

    这些是自开机以来的累计值；调用方对两次快照相减，得到采样窗口内的利用率。
    """
    cpus = []
    try:
        lines = Path("/proc/stat").read_text().splitlines()
    except OSError:
        return cpus
    for line in lines:
        if not re.match(r"cpu\d+\b", line):
            continue
        f = [int(x) for x in line.split()[1:]]
        # user nice system idle iowait irq softirq steal
        idle, iowait = f[3], f[4]
        total = sum(f)
        soft = f[7] if len(f) > 7 else 0
        busy = total - idle - iowait
        cpus.append((busy, total, soft))
    return cpus


def count_sockets(port):
    """统计本地端口为 port 的 socket 数（即代理已接受的连接）。"""
    n = 0
    try:
        out = subprocess.run(["ss", "-tan"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return n
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 4 and f":{port}" in cols[3]:
            n += 1
    return n


class Sampler:
    """在负载档位运行期间采样系统状态，以便把「墙」归因到某个资源。"""

    def __init__(self, proxy_port, origin_port):
        self.proxy_port = proxy_port
        self.origin_port = origin_port
        self.running = False

    def run(self, duration):
        self.running = True
        start_nstat = nstat_snapshot(NSTAT_KEYS)
        start_cpu = cpu_stats()
        proxy_peak = origin_peak = 0
        min_avail_kb = None
        max_tw = 0
        t_end = time.time() + duration
        while time.time() < t_end and self.running:
            proxy_peak = max(proxy_peak, count_sockets(self.proxy_port))
            origin_peak = max(origin_peak, count_sockets(self.origin_port))
            max_tw = max(max_tw, count_time_wait())
            avail = self._mem_avail_kb()
            if avail is not None:
                min_avail_kb = avail if min_avail_kb is None else min(min_avail_kb, avail)
            time.sleep(0.25)

        end_cpu = cpu_stats()
        # 窗口内的 CPU 利用率 = 各 CPU 的 delta(忙) / delta(总计) 之和，
        # 再除以 CPU 数，得到平均每 CPU 的繁忙比例。
        busy_delta = total_delta = 0.0
        per_cpu_busy = []
        for i in range(min(len(start_cpu), len(end_cpu))):
            db = end_cpu[i][0] - start_cpu[i][0]
            dt = end_cpu[i][1] - start_cpu[i][1]
            busy_delta += db
            total_delta += dt
            if dt > 0:
                per_cpu_busy.append(db / dt)
        avg_busy = busy_delta / total_delta if total_delta else 0.0
        peak_busy = max(per_cpu_busy, default=0.0)
        end_nstat = nstat_snapshot(NSTAT_KEYS)
        deltas = {}
        if start_nstat and end_nstat:
            deltas = {k: end_nstat.get(k, 0) - start_nstat.get(k, 0) for k in NSTAT_KEYS}
        return {
            "proxy_sockets_peak": proxy_peak,
            "origin_sockets_peak": origin_peak,
            "cpu_busy_frac": round(avg_busy, 3),
            "cpu_peak_busy_frac": round(peak_busy, 3),
            "mem_avail_min_mb": None if min_avail_kb is None else min_avail_kb // 1024,
            "time_wait_peak": max_tw,
            "ss_summary": ss_summary(),
            "nstat": deltas,
        }

    def stop(self):
        self.running = False

    @staticmethod
    def _mem_avail_kb():
        try:
            m = re.search(r"MemAvailable:\s+(\d+) kB", Path("/proc/meminfo").read_text())
            return int(m.group(1)) if m else None
        except OSError:
            return None


# --------------------------------------------------------------------------- #
# 负载生成
# --------------------------------------------------------------------------- #

class Bench:
    """每个源 IP 一个 g3bench 进程；扇出并汇总。"""

    def __init__(self, g3bench, proxy_port, origin_port, clients, threads,
                 pin_cpus=None, proxy_proc=None, proxy_url=None, url_base=None):
        self.g3bench = g3bench
        self.proxy_port = proxy_port
        self.origin_port = origin_port
        self.clients = clients
        self.threads = threads
        self.extra = ()
        self.cmd_prefix = ["taskset", "-c", pin_cpus] if pin_cpus else []
        self.proxy_proc = proxy_proc   # 用来发现被 OOM 杀掉的代理（仅本机模式）
        self.proxy_url = proxy_url      # 三机模式：远端代理/源站
        self.url_base = url_base

    def cmd(self, local_ip, concurrency, seconds, path):
        remote = self.proxy_url is not None
        c = [self.g3bench, "h1",
             "-x", self.proxy_url if remote else f"http://127.0.0.1:{self.proxy_port}",
             (f"{self.url_base.rstrip('/')}/{path}" if remote
              else f"http://127.0.0.1:{self.origin_port}/{path}"),
             "-c", str(concurrency),
             "-t", f"{seconds}s",
             "--no-progress-bar", "--ok-status", "200"]
        # 三机模式下 -B 绑回环源 IP 无意义；多客户端分摊并发仍可用。
        if not remote:
            c += ["-B", local_ip]
        c += ["--unaided", "--unconstrained"]
        if self.threads:
            c += ["--threads", str(self.threads)]
        c += list(self.extra)
        return c

    def run(self, concurrency, seconds, path, sampler=None, label=""):
        parts = split_int(concurrency, self.clients)
        procs = []
        for i, c in enumerate(parts):
            if c <= 0:
                continue
            procs.append(subprocess.Popen(
                self.cmd_prefix + self.cmd(source_ip(i), c, seconds, path),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        if label:
            log(f"    {label}：{self.clients} 个 g3bench，拆分 {parts}")
        sample = None
        if sampler:
            # 只采样稳态窗口（跳过爬升阶段）。
            time.sleep(min(1.5, seconds / 3))
            sample = sampler.run(max(0.5, seconds - 1.5))
        results = []
        for p in procs:
            out, _ = p.communicate(timeout=seconds + 120)
            results.append(BenchResult(out))
        agg = aggregate_results(results)
        # 如果代理在这一档中途挂了（例如被 OOM killer 杀掉），那才是「墙」，
        # 而不是负载形态的问题。记录下来，让报告能说明这一点。
        if self.proxy_proc is not None and self.proxy_proc.poll() is not None:
            agg["proxy_died"] = True
            agg["proxy_exit"] = self.proxy_proc.returncode
        return agg, results, sample


# --------------------------------------------------------------------------- #
# 爬坡
# --------------------------------------------------------------------------- #

def hold_connections(agg, n):
    """峰值总和达到 n 且请求成功，该档位才算撑住。

    peak_sum 是各客户端进程的合计；单个进程的峰值只覆盖 n 的 1/N。
    """
    return agg["peak_sum"] >= 0.95 * n and agg["success_ratio_pct"] >= 99.0


def hold_success(agg, n):
    """对 churn/throughput/latency 而言，上限不是连接数，所以唯一的失败
    条件就是请求失败。"""
    return agg["success_ratio_pct"] >= 99.0


def ramp(name, bench, sampler, start, cap, seconds, path, hold, extra=(),
         factor=2):
    """按 factor 逐级上升，直到 `hold` 失败；报告撑住的最高档与掉档证据。"""
    log(f"[{name}] 爬坡 起点={start} 上限={cap} 倍数={factor}")
    bench.extra = list(extra)

    def probe(n):
        agg, _, sample = bench.run(n, seconds, path, sampler=sampler, label=f"c={n}")
        ok = hold(agg, n)
        extra_bits = ""
        if sample and sample["nstat"]:
            hits = {k: v for k, v in sample["nstat"].items() if v}
            if hits:
                extra_bits = "  内核：" + "，".join(f"{k}={v}" for k, v in hits.items())
        mem = "" if not sample or sample["mem_avail_min_mb"] is None \
            else f"  内存={sample['mem_avail_min_mb']}MiB"
        tw = f"  TW={sample['time_wait_peak']}" if sample else ""
        cpu = f"  CPU={sample['cpu_busy_frac']:.0%}" if sample else ""
        log(f"    c={n:<7} {ljust_w('峰值', 6)}={agg['peak']:<7} "
            f"{ljust_w('合计', 6)}={agg['peak_sum']:<7} "
            f"{ljust_w('成功率', 6)}={agg['success_ratio_pct']:5.1f}%  "
            f"{ljust_w('新建/s', 8)}={agg['success_rate']:8.1f}  "
            f"{agg['recv_rate'] * 8 / 1e6:7.1f} Mbps{cpu}{mem}{tw}{extra_bits}")
        if agg.get("proxy_died"):
            log(f"    !! g3proxy 已退出（代码 {agg.get('proxy_exit')}），发生在这一档 "
                "—— 请用 `dmesg | grep -i oom` 检查是否被 OOM 杀掉")
        detail = {
            "peak": agg["peak_sum"],
            "peak_sum": agg["peak_sum"],
            "success_ratio_pct": agg["success_ratio_pct"],
            "success_rate": agg["success_rate"],
            "mbps": agg["recv_rate"] * 8 / 1e6,
            "total_mean": agg["total"]["mean"] if agg["total"] else None,
            "recvhdr_mean": agg["recvhdr"]["mean"] if agg["recvhdr"] else None,
            "cpu_busy": sample["cpu_busy_frac"] if sample else 0.0,
            "cpu_peak": sample["cpu_peak_busy_frac"] if sample else 0.0,
            "mem_avail_min": sample["mem_avail_min_mb"] if sample else None,
            "time_wait": sample["time_wait_peak"] if sample else 0,
            "proxy_sockets": sample["proxy_sockets_peak"] if sample else 0,
            "origin_sockets": sample["origin_sockets_peak"] if sample else 0,
            "nstat": sample["nstat"] if sample else {},
        }
        return ok, detail

    result = ramp_to_wall(probe, start, cap, factor=factor)
    if result["dropped_at"]:
        log(f"  -> 上限：撑住 c={result['best']}，在 c={result['dropped_at']} 掉档"
            f"（峰值 {result['dropped_peak']:.0f}）")
    else:
        log(f"  -> 已到上限：撑住 c={result['best']}（= --conn-max）；未找到上限")
    return result


# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #

PROXY_CONF = """\
runtime:
  thread_number: {threads}

log: discard

server:
  - name: bench
    escaper: default
    type: http_proxy
    listen:
      address: "127.0.0.1:{port}"
      backlog: 65535

resolver:
  - name: default
    type: c-ares

escaper:
  - name: default
    type: direct_fixed
    no_ipv6: true
    resolver: default
    resolve_strategy: IPv4Only
    bind_ip:
{ips}
    egress_network_filter:
      default: allow
      allow:
        - 127.0.0.0/8
"""


def proxy_conf(port, threads, bind_ips):
    """渲染 g3proxy 配置。

    `bind_ips` 是代理自己的出站源 IP，与客户端源 IP（g3bench -B）是两套：
    绑定出站侧可以把代理的上游连接也分散到几个临时端口池上。
    """
    ips = "".join(f"      - {ip}\n" for ip in bind_ips)
    return PROXY_CONF.format(port=port, threads=threads, ips=ips)


# --------------------------------------------------------------------------- #
# 模式
# --------------------------------------------------------------------------- #

MODES = ("conc", "churn", "throughput", "latency")

MODE_NAMES = {
    "conc": "并发连接数",
    "churn": "每秒新建连接数",
    "throughput": "吞吐",
    "latency": "延迟",
}

# 单个源 IP 在其临时端口池（以及残留的 TIME_WAIT socket）耗尽之前，大约能
# 撑住这么多连接。
CONNECTIONS_PER_SOURCE_IP = 20000


def auto_clients(conn_max):
    """覆盖所请求并发数需要多少个源 IP。

    每个 g3bench 进程有自己的源 IP，因此也有自己的临时端口池，这正是把
    测试推到单源端口墙之上的手段。
    """
    return max(1, min(16, (conn_max + CONNECTIONS_PER_SOURCE_IP - 1)
                      // CONNECTIONS_PER_SOURCE_IP))


def mode_spec(args):
    """按模式给出爬坡参数，这样 main() 就不用根据模式名层层分支。"""
    return {
        "conc": {
            "name": "并发连接数",
            "start": args.conn_start, "cap": args.conn_max,
            "seconds": args.seconds, "path": "small.bin",
            "hold": hold_connections, "extra": (), "factor": 2,
        },
        "churn": {
            "name": "每秒新建连接数",
            "start": max(200, args.conn_start // 2), "cap": args.conn_max,
            "seconds": args.seconds, "path": "small.bin",
            "hold": hold_success, "extra": ("--no-keepalive",), "factor": 2,
        },
        "throughput": {
            "name": "吞吐",
            "start": max(16, args.conn_max // 8), "cap": args.conn_max,
            "seconds": args.seconds, "path": "large.bin",
            "hold": hold_success, "extra": (), "factor": 2,
        },
        "latency": {
            "name": "延迟",
            "start": 10, "cap": 200,
            "seconds": args.seconds_long, "path": "small.bin",
            "hold": hold_success, "extra": (), "factor": 2,
        },
    }


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #

def run_remote(args, modes):
    """三机分离：本机只做客户端，代理和源站在远端。

    不启动本地服务，也不做本机采样/绑核；报告的是端到端在远端代理上撞到的
    墙。代理/源端机的资源归因请在各自机器上用 `run.sh proxy` 时的输出或
    `cpu_attrib.py` 观察。
    """
    g3bench = find_binary(args.g3bench, "g3bench")
    from urllib.parse import urlparse
    pu = urlparse(args.proxy if "://" in args.proxy else "http://" + args.proxy)
    if not pu.hostname or not pu.port:
        sys.exit(f"错误：无法解析 --proxy：{args.proxy!r}")
    if not wait_port_remote(pu.hostname, pu.port):
        sys.exit(f"错误：无法连接代理 {pu.hostname}:{pu.port}")

    clients = args.clients or 1
    client_threads = args.threads or max(1, (os.cpu_count() or 1) // max(1, clients))
    bench = Bench(g3bench, 0, 0, clients, client_threads,
                  proxy_url=args.proxy, url_base=args.url)
    log(f"三机模式：代理 {args.proxy}  源站 {args.url}  "
        f"客户端={clients} 进程 x {client_threads} 线程\n")

    specs = mode_spec(args)
    rows = []
    for mode in modes:
        spec = specs[mode]

        def probe(n, _spec=spec):
            agg, _, _ = bench.run(n, _spec["seconds"], _spec["path"],
                                  sampler=None, label=f"c={n}")
            ok = _spec["hold"](agg, n)
            log(f"    c={n:<7} 峰值={agg['peak']:<7} 合计={agg['peak_sum']:<7} "
                f"成功率={agg['success_ratio_pct']:5.1f}%  "
                f"新建/s={agg['success_rate']:8.1f}  "
                f"{agg['recv_rate'] * 8 / 1e6:7.1f} Mbps")
            return ok, {"peak": agg["peak_sum"], "success_rate": agg["success_rate"],
                        "mbps": agg["recv_rate"] * 8 / 1e6,
                        "total_mean": agg["total"]["mean"] if agg["total"] else None}

        bench.extra = list(spec["extra"])
        log(f"[{spec['name']}] 爬坡 起点={spec['start']} 上限={spec['cap']} 倍数={spec['factor']}")
        r = ramp_to_wall(probe, spec["start"], spec["cap"], factor=spec["factor"])
        r["mode"] = mode
        rows.append(r)
        if r["dropped_at"]:
            log(f"  -> 上限：撑住 c={r['best']}，在 c={r['dropped_at']} 掉档"
                f"（峰值 {r['dropped_peak']:.0f}）")
        else:
            log(f"  -> 已到上限：撑住 c={r['best']}（= --conn-max）")
        log()

    log("=" * 78)
    log("上限报告（三机模式，资源归因请在代理/源端机观察）")
    log("=" * 78)
    for r in rows:
        log()
        log(f"### {MODE_NAMES.get(r['mode'], r['mode'])}")
        if r["mode"] == "conc":
            log(f"  {('撑住 ' + str(r['best']) + ' 个并发连接，下一级失败') if r['dropped_at'] else ('在 ' + str(r['best']) + ' 处到达 --conn-max')}")
        else:
            log(f"  峰值 {max((lv.get('success_rate', 0) for lv in r['levels']), default=0):.0f}/s，"
                f"{max((lv.get('mbps', 0) for lv in r['levels']), default=0):.0f} Mbps")
    log()
    return 0


def wait_port_remote(host, port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.0)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.2)
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--g3bench", help="g3bench 可执行文件路径")
    ap.add_argument("--g3proxy", help="g3proxy 可执行文件路径")
    ap.add_argument("--mode", default="conc,churn,throughput",
                    help=f"{','.join(MODES)} 的逗号列表（默认：conc,churn,throughput）")
    ap.add_argument("--clients", type=int, default=0,
                    help="并行 g3bench 进程数，每个绑定各自的 127.0.0.x 源 IP"
                         "（默认 0 = 自动：刚好覆盖 --conn-max 所需的源 IP 数）")
    ap.add_argument("--threads", type=int, default=0,
                    help="传给每个 g3bench 的 --threads（0 = nproc/clients，"
                         "使客户端不成为瓶颈；传 1 可模拟单线程客户端）")
    ap.add_argument("--proxy-threads", type=int, default=0,
                    help="g3proxy 的 runtime.thread_number（0 = os.cpu_count()）")
    ap.add_argument("--conn-start", type=int, default=1000, help="首个并发档位")
    ap.add_argument("--conn-max", type=int, default=65536,
                    help="并发爬坡 / 吞吐并发的上限")
    ap.add_argument("--seconds", type=int, default=10, help="每档持续秒数")
    ap.add_argument("--seconds-long", type=int, default=15, help="延迟档位的持续秒数")
    ap.add_argument("--pin", action="store_true",
                    help="把 g3bench / g3proxy / nginx 绑定到不同的 CPU 集合")
    ap.add_argument("--keep-temp", action="store_true", help="保留临时目录与日志")
    ap.add_argument("--proxy", help="三机分离：远端代理 URL，如 http://10.0.0.2:3128"
                    "（给出后不启动本地服务，且必须同时给 --url）")
    ap.add_argument("--url", help="三机分离：源站基准 URL，如 http://10.0.0.3:8080")
    args = ap.parse_args()

    modes = [m.strip() for m in args.mode.split(",") if m.strip()]
    bad = [m for m in modes if m not in MODES]
    if bad:
        sys.exit(f"错误：未知模式：{bad}")
    if args.proxy and not args.url:
        sys.exit("错误：--proxy 需要配合 --url 指定源站")
    if args.url and not args.proxy:
        sys.exit("错误：--url 需要配合 --proxy 指定代理")
    if args.proxy:
        return run_remote(args, modes)

    g3bench = find_binary(args.g3bench, "g3bench")
    g3proxy = find_binary(args.g3proxy, "g3proxy")
    nginx = shutil.which("nginx")
    if not nginx:
        sys.exit("错误：未找到 nginx；请安装 nginx 以提供源站服务")

    env = env_report()

    clients = args.clients or auto_clients(args.conn_max)
    if clients != args.clients:
        log(f"  按 --conn-max {args.conn_max} 自动把客户端定为 {clients} 个源 IP")

    tmp = Path(tempfile.mkdtemp(prefix="g3proxy-ceiling-"))
    tmp.chmod(0o755)
    root = tmp / "www"
    root.mkdir()
    root.chmod(0o755)
    (root / "small.bin").write_bytes(b"a" * SMALL_FILE_SIZE)
    (root / "large.bin").write_bytes(b"a" * LARGE_FILE_SIZE)

    origin_port = free_port()
    proxy_port = free_port()
    (tmp / "nginx.conf").write_text(NGINX_CONF.format(tmp=tmp, port=origin_port, root=root))
    # 代理自己的出站源 IP，与客户端源 IP 不同。
    bind_ips = [f"127.0.1.{i + 1}" for i in range(clients)]
    threads = args.proxy_threads or env["nproc"]
    (tmp / "g3proxy.yaml").write_text(proxy_conf(proxy_port, threads, bind_ips))

    procs = {}
    rows = []
    try:
        log(f"临时目录：{tmp}")
        log(f"源站 127.0.0.1:{origin_port}  代理 127.0.0.1:{proxy_port}  "
            f"客户端={clients} 代理线程={threads}")

        # CPU 集合：每个角色一个物理核心，SMT 同级线程保留在一起，最后一个
        # 核心留给内核。基于实时拓扑推导，所以在别的机器上也能用。
        pin = {}
        if args.pin:
            pin = cpu_sets_for_roles(["client", "proxy", "nginx"],
                                     env["physical_cores"])
            if pin:
                log(f"  绑核：g3bench {pin.get('client')}，"
                    f"g3proxy {pin.get('proxy')}，nginx {pin.get('nginx')}")
            else:
                log("  已请求绑核，但无法读取 CPU 拓扑")

        nginx_cmd = [nginx, "-c", str(tmp / "nginx.conf"), "-p", str(tmp)]
        proxy_cmd = [g3proxy, "-c", str(tmp / "g3proxy.yaml"), "-C", str(tmp / "ctl")]
        if "nginx" in pin:
            nginx_cmd = ["taskset", "-c", pin["nginx"]] + nginx_cmd
        if "proxy" in pin:
            proxy_cmd = ["taskset", "-c", pin["proxy"]] + proxy_cmd

        nginx_log = open(tmp / "nginx.log", "w")
        procs["nginx"] = subprocess.Popen(nginx_cmd, stdout=nginx_log,
                                         stderr=subprocess.STDOUT, start_new_session=True)
        proxy_log = open(tmp / "g3proxy.log", "w")
        procs["g3proxy"] = subprocess.Popen(proxy_cmd, stdout=proxy_log,
                                           stderr=subprocess.STDOUT, start_new_session=True)

        for nm, port in (("源站", origin_port), ("代理", proxy_port)):
            if not wait_port(port):
                raise RuntimeError(f"{nm}未启动；见 {tmp}")
        log("两个服务已开始监听\n")

        sampler = Sampler(proxy_port, origin_port)
        client_threads = args.threads or max(1, env["logical_cpus"] // max(1, clients))
        bench = Bench(g3bench, proxy_port, origin_port, clients,
                      client_threads, pin_cpus=pin.get("client"),
                      proxy_proc=procs["g3proxy"])
        log(f"  客户端：{clients} 进程 x {client_threads} 线程，"
            f"代理：{threads} 线程")

        specs = mode_spec(args)
        for mode in modes:
            spec = specs[mode]
            r = ramp(spec["name"], bench, sampler, spec["start"], spec["cap"],
                     spec["seconds"], spec["path"], spec["hold"],
                     extra=spec["extra"], factor=spec["factor"])
            r["mode"] = mode
            rows.append(r)
            log()

    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        log(f"\n错误：{e}")
        for nm in ("g3proxy", "nginx"):
            lf = tmp / f"{nm}.log"
            if lf.is_file():
                log(f"--- {lf}（末尾）---")
                log(lf.read_text(errors="replace")[-2000:])
        return 2
    finally:
        # 按进程组回收，而不只是给 master 发信号：nginx 用 start_new_session
        # 启在独立会话里，master 若被 SIGKILL，worker 不会被连带杀死，会变成
        # 占着内存和监听端口的孤儿。cleanup_processes 对整个组发 SIGTERM。
        cleanup_processes(procs)
        if args.keep_temp:
            log(f"\n已保留临时目录：{tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    report(rows, env, args)
    return 0


def report(rows, env, args):
    log("=" * 78)
    log("上限报告")
    log("=" * 78)
    for r in rows:
        mode = r["mode"]
        log()
        log(f"### {MODE_NAMES.get(mode, mode)}")
        if mode == "conc":
            if r["dropped_at"]:
                verdict = (f"撑住 {r['best']} 个并发连接，"
                           f"下一级 c={r['dropped_at']} 失败")
            else:
                verdict = (f"在 {r['best']} 处到达上限"
                           "（调大 --conn-max 才能找到真正的墙）")
        elif mode == "churn":
            verdict = f"峰值新建连接速率 {_peak(r, 'success_rate'):.0f}/s"
        elif mode == "throughput":
            verdict = f"峰值合计吞吐 {_peak(r, 'mbps'):.0f} Mbps"
        else:
            verdict = f"最佳传输均值 {_peak(r, 'total_mean'):.3f} ms"
        log(f"  {verdict}")

        span = ephemeral_port_span()
        tw_peak = max((lv.get("time_wait", 0) for lv in r["levels"]), default=0)
        if span:
            per_ip = span[1] - span[0] + 1
            log(f"  临时端口：每个源 IP {per_ip} 个；TIME_WAIT 峰值 {tw_peak}")
            if tw_peak > 0.5 * per_ip:
                log("  可能的上限原因：临时端口耗尽 —— 已关闭的连接会把端口留在 "
                    "TIME_WAIT 里 60 秒（tcp_fin_timeout 并不能缩短 TIME_WAIT）。"
                    "请增加源 IP（--clients）或放宽 ip_local_port_range。")

        lows = [lv.get("mem_avail_min") for lv in r["levels"]
                if lv.get("mem_avail_min") is not None]
        if lows and min(lows) < 384:
            log(f"  内存压力：峰值时只剩 {min(lows)} MiB 可用 "
                "（有 OOM 风险；请约束 tcp_rmem/tcp_wmem 或降低 --conn-max）")
        cpu = max((lv.get("cpu_busy", 0) for lv in r["levels"]), default=0)
        if cpu > 0.85:
            qualifier = "" if r["dropped_at"] else \
                "（注意：爬坡撞到了 --conn-max，所以这还不是真正的墙）"
            log(f"  可能的上限原因：CPU 饱和{qualifier}（机器是共享的；"
                "--proxy-threads 只有在操作系统还有空闲核心时才有用）")
        nstat_hits = {}
        for lv in r["levels"]:
            for k, v in (lv.get("nstat") or {}).items():
                nstat_hits[k] = nstat_hits.get(k, 0) + v
        fired = {k: v for k, v in nstat_hits.items() if v}
        if fired:
            log("  爬坡期间的内核计数器：" +
                "，".join(f"{k}={v}" for k, v in fired.items()))
        else:
            log("  爬坡期间的内核计数器：均未触发 "
                "（内核没有把上限归因到 backlog 或 TIME_WAIT）")
    log()


def _peak(r, key):
    values = [lv.get(key) for lv in r["levels"] if lv.get(key) is not None]
    return max(values) if values else 0.0


if __name__ == "__main__":
    # SIGTERM 必须转换成 SystemExit 才能进入 finally 里的进程组清理：
    # Python 默认对 SIGTERM 直接终止，不跑 finally，会把 nginx/g3proxy 留成
    # 孤儿。用 kill / timeout / 作业控制终止脚本时都会走这条路径。
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
    sys.exit(main())
