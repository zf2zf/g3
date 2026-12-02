#!/usr/bin/env python3
"""g3bench 驱动的代理测试脚本共用工具。

http_proxy_perf_check.py（5 项阈值的验收检查）与 g3_proxy_ceiling.py
（上限探测）都用 `g3bench h1` 打压流量，并解析它的汇总输出。把这段共用的
逻辑放在这里，可以让两个工具在解析、端口分配、爬坡算法上不会各写一份而
逐渐走样。
"""

import argparse
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

DURATION_RE = re.compile(r"([0-9.]+)(ns|µs|μs|ms|s)")
DURATION_SCALE_MS = {"ns": 1e-6, "µs": 1e-3, "μs": 1e-3, "ms": 1.0, "s": 1e3}

# argparse 内建提示的对照表。argparse 的 help 文案都经过模块级的 `_()`，
# 因此替换掉它就能把 usage / options / 错误提示一并变成中文。
ARGPARSE_ZH = {
    "usage: ": "用法：",
    "options": "选项",
    "positional arguments": "位置参数",
    "show this help message and exit": "显示帮助并退出",
    "the following arguments are required: %s": "缺少必需参数：%s",
    "unrecognized arguments: %s": "无法识别的参数：%s",
    "invalid choice: %(value)r (choose from %(choices)s)": "无效选项：%(value)r（可选：%(choices)s）",
    "expected one argument": "需要一个参数",
    "expected at most one argument": "最多需要一个参数",
    "expected at least one argument": "至少需要一个参数",
}


def install_chinese_argparse():
    """让 argparse 的 help 输出使用中文（usage/options/错误提示）。

    必须在创建 ArgumentParser 之前调用。只影响本进程内后续创建的解析器。
    """
    argparse._ = lambda s: ARGPARSE_ZH.get(s, s)


def log(msg=""):
    print(msg, flush=True)


def dwidth(s):
    """返回字符串在终端里的显示宽度：全角/CJK 字符占两列。"""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def ljust_w(s, width):
    """按显示宽度左对齐补空格，保证中文标签的表格能对齐。"""
    return s + " " * max(0, width - dwidth(s))


def find_binary(explicit, name):
    """定位可执行文件：显式路径 → target/ 目录 → PATH。"""
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            sys.exit(f"错误：未在 {p} 找到 {name}")
        return str(p)
    for p in (REPO_ROOT / "target" / "release" / name, REPO_ROOT / "target" / "debug" / name):
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    found = shutil.which(name)
    if found:
        return found
    sys.exit(f"错误：未找到 {name}；请先执行 `cargo build --release`")


def terminate_process_group(proc, timeout=5.0):
    """按进程组终止一个以 `start_new_session=True` 启动的子进程。

    只对主进程发信号是不够的。若主进程被 SIGKILL（例如 nginx master），
    它的子进程（nginx worker）不会被连带终止，会被 init 收养并继续占着
    内存与监听端口 —— 这正是"僵尸 worker"的来源。

    `start_new_session=True` 让主进程同时成为会话首进程和进程组组长，组 id
    等于它自己的 pid，同组的 worker 也都在这个组里。因此对**整个进程组**发
    SIGTERM（而不是只发给主进程）才能让组内所有进程一起退出；即使主进程已经
    先死，只要还有存活成员，这个组就仍然存在，信号依然能送达。

    全程使用 SIGTERM / SIGKILL，不发 `kill -9` 以外的自定义信号，保证 nginx
    走它自己的退出流程；只有组在 timeout 内没有清空时才升级到 SIGKILL。
    """
    pgid = proc.pid  # start_new_session=True 时它既是会话首进程也是组首进程

    def group_alive():
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def send(sig):
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def wait_group_gone():
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not group_alive():
                return True
            time.sleep(0.1)
        return not group_alive()

    if group_alive():
        send(signal.SIGTERM)
        if not wait_group_gone():
            send(signal.SIGKILL)
            wait_group_gone()

    # 回收直接子进程，避免僵尸进程留在进程表里。
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass


def cleanup_processes(procs, timeout=5.0):
    """终止本脚本启动的一组服务进程（nginx / g3proxy），连同它们的进程组。

    `procs` 是 {名字: Popen}；每个 Popen 都必须用 `start_new_session=True`
    启动，否则无法按组回收其子进程。
    """
    for proc in procs.values():
        terminate_process_group(proc, timeout=timeout)


def orphaned_servers(names=("nginx", "g3proxy")):
    """找出"主进程已死、子进程还在"的残留服务进程。

    返回 [(pid, comm, pgid), ...]。判据：进程名在 `names` 里，且它所在进程组
    的组长（pgid 对应的那个进程）已经不存在。正常的 nginx worker 属于 master
    所在的进程组，组长就是 master；master 一旦被 SIGKILL，组长消失，这些
    worker 就成了无人回收的孤儿。

    以 `/proc/<pid>/stat` 为准（comm 可能含空格和括号，取最后一个 ')' 之后
    的字段）：state、ppid、pgrp 依次是第 1、2、3 个。
    """
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text().strip() not in names:
                continue
            stat = (entry / "stat").read_text()
            rest = stat[stat.rfind(")") + 2:].split()
            pgrp = int(rest[2])
        except (OSError, ValueError, IndexError):
            continue
        pid = int(entry.name)
        if pgrp == pid:
            continue  # 自己是组长（master），不是孤儿
        if not Path(f"/proc/{pgrp}").exists():
            found.append((pid, (entry / "comm").read_text().strip(), pgrp))
    return found


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def read_sysctl(key):
    try:
        return Path("/proc/sys/" + key.replace(".", "/")).read_text().strip()
    except OSError:
        return None


def ephemeral_port_span():
    """返回 ip_local_port_range 的 (low, high)：单个源 IP 的连接数上限。"""
    v = read_sysctl("net.ipv4.ip_local_port_range")
    try:
        low, high = (int(x) for x in v.split())
        return low, high
    except (AttributeError, ValueError):
        return None


def count_time_wait():
    """当前处于 TIME_WAIT 的 socket 数量；每个都占用一个临时端口。"""
    try:
        out = subprocess.run(["ss", "-tan", "state", "time-wait"],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return 0
    return max(0, len(out.splitlines()) - 1)


def ss_summary():
    """`ss -s` 的单行汇总，整理成关注项计数字典。"""
    try:
        out = subprocess.run(["ss", "-s"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return {}
    vals = {}
    for line in out.splitlines():
        m = re.search(r"(\d+)\s+(\w+)", line)
        if m:
            vals.setdefault(m.group(2), int(m.group(1)))
    return vals


def parse_metric(text, pattern, label):
    m = re.search(pattern, text)
    if not m:
        raise ValueError(f"g3bench 输出中缺少 {label}")
    return float(m.group(1))


def parse_durations(line):
    """从汇总行里解析 min/mean/sd/pct90/max 五个耗时（Rust Duration 的 Debug 格式）。"""
    vals = [float(v) * DURATION_SCALE_MS[u] for v, u in DURATION_RE.findall(line)]
    if len(vals) != 5:
        raise ValueError(f"无法解析耗时行：{line!r}")
    return {"min": vals[0], "mean": vals[1], "sd": vals[2], "pct90": vals[3], "max": vals[4]}


def split_int(total, n):
    """把 total 尽量平均地分成 n 份。"""
    base, rem = divmod(total, n)
    return [base + (1 if i < rem else 0) for i in range(n)]


class BenchResult:
    """解析后的 `g3bench h1` 汇总结果。"""

    def __init__(self, text):
        self.text = text
        self.peak = self._num(r"Peak alive:\s+(\d+)", 0)
        self.success_ratio_pct = self._num(r"Success ratio:\s+([0-9.]+)%", 0.0)
        self.success_rate = self._num(r"Success rate:\s+([0-9.]+)/s", 0.0)
        self.recv_rate = self._num(r"Recv rate:\s+([0-9.]+)B/s", 0.0)
        # 完成/失败的请求数（不是连接数）。大文件传输失败时 Complete 为 0，
        # 而 Success ratio 统计的是连接建立，仍会是 100% —— 只看它会把失败的
        # 传输算成"延迟 0ms，通过"。
        self.complete = self._num(r"Complete requests:\s+(\d+)", 0)
        self.failed = self._num(r"Failed requests:\s+(\d+)", 0)
        self.total = self._duration(r"^Total:.*$")
        self.recvhdr = self._duration(r"^RecvHdr:.*$")

    @property
    def completed_ratio_pct(self):
        """完成请求占全部请求的比例（%）。无请求时为 0。"""
        n = self.complete + self.failed
        return 100.0 * self.complete / n if n else 0.0

    def _num(self, pat, default):
        m = re.search(pat, self.text)
        return float(m.group(1)) if m else default

    def _duration(self, pat):
        m = re.search(pat, self.text, re.MULTILINE)
        if not m:
            return None
        vals = [float(v) * DURATION_SCALE_MS[u] for v, u in DURATION_RE.findall(m.group(0))]
        if len(vals) != 5:
            return None
        return {"min": vals[0], "mean": vals[1], "sd": vals[2], "pct90": vals[3], "max": vals[4]}


def merge_durations(ds):
    """把多个进程的耗时汇总成一份。

    `mean` 取各进程的均值（每个进程承担的负载份额相同）；`pct90`/`max` 取
    最差值，因为单进程的百分位无法精确合并。
    """
    ds = [d for d in ds if d]
    if not ds:
        return None
    return {
        "mean": sum(d["mean"] for d in ds) / len(ds),
        "pct90": max(d["pct90"] for d in ds),
        "max": max(d["max"] for d in ds),
        "sd": max(d["sd"] for d in ds),
    }


def aggregate_results(results):
    """把多个进程的 BenchResult 合并成一份汇总。

    峰值连接数与各类速率按求和计算（各进程是并发跑的）；成功率取最小值，
    因为任何一个客户端失败都会拖垮整个档位。
    """
    return {
        "peak": max((r.peak for r in results), default=0),
        "peak_sum": sum(r.peak for r in results),
        "success_ratio_pct": min((r.success_ratio_pct for r in results), default=0.0),
        # 完成请求比例：传输失败时这正是用来识别"无效测量"的指标。
        "completed_ratio_pct": min((r.completed_ratio_pct for r in results),
                                   default=0.0),
        "complete": sum(r.complete for r in results),
        "failed": sum(r.failed for r in results),
        "success_rate": sum(r.success_rate for r in results),
        "recv_rate": sum(r.recv_rate for r in results),
        "total": merge_durations([r.total for r in results]),
        "recvhdr": merge_durations([r.recvhdr for r in results]),
    }


NGINX_CONF = """\
worker_processes auto;
worker_rlimit_nofile 65535;
daemon off;
pid {tmp}/nginx.pid;
error_log {tmp}/nginx.err warn;
events {{
    worker_connections 65535;
    multi_accept on;
}}
http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    keepalive_timeout 75s;
    # Debian 版 nginx 把前缀编译进了 /var/lib/nginx；这里把所有临时目录重定向
    # 到 {tmp}，让它能以非特权用户运行且不去动 /var。
    client_body_temp_path {tmp}/tmp_body;
    proxy_temp_path {tmp}/tmp_proxy;
    fastcgi_temp_path {tmp}/tmp_fastcgi;
    uwsgi_temp_path {tmp}/tmp_uwsgi;
    scgi_temp_path {tmp}/tmp_scgi;
    server {{
        listen 127.0.0.1:{port} backlog=65535;
        root {root};
        location / {{ }}
    }}
}}
"""


def source_ip(index):
    """给第 n 个客户端进程分配的独立回环源 IP。

    每个源 IP 有自己的一套临时端口池，这正是测试能撑起超过单个 IP 的
    ip_local_port_range 上限的连接数的原因。
    """
    return f"127.0.0.{index + 2}"


# --------------------------------------------------------------------------- #
# CPU 拓扑
# --------------------------------------------------------------------------- #

def cpu_topology():
    """返回本机的 (逻辑 CPU 数, 物理核心数)。

    物理核心数把 SMT 同级线程算作一个核心 —— 绑核时这才是关键：两个线程
    跑在同一个物理核上并不会带来额外吞吐。
    """
    logical = os.cpu_count() or 1
    cores = set()
    for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/thread_siblings_list")):
        try:
            cores.add(path.read_text().strip())
        except OSError:
            continue
    return logical, (len(cores) or logical)


def cpu_sets_for_roles(roles, physical_cores):
    """给各个角色分配 CPU 集合，每个角色一个物理核心。

    SMT 同级线程成对保留（同一个核心的两个线程），并留出最后一个核心给内核，
    使 softirq 与网络处理不会和压测客户端抢同一个核心。

    返回 {角色: "0-1" 形式的 CPU 列表}。放不下的角色会被跳过。
    """
    pairs = []
    for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/thread_siblings_list")):
        try:
            sibs = path.read_text().strip()
        except OSError:
            continue
        cpus = []
        for part in sibs.split(","):
            if "-" in part:
                lo, hi = part.split("-")
                cpus.extend(range(int(lo), int(hi) + 1))
            else:
                cpus.append(int(part))
        pairs.append(sorted(set(cpus)))
    # de-duplicate while keeping order
    seen, uniq = set(), []
    for p in pairs:
        key = tuple(p)
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    if not uniq:
        return {}

    # Keep one core free for the kernel when there is room.
    usable = uniq[:-1] if len(uniq) > len(roles) else uniq
    out = {}
    for i, role in enumerate(roles):
        if i >= len(usable):
            break
        out[role] = ",".join(str(c) for c in usable[i])
    return out



# --------------------------------------------------------------------------- #
# 机器预检
# --------------------------------------------------------------------------- #

def mem_info_mb():
    """返回 (总量 MB, 可用 MB)，取不到时为 (None, None)。"""
    try:
        text = Path("/proc/meminfo").read_text()
        total = int(re.search(r"MemTotal:\s+(\d+) kB", text).group(1)) // 1024
        avail = int(re.search(r"MemAvailable:\s+(\d+) kB", text).group(1)) // 1024
        return total, avail
    except Exception:
        return None, None


def swap_info_mb():
    """返回 (swap 总量 MB, swap 可用 MB)，取不到时为 (None, None)。"""
    try:
        text = Path("/proc/meminfo").read_text()
        total = int(re.search(r"SwapTotal:\s+(\d+) kB", text).group(1)) // 1024
        free = int(re.search(r"SwapFree:\s+(\d+) kB", text).group(1)) // 1024
        return total, free
    except Exception:
        return None, None


def loopback_alias_works():
    """能不能绑定非 127.0.0.1 的回环地址？

    Linux 会把整个 127/8 都路由到 lo，所以绑定 127.0.0.x 不需要任何
    `ip addr add`。这里实测而不是假设：回环被收紧的机器会悄无声息地把测试
    限制在单个源 IP 的端口池上限内。
    """
    for ip in ("127.0.0.2", "127.0.1.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((ip, 0))
            return True
        except OSError:
            continue
    return False


def suggest_sysctl(total_mb):
    """按机器内存大小给出内核参数建议。

    socket 缓冲区的上下限最关键：Linux 默认的 tcp_rmem/tcp_wmem 允许每个
    socket 用到 6 MB，4 万连接的测试会因此申请几百 GB 缓冲，机器根本给不出
    来。小机器把上限调小，大机器调大。
    """
    if total_mb is None:
        total_mb = 4096
    if total_mb < 8192:
        sock_max = 4 * 1024 * 1024        # 4 MB
    elif total_mb < 32768:
        sock_max = 8 * 1024 * 1024        # 8 MB
    else:
        sock_max = 16 * 1024 * 1024       # 16 MB
    # tcp_mem 以页为单位。给 TCP 最多四分之一的内存，压力水位与低水位都
    # 明显低于高水位。
    pages_per_mb = 1024 * 1024 // 4096
    high = max(64 * 1024, total_mb // 4 * pages_per_mb)
    pressure = max(32 * 1024, high // 2)
    low = max(16 * 1024, high // 4)
    return {
        "net.core.somaxconn": 65535,
        "net.ipv4.tcp_max_syn_backlog": 65535,
        "net.core.netdev_max_backlog": 16384,
        "net.ipv4.ip_local_port_range": "10240 65535",
        "net.ipv4.tcp_max_tw_buckets": 262144,
        "net.ipv4.tcp_tw_reuse": 2,
        "net.ipv4.tcp_fin_timeout": 15,
        "net.ipv4.tcp_rmem": f"4096 65536 {sock_max}",
        "net.ipv4.tcp_wmem": f"4096 65536 {sock_max}",
        "net.ipv4.tcp_mem": f"{low} {pressure} {high}",
        "net.ipv4.tcp_syncookies": 1,
    }


SYSCTL_REASONS = {
    "net.core.somaxconn": "listen 队列长度；测试里配置的是 backlog: 65535",
    "net.ipv4.tcp_max_syn_backlog": "建连突发时的 SYN 队列深度",
    "net.core.netdev_max_backlog": "每 CPU 的 softirq 入队队列长度",
    "net.ipv4.ip_local_port_range": "每个源 IP 可用的临时端口数",
    "net.ipv4.tcp_max_tw_buckets": "TIME_WAIT socket 上限（超出会被内核提前回收）",
    "net.ipv4.tcp_tw_reuse": "新建出站连接时复用 TIME_WAIT 端口",
    "net.ipv4.tcp_fin_timeout": "FIN_WAIT2 超时（并不能缩短 TIME_WAIT）",
    "net.ipv4.tcp_rmem": "单个 socket 的接收缓冲区上下限",
    "net.ipv4.tcp_wmem": "单个 socket 的发送缓冲区上下限",
    "net.ipv4.tcp_mem": "全局 TCP 内存压力水位",
    "net.ipv4.tcp_syncookies": "保留 SYN cookies 作为兜底",
}


def machine_report():
    """一次测试所依赖的全部环境信息。"""
    logical, physical = cpu_topology()
    total_mb, avail_mb = mem_info_mb()
    swap_total_mb, swap_free_mb = swap_info_mb()
    try:
        import resource
        ulimit_n = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:
        ulimit_n = None
    span = ephemeral_port_span()
    suggested = suggest_sysctl(total_mb)
    current = {k: read_sysctl(k) for k in SYSCTL_REASONS}
    # Never suggest lowering a setting the machine already has higher: for
    # these keys a larger value is never worse.
    for key in ("net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog",
                "net.core.netdev_max_backlog", "net.ipv4.tcp_max_tw_buckets"):
        try:
            if int(current.get(key) or 0) > int(suggested[key]):
                suggested[key] = current[key]
        except (TypeError, ValueError):
            pass
    return {
        "logical_cpus": logical,
        "physical_cores": physical,
        "mem_total_mb": total_mb,
        "mem_avail_mb": avail_mb,
        "swap_total_mb": swap_total_mb,
        "swap_free_mb": swap_free_mb,
        "ulimit_n": ulimit_n,
        "ports_per_source_ip": (span[1] - span[0] + 1) if span else None,
        "loopback_alias_ok": loopback_alias_works(),
        "suggested": suggested,
        "current": current,
    }


def normalize_sysctl_value(value):
    """折叠空白，使 '10240\\t65535' 与 '10240 65535' 比较时相等。"""
    return " ".join(str(value).split())


def render_sysctl_conf(suggested):
    """把建议的参数渲染成 sysctl.d 风格的配置文件。"""
    lines = [
        "# g3bench / g3proxy / nginx 吞吐与连接数测试的内核参数调优。",
        "# 由 scripts/test/g3perf_preflight.py 生成 —— 应用前请先审阅。",
        "#",
        "# 安装：",
        "#   sudo cp <本文件> /etc/sysctl.d/99-g3perf.conf && sudo sysctl --system",
        "",
    ]
    for key, value in suggested.items():
        reason = SYSCTL_REASONS.get(key, "")
        lines.append(f"# {reason}")
        lines.append(f"{key} = {value}")
        lines.append("")
    return "\n".join(lines)


def ramp_to_wall(probe, start, cap, factor=2, min_n=200, max_rounds=8,
                 abort_exc=None):
    """把并发档位逐级往上抬，直到 `probe` 报告这一档撑不住。

    `probe(n)` 必须返回 (held: bool, detail: dict)。detail 字典按档位保存，
    调用方据此把墙归因到某个具体资源。
    返回的字典包含：撑住的最高档位、第一次失败的档位，以及访问过的所有档位。

    末尾的二分会把「撑住的最高档」和「第一个失败的档」之间的差距缩小，
    使报出来的上限是紧的，而不是「在 32k 和 64k 之间的某处」。

    若 `probe` 抛出 `abort_exc` 则立即停止爬坡，并返回已收集到的档位，
    同时置上 `aborted`。在继续往上抬已无意义时用这个 —— 例如代理已经挂了，
    之后的每个档位都只会打出 0 分。
    """
    levels = []
    best = 0
    dropped_at = dropped_peak = 0
    aborted = False

    def run(n):
        ok, detail = probe(n)
        entry = {"c": n, "held": ok, "peak": detail.get("peak", 0)}
        entry.update(detail)
        levels.append(entry)
        return ok, detail

    def climb():
        """返回 "floor"（连最低档都撑不住）、"cap"（撞到上限），
        或 (掉落的档位, 掉落的峰值) 二元组。"""
        nonlocal best
        n = start
        ok, _ = run(n)
        while not ok and n > min_n:
            n = max(min_n, n // factor)
            ok, _ = run(n)
        if not ok:
            return "floor"
        best = n
        dropped = None
        for _ in range(max_rounds):
            n = min(n * factor, cap)
            ok, detail = run(n)
            if not ok:
                dropped = (n, detail.get("peak", 0))
                break
            best = n
            if n >= cap:
                return "cap"
        # bisect between the last held level and the level that dropped
        low, high = best, dropped[0]
        for _ in range(5):
            if high - low <= max(1, low // 20):
                break
            mid = (low + high) // 2
            ok, detail = run(mid)
            if ok:
                best = low = mid
            else:
                high = mid
                dropped = (mid, detail.get("peak", 0))
        return dropped

    try:
        outcome = climb()
    except Exception as exc:
        if abort_exc is None or not isinstance(exc, abort_exc):
            raise
        aborted = True
        outcome = None

    if aborted:
        return {"levels": levels, "best": best, "dropped_at": dropped_at,
                "dropped_peak": dropped_peak, "aborted": True}
    if outcome == "floor":
        return {"levels": levels, "best": 0, "dropped_at": start,
                "dropped_peak": 0, "aborted": False}
    if outcome == "cap":
        return {"levels": levels, "best": best, "dropped_at": 0,
                "dropped_peak": 0, "aborted": False}
    dropped_at, dropped_peak = outcome
    return {"levels": levels, "best": best, "dropped_at": dropped_at,
            "dropped_peak": dropped_peak, "aborted": False}
