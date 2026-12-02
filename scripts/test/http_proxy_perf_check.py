#!/usr/bin/env python3
"""HTTP 代理性能验收检查。

启动一个 nginx 源站和一个 g3proxy HTTP 正向代理，用 g3bench h1 向代理打流量，
并检查五项阈值：

    最大并发连接数        >= 10000
    每秒新建连接数        >= 100
    文件传输速度          >= 200 Mbps
    传输延迟（Total）     <  10 ms
    协议延迟（RecvHdr）   <  50 ms

并发连接数是实测出来的，不是假设的：并发档位会逐级爬坡，直到代理撑不住为止，
并报告仍然通过的最高档位。

用法：
    scripts/test/http_proxy_perf_check.py [--g3bench 路径] [--g3proxy 路径]
                                          [--conn-max N] [--keep-temp]

依赖：python3、nginx，以及构建好的 g3bench / g3proxy（cargo build --release）。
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
    dwidth,
    ephemeral_port_span,
    find_binary,
    free_port,
    install_chinese_argparse,
    ljust_w,
    log,
    parse_durations,
    parse_metric,
    ramp_to_wall,
    read_sysctl,
    source_ip,
    split_int,
    wait_port,
)

install_chinese_argparse()

THRESHOLDS = {
    "max_conn": 10000,          # 并发连接数
    "new_conn_per_sec": 100,    # 连接数/秒
    "speed_mbps": 200.0,        # Mbps
    "transfer_latency_ms": 10.0,
    "protocol_latency_ms": 50.0,
}

SMALL_FILE_SIZE = 1024
LARGE_FILE_SIZE = 8 * 1024 * 1024

# 只有成功率达到这个比例，这次测量才算有效。大部分请求都失败的运行，绝不能
# 被报成延迟或吞吐通过。
MIN_SUCCESS_RATIO_PCT = 99.0


class ProxyDied(Exception):
    """g3proxy 在爬坡过程中退出（例如被 OOM 杀掉）时抛出。"""


def valid_run(agg, proxy_is_alive):
    """这次测量能用来做通过/失败判定吗？

    大部分请求都失败的运行，测到的是失败本身，而不是被测指标：一次全部失败
    的运行会得到 0 ms 的平均延迟，这绝不能满足「延迟 < 10 ms」。

    注意 Success ratio 统计的是**连接建立**；大文件传输在连接成功、传输失败
    时它仍是 100%，而 Complete requests 为 0、Total 耗时为 0。因此这里以
    **完成请求比例**为准。
    """
    if not proxy_is_alive:
        return False
    return (agg["success_ratio_pct"] >= MIN_SUCCESS_RATIO_PCT
            and agg["completed_ratio_pct"] >= MIN_SUCCESS_RATIO_PCT)


def invalid_reason(agg, proxy_is_alive):
    if not proxy_is_alive:
        return "g3proxy 未在运行"
    if agg["completed_ratio_pct"] < MIN_SUCCESS_RATIO_PCT:
        return (f"只有 {agg['completed_ratio_pct']:.2f}% 的请求完成"
                f"（要求 >= {MIN_SUCCESS_RATIO_PCT}%）")
    return (f"只有 {agg['success_ratio_pct']:.2f}% 的请求成功 "
            f"（要求 >= {MIN_SUCCESS_RATIO_PCT}%）")


def env_warnings():
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 20000:
            log(f"警告：ulimit -n = {soft}，10000 连接需要 >= ~20000")
    except Exception:
        pass

    # 下面每一项若停留在默认值，都会悄无声息地把测试卡在上限上。
    for key, minimum, why in (
        ("net.core.somaxconn", 10000,
         "listen 队列会被截断；执行 `sysctl -w net.core.somaxconn=65535`"),
        ("net.ipv4.tcp_max_syn_backlog", 10000,
         "突发建连超出队列深度时会丢 SYN"),
        ("net.core.netdev_max_backlog", 8192,
         "每 CPU 入队队列默认只有 1000"),
        ("net.ipv4.tcp_max_tw_buckets", 65536,
         "达到该上限后内核会提前回收 TIME_WAIT socket"),
    ):
        val = read_sysctl(key)
        if val is None:
            continue
        try:
            value = int(val)
        except ValueError:
            continue
        if value < minimum:
            log(f"警告：{key} = {value}（< {minimum}）；{why}")

    # tcp_mem 是内核的全局 TCP 内存压力阈值，单位为页。
    val = read_sysctl("net.ipv4.tcp_mem")
    if val:
        try:
            low, pressure, high = (int(x) for x in val.split())
            if high * 4 / 1024 < 512:
                log(f"警告：net.ipv4.tcp_mem = {val} "
                    f"（high = {high * 4 / 1024:.0f} MiB）；负载下内核会丢弃 TCP 内存")
        except ValueError:
            pass

    # TIME_WAIT socket 会占用临时端口 60 秒，且 tcp_fin_timeout 并不能缩短它；
    # 爬坡过程会在各档位之间不断累积。
    tw = count_time_wait()
    if tw > 5000:
        log(f"警告：已有 {tw} 个 socket 处于 TIME_WAIT；它们占着临时端口，"
            "会让爬坡饿死。请等约 60 秒，或使用 --clients。")

    span = ephemeral_port_span()
    if span:
        per_ip = span[1] - span[0] + 1
        if per_ip < 60000:
            log(f"警告：ip_local_port_range 给每个源 IP 只有 {per_ip} 个端口；"
                "单源爬坡超过这个数就会因 TIME_WAIT 而耗尽（请用 --clients）")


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

def run_bench(g3bench, proxy_port, origin_port, path, concurrency, seconds, extra=(),
              clients=1, pin_cpus=None, proxy_url=None, url_base=None):
    """跑一个 g3bench 档位，返回汇总后的指标。

    有请求失败时 g3bench 会以非零码退出（g3bench/src/target/stats.rs 里的
    all_succeeded()，由 g3bench/src/target/mod.rs 调用）。在并发爬坡过程中，
    这是「该档位撑不住」的合法结果，而不是测试脚本的故障，所以这里照常返回
    指标，由调用方决定。缺少汇总输出仍然是致命错误 —— 本脚本硬依赖
    g3bench 的输出格式。

    clients > 1 时，并发会被分摊到这么多个 g3bench 进程上，每个进程绑定
    各自的源 IP。这很重要：每个连接都需要唯一的临时端口，而单个源 IP 只有
    ip_local_port_range 那么多；已关闭的连接还会把端口留在 TIME_WAIT 里
    60 秒，所以爬坡会把自己的后续档位饿死。

    proxy_url / url_base 用于三机分离：直接访问远端代理和源站，而不是本机
    起的 127.0.0.1。三机模式下不使用 -B（回环源 IP 在别的主机上无意义）。
    """
    parts = split_int(concurrency, clients)
    procs = []
    remote = proxy_url is not None
    for i, c in enumerate(parts):
        if c <= 0:
            continue
        cmd = [
            g3bench, "h1",
            "-x", proxy_url if remote else f"http://127.0.0.1:{proxy_port}",
            f"{url_base.rstrip('/')}/{path}" if remote
            else f"http://127.0.0.1:{origin_port}/{path}",
            "-c", str(c),
            "-t", f"{seconds}s",
            "--no-progress-bar",
            "--ok-status", "200",
        ]
        # 三机模式下每台客户端用自己的网卡，-B 绑回环源 IP 没有意义。
        if clients > 1 and not remote:
            cmd += ["-B", source_ip(i)]
        cmd += list(extra)
        if pin_cpus:
            cmd = ["taskset", "-c", pin_cpus] + cmd
        log(f"  $ {' '.join(cmd)}")
        procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True))

    results = []
    failed_exit = False
    for p in procs:
        out, _ = p.communicate(timeout=seconds + 120)
        if "Peak alive:" not in out:
            raise RuntimeError(f"g3bench 没有产生汇总输出：\n{out}")
        if p.returncode != 0:
            failed_exit = True
        results.append(BenchResult(out))
    if failed_exit:
        log("    （g3bench 退出码非零：该档位有请求失败）")

    agg = aggregate_results(results)
    agg["exit_failed"] = failed_exit
    return agg


def measure_max_concurrency(g3bench, proxy_port, origin_port, start, cap, seconds,
                             clients=1, proxy_proc=None, pin_cpus=None,
                             proxy_url=None, url_base=None):
    """并发逐级往上抬，直到代理撑不住，然后二分收窄。

    峰值存活连接数达到请求的并发数、且至少 99% 的请求成功，该档位才算撑住。
    """

    def probe(n):
        agg = run_bench(g3bench, proxy_port, origin_port, "small.bin", n, seconds,
                        clients=clients, pin_cpus=pin_cpus,
                        proxy_url=proxy_url, url_base=url_base)
        peak = agg["peak_sum"]
        ratio = agg["success_ratio_pct"]
        ok = peak >= n and ratio >= MIN_SUCCESS_RATIO_PCT
        log(f"    c={n:<7} 峰值={peak:<8.0f} 成功率={ratio:6.2f}%  "
            f"{'撑住' if ok else '掉档'}")
        if died():
            # 代理都挂了，之后的每个档位都只会打 0 分，看起来像容量上限，
            # 所以在这里停止爬坡。
            raise ProxyDied()
        return ok, {"peak": peak}

    def died():
        return proxy_proc is not None and proxy_proc.poll() is not None

    result = ramp_to_wall(probe, start, cap, abort_exc=ProxyDied)
    result["proxy_died"] = died()
    if result["proxy_died"]:
        log("    g3proxy 在爬坡过程中退出；停止")
    return result


def check(rows, name, value, threshold, unit, op, note=""):
    ok = value >= threshold if op == ">=" else value < threshold
    rows.append({
        "metric": name,
        "actual": f"{value:,.2f}{unit}",
        "required": f"{op} {threshold:g}{unit}",
        "result": "通过" if ok else "失败",
        "note": note,
    })
    log(f"  {name}：{value:.3f}{unit}  （要求 {op} {threshold:g}{unit}）  "
        f"{'通过' if ok else '失败'}")
    return ok


def check_measured(rows, name, value, threshold, unit, op, note="", valid=True,
                   invalid_note=""):
    """同 check()，但无法完成的测量绝不算通过。

    全部请求都失败的运行会给延迟和吞吐打出 0 分。这些 0 会轻易满足
    「延迟 < 10 ms」和「速度 >= 200 Mbps」，从而造成假通过。
    """
    if not valid:
        rows.append({
            "metric": name,
            "actual": "n/a",
            "required": f"{op} {threshold:g}{unit}",
            "result": "失败",
            "note": invalid_note or "测量无效",
        })
        log(f"  {name}：n/a  （要求 {op} {threshold:g}{unit}）  失败 "
            f"—— {invalid_note or '测量无效'}")
        return False
    return check(rows, name, value, threshold, unit, op, note)


def print_table(rows):
    """打印固定宽度的实测值表格。"""
    cols = ("指标", "实测值", "要求", "结果", "备注")
    keys = ("metric", "actual", "required", "result", "note")
    widths = [max(dwidth(cols[i]), *(dwidth(r[keys[i]]) for r in rows))
              for i in range(len(cols))]

    def fmt(cells):
        return "  ".join(ljust_w(c, widths[i]) for i, c in enumerate(cells)).rstrip()

    log("")
    log(fmt(cols))
    log(fmt(["-" * w for w in widths]))
    for r in rows:
        log(fmt([r[k] for k in keys]))


def run_remote(args):
    """三机分离验收：本机只做客户端，代理与源站在其它机器上。

    只做连通性自检和五项指标测量；不启动本地服务、不做 OOM/进程清理
    （这些属于代理机）。并发爬坡超过单个源 IP 的端口上限时，请用
    `g3bench --local-address` 不能解决的场景改为驱动多台压测机。
    """
    g3bench = find_binary(args.g3bench, "g3bench")
    env_warnings()
    log(f"三机模式：代理 {args.proxy}   源站 {args.url}\n")

    rows = []
    try:
        # 连通性自检：代理端口能否连上。
        from urllib.parse import urlparse
        pu = urlparse(args.proxy if "://" in args.proxy else "http://" + args.proxy)
        if not pu.hostname or not pu.port:
            raise RuntimeError(f"无法解析 --proxy：{args.proxy!r}")
        if not wait_port_remote(pu.hostname, pu.port):
            raise RuntimeError(f"无法连接代理 {pu.hostname}:{pu.port}")
        log("代理可达\n")

        log("[1/5] 最大并发连接数（逐级爬坡）")
        conc = measure_max_concurrency(
            g3bench, 0, 0, args.conn_start, args.conn_max, 10,
            clients=max(1, args.clients), pin_cpus=None,
            proxy_url=args.proxy, url_base=args.url)
        note = (f"撑住 {conc['best']}，在 {conc['dropped_at']} 掉档"
                f"（峰值 {conc['dropped_peak']:.0f}）") if conc["dropped_at"] \
            else f"在 {conc['best']} 处到达 --conn-max，未找到上限"
        check(rows, "最大并发连接数", conc["best"],
              THRESHOLDS["max_conn"], "", ">=", note)

        def bench(path, conc_n, secs, extra=()):
            return run_bench(g3bench, 0, 0, path, conc_n, secs, extra,
                             clients=max(1, args.clients),
                             proxy_url=args.proxy, url_base=args.url)

        log("[2/5] 每秒新建连接数")
        agg = bench("small.bin", 100, 10, ("--no-keepalive",))
        check_measured(rows, "每秒新建连接数", agg["success_rate"],
                       THRESHOLDS["new_conn_per_sec"], "/s", ">=", "c=100，禁用 keepalive",
                       valid=valid_run(agg, True),
                       invalid_note=invalid_reason(agg, True))

        log("[3/5] 文件传输速度（8 MiB 负载）")
        agg = bench("large.bin", 16, 10)
        check_measured(rows, "文件传输速度", agg["recv_rate"] * 8 / 1e6,
                       THRESHOLDS["speed_mbps"], " Mbps", ">=",
                       f"c=16，{LARGE_FILE_SIZE // (1024 * 1024)} MiB 负载",
                       valid=valid_run(agg, True), invalid_note=invalid_reason(agg, True))

        log("[4/5] 传输延迟（完整请求周期）")
        agg = bench("small.bin", 20, 10)
        total = agg["total"]
        if total:
            log(f"    pct90 {total['pct90']:.3f}ms，max {total['max']:.3f}ms")
        check_measured(rows, "传输延迟（均值）", total["mean"] if total else 0.0,
                       THRESHOLDS["transfer_latency_ms"], " ms", "<",
                       f"c=20，pct90 {total['pct90']:.3f}ms" if total else "无耗时数据",
                       valid=valid_run(agg, True) and total is not None,
                       invalid_note=invalid_reason(agg, True))

        log("[5/5] 协议延迟（RecvHdr / 首字节）")
        recv = agg["recvhdr"]
        if recv:
            log(f"    pct90 {recv['pct90']:.3f}ms，max {recv['max']:.3f}ms")
        check_measured(rows, "协议延迟（均值）", recv["mean"] if recv else 0.0,
                       THRESHOLDS["protocol_latency_ms"], " ms", "<",
                       f"c=20，pct90 {recv['pct90']:.3f}ms" if recv else "无耗时数据",
                       valid=valid_run(agg, True) and recv is not None,
                       invalid_note=invalid_reason(agg, True))
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        log(f"\n错误：{e}")
        return 2

    print_table(rows)
    passed = sum(1 for r in rows if r["result"] == "通过")
    log("")
    if passed == len(rows):
        log(f"结果：通过（{passed}/{len(rows)} 项达标）")
        return 0
    log(f"结果：失败（{passed}/{len(rows)} 项达标）")
    return 1


def wait_port_remote(host, port, timeout=10.0):
    """连一个远端 host:port，确认可达。"""
    import socket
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
    ap.add_argument("--keep-temp", action="store_true", help="保留临时目录与日志")
    ap.add_argument("--conn-start", type=int, default=1000,
                    help="首个尝试的并发档位（默认：1000）")
    ap.add_argument("--conn-max", type=int, default=65536,
                    help="并发爬坡的上限（默认：65536）")
    ap.add_argument("--clients", type=int, default=1,
                    help="并行 g3bench 进程数，每个绑定各自的 127.0.0.x 源 IP；"
                         "超过约 28k 连接时必须使用，因为每个连接都需要唯一的"
                         "临时端口（默认：1）")
    ap.add_argument("--pin", action="store_true",
                    help="把 g3bench / g3proxy / nginx 绑定到不同的物理核心")
    ap.add_argument("--proxy", help="三机分离：远端代理 URL，如 http://10.0.0.2:3128。"
                    "给出后不在本机启动 g3proxy，且必须同时给 --url")
    ap.add_argument("--url", help="三机分离：源站基准 URL，如 http://10.0.0.3:8080")
    ap.add_argument("--preflight", action="store_true",
                    help="报告本机能力后退出")
    args = ap.parse_args()

    if args.proxy and not args.url:
        sys.exit("错误：--proxy 需要配合 --url 指定源站")
    if args.url and not args.proxy:
        sys.exit("错误：--url 需要配合 --proxy 指定代理")

    if args.preflight:
        from g3bench_harness import machine_report
        r = machine_report()
        log(f"逻辑 CPU：{r['logical_cpus']}  物理核心：{r['physical_cores']}")
        log(f"内存：共 {r['mem_total_mb']} MiB，可用 {r['mem_avail_mb']} MiB")
        log(f"ulimit -n：{r['ulimit_n']}")
        log(f"每个源 IP 的临时端口数：{r['ports_per_source_ip']}")
        log(f"可绑定回环别名（127.0.0.x）：{r['loopback_alias_ok']}")
        return 0

    if args.proxy:
        return run_remote(args)

    g3bench = find_binary(args.g3bench, "g3bench")
    g3proxy = find_binary(args.g3proxy, "g3proxy")
    nginx = shutil.which("nginx")
    if not nginx:
        sys.exit("错误：未找到 nginx；请安装 nginx 以提供源站服务")

    env_warnings()

    tmp = Path(tempfile.mkdtemp(prefix="g3proxy-perf-"))
    tmp.chmod(0o755)  # nginx worker 以非特权用户运行，必须能读文档根目录
    root = tmp / "www"
    root.mkdir()
    root.chmod(0o755)
    (root / "small.bin").write_bytes(b"a" * SMALL_FILE_SIZE)
    (root / "large.bin").write_bytes(b"a" * LARGE_FILE_SIZE)

    origin_port = free_port()
    proxy_port = free_port()
    (tmp / "nginx.conf").write_text(NGINX_CONF.format(tmp=tmp, port=origin_port, root=root))
    # 代理自己的出站源 IP。它们与客户端源 IP 是两套：bind_ip 控制的是代理
    # 到源站的 *出站* 连接，分散开可以让代理的上游连接不去挤同一个临时端口池。
    bind_ips = [f"127.0.1.{i + 1}" for i in range(max(1, args.clients))]
    (tmp / "g3proxy.yaml").write_text(
        PROXY_CONF.format(port=proxy_port, threads=os.cpu_count() or 1,
                          ips="".join(f"      - {ip}\n" for ip in bind_ips))
    )

    procs = {}
    rows = []
    try:
        log(f"临时目录：{tmp}")
        log(f"源站：127.0.0.1:{origin_port}   代理：127.0.0.1:{proxy_port}")

        # CPU 集合：每个角色一个物理核心，SMT 同级线程保留在一起，最后一个
        # 核心留给内核。基于实时拓扑推导，所以在别的机器上也能用。
        pin = {}
        if args.pin:
            pin = cpu_sets_for_roles(["client", "proxy", "nginx"],
                                     cpu_topology()[1])
            if pin:
                log(f"  绑核：g3bench {pin.get('client')}，"
                    f"g3proxy {pin.get('proxy')}，nginx {pin.get('nginx')}")

        nginx_cmd = [nginx, "-c", str(tmp / "nginx.conf"), "-p", str(tmp)]
        if "nginx" in pin:
            nginx_cmd = ["taskset", "-c", pin["nginx"]] + nginx_cmd
        nginx_log = open(tmp / "nginx.log", "w")
        procs["nginx"] = subprocess.Popen(
            nginx_cmd, stdout=nginx_log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )

        def start_proxy():
            """（重新）启动 g3proxy。它在重压爬坡下可能被 OOM 杀掉，而剩余
            指标仍然需要活着的代理才能测量。"""
            cmd = [g3proxy, "-c", str(tmp / "g3proxy.yaml"), "-C", str(tmp / "ctl")]
            if "proxy" in pin:
                cmd = ["taskset", "-c", pin["proxy"]] + cmd
            lf = open(tmp / "g3proxy.log", "a")
            p = subprocess.Popen(
                cmd, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True,
            )
            procs["g3proxy"] = p
            return p

        start_proxy()

        for name, port in (("源站", origin_port), ("代理", proxy_port)):
            if not wait_port(port):
                raise RuntimeError(f"{name}未启动；见 {tmp}")
        log("两个服务已开始监听\n")

        log("[1/5] 最大并发连接数（逐级爬坡）")
        conc = measure_max_concurrency(g3bench, proxy_port, origin_port,
                                       args.conn_start, args.conn_max, 10,
                                       clients=args.clients,
                                       proxy_proc=procs["g3proxy"],
                                       pin_cpus=pin.get("client"))
        if conc.get("proxy_died"):
            note = (f"g3proxy 在爬坡中退出（退出前撑住 {conc['best']}）"
                    "—— 请检查 `dmesg | grep -i oom`")
        elif conc["dropped_at"]:
            note = (f"撑住 {conc['best']}，在 {conc['dropped_at']} 掉档"
                    f"（峰值 {conc['dropped_peak']:.0f}）")
        else:
            note = "爬坡到上限"
        check(rows, "最大并发连接数", conc["best"],
              THRESHOLDS["max_conn"], "", ">=", note)

        def proxy_alive():
            return procs["g3proxy"].poll() is None

        def ensure_proxy():
            """g3proxy 若已挂（例如爬坡中被 OOM 杀掉）则重启。"""
            if proxy_alive():
                return True
            log("    g3proxy 未在运行；为剩余指标重启它")
            start_proxy()
            if not wait_port(proxy_port, timeout=15.0):
                raise RuntimeError("g3proxy 未能重新启动")
            return True

        log("[2/5] 每秒新建连接数")
        ensure_proxy()
        agg = run_bench(g3bench, proxy_port, origin_port, "small.bin", 100, 10,
                        ("--no-keepalive",))
        check_measured(rows, "每秒新建连接数", agg["success_rate"],
                       THRESHOLDS["new_conn_per_sec"], "/s", ">=", "c=100，禁用 keepalive",
                       valid=valid_run(agg, proxy_alive()),
                       invalid_note=invalid_reason(agg, proxy_alive()))

        log("[3/5] 文件传输速度（8 MiB 负载）")
        ensure_proxy()
        agg = run_bench(g3bench, proxy_port, origin_port, "large.bin", 16, 10)
        check_measured(rows, "文件传输速度", agg["recv_rate"] * 8 / 1e6,
                       THRESHOLDS["speed_mbps"], " Mbps", ">=",
                       f"c=16，{LARGE_FILE_SIZE // (1024 * 1024)} MiB 负载",
                       valid=valid_run(agg, proxy_alive()),
                       invalid_note=invalid_reason(agg, proxy_alive()))

        log("[4/5] 传输延迟（完整请求周期）")
        ensure_proxy()
        agg = run_bench(g3bench, proxy_port, origin_port, "small.bin", 20, 10)
        total = agg["total"]
        if total:
            log(f"    pct90 {total['pct90']:.3f}ms，max {total['max']:.3f}ms")
        check_measured(rows, "传输延迟（均值）", total["mean"] if total else 0.0,
                       THRESHOLDS["transfer_latency_ms"], " ms", "<",
                       f"c=20，pct90 {total['pct90']:.3f}ms" if total else "无耗时数据",
                       valid=valid_run(agg, proxy_alive()) and total is not None,
                       invalid_note=invalid_reason(agg, proxy_alive()))

        log("[5/5] 协议延迟（RecvHdr / 首字节）")
        recv = agg["recvhdr"]
        if recv:
            log(f"    pct90 {recv['pct90']:.3f}ms，max {recv['max']:.3f}ms")
        check_measured(rows, "协议延迟（均值）", recv["mean"] if recv else 0.0,
                       THRESHOLDS["protocol_latency_ms"], " ms", "<",
                       f"c=20，pct90 {recv['pct90']:.3f}ms" if recv else "无耗时数据",
                       valid=valid_run(agg, proxy_alive()) and recv is not None,
                       invalid_note=invalid_reason(agg, proxy_alive()))
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        log(f"\n错误：{e}")
        for name in ("g3proxy", "nginx"):
            logf = tmp / f"{name}.log" if name == "nginx" else tmp / "g3proxy.log"
            if logf.is_file():
                log(f"--- {logf}（末尾）---")
                log(logf.read_text(errors="replace")[-2000:])
        return 2
    finally:
        # 按进程组回收：nginx / g3proxy 都在独立会话里启动，master 若被
        # SIGKILL，worker 不会被连带杀死，会残留成占内存的孤儿。
        cleanup_processes(procs)
        if args.keep_temp:
            log(f"\n已保留临时目录：{tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    print_table(rows)
    passed = sum(1 for r in rows if r["result"] == "通过")
    log("")
    if passed == len(rows):
        log(f"结果：通过（{passed}/{len(rows)} 项达标）")
        return 0
    log(f"结果：失败（{passed}/{len(rows)} 项达标）")
    return 1


if __name__ == "__main__":
    # SIGTERM 必须转换成 SystemExit 才能进入 finally 里的进程组清理：
    # Python 默认对 SIGTERM 直接终止，不跑 finally，会把 nginx/g3proxy 留成
    # 孤儿。用 kill / timeout / 作业控制终止脚本时都会走这条路径。
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
    sys.exit(main())
