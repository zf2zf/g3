#!/usr/bin/env python3
"""HTTP proxy performance acceptance check.

Starts an nginx origin plus a g3proxy HTTP forward proxy, drives traffic
through the proxy with g3bench h1, and checks five thresholds:

    max concurrent connections   >= 10000
    new connections per second   >= 100
    file transfer speed          >= 200 Mbps
    transfer latency (Total)     <  10 ms
    protocol latency (RecvHdr)   <  50 ms

The concurrent-connection figure is measured, not assumed: concurrency is
ramped up until the proxy stops holding it, and the highest level that still
passes is reported.

Usage:
    scripts/test/http_proxy_perf_check.py [--g3bench PATH] [--g3proxy PATH]
                                          [--conn-max N] [--keep-temp]

Requires: python3, nginx, and built g3bench / g3proxy (cargo build --release).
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

REPO_ROOT = Path(__file__).resolve().parents[2]

THRESHOLDS = {
    "max_conn": 10000,          # concurrent connections
    "new_conn_per_sec": 100,    # connections/second
    "speed_mbps": 200.0,        # Mbps
    "transfer_latency_ms": 10.0,
    "protocol_latency_ms": 50.0,
}

SMALL_FILE_SIZE = 1024
LARGE_FILE_SIZE = 8 * 1024 * 1024


def log(msg):
    print(msg, flush=True)


def find_binary(explicit, name):
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            sys.exit(f"error: {name} not found at {p}")
        return str(p)
    for p in (REPO_ROOT / "target" / "release" / name, REPO_ROOT / "target" / "debug" / name):
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    found = shutil.which(name)
    if found:
        return found
    sys.exit(f"error: {name} not found; run `cargo build --release` first")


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


def env_warnings():
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 20000:
            log(f"warning: ulimit -n = {soft}, need >= ~20000 for 10000 connections")
    except Exception:
        pass
    for key in ("net.core.somaxconn", "net.ipv4.ip_local_port_range"):
        try:
            val = Path("/proc/sys/" + key.replace(".", "/")).read_text().strip()
        except OSError:
            continue
        if key == "net.core.somaxconn" and int(val) < 10000:
            log(f"warning: {key} = {val}; `sysctl -w net.core.somaxconn=65535` helps listen backlog")
        if key == "net.ipv4.ip_local_port_range":
            low, high = (int(x) for x in val.split())
            if high - low < 20000:
                log(f"warning: {key} = {val}; may be tight for 10000 client connections")


NGINX_CONF = """\
worker_processes auto;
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
    server {{
        listen 127.0.0.1:{port} backlog=65535;
        root {root};
        location / {{ }}
    }}
}}
"""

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
    egress_network_filter:
      default: allow
      allow:
        - 127.0.0.1
"""

DURATION_RE = re.compile(r"([0-9.]+)(ns|µs|μs|ms|s)")
DURATION_SCALE_MS = {"ns": 1e-6, "µs": 1e-3, "μs": 1e-3, "ms": 1.0, "s": 1e3}


def parse_durations(line):
    """Parse min/mean/sd/pct90/max durations (Rust Duration Debug) from a summary line."""
    vals = [float(v) * DURATION_SCALE_MS[u] for v, u in DURATION_RE.findall(line)]
    if len(vals) != 5:
        raise ValueError(f"cannot parse duration line: {line!r}")
    return {"min": vals[0], "mean": vals[1], "sd": vals[2], "pct90": vals[3], "max": vals[4]}


def parse_metric(text, pattern, label):
    m = re.search(pattern, text)
    if not m:
        raise ValueError(f"missing {label} in g3bench output")
    return float(m.group(1))


def run_bench(g3bench, proxy_port, origin_port, path, concurrency, seconds, extra=()):
    cmd = [
        g3bench, "h1",
        "-x", f"http://127.0.0.1:{proxy_port}",
        f"http://127.0.0.1:{origin_port}/{path}",
        "-c", str(concurrency),
        "-t", f"{seconds}s",
        "--no-progress-bar",
        "--ok-status", "200",
        *extra,
    ]
    log(f"  $ {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 120,
                       check=False)
    out = proc.stdout + proc.stderr
    if proc.returncode != 0:
        raise RuntimeError(f"g3bench exited {proc.returncode}\n{out}")
    return out


def measure_max_concurrency(g3bench, proxy_port, origin_port, start, cap, seconds):
    """Ramp concurrency up until the proxy stops holding it, then bisect.

    A level counts as held when the peak live connections reach the requested
    concurrency and at least 99% of requests succeed.
    """

    def try_level(n):
        out = run_bench(g3bench, proxy_port, origin_port, "small.bin", n, seconds)
        peak = parse_metric(out, r"Peak alive:\s+(\d+)", "Peak alive")
        ratio = parse_metric(out, r"Success ratio:\s+([0-9.]+)%", "Success ratio")
        ok = peak >= n and ratio >= 99.0
        log(f"    c={n:<7} peak={peak:<8.0f} success={ratio:6.2f}%  {'held' if ok else 'dropped'}")
        return ok, peak

    n = start
    best = 0
    ok, _ = try_level(n)
    while not ok and n > 100:
        n //= 2
        ok, _ = try_level(n)
    if not ok:
        return {"best": 0, "dropped_at": start, "dropped_peak": 0}

    best = n
    dropped_at = dropped_peak = 0
    while n < cap:
        n = min(n * 2, cap)
        ok, peak = try_level(n)
        if not ok:
            dropped_at, dropped_peak = n, peak
            break
        best = n
        if n >= cap:
            return {"best": best, "dropped_at": 0, "dropped_peak": 0}

    # bisect between the last held level and the level that dropped
    low, high = best, n
    for _ in range(5):
        if high - low <= max(1, low // 20):
            break
        mid = (low + high) // 2
        ok, peak = try_level(mid)
        if ok:
            best = low = mid
        else:
            high = mid
            dropped_at, dropped_peak = mid, peak
    return {"best": best, "dropped_at": dropped_at, "dropped_peak": dropped_peak}


def check(rows, name, value, threshold, unit, op, note=""):
    ok = value >= threshold if op == ">=" else value < threshold
    rows.append({
        "metric": name,
        "actual": f"{value:,.2f}{unit}",
        "required": f"{op} {threshold:g}{unit}",
        "result": "PASS" if ok else "FAIL",
        "note": note,
    })
    log(f"  {name}: {value:.3f}{unit}  (required {op} {threshold:g}{unit})  "
        f"{'PASS' if ok else 'FAIL'}")
    return ok


def print_table(rows):
    """Print a fixed-width table of measured values."""
    cols = ("Metric", "Actual", "Required", "Result", "Note")
    keys = ("metric", "actual", "required", "result", "note")
    widths = [max(len(cols[i]), *(len(r[keys[i]]) for r in rows)) for i in range(len(cols))]

    def fmt(cells):
        return "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()

    log("")
    log(fmt(cols))
    log(fmt(["-" * w for w in widths]))
    for r in rows:
        log(fmt([r[k] for k in keys]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--g3bench", help="path to g3bench binary")
    ap.add_argument("--g3proxy", help="path to g3proxy binary")
    ap.add_argument("--keep-temp", action="store_true", help="keep temp dir and logs")
    ap.add_argument("--conn-start", type=int, default=1000,
                    help="first concurrency level to probe (default: 1000)")
    ap.add_argument("--conn-max", type=int, default=65536,
                    help="cap for the concurrency ramp (default: 65536)")
    args = ap.parse_args()

    g3bench = find_binary(args.g3bench, "g3bench")
    g3proxy = find_binary(args.g3proxy, "g3proxy")
    nginx = shutil.which("nginx")
    if not nginx:
        sys.exit("error: nginx not found; install nginx to provide the origin server")

    env_warnings()

    tmp = Path(tempfile.mkdtemp(prefix="g3proxy-perf-"))
    tmp.chmod(0o755)  # nginx workers run unprivileged and must read the doc root
    root = tmp / "www"
    root.mkdir()
    root.chmod(0o755)
    (root / "small.bin").write_bytes(b"a" * SMALL_FILE_SIZE)
    (root / "large.bin").write_bytes(b"a" * LARGE_FILE_SIZE)

    origin_port = free_port()
    proxy_port = free_port()
    (tmp / "nginx.conf").write_text(NGINX_CONF.format(tmp=tmp, port=origin_port, root=root))
    (tmp / "g3proxy.yaml").write_text(
        PROXY_CONF.format(port=proxy_port, threads=os.cpu_count() or 1)
    )

    procs = {}
    rows = []
    try:
        log(f"temp dir: {tmp}")
        log(f"origin: 127.0.0.1:{origin_port}   proxy: 127.0.0.1:{proxy_port}")

        nginx_log = open(tmp / "nginx.log", "w")
        procs["nginx"] = subprocess.Popen(
            [nginx, "-c", str(tmp / "nginx.conf"), "-p", str(tmp)],
            stdout=nginx_log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        proxy_log = open(tmp / "g3proxy.log", "w")
        procs["g3proxy"] = subprocess.Popen(
            [g3proxy, "-c", str(tmp / "g3proxy.yaml"), "-C", str(tmp / "ctl")],
            stdout=proxy_log, stderr=subprocess.STDOUT, start_new_session=True,
        )

        for name, port in (("origin", origin_port), ("proxy", proxy_port)):
            if not wait_port(port):
                raise RuntimeError(f"{name} did not start; see {tmp}")
        log("both services listening\n")

        log("[1/5] max concurrent connections (ramp up)")
        conc = measure_max_concurrency(g3bench, proxy_port, origin_port,
                                       args.conn_start, args.conn_max, 10)
        note = (f"held {conc['best']}, dropped at {conc['dropped_at']}"
                f" (peak {conc['dropped_peak']:.0f})") if conc["dropped_at"] else "ramp capped"
        check(rows, "max concurrent connections", conc["best"],
              THRESHOLDS["max_conn"], "", ">=", note)

        log("[2/5] new connections per second")
        out = run_bench(g3bench, proxy_port, origin_port, "small.bin", 100, 10,
                        ("--no-keepalive",))
        rate = parse_metric(out, r"Success rate:\s+([0-9.]+)/s", "Success rate")
        check(rows, "new connections/second", rate,
              THRESHOLDS["new_conn_per_sec"], "/s", ">=", "c=100, no-keepalive")

        log("[3/5] file transfer speed (8 MiB payload)")
        out = run_bench(g3bench, proxy_port, origin_port, "large.bin", 16, 10)
        bytes_per_sec = parse_metric(out, r"Recv rate:\s+([0-9.]+)B/s", "Recv rate")
        mbps = bytes_per_sec * 8 / 1e6
        check(rows, "file transfer speed", mbps, THRESHOLDS["speed_mbps"], " Mbps", ">=",
              f"c=16, {LARGE_FILE_SIZE // (1024 * 1024)} MiB payload")

        log("[4/5] transfer latency (full request cycle)")
        out = run_bench(g3bench, proxy_port, origin_port, "small.bin", 20, 10)
        total = parse_durations(re.search(r"^Total:.*$", out, re.MULTILINE).group(0))
        log(f"    pct90 {total['pct90']:.3f}ms, max {total['max']:.3f}ms")
        check(rows, "transfer latency (mean)", total["mean"],
              THRESHOLDS["transfer_latency_ms"], " ms", "<",
              f"c=20, pct90 {total['pct90']:.3f}ms")

        log("[5/5] protocol latency (RecvHdr / TTFB)")
        recv = parse_durations(re.search(r"^RecvHdr:.*$", out, re.MULTILINE).group(0))
        log(f"    pct90 {recv['pct90']:.3f}ms, max {recv['max']:.3f}ms")
        check(rows, "protocol latency (mean)", recv["mean"],
              THRESHOLDS["protocol_latency_ms"], " ms", "<",
              f"c=20, pct90 {recv['pct90']:.3f}ms")
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
        log(f"\nERROR: {e}")
        for name in ("g3proxy", "nginx"):
            logf = tmp / f"{name}.log" if name == "nginx" else tmp / "g3proxy.log"
            if logf.is_file():
                log(f"--- {logf} (tail) ---")
                log(logf.read_text(errors="replace")[-2000:])
        return 2
    finally:
        for name, proc in procs.items():
            if proc.poll() is None:
                proc.terminate()
        for name, proc in procs.items():
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if args.keep_temp:
            log(f"\nkept temp dir: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)

    print_table(rows)
    passed = sum(1 for r in rows if r["result"] == "PASS")
    log("")
    if passed == len(rows):
        log(f"RESULT: PASS ({passed}/{len(rows)} metrics met)")
        return 0
    log(f"RESULT: FAIL ({passed}/{len(rows)} metrics met)")
    return 1


if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
    sys.exit(main())
