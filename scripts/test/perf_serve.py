#!/usr/bin/env python3
"""三机分离部署时，在各机器上常驻的服务端。

压测机只跑 g3bench；它连接代理机，由代理机回源到源端机。网络路径是：

    压测机 ──HTTP 代理请求──> 代理机(g3proxy) ──回源──> 源端机(nginx)

因此需要两段连通：
  1. 压测机 -> 代理机:port
  2. 代理机 -> 源端机:port

用法（分别在两台机器上执行，前台常驻，Ctrl-C / SIGTERM 退出）：

    # 源端机：起 nginx，监听所有网卡
    ./run.sh origin --port 8080
    # 只监听某个地址/网段
    ./run.sh origin --listen 192.168.1.20 --port 8080

    # 代理机：起 g3proxy，回源到源端机
    ./run.sh proxy --port 3128 --origin http://192.168.1.20:8080
    # 需要时可绑定源端网段允许列表、出站源 IP
    ./run.sh proxy --port 3128 --origin http://192.168.1.20:8080 --allow 192.168.1.0/24

    # 压测机：
    ./run.sh accept --proxy http://192.168.1.30:3128 \
                    --url   http://192.168.1.20:8080/small.bin

脚本退出时会回收整棵进程树（nginx worker / g3proxy 线程），不会留下孤儿。
"""

import argparse
import os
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
    install_chinese_argparse,
    log,
    terminate_process_group,
)

install_chinese_argparse()

SMALL_FILE_SIZE = 1024
LARGE_FILE_SIZE = 8 * 1024 * 1024

# 供远端访问的 nginx 配置：listen 用可配置地址，临时目录仍放在本地临时目录。
ORIGIN_CONF = """\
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
    client_body_temp_path {tmp}/tmp_body;
    proxy_temp_path {tmp}/tmp_proxy;
    fastcgi_temp_path {tmp}/tmp_fastcgi;
    uwsgi_temp_path {tmp}/tmp_uwsgi;
    scgi_temp_path {tmp}/tmp_scgi;
    server {{
        listen {addr}:{port} backlog=65535;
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
  - name: serve
    escaper: default
    type: http_proxy
    listen:
      address: "{addr}:{port}"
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
{allow_block}"""

# g3proxy 的 egress 规则会把回环 127.0.0.0/8 硬编码为 Forbid（内置拒绝回环
# 出站的安全策略），其优先级高于 default。三机分离走的是真实网段，不受影响；
# 但在单机联调（源站也在 127.0.0.1）时必须显式放行回环。
ALLOW_ALL_BLOCK = """\
    egress_network_filter:
      default: allow
      allow:
        - 127.0.0.0/8
        - ::1/128
"""

ALLOW_BLOCK = """\
    egress_network_filter:
      default: deny
      allow:
{entries}"""


def parse_http_url(url, default_port=80):
    """把 'http://host:port/path' 拆成 (host, port)。"""
    from urllib.parse import urlparse

    if "://" not in url:
        url = "http://" + url
    u = urlparse(url)
    if not u.hostname:
        raise ValueError(f"无法解析 URL：{url!r}")
    return u.hostname, (u.port or default_port)


def wait_listen(host, port, timeout=10.0):
    """等待 host:port 可连接。host 为 0.0.0.0 时改连 127.0.0.1 自检。"""
    probe = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex((probe, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def run_forever(proc, name):
    """常驻并转发退出信号：收到 SIGTERM/SIGINT/SIGHUP 时回收进程组再退出。"""
    stop = {"sig": None}

    def handler(signum, _frame):
        stop["sig"] = signum

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, handler)

    log(f"{name} 已启动，按 Ctrl-C 停止")
    while stop["sig"] is None and proc.poll() is None:
        time.sleep(0.5)
    if proc.poll() is not None:
        log(f"警告：{name} 已自行退出（代码 {proc.returncode}）")
    log("正在清理…")
    terminate_process_group(proc)
    return 0 if proc.returncode in (None, 0, -signal.SIGTERM) else 1


def serve_origin(args):
    nginx = shutil.which(args.nginx) if args.nginx else shutil.which("nginx")
    if not nginx:
        sys.exit("错误：未找到 nginx；apt-get install -y nginx")

    tmp = Path(tempfile.mkdtemp(prefix="g3perf-origin-"))
    tmp.chmod(0o755)
    root = tmp / "www"
    root.mkdir()
    root.chmod(0o755)
    (root / "small.bin").write_bytes(b"a" * SMALL_FILE_SIZE)
    (root / "large.bin").write_bytes(b"a" * LARGE_FILE_SIZE)
    (tmp / "nginx.conf").write_text(
        ORIGIN_CONF.format(tmp=tmp, addr=args.listen, port=args.port, root=root))

    cmd = [nginx, "-c", str(tmp / "nginx.conf"), "-p", str(tmp)]
    logf = open(tmp / "nginx.log", "w")
    proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT,
                            start_new_session=True)
    if not wait_listen(args.listen, args.port):
        log(Path(tmp / "nginx.log").read_text(errors="replace")[-2000:])
        terminate_process_group(proc)
        shutil.rmtree(tmp, ignore_errors=True)
        sys.exit("错误：nginx 未能在限定时间内开始监听")

    shown = socket.gethostbyname(socket.gethostname()) if args.listen == "0.0.0.0" else args.listen
    log(f"源端机地址：http://{shown}:{args.port}/   （small.bin / large.bin）")
    log(f"请在代理机执行：./run.sh proxy --port 3128 --origin http://{shown}:{args.port}")
    return run_forever(proc, "nginx")


def serve_proxy(args):
    g3proxy = args.g3proxy or _find_g3proxy()
    if not g3proxy:
        sys.exit("错误：未找到 g3proxy；请放在 target/release/ 或用 --g3proxy 指定")

    origin_host, origin_port = parse_http_url(args.origin, 80)
    # g3proxy 默认会对未显式放行的出站目标返回 403。压测代理本就该通配，
    # 未给 --allow 时默认放行全部；给了则收紧到指定网段。
    if args.allow:
        entries = "".join(f"        - {cidr}\n" for cidr in args.allow)
        allow_block = ALLOW_BLOCK.format(entries=entries)
    else:
        allow_block = ALLOW_ALL_BLOCK

    tmp = Path(tempfile.mkdtemp(prefix="g3perf-proxy-"))
    tmp.chmod(0o755)
    conf = PROXY_CONF.format(
        addr=args.listen, port=args.port,
        threads=args.threads or (os.cpu_count() or 1), allow_block=allow_block)
    (tmp / "g3proxy.yaml").write_text(conf)

    cmd = [g3proxy, "-c", str(tmp / "g3proxy.yaml"), "-C", str(tmp / "ctl")]
    logf = open(tmp / "g3proxy.log", "w")
    proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT,
                            start_new_session=True)
    if not wait_listen(args.listen, args.port):
        log(Path(tmp / "g3proxy.log").read_text(errors="replace")[-2000:])
        terminate_process_group(proc)
        shutil.rmtree(tmp, ignore_errors=True)
        sys.exit("错误：g3proxy 未能在限定时间内开始监听")

    shown = socket.gethostbyname(socket.gethostname()) if args.listen == "0.0.0.0" else args.listen
    log(f"代理机地址：http://{shown}:{args.port}   回源：http://{origin_host}:{origin_port}")
    log(f"请在压测机执行：./run.sh accept --proxy http://{shown}:{args.port} "
        f"--url http://{origin_host}:{origin_port}/small.bin")
    return run_forever(proc, "g3proxy")


def _find_g3proxy():
    here = Path(__file__).resolve()
    for p in (here.parents[2] / "target" / "release" / "g3proxy",
              here.parents[2] / "target" / "debug" / "g3proxy"):
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which("g3proxy")


def main():
    # 统一顶层解析：origin / proxy 各自带参数。
    if len(sys.argv) < 2 or sys.argv[1] not in ("origin", "proxy"):
        print("用法：perf_serve.py {origin|proxy} [选项]", file=sys.stderr)
        print("  origin：起 nginx 源站；proxy：起 g3proxy 代理", file=sys.stderr)
        return 2
    role, argv = sys.argv[1], sys.argv[2:]

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--listen", default="0.0.0.0", help="监听地址（默认所有网卡）")
    common.add_argument("--port", type=int, required=True, help="监听端口")
    common.add_argument("--pin", action="store_true", help="把服务绑到一个物理核")

    if role == "origin":
        ap = argparse.ArgumentParser(prog="run.sh origin", description="起 nginx 源站")
        ap.add_argument("--listen", default="0.0.0.0")
        ap.add_argument("--port", type=int, required=True)
        ap.add_argument("--nginx", help="nginx 可执行文件路径")
        args = ap.parse_args(argv)
        return serve_origin(args)

    ap = argparse.ArgumentParser(prog="run.sh proxy", description="起 g3proxy 代理")
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--origin", required=True,
                    help="源站 URL，如 http://192.168.1.20:8080")
    ap.add_argument("--allow", action="append", default=[],
                    help="允许回源的网段（可多次），默认放行全部")
    ap.add_argument("--threads", type=int, default=0, help="g3proxy 线程数（默认 CPU 数）")
    ap.add_argument("--g3proxy", help="g3proxy 可执行文件路径")
    args = ap.parse_args(argv)
    return serve_proxy(args)


if __name__ == "__main__":
    sys.exit(main())
