#!/usr/bin/env python3
"""g3proxy 性能测试的预检脚本。

新机器上请先跑这个。它会报告测试依赖的各项能力、当前内核参数是否够用，
并按本机内存与核心数生成一份 sysctl 配置。

    scripts/test/g3perf_preflight.py                 # 只报告
    scripts/test/g3perf_preflight.py --write-conf   # 同时写出 sysctl 文件
    scripts/test/g3perf_preflight.py --write-conf --output /tmp/99-g3perf.conf

机器看起来能跑测试时退出码为 0，否则为 1（并打印原因），因此可以用它
来卡住 CI 任务。
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from g3bench_harness import (  # noqa: E402
    SYSCTL_REASONS,
    install_chinese_argparse,
    ljust_w,
    log,
    machine_report,
    normalize_sysctl_value,
    orphaned_servers,
    render_sysctl_conf,
)

install_chinese_argparse()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write-conf", action="store_true",
                    help="按本机情况写出 sysctl 配置")
    ap.add_argument("--output", default="g3perf-sysctl.conf",
                    help="配置写到哪里（默认：g3perf-sysctl.conf）")
    args = ap.parse_args()

    r = machine_report()

    log("== 机器信息 ==")
    log(f"  逻辑 CPU：{r['logical_cpus']}   物理核心：{r['physical_cores']}"
        + ("   （已开启 SMT：同级线程共享一个物理核）" if r["logical_cpus"] != r["physical_cores"]
           else ""))
    log(f"  内存：共 {r['mem_total_mb']} MiB，可用 {r['mem_avail_mb']} MiB")
    log(f"  swap：共 {r['swap_total_mb']} MiB，可用 {r['swap_free_mb']} MiB")
    log(f"  ulimit -n：{r['ulimit_n']}")
    log(f"  每个源 IP 的临时端口数：{r['ports_per_source_ip']}")
    log(f"  可绑定回环别名（127.0.0.x）：{r['loopback_alias_ok']}")
    log("")

    problems = []
    if r["logical_cpus"] < 4:
        problems.append(f"只有 {r['logical_cpus']} 个逻辑 CPU；客户端、代理和源站 "
                        "会在同一批核心上互相抢")
    if r["mem_total_mb"] is not None and r["mem_total_mb"] < 2048:
        problems.append(f"内存只有 {r['mem_total_mb']} MiB；g3proxy 每个连接约需 "
                        "25-70 KB，能撑的连接数会很有限")
    if r["ulimit_n"] is not None and r["ulimit_n"] < 65536:
        problems.append(f"ulimit -n 为 {r['ulimit_n']}；请至少调到 65536")
    if not r["loopback_alias_ok"]:
        problems.append("无法绑定 127.0.0.x；多源 IP 扫描将无法工作。"
                        "Linux 通常会把整个 127/8 路由到 lo，无需 `ip addr add` —— "
                        "请检查是否有防火墙或受限的 lo")

    # 残留服务进程：主进程已死但 worker 还在，会持续占用内存与监听端口。
    # 这是本项目压测里最常见的"上次没清理干净"问题。
    orphans = orphaned_servers()
    if orphans:
        by_pg = {}
        for pid, comm, pgid in orphans:
            by_pg.setdefault((comm, pgid), []).append(pid)
        detail = "，".join(f"{comm}({pgid})×{len(pids)}"
                          for (comm, pgid), pids in by_pg.items())
        problems.append(f"发现 {len(orphans)} 个孤儿 server 进程（主进程已退出、"
                        f"worker 仍在运行）：{detail}。它们会占着内存和端口，"
                        "请先 `pkill -x nginx` / `pkill -x g3proxy` 清掉再压测")

    # 可用内存 / swap：压测开始余量不足时几乎必然 OOM。g3proxy 约 25–70 KB/连接，
    # 客户端+代理+源站三方合计更高；swap 见底时连"缓冲一下"的余地都没有。
    if r["mem_avail_mb"] is not None and r["mem_total_mb"]:
        avail = r["mem_avail_mb"]
        if avail < 0.25 * r["mem_total_mb"]:
            problems.append(f"可用内存只有 {avail} MiB（< 总量的 25%）。"
                            "压测会与驻留的开发工具/浏览器抢内存，极易 OOM；"
                            "请先关闭它们")
        elif avail < 512:
            problems.append(f"可用内存只有 {avail} MiB，不足以跑到较高并发")
    if r["swap_free_mb"] is not None and r["swap_total_mb"]:
        if r["swap_free_mb"] < 0.1 * r["swap_total_mb"]:
            problems.append(f"swap 仅剩 {r['swap_free_mb']} MiB（几乎用满）；"
                            "压测一开始就会因缺页触发 OOM。"
                            "多半是残留进程或开发工具占用，请先回收")

    log("== 内核参数 ==")
    log(f"  {ljust_w('参数', 34)} {ljust_w('当前值', 24)} {'建议值'}")
    for key in SYSCTL_REASONS:
        cur = r["current"].get(key)
        sug = r["suggested"][key]
        # 多值参数（如 tcp_rmem）在 /proc 里用制表符分隔，按显示宽度对齐并
        # 原样显示，是否一致由规范化后的比较决定。
        cur_s = " ".join(str(cur).split()) if cur is not None else str(cur)
        flag = ""
        if cur is not None and normalize_sysctl_value(cur) != normalize_sysctl_value(sug):
            flag = "  <- 不一致"
        log(f"  {ljust_w(key, 34)} {ljust_w(cur_s, 24)} {sug}{flag}")
    log("")

    if problems:
        log("== 问题 ==")
        for p in problems:
            log(f"  - {p}")
        log("")
    else:
        log("机器状态看起来可以运行测试")
        log("")

    if args.write_conf:
        path = Path(args.output)
        path.write_text(render_sysctl_conf(r["suggested"]))
        log(f"已写出 {path}")
        log(f"应用方式：sudo cp {path} /etc/sysctl.d/99-g3perf.conf && "
            "sudo sysctl --system")

    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
