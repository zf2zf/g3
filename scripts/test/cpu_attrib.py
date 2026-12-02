#!/usr/bin/env python3
"""测量单个进程的 CPU 占用，区分用户态与内核态时间。

每个参数形如 <pid>[:标签]。统计会包含该 pid 的整棵进程树，因此
nginx（master + worker）和 g3proxy（运行时线程）都能被正确归因。

    scripts/test/cpu_attrib.py 10 <g3proxy_pid>:proxy <nginx_pid>:nginx <bench_pid>:bench

输出按进程一行，单位为「核」（1.0 = 一个核心满载），最后一行为残差：
即内核替整个系统完成的工作（softirq、网络处理），无法归到某个进程头上。
"""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from g3bench_harness import ljust_w  # noqa: E402

HZ = os.sysconf("SC_CLK_TCK")
NCPU = os.cpu_count()


def descendants(pid):
    """返回 pid 及其全部后代 pid（这样 nginx 的 worker 也会被计入）。"""
    children = {}
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            f = (p / "stat").read_text().rsplit(")", 1)[1].split()
            ppid = int(f[1])
        except (OSError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(p.name))
    out, stack = [], [pid]
    while stack:
        cur = stack.pop()
        out.append(cur)
        stack.extend(children.get(cur, []))
    return out


def proc_jiffies(pid):
    """对 pid 及其子进程的所有线程求和，返回 (用户态, 内核态) jiffies。"""
    user = system = 0
    for p in descendants(pid):
        base = Path(f"/proc/{p}/task")
        try:
            tasks = list(base.iterdir())
        except OSError:
            continue
        for t in tasks:
            try:
                f = (t / "stat").read_text().rsplit(")", 1)[1].split()
            except (OSError, IndexError):
                continue
            user += int(f[11])    # utime
            system += int(f[12])  # stime
    return user, system


def cpu_totals():
    """所有 CPU 的 (总 jiffies, 空闲 jiffies)。"""
    f = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    return sum(f), f[3] + f[4]


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    dur = float(sys.argv[1])
    targets = {}
    for a in sys.argv[2:]:
        pid, _, label = a.partition(":")
        if Path(f"/proc/{pid}").exists():
            targets[int(pid)] = label or pid

    p0 = {p: proc_jiffies(p) for p in targets}
    t0, i0 = cpu_totals()
    time.sleep(dur)
    p1 = {p: proc_jiffies(p) for p in targets}
    t1, i1 = cpu_totals()

    wall = (t1 - t0) / HZ / NCPU
    busy = ((t1 - t0) - (i1 - i0)) / HZ / wall
    print(f"采样窗口={wall:.1f}s  总占用={busy:.2f} 核（共 {NCPU} 核，"
          f"{busy / NCPU:.0%}）")
    accounted = 0.0
    for p, label in targets.items():
        du = (p1[p][0] - p0[p][0]) / HZ / wall
        ds = (p1[p][1] - p0[p][1]) / HZ / wall
        cores = du + ds
        accounted += cores
        print(f"  {ljust_w(str(label), 12)} {cores:5.2f} 核  "
              f"（用户态 {du:.2f}，内核态 {ds:.2f}）")
    residual = busy - accounted
    print(f"  {ljust_w('内核/其它', 12)} {residual:5.2f} 核  "
          "（softirq 与网络处理，无法归到单个进程）")


if __name__ == "__main__":
    main()
