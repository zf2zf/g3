#!/usr/bin/env bash
#
# 把 g3proxy 同机压测所需的全部东西打成一个可搬到别的机器独立运行的包：
#
#   scripts/test/   压测脚本（共享库 + 四个工具 + sysctl 配置）
#   target/release/ g3bench / g3proxy 二进制
#   doc/            压测手册
#   run.sh          依赖自检与命令分发
#   README.md       开箱即用的步骤
#   MANIFEST.txt    构建信息、ldd 报告、SHA256
#
# 目录结构与仓库保持一致，是因为 g3bench_harness.find_binary() 会按
# <repo_root>/target/release/<name> 查找二进制；照原样摆放即可零改动使用。
#
# 用法：
#   scripts/test/package_perf_bundle.sh                     # 输出到 dist/
#   scripts/test/package_perf_bundle.sh -o /tmp             # 指定输出目录
#   scripts/test/package_perf_bundle.sh --vendor-libs       # 连同 OpenSSL 等库一起打包
#   scripts/test/package_perf_bundle.sh --g3bench PATH --g3proxy PATH
#   scripts/test/package_perf_bundle.sh --no-binaries       # 只打包脚本
#
# 解压后：
#   tar xzf g3perf-bundle-*.tar.gz && cd g3perf-bundle-*
#   ./run.sh check && ./run.sh preflight
#
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$(realpath "$0")")/../.." && pwd)

OUT_DIR="$REPO_ROOT/dist"
G3BENCH=""
G3PROXY=""
VENDOR_LIBS=0
WITH_BINARIES=1

die() { echo "错误：$*" >&2; exit 1; }

usage() {
    sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        -o|--output)    OUT_DIR=${2:?}; shift 2 ;;
        --g3bench)      G3BENCH=${2:?}; shift 2 ;;
        --g3proxy)      G3PROXY=${2:?}; shift 2 ;;
        --vendor-libs)  VENDOR_LIBS=1; shift ;;
        --no-binaries)  WITH_BINARIES=0; shift ;;
        -h|--help)      usage ;;
        *)              die "未知参数：$1（用 --help 看用法）" ;;
    esac
done

find_bin() {
    local explicit=$1 name=$2
    if [ -n "$explicit" ]; then
        [ -x "$explicit" ] || die "指定的 $name 不存在或不可执行：$explicit"
        echo "$explicit"
        return
    fi
    local p
    for p in "$REPO_ROOT/target/release/$name" "$REPO_ROOT/target/debug/$name"; do
        if [ -x "$p" ]; then echo "$p"; return; fi
    done
    die "未找到 $name；请先跑 deploy/build_run_package.sh（默认 portable）或用 --$name PATH 指定"
}

if [ "$WITH_BINARIES" = 1 ]; then
    G3BENCH=$(find_bin "$G3BENCH" g3bench)
    G3PROXY=$(find_bin "$G3PROXY" g3proxy)
fi

GIT_REV=$(cd "$REPO_ROOT" && git rev-parse --short HEAD 2>/dev/null || echo unknown)
GIT_DIRTY=""
if [ -n "$(cd "$REPO_ROOT" && git status --porcelain 2>/dev/null)" ]; then
    GIT_DIRTY="-dirty"
fi
STAMP=$(date +%Y%m%d)
NAME="g3perf-bundle-${STAMP}-${GIT_REV}${GIT_DIRTY}"

mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/g3perf-stage.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
BUNDLE="$STAGE/$NAME"

echo "==> 暂存目录：$BUNDLE"
mkdir -p "$BUNDLE/scripts/test" "$BUNDLE/target/release" "$BUNDLE/doc"

# ---------------------------------------------------------------------------
# 1. 压测脚本（g3bench_harness 是其它脚本共同 import 的共享库）
# ---------------------------------------------------------------------------
SCRIPTS=(g3bench_harness.py g3perf_preflight.py g3_proxy_ceiling.py
         http_proxy_perf_check.py cpu_attrib.py perf_serve.py)
for s in "${SCRIPTS[@]}"; do
    [ -f "$REPO_ROOT/scripts/test/$s" ] || die "缺少脚本：scripts/test/$s"
    cp -p "$REPO_ROOT/scripts/test/$s" "$BUNDLE/scripts/test/"
done
cp -p "$REPO_ROOT/scripts/test/g3perf-sysctl.conf" "$BUNDLE/scripts/test/"
cp -p "$REPO_ROOT/doc/g3proxy-perf-ceiling.md" "$BUNDLE/doc/" 2>/dev/null || true
cp -p "$REPO_ROOT/doc/g3proxy-perf-runbook.md" "$BUNDLE/doc/" 2>/dev/null || true
chmod +x "$BUNDLE"/scripts/test/*.py

# ---------------------------------------------------------------------------
# 2. 二进制
# ---------------------------------------------------------------------------
if [ "$WITH_BINARIES" = 1 ]; then
    install -m 0755 "$G3BENCH" "$BUNDLE/target/release/g3bench"
    install -m 0755 "$G3PROXY" "$BUNDLE/target/release/g3proxy"
    echo "==> 已打入 g3bench / g3proxy"
else
    echo "==> --no-binaries：跳过二进制"
fi

# ---------------------------------------------------------------------------
# 3. 可选：把非 glibc 的共享库一并带上
#    只带 libssl/libcrypto/libz 这类"目标机可能没有"的库；glibc 相关
#    （libc/libm/libgcc_s/ld-linux）特意不带，避免与目标机 ABI 冲突。
# ---------------------------------------------------------------------------
LIBS_DIR="$BUNDLE/libs"
if [ "$VENDOR_LIBS" = 1 ]; then
    mkdir -p "$LIBS_DIR"
    for bin in "$BUNDLE"/target/release/g3bench "$BUNDLE"/target/release/g3proxy; do
        [ -f "$bin" ] || continue
        # 用 { ...; } || true 包住整条管道：g3proxy 只依赖 glibc，过滤后
        # grep 无匹配会返回 1，在 set -euo pipefail 下会直接终止脚本（且
        # trap 删掉暂存目录，表现为"什么都没打包"）。这里必须容忍"没有需要
        # 额外打包的库"。
        libs=$(ldd "$bin" 2>/dev/null | awk '/=> \//{print $3}' | \
               grep -vE 'ld-linux|libc\.so|libm\.so|libgcc_s|libpthread|librt|libdl' | \
               sort -u) || true
        [ -n "$libs" ] || continue
        while read -r lib; do
            [ -n "$lib" ] || continue
            [ -f "$lib" ] || continue
            # 只打包"目标机常见缺失"的运行库；glibc 相关已在上面排除。
            cp -nL "$lib" "$LIBS_DIR/" 2>/dev/null || true
        done <<< "$libs"
    done
    if [ -n "$(ls -A "$LIBS_DIR" 2>/dev/null)" ]; then
        echo "==> 已自带共享库：$(ls "$LIBS_DIR" | tr '\n' ' ')"
    else
        rmdir "$LIBS_DIR" 2>/dev/null || true
        echo "==> --vendor-libs：没有发现需要额外打包的库"
    fi
fi

# ---------------------------------------------------------------------------
# 4. run.sh：依赖自检 + 命令分发
# ---------------------------------------------------------------------------
cat > "$BUNDLE/run.sh" <<'RUNSH'
#!/usr/bin/env bash
#
# 压测包入口。所有命令都在本目录内运行，不需要仓库源码。
#
#   ./run.sh check [--] [参数]     检查 python3/nginx/二进制/共享库是否齐全
#   ./run.sh preflight [参数]      机器预检（退出码 0 = 可以跑）
#   ./run.sh sysctl                按本机内存/核数生成内核参数文件
#   ./run.sh ceiling [参数]        上限探测（并发/churn/吞吐）
#   ./run.sh accept [参数]         五项阈值验收
#   ./run.sh attrib <pid>[:标签]…  逐进程 CPU 归因
#   ./run.sh origin [参数]         三机：在源端机常驻 nginx
#   ./run.sh proxy  [参数]         三机：在代理机常驻 g3proxy
#
# 例：
#   ./run.sh preflight
#   ./run.sh ceiling --mode conc --conn-max 120000 --pin
#   ./run.sh accept --clients 4 --conn-max 48000
#   # 三机分离
#   ./run.sh origin --port 8080                                # 源端机
#   ./run.sh proxy  --port 3128 --origin http://10.0.0.3:8080  # 代理机
#   ./run.sh accept --proxy http://10.0.0.2:3128 --url http://10.0.0.3:8080  # 压测机
#
set -uo pipefail
HERE=$(cd "$(dirname "$(realpath "$0")")" && pwd)
cd "$HERE"

# 若打包时带了 libs/，让动态链接器优先从这里找 OpenSSL 等库。
if [ -d "$HERE/libs" ]; then
    export LD_LIBRARY_PATH="$HERE/libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

PY=${PYTHON:-python3}
T="$HERE/scripts/test"

have() { command -v "$1" >/dev/null 2>&1; }

check() {
    local rc=0
    echo "== 依赖自检 =="
    if have "$PY"; then
        echo "  [ok]   $PY $("$PY" --version 2>&1 | awk '{print $2}')"
        "$PY" - <<'PYEOF' || rc=1
import sys
sys.exit(0 if sys.version_info >= (3, 8) else 1)
PYEOF
    else
        echo "  [缺失] python3（需要 >= 3.8）"; rc=1
    fi
    if have nginx; then
        echo "  [ok]   nginx $(nginx -v 2>&1 | sed 's#.*/##')"
    else
        echo "  [缺失] nginx（apt-get install -y nginx）"; rc=1
    fi
    for tool in ss nstat taskset; do
        if have "$tool"; then echo "  [ok]   $tool"
        else echo "  [可选] $tool 未安装（部分统计/绑核功能会缺失）"; fi
    done
    local bin
    for bin in g3bench g3proxy; do
        if [ -x "$HERE/target/release/$bin" ]; then
            echo "  [ok]   target/release/$bin"
            if have ldd; then
                local miss
                # 与实际运行一致的搜索路径：若打了 libs/，run.sh 会把它放进
                # LD_LIBRARY_PATH，这里也要带上，否则会误报"缺库"。
                miss=$(LD_LIBRARY_PATH="$HERE/libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
                       ldd "$HERE/target/release/$bin" 2>/dev/null | awk '/not found/{print $1}')
                if [ -n "$miss" ]; then
                    echo "        缺共享库：$miss"
                    if [ -d "$HERE/libs" ]; then
                        echo "        libs/ 里没有这些库；请在打包机上重打包并加 --vendor-libs"
                    else
                        echo "        本包未自带库；请在打包机上用 --vendor-libs 重打包，"
                        echo "        或在目标机安装对应运行库；也可先用 deploy/build_run_package.sh"
                        echo "        编出 portable 版（g3bench 只需 glibc）再打包"
                    fi
                    rc=1
                fi
            fi
        else
            echo "  [缺失] target/release/$bin"; rc=1
        fi
    done
    echo
    if [ "$rc" = 0 ]; then echo "依赖齐全，可以运行。"; else echo "存在缺失项，请先补齐。"; fi
    return "$rc"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
    check)      check ;;
    preflight)  exec "$PY" "$T/g3perf_preflight.py" "$@" ;;
    sysctl)
        exec "$PY" "$T/g3perf_preflight.py" --write-conf --output "$HERE/99-g3perf.conf" "$@"
        ;;
    ceiling)    exec "$PY" "$T/g3_proxy_ceiling.py" "$@" ;;
    accept)     exec "$PY" "$T/http_proxy_perf_check.py" "$@" ;;
    attrib)     exec "$PY" "$T/cpu_attrib.py" "$@" ;;
    origin)     exec "$PY" "$T/perf_serve.py" origin "$@" ;;
    proxy)      exec "$PY" "$T/perf_serve.py" proxy "$@" ;;
    ""|-h|--help|help)
        sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//' ;;
    *)          echo "未知命令：$cmd（用 ./run.sh --help）" >&2; exit 2 ;;
esac
RUNSH
chmod +x "$BUNDLE/run.sh"

# ---------------------------------------------------------------------------
# 5. README：按"新机器上从零开始"的顺序写
# ---------------------------------------------------------------------------
cat > "$BUNDLE/README.md" <<'README'
# g3proxy 同机压测包

这个包自带 `g3bench` / `g3proxy` 二进制、四个压测脚本和内核参数模板，
可以拷到另一台 Linux 机器上**开箱即用**，不需要仓库源码或重新编译。

## 最快的路径

```bash
tar xzf g3perf-bundle-*.tar.gz
cd g3perf-bundle-*

./run.sh check            # 自检：python3 / nginx / 二进制 / 共享库
./run.sh preflight        # 机器预检：退出码 0 表示可以跑

# 按本机内存/核数生成内核参数并安装（需要 sudo）
./run.sh sysctl
sudo cp 99-g3perf.conf /etc/sysctl.d/99-g3perf.conf
sudo sysctl --system
./run.sh preflight        # 再跑一次，确认内核参数已一致

# 找上限 / 跑验收
./run.sh ceiling --mode conc --conn-max 120000 --pin
./run.sh accept  --clients 4 --conn-max 48000
```

## 依赖

```bash
sudo apt-get install -y nginx python3 iproute2 util-linux   # Debian/Ubuntu
# 可选：nstat 在内核计数器归因里会用到（Debian: iproute2 已含）
```

`python3` 需要 **>= 3.8**。脚本只使用标准库，无需 pip 安装任何东西。

二进制默认是**动态链接**的：`g3proxy` 只需 glibc；`g3bench` 在普通
`cargo build --release` 下还额外需要 `libssl.so.3` / `libcrypto.so.3` / `libz.so.1`。
用 `deploy/build_run_package.sh`（默认 portable）编出的那两份只依赖 glibc——打包前
先用它编一遍，`target/release/` 里的就是免第三方库的版本。

目标机缺这些库时，`./run.sh check` 会报「缺共享库」。两种处理：

1. **用 portable 构建**（推荐）：在打包机上先跑 `deploy/build_run_package.sh`
   （交互选 g3，默认就是 portable），它会顺带编出只依赖 glibc 的 `g3bench`
   与 `g3proxy`，再打这个包即可。
2. **目标机装库**：Debian/Ubuntu `apt-get install -y libssl3 zlib1g`
   （老发行版是 `libssl1.1`）；或在打包机上

   ```bash
   scripts/test/package_perf_bundle.sh --vendor-libs
   ```

   把 `ldd` 解析到的非 glibc 库拷进 `libs/`，`run.sh` 自动用
   `LD_LIBRARY_PATH` 加载它们。**注意**：这些库来自打包机，如果目标机是
   不同发行版（尤其 glibc 更老），拷过去的 libssl 可能链接失败——这种情况下
   还是用第 1 种。

> 要彻底免依赖，请做**静态 musl 构建**，然后把这个包指向它：
>
> ```bash
> cargo build --release --target=x86_64-unknown-linux-musl \
>   --no-default-features --features vendored-openssl,vendored-c-ares
> ```
>
> 产出的二进制不依赖任何系统共享库，拷到任何 x86-64 Linux 都能跑。

## 命令一览

| 命令 | 作用 |
|---|---|
| `./run.sh check` | 依赖自检 |
| `./run.sh preflight` | 机器预检；退出码 0 = 可以跑 |
| `./run.sh sysctl` | 按本机情况生成 `99-g3perf.conf` |
| `./run.sh ceiling` | 上限探测（并发 / 每秒新建 / 吞吐） |
| `./run.sh accept` | 五项阈值验收（并发、新建/s、速度、两种延迟） |
| `./run.sh attrib` | 逐进程 CPU 归因（含子进程） |
| `./run.sh origin` | 三机：在源端机常驻 nginx |
| `./run.sh proxy` | 三机：在代理机常驻 g3proxy |

各命令都支持 `--help`，例如 `./run.sh ceiling --help`。

## 三机分离部署

把源端、代理、压测客户端放到三台机器上，数据路径是

    压测机 --代理请求--> 代理机(g3proxy) --回源--> 源端机(nginx)

只有两段连通需要打通：压测机→代理机、代理机→源端机。

```bash
# 机器 A —— 源端机
./run.sh origin --port 8080
# 打印出 "源端机地址：http://10.0.0.3:8080"，记下来

# 机器 B —— 代理机
./run.sh proxy --port 3128 --origin http://10.0.0.3:8080
# 如源端网段需收紧：--allow 10.0.0.0/24
# 打印出 "代理机地址：http://10.0.0.2:3128"

# 机器 C —— 压测机
./run.sh preflight                        # 客户端也要够用
./run.sh accept  --proxy http://10.0.0.2:3128 --url http://10.0.0.3:8080 \
                 --conn-start 1000 --conn-max 200000
./run.sh ceiling --proxy http://10.0.0.2:3128 --url http://10.0.0.3:8080 \
                 --mode conc --conn-max 200000
```

三机模式下 `run.sh` **不会**在压测机本地起 nginx/g3proxy，也不使用 `-B` 绑
回环源 IP（那是同机模式突破端口墙用的）。并发上限因此由每台压测机的网卡/
`ip_local_port_range` 与代理机能力共同决定；要压更高并发，请增加压测机数量。

> 三机模式的资源归因要看各自机器：`dmesg | grep -i oom`（代理机）、
> `./run.sh attrib <pid>`（代理机/源端机）。压测机只输出 g3bench 的汇总。

## 开跑前最容易踩的坑

1. **可用内存**：g3proxy 约 25–70 KB/连接，客户端+代理+源站三方合计更高。
   预检会在可用内存 < 总量 25% 或 swap 快满时**直接失败**，先关掉浏览器、
   IDE 等驻留进程再跑。
2. **超过 ~28k 连接必须加 `--clients N`**：每个 g3bench 进程用一个独立源 IP
   （`127.0.0.x`），各自有独立的临时端口池；单源会先撞端口墙。
3. **TIME_WAIT 滞留 60 秒**，`tcp_fin_timeout` 无法缩短它；爬坡时上一级会
   "饿死"下一级，这也是要多个源 IP 的原因。
4. **残留进程**：脚本会用 `start_new_session=True` 起 nginx/g3proxy，若主进程
   被 SIGKILL，worker 会变成孤儿继续占内存。预检会检测并让 `./run.sh check`
   提示；用 `pkill -x nginx` / `pkill -x g3proxy` 清掉即可。
5. **OOM 排查**：`dmesg | grep -i oom`。

详细说明见 `doc/g3proxy-perf-runbook.md`，上限分析见
`doc/g3proxy-perf-ceiling.md`。
README

# ---------------------------------------------------------------------------
# 6. MANIFEST / SHA256
# ---------------------------------------------------------------------------
{
    echo "# g3perf bundle manifest"
    echo "name:        $NAME"
    echo "created:     $(date -Is)"
    echo "git:         $GIT_REV${GIT_DIRTY}"
    echo "host:        $(uname -srm)"
    echo "python:      $(python3 --version 2>&1)"
    if [ "$WITH_BINARIES" = 1 ]; then
        echo
        echo "## binaries"
        sha256sum "$BUNDLE/target/release/g3bench" "$BUNDLE/target/release/g3proxy"
        echo
        echo "## ldd g3bench"
        ldd "$BUNDLE/target/release/g3bench" 2>&1 || true
        echo
        echo "## ldd g3proxy"
        ldd "$BUNDLE/target/release/g3proxy" 2>&1 || true
    fi
} > "$BUNDLE/MANIFEST.txt"

SHA="$BUNDLE/SHA256SUMS"
: > "$SHA"
( cd "$BUNDLE" && find . -type f ! -name SHA256SUMS -print0 | sort -z |
  xargs -0 sha256sum >> "$SHA" )

# ---------------------------------------------------------------------------
# 7. 打包
# ---------------------------------------------------------------------------
TARBALL="$OUT_DIR/$NAME.tar.gz"
( cd "$STAGE" && tar czf "$TARBALL" "$NAME" )

echo
echo "==> 打包完成"
echo "    文件：$TARBALL"
echo "    大小：$(du -h "$TARBALL" | awk '{print $1}')"
if command -v sha256sum >/dev/null 2>&1; then
    echo "    SHA256：$(sha256sum "$TARBALL" | awk '{print $1}')"
fi
echo
echo "用法："
echo "    tar xzf $(basename "$TARBALL") && cd $NAME"
echo "    ./run.sh check && ./run.sh preflight"
