#!/bin/sh
#
# 编译并打一个 g3 "run 包"：可执行程序 + systemd 单元 + 安装/卸载脚本（以及配置），
# 产物是 dist/ 下的一个可直接执行的自解压 .run。组装用的目录和 tar.gz 都放在工作区
# （target/pkg，见 WORK_DIR），生成 .run 后即删——dist 下只留 .run 这一个文件。
# 包名形如 g3-<arch>-<日期><裁剪标签>，如 g3-x86_64-20261112-portable.run /
# g3-x86_64-20261112-static.run；默认即 portable，--portable=no 时没有裁剪标签。
# 版本、git sha 与精确构建时间不进包名（保持文件名短），记在包内 VERSION 文件里。
#
# 两个组件，共用同一套编译开关与命名空间约定，启动时交互选择（回车默认 g3，
# 非交互落默认）：
#   g3    g3proxy + g3proxy-ctl + g3fcgen（顺带编 g3bench），装到 /opt/zf/g3（默认）
#   icap  g3icap（ICAP 回显服务，审计链路末端），装到 /opt/zf/icap
#
# 目标机部署就一条命令：
#   sudo ./g3-xxx.run      # 装 g3proxy 与 g3fcgen 两个服务，起不来则整装失败
#   sudo /opt/zf/g3/uninstall.sh   # 卸载（停服务、摘单元、删除 /opt/zf/g3）
#   sudo ./g3icap-xxx.run      # 装 g3icap 一个服务
#   sudo /opt/zf/icap/uninstall.sh # 卸载（只动 g3icap，不碰 g3 的单元与目录）
#
# 重要：默认按 --portable 裁剪编译（去 Lua/Python，OpenSSL/c-ares 内置），g3 组件运行时
# 只剩目标机的 glibc 那一层动态依赖，同架构不同发行版可装；目标机 glibc 比构建机老用
# --static。只有显式 --portable=no 才按构建机的动态库链接（g3 链 OpenSSL、c-ares、Lua、
# Python，icap 只链 glibc），那时请在与目标机同 OS/同架构的机器上执行本脚本。
#
# g3fcgen 是必须的服务（auditor 的 tls_cert_generator 运行时向它取 MITM 证书），
# 包里必须带 CA：deploy/conf 下有成套 myCA.crt/myCA.key 就直接打进包；没有则
# 构建时自动用 g3mkcert 生成一份自签根 CA 写回 deploy/conf（下次复用，已 gitignore）。
# 正式环境请换成自己的 CA 再打包（带 CA 的 .run 按私钥级别分发）。
#
# 用法（--参数 覆盖同名环境变量，环境变量只留作兼容与测试后门）：
#   deploy/build_run_package.sh
#   deploy/build_run_package.sh --profile=debug             # 排障用的调试包
#   deploy/build_run_package.sh --target=x86_64-unknown-linux-musl   # 交叉编译
#   deploy/build_run_package.sh --bins="g3proxy g3proxy-ctl"         # 精简程序集
#   deploy/build_run_package.sh --features=vendored-openssl          # 追加 cargo feature
#   deploy/build_run_package.sh --portable=no           # 按构建机动态库链接（默认 portable 裁剪）
#   deploy/build_run_package.sh --static                # 在 --portable 之上再把 glibc 静态进去
#   deploy/build_run_package.sh --static                # 交互选 icap 即 ICAP 独立包（老 glibc 目标机）
#
# 网络命名空间在安装时选择：安装器会问一行，默认 /run/netns/ns-vpp（VPP 那边那一套网络
# 栈），输 no 则服务留在 host 网络。进 ns 之后 127.0.0.1 是该命名空间的回环，g3proxy.yaml
# 里的 g3fcgen(2999) 与 ICAP(1344) 就直接可达。两个包安装时必须选同一个命名空间，
# 装错会在安装时被拦住（见 doc/deploy-run-package.md 的命名空间一节）。
#
# 裁剪模式（别在目标机凑库）：
#   默认 portable       # 去 Lua/Python，OpenSSL 与 c-ares 内置编译，解决目标机"缺 .so"
#   --static            # 在 portable 之上把 glibc 也静态进去
#   --portable=no       # 退回按构建机动态库链接，仅目标机与构建机同一套系统时用
# 目标机 glibc 比构建机老（Kylin V10、RHEL8 那一档，装完报
# version 'GLIBC_2.34' not found）必须用 --static：开关自己补
# RUSTFLAGS=-C target-feature=+crt-static 与 --target=<构建机三元组>，包内自检照跑，
# 并额外验三个可执行程序（以及顺带编译的 g3bench）确实不加载任何 .so。
# portable/static 都会关掉 cargo 的默认 feature（quic 与 TLS 后端由开关补回来），产物里就没有
# auth 的 type: lua / type: python 动态用户名来源——当前内联配置没有 auth，用不到。
# g3 组件还会顺带编译 g3bench（压测工具，只留在 target/<profile> 供 scripts/test 的压测包
# 取用，不装进 /opt/zf/g3）。它没有 Lua/Python/c-ares feature，同一套开关下只需在
# --no-default-features 之上补回 quic、rustls-ring 与 vendored-openssl，产物同样不依赖
# 目标机的 libssl/libcrypto。
# 打 icap 组件时 portable 不追加任何 feature：g3icap 是纯 Rust（icap-rs + tokio +
# tracing），没有 Lua/Python 要裁，也没有 OpenSSL/c-ares 要内置；对它真正有用的是 --static
# （glibc 那一层）。开关照旧接受，为的是两个包的命令行保持一致。
# 详见 doc/deploy-run-package.md 的"feature 裁剪"一节。

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)

# 打哪个组件的包：启动后交互选择（回车默认 g3）；环境变量只作测试后门，预置默认值
COMPONENT=${COMPONENT:-g3}
# 打进 run 包的可执行程序，按需增删；留空按组件取默认
RUN_BINS=${RUN_BINS:-}
# 需要一起编译的 workspace 包；留空按组件取默认
BUILD_PACKAGES=${BUILD_PACKAGES:-}
# cargo 的构建 profile 与额外参数
PROFILE=${PROFILE:-release}
G3_BUILD_ARGS=${G3_BUILD_ARGS:-}
# 追加的 cargo feature（空格分隔）
EXTRA_FEATURES=${EXTRA_FEATURES:-}
# 目标三元组，留空表示用当前主机的默认 target
TARGET=${TARGET:-}
# 跨发行版裁剪：portable=去 Lua/Python，OpenSSL 与 c-ares 内置编译（默认）；
# static=在 portable 之上把 glibc 也静态进去（目标机 glibc 比构建机老时用）；
# no=按构建机的库链接（仅目标机与构建机同一套系统时用）
PORTABILITY=${PORTABILITY:-portable}

DIST_DIR=${DIST_DIR:-"${PROJECT_DIR}/dist"}
# 组装工作区：包目录和中间 tar.gz 都在这里，dist 只接收最终的 .run
WORK_DIR=${WORK_DIR:-"${PROJECT_DIR}/target/pkg"}
# run 包内的配置来源：全部内联在 deploy/conf 的两份 yaml 里，
# server / auditor 不再有 server.d、auditor.d 子目录

usage() {
	# 打印 shebang 之后那段注释，不写死行号
	awk 'NR > 2 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
}

# 构建环境依赖检查：缺工具就早停，别等 cargo 编到一半才报找不到 capnp 或 pkg-config。
# 参考 doc/dev-setup.md 的"Dependent Tools and Libraries"一节。
check_build_dependencies() {
	missing=""
	# 始终需要的工具链
	command -v cargo >/dev/null 2>&1 || missing="$missing cargo"
	command -v rustc >/dev/null 2>&1 || missing="$missing rustc"
	command -v gcc >/dev/null 2>&1 || missing="$missing gcc"
	command -v make >/dev/null 2>&1 || missing="$missing make"
	command -v pkg-config >/dev/null 2>&1 || missing="$missing pkg-config"
	# capnproto 编译器：g3proxy-proto 的 build.rs 需要它生成 RPC 代码
	command -v capnp >/dev/null 2>&1 || missing="$missing capnp"

	if [ -n "$missing" ]; then
		echo "==> 构建环境缺少依赖：$missing" >&2
		echo "    请参考 doc/dev-setup.md 安装：" >&2
		case "$(uname -s)" in
		Linux)
			if command -v dnf >/dev/null 2>&1; then
				echo "    RHEL/Kylin: dnf install gcc pkgconf make capnproto" >&2
			elif command -v apt-get >/dev/null 2>&1; then
				echo "    Debian/Ubuntu: apt-get install gcc pkgconf make capnproto" >&2
			fi
			;;
		Darwin)
			echo "    macOS: brew install pkgconf capnproto" >&2
			;;
		esac
		echo "    Rust 工具链: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
		exit 1
	fi

	# g3 组件在非 portable 模式下额外需要 Lua 与 Python 开发库
	if [ "$COMPONENT" = g3 ] && [ "$PORTABILITY" = no ]; then
		lua_ok=0
		for mod in lua lua55 lua54 lua53; do
			if pkg-config --exists "$mod" 2>/dev/null; then
				lua_ok=1
				break
			fi
		done
		if [ "$lua_ok" = 0 ]; then
			echo "==> 提示：未找到 Lua 开发库，g3proxy 默认 feature 里的 lua54 可能编不过" >&2
			echo "    安装: dnf install lua-devel 或 apt-get install lua5.4-dev" >&2
			echo "    或改用 --portable 关掉 Lua/Python feature" >&2
		fi
		if ! pkg-config --exists python3 2>/dev/null && ! command -v python3-config >/dev/null 2>&1; then
			echo "==> 提示：未找到 Python3 开发库，g3proxy 默认 feature 里的 python 可能编不过" >&2
			echo "    安装: dnf install python3-devel 或 apt-get install libpython3-dev" >&2
			echo "    或改用 --portable 关掉 Lua/Python feature" >&2
		fi
	fi

	echo "==> 构建环境依赖检查通过"
}

# --参数=值 形式的配置，逐个覆盖上面从环境变量取来的默认值
while [ $# -gt 0 ]; do
	opt=$1
	case $opt in
	-h | --help)
		usage
		exit 0
		;;
	--profile=*)
		PROFILE=${opt#*=}
		;;
	--target=*)
		TARGET=${opt#*=}
		;;
	--bins=*)
		RUN_BINS=${opt#*=}
		BUILD_PACKAGES=${opt#*=}
		;;
	--packages=*)
		BUILD_PACKAGES=${opt#*=}
		;;
	--features=*)
		EXTRA_FEATURES=${opt#*=}
		;;
	--build-args=*)
		G3_BUILD_ARGS=${opt#*=}
		;;
	--dist-dir=*)
		DIST_DIR=${opt#*=}
		;;
	--portable)
		PORTABILITY=portable
		;;
	--static)
		PORTABILITY=static
		;;
	--portable=no | --static=no)
		PORTABILITY=no
		;;
	*)
		echo "未知参数：${opt}（用 -h 看用法）" >&2
		exit 1
		;;
	esac
	shift
done

# 打哪个组件：交互选择，回车用默认（g3）；stdin 是 EOF（非交互场景，如管道/自动化）
# 直接落默认值，不卡住。输 1/g3 或 2/icap，非法输入重问。
case "$COMPONENT" in
g3 | icap) ;;
*)
	echo "COMPONENT=${COMPONENT} 不认，只能是 g3 或 icap" >&2
	exit 1
	;;
esac
while :; do
	echo "==> 编译哪个组件？"
	echo "  1) g3    g3proxy + g3proxy-ctl + g3fcgen（顺带编 g3bench），装到 /opt/zf/g3"
	echo "  2) icap  g3icap（ICAP 回显服务，审计链路末端），装到 /opt/zf/icap"
	printf '选择 [%s]：' "$COMPONENT"
	if ! read answer; then
		answer=''
		echo
	fi
	[ -n "$answer" ] || answer=$COMPONENT
	case $answer in
	1 | g3)
		COMPONENT=g3
		break
		;;
	2 | icap)
		COMPONENT=icap
		break
		;;
	*)
		echo "  输 1 或 g3、2 或 icap"
		;;
	esac
done

cd "$PROJECT_DIR"

# 构建环境依赖检查：缺工具就早停，别等 cargo 编到一半才报错
check_build_dependencies

# 组件差异全集中在这张表里：编译哪些包、进哪些可执行程序与单元、包名前缀、安装前缀，
# 以及裸 feature 名默认挂在哪个包上。其余部分——编译开关、命名空间展开、静态断言、
# .run 自解压头——两个组件共用一份，避免"g3 包是静态的、icap 包悄悄不是"这种漂移。
case "$COMPONENT" in
g3)
	RUN_BINS=${RUN_BINS:-"g3proxy g3proxy-ctl g3fcgen"}
	# g3bench 只编译、不进包：它留在 target/<profile> 给 scripts/test 的压测包取用，
	# 普通部署用不到它。操作者用 --bins/--packages 显式覆盖时就不再附带。
	BUILD_PACKAGES=${BUILD_PACKAGES:-"g3proxy g3proxy-ctl g3fcgen g3bench"}
	UNITS="g3proxy.service g3fcgen.service"
	FEATURE_PKG=g3proxy
	PKG_PREFIX=g3
	INSTALL_PREFIX=/opt/zf/g3
	INSTALL_SCRIPT=install.sh
	UNINSTALL_SCRIPT=uninstall.sh
	PKG_SUMMARY="装 ${INSTALL_PREFIX}，起 g3proxy 与 g3fcgen"
	;;
icap)
	RUN_BINS=${RUN_BINS:-g3icap}
	BUILD_PACKAGES=${BUILD_PACKAGES:-g3icap}
	UNITS=g3icap.service
	FEATURE_PKG=g3icap
	PKG_PREFIX=g3icap
	INSTALL_PREFIX=/opt/zf/icap
	INSTALL_SCRIPT=icap-install.sh
	UNINSTALL_SCRIPT=icap-uninstall.sh
	PKG_SUMMARY="装 ${INSTALL_PREFIX}，起 g3icap"
	;;
esac

# g3bench 是否在本次编译范围里：默认在（g3 组件），操作者用 --bins/--packages 显式
# 覆盖后按实际列表判断——不在范围里还传 g3bench/xxx 的 feature 会让 cargo 报 feature 不存在。
BENCH_ENABLED=""
case " $BUILD_PACKAGES " in
*" g3bench "*) BENCH_ENABLED=1 ;;
esac

case "$PORTABILITY" in
no | portable | static) ;;
*)
	echo "PORTABILITY=${PORTABILITY} 不认，只能是 no / portable / static" >&2
	exit 1
	;;
esac

# c-ares / Lua / Python / OpenSSL 只有 g3 组件用得上，icap 组件一条都不涉及（g3icap 是
# 纯 Rust：icap-rs + tokio + tracing），所以 feature 组合整段按组件分支。
CARGO_FEATURES=""
if [ "$COMPONENT" = g3 ]; then
	# c-ares：系统库太旧或缺失时退回内置编译，跟 scripts/package 的判定保持一致。
	# 跨发行版的包不能碰构建机的 libcares.so.2，一律内置。
	if [ "$PORTABILITY" != no ]; then
		echo "c-ares: ${PORTABILITY} 包，强制内置编译（vendored-c-ares）"
		CARGO_FEATURES="vendored-c-ares"
	elif pkg-config --atleast-version 1.18.0 libcares 2>/dev/null; then
		echo "c-ares: 使用系统库"
		CARGO_FEATURES="c-ares"
	else
		echo "c-ares: 系统库不可用，改用内置编译（vendored-c-ares）"
		CARGO_FEATURES="vendored-c-ares"
	fi
fi
if [ -n "$EXTRA_FEATURES" ]; then
	CARGO_FEATURES="${CARGO_FEATURES} ${EXTRA_FEATURES}"
fi

# 跨发行版裁剪：默认 feature（lua54 + python + c-ares + quic + rustls-ring）整个关掉，
# 再补回 quic 与 TLS 后端，OpenSSL 交给内置编译。写全包名的那条是给 g3fcgen 的——
# 它一样链 OpenSSL，只裁 g3proxy 会给它留下 libssl.so.3。
# g3bench 同理：--no-default-features 会一并关掉它自己的 quic/rustls-ring，必须按包名补回来；
# 它的 vendored-openssl 才能保证压测包不依赖目标机的 libssl/libcrypto。
if [ "$PORTABILITY" != no ] && [ "$COMPONENT" = g3 ]; then
	CARGO_FEATURES="${CARGO_FEATURES} quic rustls-ring vendored-openssl g3fcgen/vendored-openssl"
	if [ -n "$BENCH_ENABLED" ]; then
		CARGO_FEATURES="${CARGO_FEATURES} g3bench/quic g3bench/rustls-ring g3bench/vendored-openssl"
	fi
	case " ${G3_BUILD_ARGS} " in
	*" --no-default-features "*) ;;
	*) G3_BUILD_ARGS="${G3_BUILD_ARGS} --no-default-features" ;;
	esac
	echo "==> 跨发行版裁剪（${PORTABILITY}）：关默认 feature，OpenSSL/c-ares 内置编译"
	echo "    产物没有 Lua/Python 的用户认证模块（auth 里 type: lua / type: python 不可用）"
elif [ "$PORTABILITY" = portable ]; then
	echo "==> ${COMPONENT} 组件：没有 C 依赖可裁，portable 裁剪对它没有额外作用"
	echo "    目标机 glibc 比构建机老时用 --static（glibc 静态进去，这一层对 ${COMPONENT} 有效）"
fi

# static：glibc 也静态进去，产物不加载任何 .so，也就不带 glibc 符号版本要求。
# 必须显式给 --target，cargo 才会把 RUSTFLAGS 只施加给目标工件——否则连 proc-macro 也吃
# +crt-static，cargo 直接报 "cannot produce proc-macro for ... does not support these
# crate types"（async-recursion、tokio-macros 都中招）。
if [ "$PORTABILITY" = static ]; then
	HOST_TARGET=$(rustc -Vv 2>/dev/null | sed -n 's/^host: //p')
	if [ -z "$HOST_TARGET" ]; then
		echo "拿不到 rustc 的 host 三元组，无法自动设 --target；请显式传 --target=<三元组>" >&2
		exit 1
	fi
	if [ -z "$TARGET" ]; then
		TARGET=$HOST_TARGET
	fi
	# --static 打的就是构建机自己这个三元组时产物仍然能跑，自检照做（见打包前自检一段）
	# shellcheck disable=SC2016
	RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-feature=+crt-static"
	export RUSTFLAGS
	echo "==> 静态链接 glibc：RUSTFLAGS=${RUSTFLAGS}，TARGET=${TARGET}"
	echo "    注意：实测 --static 包在并发 HTTPS 拦截下会堆损坏 core-dump（thread_number=1 不复现，"
	echo "    动态 glibc 同代码不崩），只有目标机 glibc 比构建机老才值得用这一档，理由与压测方法见"
	echo "    doc/deploy-run-package.md 的 --static 一节。"
fi

# feature 必须写成 包名/feature：一次 -p 多个包时，不存在的裸 feature 名会让
# cargo 直接报错（g3proxy-ctl 根本没有 feature）。默认归到当前组件的主包上
# （g3 组件是 g3proxy，icap 组件是 g3icap），要改其他包的 feature 请自己写全名，
# 例如 EXTRA_FEATURES="g3fcgen/vendored-openssl"
FEATURE_LIST=""
for feat in $CARGO_FEATURES; do
	case "$feat" in
	*/*) qualified=$feat ;;
	*) qualified="${FEATURE_PKG}/$feat" ;;
	esac
	if [ -z "$FEATURE_LIST" ]; then
		FEATURE_LIST=$qualified
	else
		FEATURE_LIST="$FEATURE_LIST,$qualified"
	fi
done

# Lua：g3proxy 默认 feature 带 lua54 与 python，缺这两套开发库时构建会失败，
# 具体怎么裁剪 feature 见 doc/deploy-run-package.md。裁剪模式下默认 feature 已经关了，不用提示。
LUA_OK=0
for mod in lua lua55 lua54 lua53; do
	if pkg-config --exists "$mod" 2>/dev/null; then
		LUA_OK=1
		break
	fi
done
if [ "$LUA_OK" = 0 ] && [ "$PORTABILITY" = no ] && [ "$COMPONENT" = g3 ]; then
	echo "提示：未找到 Lua 开发库，g3proxy 默认 feature 里的 lua54 可能编不过" >&2
fi

# cargo 参数（debug profile 的名字在 cargo 里叫 dev，产物目录仍是 target/debug）
set -- build
case "$PROFILE" in
release)
	set -- "$@" --release
	;;
debug) ;;
*)
	set -- "$@" --profile "$PROFILE"
	;;
esac
for pkg in $BUILD_PACKAGES; do
	set -- "$@" -p "$pkg"
done
# icap 组件没有任何 feature 要开（CARGO_FEATURES 为空），空列表传给 cargo 会被当成
# "启用一个不存在的特性"，所以只在非空时拼这个参数
if [ -n "$FEATURE_LIST" ]; then
	set -- "$@" --features "$FEATURE_LIST"
fi
if [ -n "$TARGET" ]; then
	set -- "$@" --target "$TARGET"
fi

BIN_DIR="$PROJECT_DIR/target"
if [ -n "$TARGET" ]; then
	BIN_DIR="$BIN_DIR/$TARGET"
fi
BIN_DIR="$BIN_DIR/$PROFILE"

echo "==> cargo $* ${G3_BUILD_ARGS:+$G3_BUILD_ARGS}"
# G3_BUILD_ARGS 是给操作者的逃生口（例如 "--offline"），不做引号处理
# shellcheck disable=SC2086
cargo "$@" $G3_BUILD_ARGS

# VERSION 里的版本一律取 g3proxy 的号：一批交付只有一个版本号语义。组件自己的
# crate 版本另记一行，避免"二进制报 0.1.0、交付版本报 1.13.0"看起来像两处对不上。
VERSION=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "$PROJECT_DIR/g3proxy/Cargo.toml" | head -1)
CRATE_VERSION=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "$PROJECT_DIR/${FEATURE_PKG}/Cargo.toml" | head -1)
GIT_SHA=$(git -C "$PROJECT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)
ARCH=$(uname -m)
BUILT_AT=$(date -u +%Y%m%d)
# 裁剪模式进包名：同一版本号可能出好几个包（portable/static），光看文件名要能分出来，
# 装错机器的概率就低了。
# 版本与 git sha 不进包名（文件名从简），来路信息记在包内 VERSION 文件。
case "$PORTABILITY" in
static) TAG_PORTABILITY=-static ;;
portable) TAG_PORTABILITY=-portable ;;
*) TAG_PORTABILITY= ;;
esac
PKG_NAME="${PKG_PREFIX}-${ARCH}-${BUILT_AT}${TAG_PORTABILITY}"
PKG_DIR="$WORK_DIR/$PKG_NAME"

echo "==> 组装 run 包（组件 ${COMPONENT}）：$PKG_DIR"
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR/bin" "$PKG_DIR/systemd"
if [ "$COMPONENT" = g3 ]; then
	mkdir -p "$PKG_DIR/conf"
fi

for bin in $RUN_BINS; do
	if [ ! -f "$BIN_DIR/$bin" ]; then
		echo "找不到可执行程序 $BIN_DIR/$bin，请检查 RUN_BINS / BUILD_PACKAGES 设置" >&2
		exit 1
	fi
	cp "$BIN_DIR/$bin" "$PKG_DIR/bin/$bin"
	chmod 0755 "$PKG_DIR/bin/$bin"
done

if [ "$COMPONENT" = g3 ]; then
	cp "$PROJECT_DIR/deploy/conf/g3proxy.yaml" "$PKG_DIR/conf/g3proxy.yaml"
	cp "$PROJECT_DIR/deploy/conf/g3fcgen.yaml" "$PKG_DIR/conf/g3fcgen.yaml"

	# CA：g3fcgen 起来的前提，包里永远带一套。deploy/conf 下已有就直接用；
	# 没有则用 g3mkcert 现生成一份自签根 CA 写回 deploy/conf（下次打包复用）。
	# 只有一半视为操作者放错，直接报错——不拆散半套 CA。
	CA_DIR="$PROJECT_DIR/deploy/conf"
	if [ -e "$CA_DIR/myCA.crt" ] || [ -e "$CA_DIR/myCA.key" ]; then
		if [ ! -e "$CA_DIR/myCA.crt" ] || [ ! -e "$CA_DIR/myCA.key" ]; then
			echo "deploy/conf 下 myCA.crt 与 myCA.key 必须成对存在" >&2
			exit 1
		fi
		echo "==> 使用 deploy/conf 下已有的 CA"
	else
		MKCERT="$BIN_DIR/g3mkcert"
		if [ ! -x "$MKCERT" ]; then
			echo "==> 编译 g3mkcert（用于生成 CA）"
			set -- build -p g3mkcert
			case "$PROFILE" in
			release) set -- "$@" --release ;;
			debug) ;;
			*) set -- "$@" --profile "$PROFILE" ;;
			esac
			if [ -n "$TARGET" ]; then
				set -- "$@" --target "$TARGET"
			fi
			# shellcheck disable=SC2086
			cargo "$@" $G3_BUILD_ARGS
		fi
		echo "==> deploy/conf 无 CA，自动生成自签根 CA（RSA 2048，写回 deploy/conf 供复用）"
		if ! "$MKCERT" --root --rsa 2048 \
			--organization "g3" --common-name "g3 MITM Root CA" \
			--output-cert "$CA_DIR/myCA.crt" --output-key "$CA_DIR/myCA.key"; then
			echo "CA 自动生成失败：交叉编译时 g3mkcert 可能不能在构建机运行，" >&2
			echo "请先在同架构机器生成 myCA.crt/myCA.key 放入 deploy/conf 再打包" >&2
			exit 1
		fi
	fi
	cp "$CA_DIR/myCA.crt" "$PKG_DIR/conf/myCA.crt"
	cp "$CA_DIR/myCA.key" "$PKG_DIR/conf/myCA.key"
	chmod 0600 "$PKG_DIR/conf/myCA.key"
fi

# 单元模板里的 @NETNS@ 留到安装时展开：安装器询问命名空间（默认 /run/netns/ns-vpp，
# 输 no 留在 host）后才把 NetworkNamespacePath= 写进单元，进包的是模板原样。
for unit in $UNITS; do
	cp "$PROJECT_DIR/deploy/systemd/$unit" "$PKG_DIR/systemd/$unit"
done

if [ "$COMPONENT" = g3 ]; then
	README_NETNS='网络命名空间在安装时选择：安装器会问一行，回车用默认 /run/netns/ns-vpp，输 no 则
服务留在 host 网络；非交互安装落默认值，升级时默认取已装单元正在用的命名空间。
g3proxy 与 g3fcgen 进同一个命名空间（指令在安装时展开进单元），所以 127.0.0.1 是这个
命名空间自己的回环：g3proxy.yaml 里指向 127.0.0.1 的 g3fcgen(2999) 与 ICAP(1344) 都落在
这个命名空间里。ICAP 服务端请用 g3icap 包装进同一个命名空间（安装时选同一个值）。
两个包命名空间不一致的话，安装脚本会在写系统目录之前就把安装拦住。
想换命名空间：现场 systemctl edit g3proxy g3fcgen 改 NetworkNamespacePath=，再
daemon-reload + restart；或卸载后重装，安装时选新值。'
else
	README_NETNS='网络命名空间在安装时选择：安装器会问一行，回车用默认 /run/netns/ns-vpp，输 no 则
服务留在 host 网络；非交互安装落默认值，升级时默认取已装单元正在用的命名空间。
g3icap 必须和 g3proxy、g3fcgen 用同一个命名空间——安装脚本会拿已装好的 g3 单元比对，
不一致就直接失败：g3proxy 只会连自己那个命名空间里的 127.0.0.1:1344，装在别的 ns
等于审计请求打到空回环上，还很难查。已装 g3 包的话选与它相同的值即可（默认值已取
g3 单元正在用的命名空间）。'
fi

# 包是什么来路，写进 README 与 VERSION：装到目标机的人只看得到这两份
case "$PORTABILITY" in
no)
	FEATURE_NOTE="默认 feature 之外额外启用了：${CARGO_FEATURES}。"
	DEFAULTS_STATE=enabled
	README_PORTABILITY='这个包按构建机的动态库链接（Lua/Python/OpenSSL/c-ares 用的都是构建机上的 .so），
换台不同发行版的机器就可能起不来：先是 error while loading shared libraries 报缺库，补齐库
还可能撞 glibc 符号版本（GLIBC_2.34 not found）。目标机不是同一套系统就在构建机重打：加
--portable 裁掉 Lua/Python 并内置 OpenSSL/c-ares；目标机 glibc 比构建机老再加 --static。'
	;;
portable)
	FEATURE_NOTE="已关闭 cargo 默认 feature，实际启用：${CARGO_FEATURES}。"
	DEFAULTS_STATE="disabled (${PORTABILITY})"
	README_PORTABILITY='这个包是 --portable 包：OpenSSL 与 c-ares 静态进二进制，运行时只剩 glibc 那套；
没有 Lua/Python 的用户认证模块（auth 里 type: lua / type: python 不可用）。目标机的 glibc
不能低于构建机，否则装完会报 GLIBC_x.y not found——那种机器要改用 --static 重打。'
	;;
static)
	FEATURE_NOTE="已关闭 cargo 默认 feature，实际启用：${CARGO_FEATURES}，glibc 同样静态链接。"
	DEFAULTS_STATE="disabled (static)"
	README_PORTABILITY='这个包是 --static 包：三个可执行程序都不加载任何 .so（ldd 显示 statically linked），
对目标机的 glibc 版本没有要求，可以装在与构建机不同发行版、glibc 更老的机器上（Kylin V10、
RHEL8 那一档）。没有 Lua/Python 的用户认证模块（auth 里 type: lua / type: python 不可用）。
静态 glibc 用不了 NSS 那套域名解析，本项目解析走 c-ares / hickory 自己发 UDP，不受影响。'
	;;
esac

if [ "$COMPONENT" = icap ]; then
	# 上面那段是照 g3proxy 的依赖写的：Lua/Python 认证模块、内置 OpenSSL 与 c-ares，
	# g3icap 一样都没有（纯 Rust：icap-rs + tokio + tracing）。说明按它自己的来路写，
	# 别让装包的人以为这个包也裁过东西。
	DEFAULTS_STATE="n/a (无 C 依赖)"
	case "$PORTABILITY" in
	no)
		FEATURE_NOTE="无额外 cargo feature：g3icap 只依赖纯 Rust 的库。"
		README_PORTABILITY='这个包按构建机的 glibc 动态链接。目标机 glibc 比构建机老（Kylin V10、RHEL8 那一档，
装完报 GLIBC_x.y not found）就在构建机加 --static 重打。'
		;;
	portable)
		FEATURE_NOTE="无额外 cargo feature：--portable 对 g3icap 不追加任何东西。"
		README_PORTABILITY='--portable 对 g3icap 没有额外作用：它没有 Lua/Python 要裁，也没有 OpenSSL/c-ares 要内置，
本来就不依赖构建机的第三方 .so。目标机 glibc 更老时用 --static。'
		;;
	static)
		FEATURE_NOTE="无额外 cargo feature，glibc 静态链接。"
		README_PORTABILITY='这个包是 --static 包：g3icap 不加载任何 .so（ldd 显示 statically linked），对目标机的
glibc 版本没有要求，可以装在与构建机不同发行版、glibc 更老的机器上（Kylin V10、RHEL8 那一档）。
静态 glibc 用不了 NSS 那套域名解析；本服务只在本机回环上监听与应答，不做外发解析，不受影响。'
		;;
	esac
fi
# 包内一律叫 install.sh / uninstall.sh：.run 自解压头只调这两个名字，目标机上
# ${INSTALL_PREFIX}/uninstall.sh 的路径约定也保持不变
cp "$PROJECT_DIR/deploy/$INSTALL_SCRIPT" "$PKG_DIR/install.sh"
cp "$PROJECT_DIR/deploy/$UNINSTALL_SCRIPT" "$PKG_DIR/uninstall.sh"
chmod 0755 "$PKG_DIR/install.sh" "$PKG_DIR/uninstall.sh"

# 目标机上唯一能看到的说明，装完会一起落到 ${PREFIX}/README.md
if [ "$COMPONENT" = g3 ]; then
	cat > "$PKG_DIR/README.md" << EOF
# g3 run 包 ${PKG_NAME}

g3proxy 版本 ${VERSION}，git ${GIT_SHA}，构建于 $(uname -s) $(uname -m)（profile: ${PROFILE}）。
${FEATURE_NOTE}详见 VERSION 文件。

${README_PORTABILITY}

## 部署

在构建机上把 ${PKG_NAME}.run 拷到目标机，一条命令装完：

    sudo ./${PKG_NAME}.run

程序与配置统一落在 /opt/zf/g3：bin 放可执行程序，conf 放配置（已存在的配置绝不覆盖，
新内容写成同名 .new 文件）。首次安装会问一行"g3proxy 监听端口"，直接回车用默认 10087，
也可以现场填别的端口；升级时已有 g3proxy.yaml 则不再询问，端口以现网文件为准。
g3proxy（默认 10087 代理）与 g3fcgen（MITM 证书签发，g3proxy 的 TLS 拦截依赖它）都注册为
systemd 服务并立即启动。控制套接字在 /run/g3，由 systemd 创建。

CA（myCA.crt/myCA.key）随包安装到 /opt/zf/g3/conf——构建时 deploy/conf 没有成套 CA
的话，这份是 g3mkcert 自动生成的自签根，正式环境请换成自己的 CA 重新打包。

## 网络命名空间

${README_NETNS}

## 日常操作

    systemctl status g3proxy g3fcgen
    journalctl -u g3proxy -u g3fcgen -f    # 配置里 log: stdout，日志进 journald
    systemctl reload g3proxy                # 改完配置做不停机重载
    sudo /opt/zf/g3/uninstall.sh            # 停服务、摘单元，并删除 /opt/zf/g3（含配置与 CA，先备份）

配置全部内联在 /opt/zf/g3/conf/g3proxy.yaml（server、auditor 都在这一个文件里），
改端口、ICAP 审计地址、拦截开关都只动它；改完 systemctl reload g3proxy 生效。

## 校验与排查

    /opt/zf/g3/bin/g3proxy -t -c /opt/zf/g3/conf/g3proxy.yaml   # 只校验配置
    /opt/zf/g3/bin/g3proxy --version

配置不合法时进程以 255 退出，systemd 不会反复重启它（RestartPreventExitStatus=255），
journal 里会留完整报错。
EOF
else
	cat > "$PKG_DIR/README.md" << EOF
# g3icap run 包 ${PKG_NAME}

g3icap（ICAP 回显服务）版本 ${CRATE_VERSION}，属 g3proxy ${VERSION} 这批交付，git ${GIT_SHA}，
构建于 $(uname -s) $(uname -m)（profile: ${PROFILE}）。${FEATURE_NOTE}详见 VERSION 文件。

${README_PORTABILITY}

## 这是什么

审计链路末端的 ICAP 服务端：g3proxy 的 auditor 把上行请求送到
icap://127.0.0.1:1344/icap_audit（HTTP 与 FTP 两条审计链路都用这个名字），本服务把收到的 ICAP 报文逐段打印
进 journald，再回 204 放行。用来验证送审判定与协议标签是否正确、旁路链路通不通，真实审计
引擎还没就位时也可以先把端口占住。它不修改报文，也不做内容检测。

## 部署

把 ${PKG_NAME}.run 拷到目标机，一条命令装完：

    sudo ./${PKG_NAME}.run

程序落在 /opt/zf/icap（bin + systemd 单元 + 本说明），注册为 g3icap.service 并立即启动。
这个包不写配置目录、不需要 CA；监听地址与注册的服务名写在单元里（默认
127.0.0.1:1344，注册 icap_audit 加上 echo、reqmod、respmod 三个别名）。要改就
\`systemctl edit g3icap\` 覆盖 ExecStart=，再 daemon-reload + restart。

## 网络命名空间

${README_NETNS}

## 日常操作

    systemctl status g3icap
    journalctl -u g3icap -f            # ICAP 报文的逐段打印都在这里
    sudo /opt/zf/icap/uninstall.sh     # 停服务、摘单元、删除 /opt/zf/icap（不碰 g3 的单元与目录）

## 校验与排查

    /opt/zf/icap/bin/g3icap --version
    /opt/zf/icap/bin/g3icap --listen 127.0.0.1:1345   # 手工起一份，别抢服务的端口

g3proxy 侧确认送审有没有到达：journalctl -u g3icap 里应该出现 "ICAP REQMOD /icap_audit" 一段，
含 ICAP 头（X-Transformed-From / X-Http-Version / X-Body-Framing）与封装的 HTTP 报文。
一条都没有就先比对三个服务的命名空间：

    systemctl show -p NetworkNamespacePath g3proxy g3fcgen g3icap   # 三行应当一致
EOF
fi

if [ "$COMPONENT" = g3 ]; then
	VERSION_CA='ca bundled: yes (from deploy/conf, auto-generated at build if absent)'
else
	VERSION_CA='ca bundled: no (g3icap 只回显 ICAP 报文，不签发证书)'
fi

cat > "$PKG_DIR/VERSION" << EOF
package: ${PKG_NAME}
component: ${COMPONENT} (crate ${FEATURE_PKG} ${CRATE_VERSION})
install prefix: ${INSTALL_PREFIX}
g3proxy version: ${VERSION}
git commit: ${GIT_SHA}
build host: $(uname -s) $(uname -m)
build profile: ${PROFILE}
cargo target: ${TARGET:-default}
built at (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
cargo features: ${CARGO_FEATURES:-none}
default features: ${DEFAULTS_STATE}
rustflags (build env): ${RUSTFLAGS:-none}
portability: ${PORTABILITY}
${VERSION_CA}
network namespace: chosen at install (default /run/netns/ns-vpp; no = host)
EOF

# 打包前自检：拿包里这份二进制在构建机上真跑一次，把"缺 .so / glibc 版本对不上"这类
# 装载期问题挡在构建机。g3 组件是加载包里的配置，icap 组件没有配置文件，跑 --version。
# 真交叉编译（TARGET 与构建机三元组不同）时跳过——产物在构建机上跑不起来；
# --static 补出来的 TARGET 就是构建机自己的三元组，自检照跑。
if [ -z "$TARGET" ] || [ "$TARGET" = "${HOST_TARGET:-}" ]; then
	if [ "$COMPONENT" = g3 ]; then
		echo "==> 自检：g3proxy -t -c conf/g3proxy.yaml"
		if ! "$PKG_DIR/bin/g3proxy" -t -c "$PKG_DIR/conf/g3proxy.yaml"; then
			echo "包内配置自检失败，已保留 $PKG_DIR 供排查" >&2
			exit 1
		fi
	else
		echo "==> 自检：g3icap --version"
		if ! "$PKG_DIR/bin/g3icap" --version; then
			echo "包内自检失败（连 --version 都跑不起来，多半是链接问题），已保留 $PKG_DIR 供排查" >&2
			exit 1
		fi
	fi
else
	echo "==> 跳过包内自检（TARGET=${TARGET} 不是构建机三元组 ${HOST_TARGET:-未知}，产物跑不起来）"
fi

# --static 的核心承诺就是"不加载任何 .so"，检不掉就等于这个包白打，直接在构建机上拦掉。
# g3bench 不在 RUN_BINS 里（不进包），但它是同一批编译产物、给压测包用，同样要验。
if [ "$PORTABILITY" = static ]; then
	echo "==> 自检：静态链接"
	STATIC_BINS=$RUN_BINS
	[ -n "$BENCH_ENABLED" ] && STATIC_BINS="$STATIC_BINS g3bench"
	for bin in $STATIC_BINS; do
		path="$PKG_DIR/bin/$bin"
		[ -f "$path" ] || path="$BIN_DIR/$bin"
		if ! ldd "$path" 2>&1 | grep -q 'statically linked'; then
			echo "${bin} 不是静态链接：$(ldd "$path" 2>&1 | head -1)" >&2
			echo "多半是 RUSTFLAGS 被别处覆盖了（-h 里有 --static 实际用的值）" >&2
			exit 1
		fi
		if command -v objdump >/dev/null 2>&1; then
			syms=$(objdump -T "$path" 2>/dev/null | grep -c 'GLIBC_' || true)
			if [ "$syms" != 0 ]; then
				echo "${bin} 还带 ${syms} 个 GLIBC 符号版本要求，老 glibc 的目标机照样装不上" >&2
				exit 1
			fi
		fi
		echo "  ${bin}: statically linked，无 GLIBC 版本要求"
	done
fi

mkdir -p "$DIST_DIR"
rm -f "$DIST_DIR/$PKG_NAME.run"
# 包内路径统一以 ${PKG_NAME}/ 开头，解包后就是 install.sh 期望的目录结构。
# 归档只是 .run 的负载，生成在工作区，追加载荷后连同组装目录一起删掉。
(cd "$WORK_DIR" && tar czf "$PKG_NAME.tar.gz" "$PKG_NAME")

# 自解压 .run：头部脚本按行号取尾部 payload（tar.gz）解到临时目录，
# 调用包内 install.sh；退出时删除临时目录（里面可能有 CA 私钥）。
RUN_HEADER=$(mktemp)
cat > "$RUN_HEADER" << 'EOF'
#!/bin/sh
#
# run 包自解压安装器：把尾部的程序+配置+单元解到临时目录（用完即删），执行包内固定
# 安装流程。不带任何命令行参数——@PKG_SUMMARY@；卸载用 sudo @INSTALL_PREFIX@/uninstall.sh。

set -eu

PKG_NAME="@PKG_NAME@"
PAYLOAD_LINE=@PAYLOAD_LINE@

if [ "$#" -gt 0 ]; then
	echo "这个 .run 不接受参数：sudo \"$0\" 即按默认方式安装（@PKG_SUMMARY@）" >&2
	exit 1
fi

if ! command -v tar >/dev/null 2>&1; then
	echo "目标机没有 tar，无法解开安装负载" >&2
	exit 1
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/g3pkg.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

tail -n +"$PAYLOAD_LINE" "$0" | tar xzf - -C "$TMP_DIR"
"$TMP_DIR/$PKG_NAME/install.sh"
# 必须在读到尾部二进制负载之前退出：shell 是逐命令读取的，exit 之后才不会再往下取行
exit $?
EOF

# 替换占位符只动行内容不动行数，所以 payload 起始行号可以在写死进头部之前一次算定
PAYLOAD_START=$(awk 'END { print NR + 1 }' "$RUN_HEADER")
# 用 # 当分隔符：PKG_SUMMARY 与 INSTALL_PREFIX 里都带 /
sed -e "s#@PKG_NAME@#${PKG_NAME}#" -e "s#@PKG_SUMMARY@#${PKG_SUMMARY}#" \
	-e "s#@INSTALL_PREFIX@#${INSTALL_PREFIX}#" -e "s#@PAYLOAD_LINE@#${PAYLOAD_START}#" \
	"$RUN_HEADER" > "$DIST_DIR/$PKG_NAME.run"
rm -f "$RUN_HEADER"
# 校验必须在追加载荷之前做：sh -n 会把整个文件当脚本解析，尾部 tar 数据必然报错
sh -n "$DIST_DIR/$PKG_NAME.run" || { echo ".run 头部语法有问题" >&2; exit 1; }
cat "$WORK_DIR/$PKG_NAME.tar.gz" >> "$DIST_DIR/$PKG_NAME.run"
chmod 0755 "$DIST_DIR/$PKG_NAME.run"
# dist 只留 .run：组装目录与负载归档用完即删（自检失败时到不了这一行，
# 包目录会原样留在工作区供排查）
rm -rf "$PKG_DIR" "$WORK_DIR/$PKG_NAME.tar.gz"

echo
echo "run 包已生成："
echo "  安装器 $DIST_DIR/$PKG_NAME.run"
echo "  工作区 $WORK_DIR（本次的组装目录与归档已删除）"
echo
echo "下一步：把 .run 拷到目标机，执行"
echo "  sudo ./$PKG_NAME.run"
