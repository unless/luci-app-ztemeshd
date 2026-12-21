#!/bin/sh
# ztemeshd v1.5 安装/卸载脚本（前端 v1.5 + 后端 v1.1）
#
# 与 ztemeshd-v1.5.tar.gz 放在同一目录，以 root 执行：
#   sh ztemeshd-v1.5.sh                            安装/升级（保留现有配置）
#   sh ztemeshd-v1.5.sh install [--reset-config]   安装/升级；--reset-config 重置 /etc/config/ztemeshd
#   sh ztemeshd-v1.5.sh uninstall [--restore]      卸载；--restore 恢复最近一次安装前备份
#   sh ztemeshd-v1.5.sh status                     查看安装/运行状态
#
# 也可用环境变量 PKG=/path/to/ztemeshd-v1.5.tar.gz 指定安装包位置；
# ROOT=/some/dir 仅用于本地目录试装（不操作服务）。
set -u

VERSION="v1.5（前端 v1.5 / 后端 v1.1）"
HERE=$(cd "$(dirname "$0")" && pwd)
DEST="${ROOT:-}"
PKG="${PKG:-$HERE/ztemeshd-v1.5.tar.gz}"

say() { printf '%s\n' "$*"; }
warn() { printf '警告: %s\n' "$*" >&2; }
die() { printf '错误: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; }

show_status() {
	printf 'ztemeshd 状态（%s）\n' "$VERSION"
	for f in /usr/sbin/ztemeshd /www/luci-static/resources/view/network/ztemeshd.js; do
		if [ -f "$DEST$f" ]; then
			printf '  已安装  %s  md5=%s\n' "$f" "$(md5sum "$DEST$f" | awk '{print $1}')"
		else
			printf '  未安装  %s\n' "$f"
		fi
	done
	if [ -f "$DEST/etc/config/ztemeshd" ]; then
		printf '  配置文件: 存在 /etc/config/ztemeshd\n'
	else
		printf '  配置文件: 不存在\n'
	fi
	if [ -z "$DEST" ] && [ -x /etc/init.d/ztemeshd ]; then
		/etc/init.d/ztemeshd enabled >/dev/null 2>&1 && printf '  开机自启: 是\n' || printf '  开机自启: 否\n'
		if pidof ztemeshd >/dev/null 2>&1; then
			printf '  运行状态: 运行中 (pid %s)\n' "$(pidof ztemeshd)"
		else
			printf '  运行状态: 未运行\n'
		fi
	fi
	FOUND_BK=0
	for b in $(ls -1d "$DEST"/root/ztemeshd-backup-* 2>/dev/null | sort); do
		printf '  备份: %s\n' "$b"
		FOUND_BK=1
	done
	[ "$FOUND_BK" = "1" ] || printf '  备份: 无\n'
}

# ---------- 解析参数 ----------
CMD="${1:-install}"
if [ $# -gt 0 ]; then shift; fi
RESET_CONFIG=0
RESTORE=0
case "$CMD" in
	install)
		for a in "$@"; do
			case "$a" in
				--reset-config) RESET_CONFIG=1 ;;
				-h|--help) usage; exit 0 ;;
				*) die "install 不支持参数: $a" ;;
			esac
		done
		;;
	uninstall)
		for a in "$@"; do
			case "$a" in
				--restore) RESTORE=1 ;;
				-h|--help) usage; exit 0 ;;
				*) die "uninstall 不支持参数: $a" ;;
			esac
		done
		;;
	status)
		show_status
		exit 0
		;;
	-h|--help)
		usage
		exit 0
		;;
	--reset-config)
		CMD=install
		RESET_CONFIG=1
		;;
	*)
		usage >&2
		exit 2
		;;
esac

if [ -z "$DEST" ] && [ "$(id -u 2>/dev/null || echo 0)" != "0" ]; then
	die "请以 root 身份运行（ssh 登录后执行 sh ztemeshd-v1.5.sh $CMD）"
fi

# ============================================================
# 卸载
# ============================================================
if [ "$CMD" = "uninstall" ]; then
	say "==> 卸载 ztemeshd $VERSION"
	if [ -z "$DEST" ]; then
		say "==> 停止并禁用服务"
		if [ -x /etc/init.d/ztemeshd ]; then
			/etc/init.d/ztemeshd stop >/dev/null 2>&1 || true
			/etc/init.d/ztemeshd disable >/dev/null 2>&1 || true
		fi
	fi

	say "==> 删除程序与 LuCI 文件"
	rm -f "$DEST/usr/sbin/ztemeshd" \
		"$DEST/etc/init.d/ztemeshd" \
		"$DEST/etc/config/ztemeshd" \
		"$DEST/usr/libexec/rpcd/luci.ztemeshd" \
		"$DEST/usr/libexec/rpcd/luci.ztemeshd-svc" \
		"$DEST/usr/share/rpcd/acl.d/luci-app-ztemeshd.json" \
		"$DEST/usr/share/luci/menu.d/luci-app-ztemeshd.json" \
		"$DEST/www/luci-static/resources/view/network/ztemeshd.js"
	rm -rf "$DEST/run/ztemeshd" 2>/dev/null || true

	if [ "$RESTORE" = "1" ]; then
		LAST=$(ls -1d "$DEST"/root/ztemeshd-backup-* 2>/dev/null | sort | tail -n 1)
		if [ -n "$LAST" ] && [ -d "$LAST" ]; then
			say "==> 恢复最近备份: $LAST"
			(cd "$LAST" && find . -type f) | while IFS= read -r rel; do
				rel=${rel#./}
				mkdir -p "$DEST$(dirname "/$rel")" || exit 1
				cp -p "$LAST/$rel" "$DEST/$rel" || exit 1
			done
			say "    已从备份恢复"
		else
			say "==> 未找到可恢复的备份"
		fi
	fi

	if [ -z "$DEST" ]; then
		rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
		if [ -x /etc/init.d/rpcd ]; then
			/etc/init.d/rpcd restart >/dev/null 2>&1 || true
		fi
		sync
	fi

	say "==> 卸载完成。请在 LuCI 页面按 Ctrl+F5 刷新。"
	exit 0
fi

# ============================================================
# 安装 / 升级
# ============================================================
[ -f "$PKG" ] || die "找不到安装包 $PKG（请把 ztemeshd-v1.5.tar.gz 与本脚本放在同一目录，或用 PKG=路径 指定）"

ARCH=$(uname -m 2>/dev/null || echo unknown)
case "$ARCH" in
	aarch64|arm64) ;;
	*) warn "本包内置 aarch64 静态二进制，当前架构为 $ARCH，可能无法运行" ;;
esac

say "==> ztemeshd 安装 $VERSION"
[ -n "$DEST" ] && say "    试装目录: $DEST"

TMP=$(mktemp -d /tmp/ztemeshd-install.XXXXXX 2>/dev/null) || { TMP="/tmp/ztemeshd-install.$$"; mkdir -p "$TMP" || die "无法创建临时目录"; }
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM

tar -xzf "$PKG" -C "$TMP" || die "解压失败: $PKG"
PAYLOAD="$TMP/ztemeshd-v1.5/payload"
[ -d "$PAYLOAD" ] || PAYLOAD="$TMP/payload"
[ -d "$PAYLOAD" ] || die "安装包内缺少 payload 目录"

# 记录安装前状态
WAS_INSTALLED=0
WAS_ENABLED=0
WAS_RUNNING=0
[ -f "$DEST/usr/sbin/ztemeshd" ] && WAS_INSTALLED=1
if [ -z "$DEST" ] && [ -x /etc/init.d/ztemeshd ]; then
	/etc/init.d/ztemeshd enabled >/dev/null 2>&1 && WAS_ENABLED=1
	/etc/init.d/ztemeshd running >/dev/null 2>&1 && WAS_RUNNING=1
fi

# 备份旧文件
TS=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="$DEST/root/ztemeshd-backup-$TS"
FILES="
/usr/sbin/ztemeshd
/etc/init.d/ztemeshd
/etc/config/ztemeshd
/usr/libexec/rpcd/luci.ztemeshd
/usr/libexec/rpcd/luci.ztemeshd-svc
/usr/share/rpcd/acl.d/luci-app-ztemeshd.json
/usr/share/luci/menu.d/luci-app-ztemeshd.json
/www/luci-static/resources/view/network/ztemeshd.js
"
BK_COUNT=0
for p in $FILES; do
	if [ -f "$DEST$p" ]; then
		mkdir -p "$BACKUP_DIR$(dirname "$p")" || die "无法创建备份目录"
		cp -p "$DEST$p" "$BACKUP_DIR$p" || die "备份失败: $p"
		BK_COUNT=$((BK_COUNT + 1))
	fi
done
if [ "$BK_COUNT" -gt 0 ]; then
	say "==> 已备份 $BK_COUNT 个旧文件到 $BACKUP_DIR"
else
	rmdir "$BACKUP_DIR" 2>/dev/null || true
	BACKUP_DIR=""
fi

# 旧 v2 拆分模块目录（若存在）移入备份，避免与 v1 单文件视图混淆
if [ -d "$DEST/www/luci-static/resources/ztemeshd" ]; then
	[ -n "$BACKUP_DIR" ] || BACKUP_DIR="$DEST/root/ztemeshd-backup-$TS"
	mkdir -p "$BACKUP_DIR/www/luci-static/resources" || die "无法创建备份目录"
	mv "$DEST/www/luci-static/resources/ztemeshd" "$BACKUP_DIR/www/luci-static/resources/" || die "旧 v2 模块目录备份失败"
	say "==> 已把旧 v2 模块目录移入备份"
fi

# 安装文件
put() {
	src="$PAYLOAD/$1"
	dst="$DEST$2"
	mode="$3"
	[ -f "$src" ] || die "安装包缺少文件: $1"
	mkdir -p "$(dirname "$dst")" || die "无法创建目录: $(dirname "$2")"
	cp "$src" "$dst.tmp.$$" || die "写入失败: $2"
	chmod "$mode" "$dst.tmp.$$" || die "chmod 失败: $2"
	mv -f "$dst.tmp.$$" "$dst" || die "替换失败: $2"
}

say "==> 写入程序与 LuCI 文件"
put usr/sbin/ztemeshd /usr/sbin/ztemeshd 755
put etc/init.d/ztemeshd /etc/init.d/ztemeshd 755
put usr/libexec/rpcd/luci.ztemeshd /usr/libexec/rpcd/luci.ztemeshd 755
put usr/libexec/rpcd/luci.ztemeshd-svc /usr/libexec/rpcd/luci.ztemeshd-svc 755
put usr/share/rpcd/acl.d/luci-app-ztemeshd.json /usr/share/rpcd/acl.d/luci-app-ztemeshd.json 644
put usr/share/luci/menu.d/luci-app-ztemeshd.json /usr/share/luci/menu.d/luci-app-ztemeshd.json 644
put www/luci-static/resources/view/network/ztemeshd.js /www/luci-static/resources/view/network/ztemeshd.js 644

if [ "$RESET_CONFIG" = "1" ] || [ ! -f "$DEST/etc/config/ztemeshd" ]; then
	put etc/config/ztemeshd /etc/config/ztemeshd 600
	CFG_NOTE="默认配置"
	CFG_WRITTEN=1
else
	if [ -n "$BACKUP_DIR" ]; then
		CFG_NOTE="保留现有配置（已备份到 $BACKUP_DIR/etc/config/ztemeshd）"
	else
		CFG_NOTE="保留现有配置"
	fi
	CFG_WRITTEN=0
fi

# 校验写入结果
verify() {
	dst="$DEST$2"
	if command -v md5sum >/dev/null 2>&1; then
		a=$(md5sum "$PAYLOAD/$1" | awk '{print $1}')
		b=$(md5sum "$dst" | awk '{print $1}')
		[ "$a" = "$b" ] || die "安装校验失败: $2（期望 $a，实际 $b）"
	fi
}
verify usr/sbin/ztemeshd /usr/sbin/ztemeshd
verify etc/init.d/ztemeshd /etc/init.d/ztemeshd
verify usr/libexec/rpcd/luci.ztemeshd /usr/libexec/rpcd/luci.ztemeshd
verify usr/libexec/rpcd/luci.ztemeshd-svc /usr/libexec/rpcd/luci.ztemeshd-svc
verify usr/share/rpcd/acl.d/luci-app-ztemeshd.json /usr/share/rpcd/acl.d/luci-app-ztemeshd.json
verify usr/share/luci/menu.d/luci-app-ztemeshd.json /usr/share/luci/menu.d/luci-app-ztemeshd.json
verify www/luci-static/resources/view/network/ztemeshd.js /www/luci-static/resources/view/network/ztemeshd.js
[ "$CFG_WRITTEN" = "1" ] && verify etc/config/ztemeshd /etc/config/ztemeshd

# 生效（仅真实设备）
if [ -z "$DEST" ]; then
	say "==> 清理 LuCI 缓存并重启 rpcd"
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
	if [ -x /etc/init.d/rpcd ]; then
		/etc/init.d/rpcd restart >/dev/null 2>&1 || true
	fi

	# 新安装：启用并启动；升级：保持原有启用/运行状态
	if [ "$WAS_INSTALLED" = "0" ] || [ "$WAS_ENABLED" = "1" ]; then
		/etc/init.d/ztemeshd enable >/dev/null 2>&1 || true
	fi
	if [ "$WAS_INSTALLED" = "0" ] || [ "$WAS_RUNNING" = "1" ] || [ "$WAS_ENABLED" = "1" ]; then
		say "==> 重启 ztemeshd 服务"
		/etc/init.d/ztemeshd restart >/dev/null 2>&1 || /etc/init.d/ztemeshd start >/dev/null 2>&1 || true
	fi
	sync
fi

say ""
say "==> 安装完成：$VERSION"
say "    后端: /usr/sbin/ztemeshd"
say "    前端: /www/luci-static/resources/view/network/ztemeshd.js"
say "    配置: $CFG_NOTE"
if [ -n "$BACKUP_DIR" ]; then
	say "    备份: $BACKUP_DIR"
fi
if [ -z "$DEST" ]; then
	if pidof ztemeshd >/dev/null 2>&1; then
		say "    服务: 运行中"
	else
		say "    服务: 未运行（可执行 /etc/init.d/ztemeshd start，或到 LuCI 系统页打开开关）"
	fi
	if [ -x /usr/sbin/ztemeshd ]; then
		if /usr/sbin/ztemeshd --check >/dev/null 2>&1; then
			say "    自检: --check 通过"
		else
			say "    自检: --check 未通过（可查看 logread -e ztemeshd）"
		fi
	fi
	say ""
	say "请在浏览器中对 LuCI 页面按 Ctrl+F5 强制刷新以加载新前端。"
fi
exit 0
