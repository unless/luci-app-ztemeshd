# luci-app-ztemeshd

ztemeshd v1.5 安装/卸载包（LuCI 前端 v1.5 + Rust 后端 v1.1），适用于 aarch64（cortex-a53）OpenWrt / ImmortalWrt。

## 文件

| 文件 | 大小 | md5 | 说明 |
|---|---|---|---|
| `ztemeshd-v1.5.sh` | 10,568 B | `04dd7a095917dd3c739601bc52cedb3e` | 安装/卸载/状态脚本（放压缩包外） |
| `ztemeshd-v1.5.tar.gz` | 630,821 B | `97deb2e5ed39b49a73f97f3875cd55dd` | 前后端文件包（`payload/`，无脚本） |

## 安装

把两个文件传到路由器同一目录（如 `/tmp`），以 root 执行：

```sh
cd /tmp
sh ztemeshd-v1.5.sh                            # 安装/升级（保留现有 /etc/config/ztemeshd）
sh ztemeshd-v1.5.sh install --reset-config     # 安装并重置配置（原文件先备份）
sh ztemeshd-v1.5.sh uninstall                  # 卸载
sh ztemeshd-v1.5.sh uninstall --restore        # 卸载并恢复最近一次安装前备份
sh ztemeshd-v1.5.sh status                     # 查看安装/运行状态
```

- `ztemeshd-v1.5.sh` 默认读取同目录的 `ztemeshd-v1.5.tar.gz`，也可用 `PKG=/路径/ztemeshd-v1.5.tar.gz` 指定。
- 安装前会把旧文件备份到 `/root/ztemeshd-backup-<时间>/`；安装后清理 LuCI 缓存并重启 rpcd，新装启用并启动服务，升级保持原状态。
- 安装后在 LuCI 页面按 `Ctrl+F5` 强制刷新。

## 校验值

- `ztemeshd-v1.5.sh`：sha256 `6bf0289fcc2278440aea9e5d0c1e67b680b55307207bdc02a28adab218ad1597`
- `ztemeshd-v1.5.tar.gz`：sha256 `84251863ac5434d1e9b132dc39b2f51af521365c3617f9e35aa42ecf6ad3e842`
- 安装后的后端 `/usr/sbin/ztemeshd`：md5 `f88d7f2bb6b528ed717777c4f730e5a1`
- 安装后的前端 `/www/luci-static/resources/view/network/ztemeshd.js`：md5 `e39c88569964dd9148373f6566dd7c8c`
