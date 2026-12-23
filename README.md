# luci-app-ztemeshd

中兴（ZTE）Mesh 原生控制器 ztemeshd 的 OpenWrt / ImmortalWrt 包源码：
- **后端** `zte-mesh-rs/`：纯 Rust 实现的 IEEE 1905.1 / Multi-AP 控制器（版本 v1.1，零第三方 crate，AF_PACKET 0x893a）
- **前端** `luci-app-ztemeshd/`：LuCI 单文件视图（版本 v1.5，4 个标签：总览 / 终端控制 / WIFI 配置 / 高级）

适用于 aarch64（cortex-a53）OpenWrt / ImmortalWrt，需带 LuCI 与 rpcd。


> **当前 `main` 分支（原 `system-4addr`）**：4addr 回程默认由系统 hostapd 负责——
> 回程槽写入 UCI `wds=1` + `multi_ap=1`，由 hostapd/mac80211 自动创建并桥接 AP_VLAN；
> LuCI「高级设置」提供「自研 4addr 回程」开关（`main.custom_4addr`，默认 `0`），
> 开启后改用自带 nl80211 AP_VLAN 管理器（仍可用 `ZTEMESH_CUSTOM_4ADDR=1` 临时强制）。
> 包位于 `Network -> Mesh`，`DEPENDS` 含 `+iw +ip-bridge`；`apply_local` 接管不再备份
> 原厂 AP，取消接管仅保留 2.4G/5G 主 Wi-Fi 槽。
> 原 `main` 分支（v1.6 基线）保留为 `old1.6`。
>

## 目录结构

```
luci-app-ztemeshd/                LuCI 前端包（OpenWrt package 目录）
  Makefile
  htdocs/luci-static/resources/view/network/ztemeshd.js
  root/usr/share/luci/menu.d/luci-app-ztemeshd.json
  root/usr/share/rpcd/acl.d/luci-app-ztemeshd.json
zte-mesh-rs/                      后端包（OpenWrt package 目录）
  Makefile  Cargo.toml  Cargo.lock
  src/*.rs                         控制器源码
  ztemeshd.init  ztemeshd.config
  luci.ztemeshd  luci.ztemeshd-svc rpcd 插件
  docs/DEVELOPER_GUIDE.md
dist/                             预编译安装包（sh 安装/卸载 + 前后端文件）
  ztemeshd-v1.5.sh
  ztemeshd-v1.5.tar.gz
```

## 编译进固件

把 `luci-app-ztemeshd/` 和 `zte-mesh-rs/` 两个目录放进 OpenWrt 源码树的 `package/` 下（两个目录平级，不要嵌套；`menuconfig` 中选中 `Languages -> rust`）：

```sh
make defconfig
make package/zte-mesh-rs/compile -j13 V=s
make package/luci-app-ztemeshd/compile -j13 V=s
```

后端版本：v1.1（含 `band_steer_rssi_24g/5g` 持久化与 `band_steer && mlo_enable` 生效条件）。
前端版本：v1.5（删除 5G 名称后缀、密码框内嵌眼睛按钮、频段引导与漫游左右两列、MLO 门控），另含「自研 4addr 回程」开关与拓扑地址按实际配置/访问地址显示修复。

## 直接安装预编译包

把 `dist/ztemeshd-v1.5.sh` 和 `dist/ztemeshd-v1.5.tar.gz` 传到路由器同一目录（如 `/tmp`），以 root 执行：

```sh
cd /tmp
sh ztemeshd-v1.5.sh                            # 安装/升级（保留现有 /etc/config/ztemeshd）
sh ztemeshd-v1.5.sh install --reset-config     # 安装并重置配置（原文件先备份）
sh ztemeshd-v1.5.sh uninstall                  # 卸载
sh ztemeshd-v1.5.sh uninstall --restore        # 卸载并恢复最近一次安装前备份
sh ztemeshd-v1.5.sh status                     # 查看安装/运行状态
```

- 脚本默认读取同目录的 `ztemeshd-v1.5.tar.gz`，也可用 `PKG=/路径/ztemeshd-v1.5.tar.gz` 指定。
- 安装前会把旧文件备份到 `/root/ztemeshd-backup-<时间>/`；安装后清理 LuCI 缓存并重启 rpcd，新装启用并启动服务，升级保持原状态。
- 安装后在 LuCI 页面按 `Ctrl+F5` 强制刷新。

## 校验值

- `dist/ztemeshd-v1.5.sh`：10,568 B，md5 `04dd7a095917dd3c739601bc52cedb3e`，sha256 `6bf0289fcc2278440aea9e5d0c1e67b680b55307207bdc02a28adab218ad1597`
- `dist/ztemeshd-v1.5.tar.gz`：630,821 B，md5 `97deb2e5ed39b49a73f97f3875cd55dd`，sha256 `84251863ac5434d1e9b132dc39b2f51af521365c3617f9e35aa42ecf6ad3e842`
- 编译产物 `/usr/sbin/ztemeshd`（v1.1）：md5 `f88d7f2bb6b528ed717777c4f730e5a1`
- 前端 `ztemeshd.js`（v1.5）：md5 `e39c88569964dd9148373f6566dd7c8c`
