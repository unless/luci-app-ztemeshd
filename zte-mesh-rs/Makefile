# SPDX-License-Identifier: GPL-2.0-only
#
# Native Rust IEEE 1905.1 / Multi-AP controller -- SOURCE BUILD variant.
# Compiles ztemeshd from the bundled Rust sources at image build time using
# OpenWrt's cross-compilation Rust toolchain (lang/rust), following the pattern
# of LazuliKao/openwrt-fttr fttr/Makefile.
#
# The sibling variant "2-prebuilt-binary/zte-mesh" installs a prebuilt binary.
# Install EITHER this package or that one, not both -- both provide
# /usr/sbin/ztemeshd and the same config/init.
#
# Zero third-party crates: no vendor/ dir and no cargo fetch/network needed.
# --frozen in Build/Compile keeps the compile phase fully offline and enforces
# the bundled Cargo.lock.

include $(TOPDIR)/rules.mk

PKG_NAME:=zte-mesh-rs
PKG_VERSION:=1.0.0
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=zte-mesh-rs
PKG_URL:=https://github.com/LazuliKao/openwrt-fttr

PKG_BUILD_DEPENDS:=rust/host
# 不启用 PKG_BUILD_PARALLEL：rust-package.mk 在并行构建时会把 OpenWrt 的
# jobserver（MAKEFLAGS=--jobserver-auth=...）转交给 cargo install；本包只有
# 单个 crate 且 LTO/codegen-units=1，cargo 并行没有收益，固定 -j1 更稳，
# 顶层 make -j13 仍可并行编译其它包（输出二进制不变）。
PKG_BUILD_PARALLEL:=0
PKG_RELEASE:=2

include $(INCLUDE_DIR)/package.mk
# Absolute include (like LazuliKao/openwrt-fttr): works regardless of where
# this package dir is placed, as long as the packages feed with lang/rust is
# present at $(TOPDIR)/feeds/packages.
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Mesh
  TITLE:=Native Rust IEEE 1905.1 / Multi-AP controller (source build)
  # +iw: localwifi reads AP interface limits (`iw list`) and live SSIDs (`iw dev`).
  # +ip-bridge: hosts reads the bridge FDB via `bridge fdb show` (brctl is only a fallback).
  DEPENDS:=$(RUST_ARCH_DEPENDS) +iw +ip-bridge
  URL:=https://github.com/unless/ztemesh
endef

define Package/$(PKG_NAME)/description
  A pure-Rust 1905 controller running on AF_PACKET ethertype 0x893a.
  Built from source with the OpenWrt cross toolchain. No third-party crates.
endef

define Package/$(PKG_NAME)/conffiles
/etc/config/ztemeshd
endef

# Copy bundled sources into the build dir.  cargo install --path (from
# rust-package.mk) builds from $(PKG_BUILD_DIR).  Copy Cargo.toml/lock and src/
# separately so the manifest sits at the build-dir root, matching the layout
# LazuliKao/openwrt-fttr uses.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./Cargo.toml ./Cargo.lock $(PKG_BUILD_DIR)/
	$(CP) ./src $(PKG_BUILD_DIR)/
endef

# Explicit compile: --bin ztemeshd targets only our binary; --frozen enforces
# Cargo.lock + offline.  rust-package.mk's Build/Compile/Cargo sets the cross
# target (RUSTC_TARGET_ARCH), linker (TARGET_CC_NOCACHE) and release profile.
define Build/Compile
	$(call Build/Compile/Cargo,,--bin ztemeshd --frozen)
endef

# Install the compiled binary to /usr/sbin plus config/init/rpcd, matching the
# prebuilt-binary variant exactly.  cargo install puts it in
# $(PKG_INSTALL_DIR)/bin/ztemeshd.
define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/ztemeshd $(1)/usr/sbin/ztemeshd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./ztemeshd.config $(1)/etc/config/ztemeshd
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./ztemeshd.init $(1)/etc/init.d/ztemeshd
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) ./luci.ztemeshd $(1)/usr/libexec/rpcd/luci.ztemeshd
	$(INSTALL_BIN) ./luci.ztemeshd-svc $(1)/usr/libexec/rpcd/luci.ztemeshd-svc
	$(INSTALL_DIR) $(1)/run/ztemeshd
endef

# 保留 RustBinPackage 调用以与参考包（dist-packages 1-source-build）保持一致：
# 上游 rust-package.mk 中它在已定义 Package/install 时是 no-op。
$(eval $(call RustBinPackage,$(PKG_NAME)))
$(eval $(call BuildPackage,$(PKG_NAME)))
