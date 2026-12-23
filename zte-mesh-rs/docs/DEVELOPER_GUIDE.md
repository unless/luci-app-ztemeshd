# ztemeshd 开发者交接文档

> 面向接手继续开发的工程师。内容基于 2026-12-15 的代码状态（自检 224 PASS / 0 FAIL，  
> 部署二进制 md5 `094d646eeca933510cf5a482f43b1ef4`）。  
> 所有"实测"结论都来自真实 ZTE 设备（G100S-C / G1612-C / G1650），不是协议推测。

---

## 0. 一分钟速览

`ztemeshd` 是一个**原生 Rust 实现的 IEEE 1905.1 / Multi-AP 控制器**，用来替代 ZTE 光猫/路由器  
里的原厂 `multiapd` + `sendcmd` 那一套。它：

- 用 `AF_PACKET` 原始套接字直接收发 ethertype `0x893a` 的 CMDU 帧；
- 自己实现 WSC（Wi-Fi Simple Config）Registrar，能把 M1 变成加密的 M2；
- **零第三方 crate**（SHA-256 / HMAC / AES-CBC / DH-1536 / netlink / JSON 全部手写），  
  产物是单个 aarch64 静态二进制；
- 通过 Unix socket + rpcd shim 向 LuCI 暴露状态与操作。

编译目标：`aarch64-unknown-linux-musl`（OpenWrt / PonWrt）。

```bash
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" \
  cargo build --release --target aarch64-unknown-linux-musl
```

> **注意**：host 目标（Windows/本机）编译不过，`rawsock`/`nl80211` 依赖 Linux。  
> 自检只能在设备上跑：`/usr/sbin/ztemeshd --selftest`。

---

## 1. 代码结构

| 文件                 | 行数   | 职责                                                          |
| ------------------ | ---- | ----------------------------------------------------------- |
| `src/engine.rs`    | 5313 | **核心**。状态机、帧收发、拓扑、终端归属、下发编排、4addr 端口管理                      |
| `src/main.rs`      | 1707 | CLI 入口、参数解析、实例锁、224 项自检、rpcd 模式、`--ports` 工具                |
| `src/map1905.rs`   | 1473 | CMDU / TLV 编解码与构造器。所有线格式知识集中在这里                             |
| `src/uci.rs`       | 860  | `/etc/config/ztemeshd` 解析、校验、序列化、JSON 互转                    |
| `src/localwifi.rs` | 854  | `apply_local`：把 mesh SSID 同步到本机自己的 hostapd                  |
| `src/nl80211.rs`   | 824  | 极简 generic-netlink 客户端：AP_VLAN（4addr）端口、station dump、BSS 列表 |
| `src/crypto.rs`    | 530  | SHA-256 / HMAC-SHA256 / AES-128-CBC / DH group5 / WSC 密钥派生  |
| `src/hosts.rs`     | 407  | 读 `brctl showmacs` + DHCP 租约 + ARP，做"终端挂在哪个节点下"             |
| `src/json.rs`      | 392  | 手写 JSON 解析/序列化                                              |
| `src/wsc.rs`       | 323  | WSC Registrar：M1 解析 → M2 构造 → 0x0009 分片                     |
| `src/probe.rs`     | 314  | `--probe-m2`：伪装成 enrollee 发 M1，解密原厂 M2（**仅诊断**）             |
| `src/rawsock.rs`   | 228  | AF_PACKET 原始套接字封装                                           |
| `src/api.rs`       | 131  | Unix socket RPC 桥（`/run/ztemeshd/rpcd.sock`）                |

### 线程模型

- **接收线程**（`receive_loop`）：阻塞读套接字 → `Frame::parse` → `handle_frame`。  
  收错日志按 60 s 窗口限频，避免刷爆 logread。
- **管家线程**（`start()` 里的 loop）：**每 2 秒一个 tick**，负责：
  - `tick % 3 == 1`（6 s）：`scan_hosts()` + `prune_phantom_agents()`
  - `tick % 8 == 0`（16 s）：`query_children_topology()`（主动问 0x84/0x06）
  - `tick % 15 == 0`（30 s）：Link Metric Query（0x0005）
  - 每 tick：`reload_config_file()` → `recompute_effective()` → `reconcile()` →  
    `link_transitions()` → `manage_backhaul_ports()`
  - 每 15 s：AP Metrics Query（0x800b）+ 在线超时判定 + `persist_state()`
  - 每 `announce_secs`（默认 30，最小 5）：`announce()`
- **RPC 线程**：`api.rs` 每个连接一个线程，最多 16 并发，单请求 ≤ 64 KiB。

### 三种角色

| `mesh_role` | 行为                                                                                  |
| ----------- | ----------------------------------------------------------------------------------- |
| `master`    | 完整控制器：宣告、应答发现、WSC 注册、下发配置、管理子节点                                                     |
| `agent`     | 真实控制器的**活跃子节点**：应答查询、跑 WSC enrollee、应用下发的 profile、用 ubus 管本机 hostapd；但绝不宣告为控制器、绝不下发 |
| `slave`     | 纯监听：只学拓扑，不应答任何帧                                                                     |

|                                            |   |                          |
| ------------------------------------------ | - | ------------------------ |
| \`is_passive() = slave                     |   | agent\`，所有 RPC 入口都有这道闸门。 |
| 另有 `--observe`（只收不发，`send_frame` 直接返回 Ok）。 |   |                          |

---

## 2. 帧格式

### 2.1 以太网 / CMDU 头

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination MAC (6)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Source MAC (6)                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      EtherType = 0x893a       |  version=0   |  reserved=0    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Message Type (u16 BE)                                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Message ID (u16 BE)                                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Fragment ID |     Flags     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `Flags`：`0x80` = last fragment，`0x40` = relay。
- TLV 格式：`type(1) + length(2, BE) + value(length)`。`0x00 0x00 0x00` 是 End-Of-Message。
- 帧不足 60 字节会补零到 60。
- `Frame::try_bytes()` 会拒绝 value > 65535 的 TLV——历史上用 `as u16` 截断长度却写入完整  
  value，导致对端 TLV 流错位、后续 TLV 全丢。**发送路径必须用 `try_bytes()`。**

### 2.2 CMDU 类型

| 值                 | 名称                              | 方向        | 用途                                        |
| ----------------- | ------------------------------- | --------- | ----------------------------------------- |
| `0x0000`          | Topology Discovery              | 双向        | 组播宣告（带 ZTE 身份 vendor TLV）                 |
| `0x0001`          | Topology Notification           | agent→组播  | agent 上线/拓扑变化通告                           |
| `0x0002`          | Topology Query                  | 双向        | **只有裸 EOM**，多带 TLV 会被某些 agent 拒           |
| `0x0003`          | Topology Response               | 双向        | 携带 0x03/0x07/0x83/0x84/0x06 等，是拓扑与归属的主要来源 |
| `0x0004`          | Vendor Specific                 | 双向        | ZTE 私有配置查询 / MLO 隧道 / 节点动作                |
| `0x0005`          | Link Metric Query               | 双向        | TLV `0x08` 固定 `00 02`                     |
| `0x0006`          | Link Metric Response            | 双向        | TLV `0x09` / `0x0a`                       |
| `0x0007`          | AP Autoconf Search              | agent→组播  | 子节点请求入网                                   |
| `0x0008`          | AP Autoconf Response            | 双向        | 宣告自己是 registrar                           |
| `0x0009`          | AP Autoconf WSC                 | 双向        | M1（上行）/ M2（下行，**分片**）                     |
| `0x000a`          | AP Autoconf Renew               | 双向        | 触发子节点重跑 WSC                               |
| `0x000d`/`0x000e` | Higher Layer Query/Response     | 双向        | 交换 IPv4（TLV `0x17`）                       |
| `0x8000`          | ACK                             | 双向        | 裸 EOM                                     |
| `0x8003`          | Policy Config Request           | 控制器→agent | 漫游策略 + ZTE 私有策略容器                         |
| `0x8006`          | Channel Selection Request       | 控制器→agent | TLV `0x8b` + `0x8d`                       |
| `0x8007`          | Channel Selection Response      | agent→控制器 | TLV `0x8e`，code 在 `value[6]`              |
| `0x8008`          | Operating Channel Report        | agent→控制器 | TLV `0x8f`，**必须 ACK**                     |
| `0x800b`/`0x800c` | AP Metrics Query/Response       | 双向        | TLV `0x93` / `0x94`                       |
| `0x8013`          | Combined Infrastructure Metrics | 控制器→agent | 子节点进入私有配置阶段的**钥匙**                        |
| `0x8014`          | Client Steering Request         | 控制器→agent | 踢终端（BTM）                                  |
| `0x8016`          | Client Association Control      | 控制器→agent | 封禁/解封                                     |

### 2.3 TLV 速查

**标准 TLV**

| 值                    | 名称                                    | 布局要点                                                                             |
| -------------------- | ------------------------------------- | -------------------------------------------------------------------------------- |
| `0x01`               | AL MAC                                | 6 字节                                                                             |
| `0x02`               | MAC Address                           | 6 字节                                                                             |
| `0x03`               | Device Information                    | `AL MAC[6] + count[1] + N×{iface MAC[6], media type u16, status[1]}`             |
| `0x07`               | 1905 Neighbor List                    | **ZTE 是扁平布局**：`iface_mac[6] + N×{neighbor[6], bridge_flag[1]}`（实测长度 13/27）       |
| `0x08`               | Link Metric Query                     | 固定 `00 02`                                                                       |
| `0x09`               | Transmitter Link Metric               | 41 字节，见下                                                                         |
| `0x0a`               | Receiver Link Metric                  | 35 字节（ZTE 省略了标准里的 RSSI 字节）                                                       |
| `0x0b`               | Vendor Specific                       | OUI `00:19:c6` + 3 字节头 + 子 TLV                                                   |
| `0x0e`/`0x0f`/`0x10` | Autoconf Band / Supported Role / Band | 各 1 字节                                                                           |
| `0x11`               | WSC                                   | WSC attribute 列表                                                                 |
| `0x15`               | Device Identification                 | 192 字节 ASCII                                                                     |
| `0x17`               | IPv4                                  | `01 + AL MAC[6] + 01 01 + ip[4] + 0[4]`                                          |
| `0x80`/`0x81`        | Supported / Searched Service          | `count + services`                                                               |
| `0x82`               | AP Radio Identifier                   | 6 字节                                                                             |
| `0x83`               | AP Operational BSS                    | `radio count` + N×`{radio id[6], bss count}` + M×`{bssid[6], ssid len[1], ssid}` |
| `0x84`               | Associated Clients                    | 见 2.4                                                                            |
| `0x8a`               | Metric Reporting Policy               | `00 00 05 01`                                                                    |
| `0x8b`               | Channel Preference                    | `radio id[6] + 1 + opclass[1] + 1 + channel[1] + (14<<4)`                        |
| `0x8d`               | Transmit Power Limit                  | `radio id[6] + EIRP dBm[1]`，0..30                                                |
| `0x8e`               | Channel Selection Response            | `radio id[6] + 6 保留 + code[1]`，**code 在 index 6**                                |
| `0x8f`               | Operating Channel Report              | 见 2.4                                                                            |
| `0x90`               | Client Info                           | `BSSID[6] + STA MAC[6]`                                                          |
| `0x93`               | AP Metric Query                       | `count[1] + BSSID[6]×count`                                                      |
| `0x94`               | AP Metrics                            | 见 2.4                                                                            |
| `0x9b` | Steering Request    | `BSSID[6] + flags[1] + window u16 + timer u16 + STA count[1] + STA[6]×n + target count[1] + {BSSID[6], opclass[1], channel[1]}×m` |
| `0x9d` | Association Control | `BSSID[6] + allow[1] + ban_time u16 + STA count[1] + STA[6]×n`                                                                    |
| `0xb3` | Multi-AP Profile    | 1 字节                                                                                                                              |
| `0xd4` | Device Inventory    | 3×`{len[1], text}` = serial / software / hardware                                                                                 |

**Link Metric（0x09 / 0x0a）偏移**

```
[0..6]   本端 AL MAC          [24..26] 接口类型 u16 BE（0x0001 = Ethernet）
[6..12]  邻居 AL MAC          [26]     bridge flag
[12..18] 本端接口 MAC          [27..31] packet errors u32
[18..24] 邻居接口 MAC          [31..35] packets u32
0x09 额外：[35..37] MAC throughput  [37..39] available throughput  [39..41] vendor ext
```

> **坑**：ZTE 在 0x09/0x0a 的"本端接口 MAC"里放的是 TLV `0x03` 报的桥/以太网 MAC，  
> **不是 AL MAC**（G1612 的 AL 是 `c8:98:28:bd:0e:50`，它报 `c9:98:28:bd:0e:50`）。  
> 我们自己回 Link Metric Response 时也必须用 `iface_mac`。


### 2.4 ZTE 私有 / 非标准布局（**重点**）

#### TLV `0x06` — 客户端对（终端归属的权威来源）

```
N × { 本地接口 MAC[6], 客户端 MAC[6] }      // 12 字节定长，无版本字节、无计数前缀
```

- 条目数 = `length / 12`；`length % 12 != 0` 直接返回空（宁可失败也不误解析）。
- 过滤：全零填充、自引用（client == iface）、组播位。
- **每个 agent 只列自己的终端**——级联时上游绝不会替下游上报。
  这是"级联下终端归属"能判对的唯一依据（控制器 FDB 在级联时只能看到第一跳）。
- 第一个 MAC **不是可用的端口提示**（实测：插在 G100S-C `eth2` 的终端被报在它某个 VAP MAC 上）。

#### TLV `0x84` — 关联客户端（只含无线）

标准 TLV 顶层或嵌在私有 `0xc8` dump 里，两种都出现：

```
ver[1] + repeat{ BSSID[6], count u16 BE, (STA MAC[6] + metric[2]) × count }
```

- 每 station 占 **8 字节**（MAC + 2 字节信号/质量），一个 value 可含多个 BSSID 组。
- 旧代码按 6 字节 STA + 单组解析，只能拿到第一个 BSS 的第一个终端，
  结果"几乎所有终端都被判成有线"。
- `parse_assoc_groups(v, stride)` 在长度不能被 stride 精确消耗时返回空，回退到 6 字节旧布局。

#### TLV `0x8f` — Operating Channel Report（**唯一**的真实信道来源）

```
radio ID[6]（ASCII "MAP24G" / "MAP5GL"）
entry count[1]
count × { operating class[1], current channel[1] }
channel utilisation[1]
```

|  |  |  |  |  |
| --- | --- | --- | --- | --- |
- 实例：`4d4150323447 | 02 | 51 09 | 54 09 | 1b` = MAP24G，两个条目（class 81/ch 9、class 84/ch 9），利用率 27。
- **不是** Multi-AP 标准布局（标准没有 count，且每条目带利用率+噪声）。
- 低频事件（8–12 分钟一次或信道变化时），而 Topology Response 每分钟多次会重建
  `Agent::bss`，所以信道必须缓存进 `State.radio_channels`，在 TOPO_RESPONSE 时回放。

#### TLV `0x94` — AP Metrics（22 字节 ZTE 形态）

```
BSSID[6] + utilisation[1] + station count u16 + 0xf0
+ 4 × { operating class[1], 0xff, ESP info[1] }   // AC_BK/BE/VI/VO = f9 f8 fb fa
```

- 9 字节短形态合法，但线上所有 ZTE 设备都发 22 字节；我们回 0x800c 时也必须用 22 字节。
- `value[10]` 是 operating class（`0x0d` = 2.4G，`0x28` = 5G），**不是信道**。
  历史上把它当信道用（13 恰好是合法 2.4G 信道，40 恰好是合法 5G 信道）导致长期误判。

#### Vendor TLV `0x0b` 的三种头

| 头 | 用途 | 子 TLV |
|---|---|---|
| `01 <band> <class>` | 私有配置查询（子节点问，我们答） | class 0 = radio，1 = BSS，2 = ACL |
| `02 <mid&3> 07` | 节点动作 | `0x20` = 重启（value 1），`0x21` = LED（value 0/1） |
| `02 00 fe` | MLO 隧道 | 见下 |
| `02 00 07` | Policy Config 容器（在 0x8003 内） | `4c`/`4a`/`5a`/`4d`/`60` |

**class 0 / 1 / 2 应答细节**

```
class 0 (radio):  0x02 enable=1 | 0x07 BeaconInterval u32 | 0x19 MaxHop u32 = 2
class 1 (BSS):    0x0b slot | 0x0c enable | 0x11 ACLPolicy u32 | 0x0f VapIsolation | 0x1e GuestSsid | 0x0d hidden
class 2 (ACL):    每条规则一组 { 0x14 iface, 0x11 policy u32, 0x15 name, 0x16 MAC }
```

- `0x0b`（slot）**必须回显子节点问的 slot**，否则每个附加网络都会覆盖主网络。
- `0x0d` 是 `ESSIDHideEnable`，不是 ACL 策略。
- `0x19` 是 **MaxHop**，不是发射功率——曾把功率塞进去，导致子节点被限制成一跳。
- class 2 的 `0x14` 是**频段内局部接口索引**：2.4G 和 5G 都用 0/1/2，
  5G 用 4/5/6 会越界被静默丢弃（这是 5G ACL 曾经完全无效的原因）。
- 空 ACL 列表 = 裸 header（与原厂 frame 136 一致）。

**MLO 隧道（`02 00 fe`）**

```
OUI 00:19:c6 | 02 00 fe | 00 24 | 36 字节模块名 "cspd.wlan_manage.wlan_mgr" | msg id u32=1 | len u32=4 | value u32
```

共 84 字节。**少了 OUI 会短 3 字节（81），子节点判定"不是我们的"直接丢弃。**

#### ZTE 身份 Vendor TLV

- `ZTE_VENDOR_IDENTITY_HEX`（164 字节）：用于 `0x0008` 和最后一个 `0x0009` 分片。
- `ZTE_VENDOR_TOPO_HEX`（186 字节）：用于 Topology Discovery / Response。
- `zte_agent_vendor(al)`：agent 模式下**必须**用自己派生的 serial（原厂常量带的是主控的
  `ZTEGDB4BA54FA2` / `G100S-G-C`），否则主控会把我们当成它自己去重，节点永远不出现在拓扑里。
  serial = `"01FFFFFFFF011FFF2ZTE" + AL MAC 全 12 位十六进制`，model 槽写 `OpenWrt  `。

#### Radio ID 是 ASCII，不是 MAC

`MAP24G` / `MAP5GL`。`radio_text()` 判断是否可打印，可打印就保留为字符串。

### 2.5 派生 MAC 家族（幻影节点防治）

ZTE 节点的所有接口 MAC 都从 AL MAC 派生：保留 byte 1..4，重写 byte 0 的低 nibble。
`Engine::derived_iface_macs(al)` 枚举 **57 个候选**（个别 AL MAC 下会有重复，去重后 54–57）：

- byte5 取 `AL+0 / +1 / +2`（G100 的 radio byte5 是 AL+1/+2，原规则只覆盖 +0/+1）；
- byte0 低 nibble 取 0..15；
- 仅当 byte0 低 nibble == `(AL 低 nibble + 2) & 0x0f` 时，byte3 高 nibble 再取 `9/a/b`。

`State::agent_family(a)` 的基址是 **身份 MAC + wire_mac + iface_mac 三个**
（只以身份为基址会漏掉 `ca:98:28:{9d,ad,bd}:0e:{50,51}` 这批真实 VAP MAC）。

用途：① `scan_hosts` 排除幻影终端；② `canonical_agent_mac` 把帧源归一到节点身份；
③ `phantom_agents()` / `prune_phantom_agents()` 清理重复登记的幽灵节点。

---

## 3. 下发规则（**核心**）

### 3.1 寻址：身份 vs 当前应答地址

**这是第七轮修掉的根因，务必理解。**

ZTE 节点切换回程介质时会**更换 1905 帧的源 MAC**：

| 回程 | 帧源 |
|---|---|
| 无线 | `apcli5g0` 的 STA MAC，如 `c2:98:28:bd:0e:50` |
| 有线 | 桥/AL MAC，如 `c8:98:28:bd:0e:50` |

因此每个 `Agent` 有两个 MAC：

- `mac`：**身份**。所有状态查找（BSS 列表、邻居表、链路指标、信道缓存、下发簿记）都用它。
- `wire_mac`：**当前应答地址**（最近一帧的源 MAC）。**所有主动单播必须发到这里**，
  否则节点"看起来在线但对任何单播无反应"。

实现：

- `Engine::dst_for(mac)` → 返回 `wire_mac`（空则回退 `mac`）。
  announce / query_children_topology / query_metrics / 0x8013 / Renew / Channel Selection /
  Policy / MLO / Link Metric Query / 封禁 / 踢出 / 重启 / LED **全部**走它。
- `handle_frame` 拆成 `raw_src`（回包与单播目的）与 `src = canonical_agent_mac(raw_src)`（状态查找）。
|  |  |  |
| --- | --- | --- |
  历史上用原始 src 做 `find(|a| a.mac == src)`，回程切换后整帧 Topology Response
  被解析后丢弃，节点 `bss=0 / joined=false / vendor=0`。
- `upsert_agent` 检测 `wire_mac` 变化 → 丢弃该节点陈旧邻居表与无线边、清下发缓存、
  立即向新地址发 Topology Query。**30 秒限频**（`wire_change_at`），
  防止在两个源地址间来回切换的节点每次都被清缓存。

### 3.2 接收侧门控

```
f.src == 自己的 AL MAC            → 丢弃
f.dst != 自己的 AL MAC 且 != 1905 组播 → 丢弃（AF_PACKET 是混杂模式，
                                        否则降级的原厂主控会和我们抢同一个子节点）
upsert_agent / vendor_identity / learn_assoc_stations  → 无条件学习
role == slave                    → 到此为止，不应答
role == agent                    → 转 handle_agent_frame
```

### 3.3 15 秒宽限期

ZTE 固件在子节点上线后的**前 15 秒**会静默丢弃 0x8006 / 0x8003 / MLO 隧道。
门控条件：`now - max(online_since, joined_at) >= 15`。

> `joined` **不作为前置条件**：一个开机即带有效 profile 的子节点从不重跑 WSC，
> 永远不会翻 `joined` 标志；把策略下发卡在 `joined` 上，正是那些子节点一直拿不到
> 0x8003 里 mesh 兼容标志的原因。

### 3.4 Channel Selection（0x8006）—— 三种语义

`channel` 参数：

| 值 | 语义 | 是否带 `0x8b` |
|---|---|---|
| `> 0` | 固定信道，同时子节点把 `AutoChannelEnabled` 置 0 | 带，channel 字节为该值 |
| `== 0` | **自动** | 带，channel 字节写 `0x00` |
| `< 0` | 不动子节点信道 | **不带** |

> **第八轮修掉的根因**：旧代码只在 `channel > 0` 时拼 `0x8b`，信道 0 时整条省略。
> ZTE `slave_set_radio_cfg` 的语义是：带具体信道的 `0x8b` → 写信道 + 自动开关置 0；
> channel 字节为 `0x00` 的 `0x8b` → **只置 `AutoChannelEnabled=1`**；没有 `0x8b` → 都不动。
> 所以省略 TLV 等于"什么都不做"，"自动"永远打不开。
> 与开源参考实现 strhrth/zte-mesh 的 `controller_radio_select()` 逐字节一致。

**自动信道是两帧序列**（`RadioPush.auto_primed` / `sent_channel`）：

1. 引导帧：先发子节点**当前**信道（从 `0x8f` 学到）→ `code=0 [priming frame]`
2. 终帧：发 `channel=0` → `code=0 (accepted)`

只有落在**终帧**上的 0x8007 才置 `acked`；引导帧的 ACK 只证明子节点在线。
（实机验证过的规律："还原自动要先发原信道再发 0"。）

**opclass 映射**（`opclass_for`）：

```
2.4G           → 81
5G  ch ≤ 48    → 115
5G  ch ≤ 64    → 118
5G  ch ≤ 144   → 121
5G  ch ≤ 161   → 124
5G  其他        → 125
```

**功率 `0x8d`**：`power >= 0` 才带，值 clamp 到 0..30 dBm。
实测 27 dBm 以上落成 `WLANBase.TxPower=1`（满功率），29 dBm@5G → 2，12 dBm → 3；
超过 30 会被忽略并保留原档位（这曾让"百分比功率"看起来毫无效果）。

**重试预算**（每 `(agent, radio)` 一个 `RadioPush`）：

- 配置变更 / 重新上线 / 新 M2 → 重置 `acked=false, attempts=0, last_sent=0, auto_primed=false`
- 跳过条件：`acked` 或 `attempts >= 4` 或 `now - last_sent < 3`
- `power_deferred`（新 M2 后 20 s）且 `ch <= 0` → 跳过；信道迁移从不推迟
- `ch < 0`（纯功率）→ **只发一帧**。ZTE 子节点对 Channel Selection **永不回 ACK**，
  `acked` 恒为 false，4 轮重试会变成 25 秒的断连/重连循环（实测吃掉 50–70% 的 ping）。
  重试只留给真正的信道迁移。

### 3.5 Policy Config（0x8003）

**每个 online epoch 只发一次**（`policy_epoch` 簿记）。

```
TLV 0x8a = 00 00 05 01
TLV 0x0b = OUI | 02 00 07 |
  4c[2] = 00 01                       // 802.11r bits
  4a[12] = RCPI(2.4G) RCPI(5G) RCPI(6G) | 0x50 0x50 0x50 | 0x0a | 0x00 | u32 300
  5a[1] = roam_force ? 01 : 00
  4d[1] = 01                          // 兼容版本
  60[2] = [mesh_compatible ? 00 : 01, 01]
```

`RCPI = 2 × (RSSI dBm + 110)`，clamp 到 -110..-20。

### 3.6 AP Autoconfiguration Renew（0x000a）

- **单播**（`autoconfig_renew_to`），每个待入网子节点一帧 × 2 个频段。
  组播更省，但**已入网的子节点收到组播 Renew 会重跑 WSC 并回落到出厂信道/功率**，
  所以给一个落后分子的 Renew 绝不能让已完成的人听到。
- 待入网判定：`online && now - online_since >= 15 && !(joined && vendor > 0)`。
  注意 `vendor > 0` 只是必要条件——开机即带配置的 ZTE 子节点会主动发 vendor query
  但从未要过 M2，把它当"已完成"会让它永远无人接管。
- 预算：每子节点最多 4 次，间隔 20 s。
- `apply()` 在**配置真的变了**（`wsc_signature` 变化）时发**组播**双频 Renew，
  并清空 `renew_attempts`（否则耗尽预算的节点再也无法重新入网）。
- Renew 必须**只有 42 字节**：`0x01 AL MAC` + `0x0f SupportedRole=registrar` +
  `0x10 SupportedBand` + EOM，**不带 vendor TLV**。臃肿的 Renew 会被 ZTE agent 丢弃。

### 3.7 WSC M2（0x0009）

- 收到 M1 → `handle_m1` → `profiles_for_radio(radio)` → `wsc::m2_fragments`。
- **频段判定**：M1 的 `A_RF_BANDS` 是权威（bit0 = 2.4G，bit1 = 5G）；
  AP-Radio-Identifier TLV 只作兜底（有些 M1 不带）。
- **四个位置槽必须全发**：slot 0 主网、1 访客、2 备用、3 隐藏回程。
  缺失/禁用的槽填**禁用占位**（SSID/key 继承主网但 `enabled=false`，
  `build_m2` 写 role `0x10` 让 agent 关掉该槽）。这保证位置索引对齐，
  也允许"5G 1=off 2=on 3=on"这种间隔。
- **分片形态**（对齐原厂 golden-coldjoin）：
  ```
  frag 0  fl=0x00  WSC[M2] WSC[M2]
  frag 1  fl=0x00  WSC[M2] WSC[M2] AP-Radio-Identifier
  frag 2  fl=0x80  ZTE-Vendor-Identity + EOM
  ```
  只有最后一帧带 last-fragment 标志；带 WSC 的分片**不带 EOM**。
- **M2 抑制门**（`m2_gate`，key = `mac:radio`，60 s 窗口）：
  相同 profile 签名在 60 s 内只答一次。
  无条件应答会产生稳定的 13 秒循环：M1 → M2 → radio 重启 → deauth → 重新关联 → M1，
  表现为"AP 老是掉线"，实测损失 60–70% 的 ping。
  门控签名必须与 `apply()` 的 Renew 签名**同步**（`m2_gate_signature`），
  否则"改了 security/BeaconInterval/ACL → 发了 Renew → M1 又被当重复抑制"，子节点永远拿不到新配置。
- 发出新 M2 后必须 `invalidate_pushes(mac)`：WSC 会把子节点 radio 重置成出厂值，
  "已下发"簿记变成谎言。清 `radio_push` / `policy_epoch` / `mlo_push`，
  并设 `radio_defer = now + 20`。

### 3.8 Combined Infrastructure Metrics（0x8013）

**这是子节点离开 WSC、进入私有 `0x0004` 配置阶段的钥匙。**
原厂在 ACK 完 `0x8008` 后启 1 秒定时器发这帧（golden 82/85 → 109 → 111）。

两个触发：

1. **事件驱动**：`combined_due`（收到 `0x8008` 并 ACK 后 +1 s；新节点上线时 +1 s），5 s 合并。
2. **周期兜底**：所有 online agent 每 **300 s** 一次。
   （开机即带有效 profile 的子节点从不发 `0x8008`，原厂的 0x8013 触发永不触发，
   它的 802.11k 邻居表会一直是空的。）

`infra_entries()` 的三条硬规则：

1. **自己的 BSSID 来自 nl80211**，不是从 AL MAC 派生。旧派生算法造出过
   `9a:1e:99:3b:24:21/22` 这种空气里不存在的地址（真实回程是 `9a:1e:89:3b:24:22`），
|  |  |
| --- | --- |
   因为它多做了 `x[2] |= 0x10`。
2. **对端条目只发它自己报过的**，不补齐、不用我们自己的 SSID 顶替。
   旧代码把每个 agent 补到 4 个 BSS，给只报 3 个的 G1612 凭空造了 `ca:98:38:bd:0e:52`。
3. **被寻址的 agent 排第一**；其他 agent 先放一个 fronthaul BSS
   （ZTE 只从**第一个** vendor TLV 建 802.11k 表，第二个列表 TLV 会被静默忽略，
   实测 G100S 只学到前 12 条）。

线格式：每个 BSS 一个 `0x94`（本地 13 字节 / agent 22 字节），
外加 `0x0b` 邻居表 `02 00 <len> <count> {BSSID[6], flags[2], ssid len[1], ssid}×n`
和固定尾 `0x0b = 03 00 01 00`。

### 3.9 MLO 隧道（0x0004 / `0200fe`）

- `mlo_enable=true`：每个 online epoch 最多 4 次，间隔 10 s。
- `mlo_enable=false`：**只发 1 次**（防止子节点保留出厂的 `true`），
  4 次重试纯属控制面噪声。
- 同样受 15 s 宽限期约束。


### 3.10 封禁 / 踢出

**声明式**：UCI `client` 列表是唯一真相。

`apply()` 的顺序：

1. **预清**：把上次封过的 + 这次要封的所有 MAC，在每个 agent 的每个真实 BSSID 上
   发一次 `0x8016 allow=true, ban_time=0`（用 `assoc_control_request_multi` 批量）。
   这样从 UCI 删掉规则才真正解封；空列表 = 到处无限制。
2. **重建**：逐条规则下发。
3. 记录 `last_ban_macs`，供下次预清使用。

**"所有 SSID"必须逐 BSSID 展开**：ZTE 会 ACK 带广播 BSSID 的 `0x8016` 但**静默忽略**它。
所以一条 `all_bss` 规则 = 每个 online agent 的每个真实 BSSID 各一帧单播。

**永远跳过回程 BSSID**（`backhaul_bssids()`，按 5G slot3 的 SSID 匹配）：
封回程 BSS 等于切断到该子节点的控制面。

**时长**：`ban_seconds(minutes)`，`minutes <= 0`（永久）→ **65535**（约 45 天）。
ZTE 把 `ban_time=0` 当成"不封/清除"，所以不能发 0。

**目标解析顺序**（`apply()` 与 `client_action_now()` 相同）：

1. UCI 显式 `bssid` → 在 agent 的 BSS 列表里找 owner；
2. 否则从 `hosts[].parent` 找父 agent，取该 agent 上 `stations > 0` 的 BSS
   （回退到非访客 BSS，靠 `82:2d` / `f2:1b` / `22:20` 特征排除）；
3. 都找不到 → 广播到所有 agent（大概率无效，但保持向后兼容）。

**踢出（0x8014）**：

```
flags = 0xc0（mandate + BTM disassociation imminent）
opportunity window = 200 TU
disassociation timer = 100 TBTT
STA count = 1
target 列表由控制器显式提供（最多 16 个 {BSSID, opclass, channel}）
```

- 历史上漏了 STA count 字节且把 flags 放最后，dissector 把第一个 MAC 字节读成
  STA 数（0xfc = 252），ZTE ACK 之后静默忽略。
- **必须自己提供 target 列表**：ZTE .215 即使收到 0x8013 教过邻居表，
  也不会自己填 BTM target。
- **opclass / channel 不能同时为 0**（`steer_opclass` / `steer_channel`）：
  ZTE 固件会拒绝这样的 target，这正是"踢出"按钮以前毫无反应的原因。
  未知频段/信道时保持 0 而不是猜——猜错比不填更糟。

**reconcile 的兜底重推**：控制器启动时 agent 还没报 BSS 列表，`apply()` 可能一帧都发不出。
`reconcile()` 在 BSS 列表或规则集变化时、以及**每 60 秒**，幂等重推一次。

### 3.11 节点动作（重启 / LED）

|  |  |  |  |
| --- | --- | --- | --- |
`vendor_node_action`：`0x0b = OUI | 02 <mid&3> 07 | <0x20 重启 | 0x21 LED> 00 07 <AL MAC[6]> <value>`

- 第三个头字节必须是 **`07`**，不是 `09`。用 `09` 时子节点能解析隧道但从不执行动作
  （192.168.1.209 上的重启按钮曾经完全无效）。
- 外层目的地址走 `dst_for()`（当前应答地址），**内层 TLV 仍写节点身份 MAC**。
- 重启 value = 1；LED value = 0/1。LED 状态**不回读**，JSON 里 `light: -1` 是诚实的。

### 3.12 终端归属（`scan_hosts`）

优先级（**歧义不猜**）：

```
1. TLV 0x06 agent 声称（300 s 内）—— 权威，覆盖端口推导
2. TLV 0x84 BSSID → BSS owner（300 s 内）
3. 桥 FDB 端口（hosts::scan）
```

- 两个 agent 都声称同一个 MAC → 标记为歧义，**不归属**，也不补行。
- **空闲终端补行**（`hosts::claimed_row`）：FDB 老化后 `hosts::scan` 不再返回该终端，
  但 agent 仍每 8–16 s 在 0x06 里报它。用 agent 的声称做存活信号补一行，
  IP/名称取 DHCP/ARP，**端口诚实留空**。
- 过期清理：声称 300 s 判过期，600 s 从表里删除。
- 节点 IP 来自 DHCP/ARP，**不信** 1905 Higher Layer Response（该固件上不可靠）。

### 3.13 拓扑（`recompute_topology`）

1. `neighbor_to_agent()`：**先按中间四字节**匹配控制器/已知节点，**再**否决组播地址。
   旧顺序先按"本地管理位"否决，而控制器自己的端口地址（`9a:1e:89:3b:24:2x`）
   恰好带本地管理位，于是有线子节点永远拿不到到根的边，BFS 只能经由兄弟节点到达它
   → 显示成"通过 G100 有线回程"。
2. **同端口不变式** `same_segment()`：两个节点只有在控制器侧桥端口相同时才可能构成级联，
   端口不同直接剪边（**未知端口不剪**）。
3. `topology_bfs()`：无向 BFS，以控制器为根。**父节点必须是子节点自己报过的邻居**，
   不能是"同网段兄弟单方面列了它"——ZTE 的 TLV 0x07 会泄漏同网段对端，
   用反向边会让两个上游争抢父节点（hops/parent/link 抖动）。
   子节点还没报过任何邻居时才回退到无向边。
4. 直连子节点 `parent` 留空，只有真正的级联才有 parent。

**回程类型判定**（`State::to_json` 里的 `bh_reason`）：

| 依据 | `bh_reason` | 强度 |
|---|---|---|
| 端口名是 4addr AP_VLAN（`<bss>.<sta>`） | `wireless-4addr` | 最强 |
| TLV 0x07 用上游的**回程 BSSID** 作 iface | `wireless-tlv7-bssid` | 协议级证据 |
| 0x84 显示该 agent 的 radio MAC 是上游 BSS 的 STA | `wireless-assoc` | 强 |
| 控制器 FDB 端口 | `fdb` | 兜底 |

**在线超时**：直连 60 s，级联（`hops > 1` 或有 parent）90 s。
`link_transitions()` 在 FDB 有线集合变化时**立即**缩短宽限
（否则拔线要等满 60/90 s 拓扑才反应）。

### 3.14 4addr 回程端口（`manage_backhaul_ports`）

> **分支 `system-4addr` 起改为优先使用系统 4addr**：`localwifi.rs` 在回程槽
> 写入 UCI `wds=1` **和 `multi_ap=1`**（仅回程槽；前向槽保持清空）。`wds=1`
> 让 hostapd 配置 `wds_sta=1`，`multi_ap=1` 在回程 BSS 信标里带出 Multi-AP
> Backhaul BSS IE——ZTE 子节点只有看到这个标记才会以 4-address（WDS）回程
> STA 关联（关联请求携带 Multi-AP IE），hostapd 随之在关联时直接创建并桥接
> `phy1-ap1.staN` 的 AP_VLAN 端口。若只写 `wds=1` 而不写 `multi_ap=1`，
> G1612 会退化成普通 3-address 客户端，hostapd 永远等不到
> `UNEXPECTED_4ADDR_FRAME` 事件，不会建 AP_VLAN（2026-12-23 实测）。
> `engine.rs` 的管家线程默认**不再调用** `manage_backhaul_ports()`，
> 仅当 `ZTEMESH_CUSTOM_4ADDR=1` 时启用下面这套自带实现做 A/B 对比。
> 启动日志会打印 `4addr backhaul path: system hostapd wds=1`。
>
> **实测（2026-12-23，`192.168.1.1` + G1612 接 lan4）**：
> `lan4 down` → G1612 约 10 s 后关联 5G 回程 BSS `CUC-Mesh893B2420`，
> hostapd 日志 `WDS-STA-INTERFACE-ADDED ifname=phy1-ap1.sta1`，桥端口 8
> 学习到 `c2:98…`（apcli STA）与 `c8:98…`（AL MAC）；ztemeshd 节点
> `link_type=wireless / port=phy1-ap1.sta1 / bh_reason=wireless-4addr /
> joined=true`，`iw dev phy1-ap1.sta1 station dump` 2401.9 Mbit/s，
> ping 1.5 ms；期间 `WSC M1/M2` 重新在无线链路上完成（源 MAC 回到 AL）。
> `lan4 up` → 约 3 s 内 `AP-STA-DISCONNECTED` + `WDS-STA-INTERFACE-REMOVED`，
> 节点回到 `wired / port=lan4`；再次 `lan4 down` 可复现。旧固件上
> `multi_ap` 触发的 rtw89 固件 SER 在更新后的 wifi 栈/固件上未复现。

以下是自带实现的原理（opt-in 回退时仍适用）：
hostapd 本该为每个 4addr station 建 AP_VLAN 并桥接，但它起的名字 `<parent>.sta<N>`
在这块板子上被厂商 802.11 栈以 EPERM 拒绝，且没有配置开关。
内核只需要三步，顺序**不可交换**：

1. `NEW_INTERFACE` type=AP_VLAN，MAC = 父 AP，4ADDR=1
2. `ip link set up`（这一步才把 `sdata->bss` 绑到父 BSS）
3. `SET_STATION` STA_VLAN = 新 ifindex

> 顺序错了会 `sdata->bss == NULL`，`ndo_open` 返回 ENOLINK。
> mac80211 在 `ieee80211_check_concurrent_iface()`（由 ndo_open 触发）里解析父 BSS，
> 只有 VLAN netdev 仍带父 AP 地址时才匹配——所以**绝不能在 up 之前改地址**。

**存活探测**：绑到 AP_VLAN 的 station 会从所有 `GET_STATION` dump 里消失
（dump 遍历 `sdata->sta_list` 并跳过 `sta->sdata` 不匹配的条目），
父 BSS 报 0 而 station 活着。所以 **mac80211 debugfs 是探测基准**，netlink dump 只作兜底。

**退役条件**：父 netdev 消失 / 节点已回到网线（FDB 证据，立即退役）/
station 不再关联超过宽限期 / 无 debugfs 时 5 分钟零流量。

---

## 4. 配置（`/etc/config/ztemeshd`）

### `config ztemeshd 'main'`（36 个选项）

Wi-Fi：`wifi_{24g,5g}_{enabled,ssid,key,hidden,security,beacon_interval,channel,tx_power,acl_policy}`
漫游：`band_steer` `band_steer_rssi_24g`(-60) `band_steer_rssi_5g`(-110) `roam_rssi_24g`(-60) `roam_rssi_5g`(-70) `roam_force` `ban_minutes`
> 厂语义：频段引导门限（`band_steer_rssi_*` / 原厂 `BsRssiLmt24G/5G`）是控制器本地决策阈值，不进入 0x8003 帧；
> 无缝漫游门限（`roam_rssi_*` / 原厂 `RoamRssiLmt24G/5G`）才写入 0x8003 的 ZTE 子 TLV `4a`。
> 频段引导仅在 `mlo_enable=1` 时有效（前端禁用并强制 `band_steer=0`，后端下发时也按 `band_steer && mlo_enable` 取有效值）。
身份：`iface` `al_mac` `controller_model` `controller_serial` `controller_ip` `announce_secs`
其他：`bridge` `mesh_role` `apply_local` `mesh_compatible` `mlo_enable`
`wifi_dual_band_sync` `wifi_5g_suffix`

### 列表段

| 段 | 字段 |
|---|---|
| `ztemeshd_bss` | `band` `slot`(1 访客/2 备用/3 回程) `enabled` `ssid` `key` `hidden` `security` `acl_policy` `access_minutes` `force_wifi5` `local_bh` |
| `ztemeshd_acl` | `mac` `name` `band` `bss` `all_bss` |
| `ztemeshd_timer` | `start` `end` `days` `scope`(all/guest) |
| `ztemeshd_client` | `mac` `action`(ban/kick) `bssid` `minutes` `all_bss` |
| `ztemeshd_node` | `mac` `name`（节点别名） |

> `access_minutes` / `force_wifi5` 是历史占位字段：`uci.rs` 仍解析/序列化，
> 但 `engine.rs` / `wsc.rs` / `localwifi.rs` 零引用。前端 v2 不再暴露、也不再写入
> 这两个选项（UCI 中已有的旧值不删不改）。

### 校验（`Config::validate`）

- 所有文本字段**拒绝控制字符**（来自 1905 帧的 SSID/名称绝不能注入 UCI）。
- 槽位 1..3；**已启用**的槽必须有真实 SSID 和 8..63 位 key；禁用的槽允许空占位。
  **不再要求连续前缀**（主控总会发全部 4 个位置 profile，空洞填禁用占位）。
- SSID 1..31 字节；key 8..63；5G suffix ≤ 8；`mesh_role` ∈ {master, slave, agent}。

### `wsc_signature` 决定是否发 Renew

**在签名里**（变化 → 发 Renew → 子节点重跑 WSC）：
频段 enabled、SSID、key、security、hidden、BeaconInterval、ACL 策略、全部 BSS 槽的
`band/slot/enabled/ssid/key/security/hidden/acl_policy`。

**不在签名里**（变化 → 只重推 0x8006/0x8003，不重新入网）：
信道、发射功率、漫游策略、ACL **规则明细**、MLO、`apply_local`。

> Renew 会把子节点 radio 重置成出厂满功率，所以不需要重新入网的东西必须留在签名外。
> `local_acl_signature` 单独覆盖 ACL 策略+规则，agent 角色下用它直接同步本机 hostapd。

---

## 5. 后端能力 vs LuCI 暴露面（前端 v2，2026-12-15 重写）

> 后端二进制保持 v1 不变（md5 `094d646eeca933510cf5a482f43b1ef4`，224 PASS）。
> 前端 v2 由 `ztemeshd/ui.js`（设计 token、控件、toast/sheet/confirm）、
> `ztemeshd/views.js`（8 个页面渲染器）和 `view/network/ztemeshd.js`（壳：UCI 草稿、
> RPC、服务开关、保存并应用、底部导航/轮询）组成。

### 5.1 已接入的能力（v2 新增 / 补齐）

| 能力 | 前端位置 | 说明 |
|---|---|---|
| **`devices` RPC** | 诊断 → 设备清单 | `app.devs()`；当前后端返回 0 条，界面明确说明以 hosts / 终端页为准 |
| **`client_action` 的 `kick` / `ban` / `allow`** | 终端页 → 在线子节点终端行的「踢出 / 封禁 / 解封」 | 即时经 1905 下发，无需保存；封禁时长取 `main.ban_minutes`（确认弹窗会显示当前时长）；解封走 `allow` |
| **加入黑名单** | 终端页每行 | 写入 `ztemeshd_acl`（`all_bss=1`）并把主网络/扩展前台网络的 ACL 策略设为 `ban`；保存并应用后生效 |
| **`mesh_role = slave`** | 系统 → 运行角色 | 三态：master / agent / slave（仅监听） |
| **链路指标** | 节点详情 → 链路质量；诊断 → 节点回程与链路诊断 | `link_rate_kbps` / `link_errors` / `link_metrics_age`（-1=未采集）/ `metrics_age` / `assoc_hits` |
| **BSS 级信道 / 利用率 / 终端数** | 节点详情 → BSS 列表；诊断 → BSS 概览 | `bss_detail` 的 `channel` / `util`（<0 显示 —）/ `stations` / `backhaul` / `radio` |
| **归属诊断** | 节点详情 → 归属诊断；诊断 → 归属证据 | `bh_reason` 中文解释、`wire_mac`、`iface_mac`、`assoc_hits`、`client_claims.tlv06` / `tlv84`，并写明归属优先级 `0x06 > 0x84(BSSID) > FDB` |
| **下发诊断** | 总览告警；诊断 → 最近一次配置下发 | `config_error` 红色告警、`last_apply`、`config_applied`、`apply_notes` 列表 |
| **协议计数器** | 诊断 → 协议计数器 | 11 项：`rx_frames` / `tx_frames` / `wsc_m2_sent` / `autoconf_responses` / `oper_chan_reports` / `combined_metrics_sent` / `mlo_tunnels_sent` / `renew_sent` / `vendor_queries` / `unacked_control_frames` / `config_applied`，并说明「无 ACK 是预期行为」 |
| **定时器运行状态** | 访问控制 → 定时关闭标题 chip；总览告警 | `sched.rules` / `off_all` / `off_guest` |
| **动作历史** | 诊断 → 操作历史 | `State.actions` 最近 8 条，含成功 / 失败码与 note |
| **进程 / 运行信息** | 总览 Hero；诊断 → 运行状态；系统 → 运行信息 | `daemon_pid` / `daemon_started` / `daemon_restarts` / `epoch` / `attached` / `observe` / `backend` / `sync{result,message,epoch,bands}` / `age` / `firmware` |
| **未归属终端** | 终端页 → 「未归属终端」组；总览告警 | `hosts_unlinked` |
| **`hosts_total`** | 终端页统计、总览 KPI | 直接使用 `hosts_total`，缺失时回退 `hosts.length` |
| **节点别名** | 节点详情 sheet；写入 `ztemeshd_node` | 草稿修改 → 保存并应用后后端状态生效 |
| **`ban_minutes`** | 访问控制 → 即时封禁时长（全局） | 0 = 永久（后端按 65535 编码），修改需保存并应用 |
| **`apply_local` / `local_bh` 联动** | 无线页 | 关闭 `apply_local` 时 `local_bh` 置 0，本机回程开关禁用 |
| **`wifi_*_beacon_interval`** | 无线页 2.4G / 5G 主网络 | 20–1000 TU，随 WSC 下发 |
| **双频合一** | 无线页 | 开启时 5G 的 SSID / 密码 / 加密 / 隐藏 SSID 控件禁用并提示；`wifi_5g_suffix` 仅在关闭且 5G SSID 留空时生效 |
| **发射功率 `tx_power`** | 无线页 | 明确为 dBm 值：-1 不下发 / 1 / 23 / 25 / 26 / 27 dBm |
| **`al_mac` / `iface` / `bridge` / 控制器身份** | 系统 → 控制器身份与二层 | 每个字段带就地说明；`al_mac=auto` 使用 br-lan MAC |

### 5.2 已移除的「假控件」与语义修正

| 项 | 处理 |
|---|---|
| `access_minutes`（访客限时） | 后端零引用 → 从 UI 和保存字段中移除（UCI 旧值不删不改） |
| `force_wifi5` | 同上 |
| `tx_power` 文案 | 旧版显示「20% / 40%…」百分比，现改为真实 dBm 数值 |
| `all_bss` 文案 | 明确为「全部前台网络（主网络 + 访客 + 备用，不含回程）」；封禁范围选「所有 BSSID」时按真实 BSSID 逐个下发 |
| 持久封禁规则 `minutes` | 明确 0 = 永久（0x8016 `ban_time=65535`） |
| 封禁规则范围 | UI 用单字段 `scope`（`__all__` 或 BSSID），保存时展开回 `all_bss` + `bssid`；`scope` 不写入 UCI |
| 持久封禁规则动作 | 界面不再暴露动作，固定写回 `action=ban`；即时封禁 / 解封走 RPC，不写 UCI |

### 5.3 仍不在 LuCI 暴露的能力（命令行专用）

| 能力 | 原因 |
|---|---|
| `--observe` 只收模式 | 启动参数；诊断页仅显示当前是否开启（`observe` 不可在界面切换） |
| `--probe-m2` | 逆向 / 调试用，需先停控制器 |
| `--ports list/add/del/find` | 4addr 端口手动管理 |
| `--selftest` / `--check` / `--once` / `--dump-config` | 命令行自检与干跑 |
| 4addr 端口健康度（`port_errors` / `port_absent` / `port_idle` / `port_retry`） | 未进入 `status` JSON，前端无从获取（需后续后端版本补充） |

### 5.4 前端约定（维护者须知，v2.2 布局）

- **页面（7 个）**：总览 / 设备（节点 + 终端二合一） / 无线 / 策略 / 访问控制 / 诊断 / 系统。
  导航统一为最上方的**横向标签栏**：桌面与移动端都是 7 等分网格；≤860px 改为图标在上、文字在下
  （文字 10.5px，四字标签「访问控制」在 2.2em 内自动折成两行），**7 个标签始终全部可见、等宽，不再横向滚动**。
- **策略语义**：`mlo_enable` 是 `band_steer` 的前置——MLO 关闭时频段引导开关禁用并强制为 0，
  引导门限（`band_steer_rssi_24g/5g`，默认 -60/-110）与无缝漫游门限（`roam_rssi_24g/5g`，默认 -60/-70）
  是两套独立值；仅 `roam_rssi_*` 进入 Policy Config 0x8003 子 TLV `4a`。加载配置时
  `mlo_enable != 1` 会把草稿里的 `band_steer` 归零。
- **草稿模型**：所有编辑只改内存 `CFG`，不写 UCI；`markDirty()` 只显示底部保存条。
  `saveCfg()` 才执行 `uci.set` / `uci.add` / `uci.remove` + `uci.save()`，随后由
  `ui.changes.apply()` 真正应用；成功后 `applyServiceSwitch()` 才执行
  `enable+start` 或 `disable+stop`。
- `ztemeshd_client` 的 `scope` 与列表行的 `_sid` 是前端临时字段：`saveCfg()` 会展开 /
  忽略它们，不会写入 UCI。
- `ztemeshd_bss` 中 SSID 为空的行视为占位，不写入 UCI；固定槽 1/2 与 5G 槽 3 回程
  由 `ensureFixedBss()` / `ensureBackhaul()` 自动补齐。
- **无线页**：主 Wi-Fi 2.4G/5G 各占半宽，表单 2 列；5G SSID 后缀并入 5G 卡片（双频合一时禁用）；
  扩展网络（访客/备用）默认折叠，点击标题展开、再次点击收起；回程卡片常显，表头两个开关均带文字标签
  「启用」「本机回程」（未开启本机 WiFi 接管时「本机回程」禁用并显示提示）。
  发射功率仅显示 dBm 数值（不再带百分比），信标字段改名为「信标间隔」。
- **总览拓扑**：嵌套树（`.ztm-tchildren` 竖线 + `.ztm-tchild` 横支），实线蓝色 = 有线回程
  （带端口），虚线绿色 = 无线回程（带速率）；直连子节点不再重复显示「上游：本机主控」与「第 1 跳」，
  仅级联节点显示；根节点不重复显示「主控 / 根」标签，点击节点打开详情。
- **设备页**：每个节点卡片 = 节点信息 + 管理按钮 + 该节点终端行；本机主控与未归属终端各自成卡；
  节点表头把端口并入回程标签（如「有线回程 · lan3」），meta 只保留 IP 与 MAC（别名与服务端型号不同时
  才显示型号）；终端行复制图标移至右上角，**只有处于已封禁状态才显示「解封」**，已在 ACL 草稿中的终端
  显示「已在黑名单」并隐藏「加入黑名单」按钮；顶部搜索同时过滤节点与终端。
- **节点详情 sheet**：标题下不再重复副标题，标签仅保留 在线/离线、回程、入网；连接信息去掉重复的
  通信地址/接口 MAC（仅当 `wire_mac` 与节点 MAC 不同时显示通信地址），直连节点不显示上游与跳数；
  归属诊断保留在底部。移动端键值表改为两列内联，不再单列堆叠。
- **访问控制**：主网络/访客/备用过滤策略按 2.4G、5G 配对排序并去掉「槽 N」等术语与错误提示行；
  「添加」按钮统一放到各卡片表头右侧，空状态改为单行紧凑样式；定时窗口的生效日跨两列排布。
- **诊断**：运行状态只保留中文用户可读字段（运行、绑定、只收、角色、运行时间、PID、同步结果、
  收发帧、最近接收及来源节点），`apply_notes` 按后端原文翻译为中文摘要（原始英文日志折叠进「原始日志」），
  后端实现/epoch/状态文件年龄/最近接收帧原文折叠进「技术细节」；计数器与 BSS 标题去掉 CMDU/BSS 等术语。
- **系统**：服务卡片移动端单列；去掉静态「保存并应用后生效」提示（以「待保存」chip 为准）；
  运行信息「最近接收」显示时间与来源节点；后端与固件标识改为可读文案；角色区移动端占满整行。
- **轮询**（7 秒）只在总览 / 设备 / 诊断页、无弹层且状态签名变化时重绘。
- **响应式**：表单网格默认 2 列（≥820px 的 `cols3` 为 3 列；<360px 退化为 1 列）；
  ≤860px 标签栏 7 等分、图标在上文字在下；≤560px 输入框 16px（防 iOS 聚焦缩放）、
  按钮 ≥42px、复制按钮 38px、日期块 40px，底部保存条固定在安全区上方；
  `body.ztm-has-app` 存在时隐藏 LuCI 原生页脚保存按钮。
- **焦点与弹层**：sheet 打开时焦点落在对话框容器（`tabindex=-1`），不会把主按钮画出焦点框；
  全局 `:focus-visible` 使用主题主色描边。
- **文案**：界面不出现 0x/TLV/FDB/BSS/CMDU 等协议引用（原始日志仅折叠在技术细节内）；
  说明保持单行，卡片不再堆叠长段落；不出现 `功能名 + 同义状态` 的重复标签。

---

## 6. 已知限制与待办

1. **M11（steering 的 opclass/channel）**：`steer_opclass()` / `steer_channel()` 已编入二进制，
   但 `BssRow.channel` 为空时（子节点尚未报 `0x8f`）仍返回 0，此时 ZTE 会拒绝该 BTM target。
   需要在 channel 未知时**跳过该 target** 而不是发 0。
2. **空闲终端补行**（`claimed_row`）尚未在"有无线终端在线"的场景端到端验证过。
3. **无线回程下的 Channel Selection 无回执** —— 子节点换信道会断掉自己的回程，属预期；
   有线状态下一切正常。
4. **`--probe-m2` 只能手工跑**，且必须先停掉控制器（否则第二个控制器会先应答 M1）。
5. **`State.agent_neighbors` / `wireless_backhaul_edges` 不持久化**（瞬态拓扑）。
6. **LED 状态不可回读**（`light: -1`）。

---


## 7. 调试手册

```bash
# 设备上
ubus call luci.ztemeshd status > /tmp/st.json
logread | grep ztemeshd | tail -40
/usr/sbin/ztemeshd --selftest          # 224 项
/usr/sbin/ztemeshd --check             # 配置干跑
/usr/sbin/ztemeshd --ports list <ap>   # 4addr 端口

# 本机（需与设备同网段）
python run.py 192.168.1.1 22 root - "<命令>"
```

**常用日志关键字**

| 关键字 | 含义 |
|---|---|
| `agent discovered / re-online` | 节点上线或重新上线 |
| `changed its wire` | 节点更换了应答地址（回程切换） |
| `Channel Selection Response ... code=N` | 信道下发结果；`[priming frame]` = 自动信道的引导帧 |
| `0x8f from <mac>: radio=... entries=...` | 子节点真实信道回报 |
| `WSC M1 from <mac>: M2 suppressed` | M2 抑制门生效（防 13 s 掉线循环） |
| `phantom-agent:<mac>` | 清理派生 MAC 造成的幻影节点 |
| `link event: N wired lost, M gained` | FDB 链路变化 |
| `bh ports: ...` | 4addr 回程端口建/拆/失败 |

**连接踩坑（192.168.1.1）**

- dropbear **空密码不可用**，但 `paramiko` 的 `t.auth_none("root")` 直接通过。
  不要用 `auth_password("root", "")`。
- Git Bash 会把命令里的 `/tmp/xxx` 改写成 Windows 路径，**必须加 `MSYS_NO_PATHCONV=1`**。
- 传文件：设备没有可用的 SFTP，大文件 stdin 管道也失败。
  走本机 HTTP（`python -m http.server`）+ 设备 `wget`。
|  |  |
| --- | --- |
- 抓包：设备 `tcpdump -xx | grep f01e...` 因十六进制带空格恒为 0，改用本地字节解析。
  `tcpdump -i any` 拿不到可靠源 MAC，**必须抓物理接口**。

---

## 8. 部署记录

| 版本 | md5 | 关键变更 |
|---|---|---|
| 111.1 部署 | `75d16100685587f0c02aba9d89f2ed1d` | TLV 0x06 归属、派生 MAC 扩展 |
| 1.1 第六轮 | `99667747f80e9476c156bc35964a83be` | 201 PASS |
| 第七轮 | `78d3ca55c376ced79ac4d4de9b997563` | wire_mac / dst_for / 同端口不变式，213 PASS |
| **第八轮（后端 v1，当前）** | `094d646eeca933510cf5a482f43b1ef4` | 自动信道 0x8b + 两帧序列，**224 PASS**；已冻结到 `releases/v1/` |
| **前端 v2（2026-12-15）** | 后端不变；`ui.js` `56fa7134…` / `views.js` `83f46236…` / `view js` `ea94cf8c…` | 重写 LuCI：8 页、全部后端能力、移动端优化；jsdom 79/79 + Edge 截图 + 设备静态读取验证 |
| **v1.1 / 前端 v2.1（2026-12-15 15:10）** | 后端恢复 `band_steer_rssi_24g/5g` 并做 MLO 门控（md5 `f88d7f2bb6b528ed717777c4f730e5a1`，224 PASS）；前端 `ui.js` `a4a29ac6…` / `views.js` `49d942a5…` / `view js` `0c2be313…` | 横向顶部标签、设备/终端合一、紧凑布局与文案精简、拓扑树（实线有线/虚线无线）、两套门限、扩展网络折叠、运行信息帧统计 |
| **后端不变 / 前端 v2.2（2026-12-15 15:35）** | 后端仍为 v1.1（`f88d7f2b…`，224 PASS）；前端 `ui.js` `de5c44ba18b648e3a4bba9fc7d002f35` / `views.js` `a72b7341c11f6a1f71c67ad3a38f524d` / `view js` `6ca8953c153df41bcf578ff26654ea40` | 截图复盘后的可用性修正：移动端 7 标签全部可见等宽（四字标签折两行）、去除重复状态/术语/空控件、终端封禁/解封/黑名单按钮按状态显示、诊断日志中文化与原始细节折叠、访问控制策略分组与表头添加按钮、Wi-Fi 后缀并入 5G 卡片与回程开关标签 |

设备备份：`/usr/sbin/ztemeshd.bak-20261215-99667747`、`/usr/sbin/ztemeshd.bak-20261215-78d3ca55`；
旧 LuCI `/root/ztemeshd.js.v1-c2b6d6b5.bak`。

审计报告（含每轮根因与实测数据）：`docs/REPORT.md`（十一轮，约 84 KB）。
