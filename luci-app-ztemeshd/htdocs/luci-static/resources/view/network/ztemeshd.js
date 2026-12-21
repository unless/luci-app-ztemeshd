'use strict';
'require view';
'require uci';
'require rpc';
'require ui';

/* Modern LuCI view for the native Rust 1905 controller.
 *
 * The page reads/writes the same /etc/config/ztemeshd sections as ztemeshd.
 * Status/topology come from the rpcd shim `luci.ztemeshd`, which forwards to
 * ztemeshd over a fixed loopback endpoint.  No third-party JS/CSS. */

var callStatus = rpc.declare({ object: 'luci.ztemeshd', method: 'status', expect: { '': {} } });
var callRestart = rpc.declare({ object: 'luci.ztemeshd', method: 'restart', expect: { '': {} } });
// Dedicated, scoped rpcd plugin for the "启用" master switch, mirroring the
// FTTR subsystem: enable+start turns it on (and sets boot autostart),
// disable+stop turns it off (and clears autostart).  A procd reload trigger
// cannot launch a service that was never started, so the switch is applied
// through this plugin — but only when the user clicks "保存并应用".
var callSvcStatus = rpc.declare({ object: 'luci.ztemeshd-svc', method: 'status', expect: { '': {} } });
var callSvcEnable  = rpc.declare({ object: 'luci.ztemeshd-svc', method: 'enable',  expect: { '': {} } });
var callSvcDisable = rpc.declare({ object: 'luci.ztemeshd-svc', method: 'disable', expect: { '': {} } });
var callSvcStart   = rpc.declare({ object: 'luci.ztemeshd-svc', method: 'start',   expect: { '': {} } });
var callSvcStop    = rpc.declare({ object: 'luci.ztemeshd-svc', method: 'stop',    expect: { '': {} } });
var callReboot = rpc.declare({ object: 'luci.ztemeshd', method: 'reboot_node', params: [ 'mac' ], expect: { '': {} } });
var callLight = rpc.declare({ object: 'luci.ztemeshd', method: 'light_node', params: [ 'mac', 'on' ], expect: { '': {} } });
var callForget = rpc.declare({ object: 'luci.ztemeshd', method: 'forget_node', params: [ 'mac' ], expect: { '': {} } });
var callClientAction = rpc.declare({ object: 'luci.ztemeshd', method: 'client_action', params: [ 'mac', 'action' ], expect: { '': {} } });
// 提交统一交给 LuCI 官方 ui.changes.apply()。旧版曾声明一个不带 reject 的
// 裸 uci.apply（为了容忍 ubus status 5），那会吞掉真正的 apply 失败；既然
// 已不使用，这里不再声明，让失败以 rejected promise 冒泡到 handleSaveApply。

// LuCI injects notifications into #maincontent as normal-flow block elements,
// which pushes the whole page down and snaps it back when the notice fades.
// Park them instead in a fixed, right-aligned toast stack so they overlay the
// page without reflowing it.  Also prefer the time-limited variant (timeout in
// ms) so each toast auto-dismisses after 3 seconds, with a fallback for older
// LuCI builds lacking addTimeLimitedNotification().
// Keeps the same signature as addNotification(title, children, ...classes).
var ZTM_TOAST_HOST = null;
function ztmToastHost() {
	if (ZTM_TOAST_HOST && ZTM_TOAST_HOST.parentNode)
		return ZTM_TOAST_HOST;
	var host = document.getElementById('ztm-toast-host');
	if (!host) {
		host = document.createElement('div');
		host.id = 'ztm-toast-host';
		host.style.cssText = 'position:fixed;top:10px;right:14px;z-index:9000;display:flex;flex-direction:column;align-items:flex-end;gap:8px;max-width:calc(100vw - 28px);pointer-events:none';
		document.body.appendChild(host);
	}
	ZTM_TOAST_HOST = host;
	return host;
}
function notify(title, children) {
	var rest = Array.prototype.slice.call(arguments, 2);
	var msg;
	if (typeof ui.addTimeLimitedNotification === 'function')
		msg = ui.addTimeLimitedNotification.apply(ui, [ title, children, 3000 ].concat(rest));
	else
		msg = ui.addNotification.apply(ui, [ title, children ].concat(rest));
	// Detach from document flow: move the notice out of #maincontent into the
	// fixed toast host and neutralise the theme's centring/static positioning.
	if (msg && msg.style) {
		msg.style.position = 'static';
		msg.style.transform = 'none';
		msg.style.left = 'auto';
		msg.style.top = 'auto';
		msg.style.width = 'auto';
		msg.style.maxWidth = 'calc(100vw - 28px)';
		msg.style.margin = '0';
		msg.style.pointerEvents = 'auto';
		ztmToastHost().appendChild(msg);
	}
	return msg;
}

var SEC = [
	[ 'psk2', _('WPA2-PSK') ],
	[ 'none', _('开放') ],
	[ 'psk-mixed', _('WPA/WPA2 混合') ],
	[ 'sae', _('WPA3-SAE') ],
	[ 'sae-mixed', _('WPA2/WPA3 混合') ]
];
var ACLP = [
	[ '', _('关闭过滤') ],
	[ 'disabled', _('关闭过滤（显式）') ],
	[ 'ban', _('拦截名单内设备') ],
	[ 'allow', _('只允许名单内设备') ]
];
var BANDS = [ [ '24g', '2.4 GHz' ], [ '5g', '5 GHz' ] ];
// 四个固定前台槽位：按显示顺序排列；协议槽位 1=访客、2=备用 保持不变。
var FIXED_BSS = [
	{ band: '24g', slot: '2', role: '备用', guest: false },
	{ band: '24g', slot: '1', role: '访客', guest: true },
	{ band: '5g',  slot: '2', role: '备用', guest: false },
	{ band: '5g',  slot: '1', role: '访客', guest: true }
];
var CH24 = [ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 ];
var CH5 = [ 0, 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165 ];
// 功率百分比 -> 下发 dBm 值。-1 = 不下发（后端跳过 TxPower / 功率 TLV）。
var PWR = [
	[ '-1', _('不下发') ],
	[ '1', _('20%') ],
	[ '23', _('40%') ],
	[ '25', _('60%') ],
	[ '26', _('80%') ],
	[ '27', _('100%') ]
];

var MAIN_KEYS = [
	'bridge', 'mesh_role', 'apply_local',
	'mesh_compatible', 'mlo_enable',
	'wifi_dual_band_sync', 'wifi_5g_suffix',
	'wifi_24g_enabled', 'wifi_24g_ssid', 'wifi_24g_key', 'wifi_24g_hidden', 'wifi_24g_security',
	'wifi_24g_beacon_interval', 'wifi_24g_channel', 'wifi_24g_tx_power', 'wifi_24g_acl_policy',
	'wifi_5g_enabled', 'wifi_5g_ssid', 'wifi_5g_key', 'wifi_5g_hidden', 'wifi_5g_security',
	'wifi_5g_beacon_interval', 'wifi_5g_channel', 'wifi_5g_tx_power', 'wifi_5g_acl_policy',
	'band_steer', 'band_steer_rssi_24g', 'band_steer_rssi_5g',
	'roam_rssi_24g', 'roam_rssi_5g', 'roam_force',
	'iface', 'al_mac', 'controller_model', 'controller_serial', 'controller_ip', 'announce_secs',
	// 「节点清单」里点终端行的「封禁」走的是即时下发（client_action_now），
	// 时长取这个全局值；封禁列表里每条自己的 minutes 是另一回事。
	'ban_minutes'
];
var LIST_DEF = {
	ztemeshd_bss:    { key: 'bss',    fields: [ 'band', 'slot', 'enabled', 'ssid', 'key', 'hidden', 'security', 'acl_policy', 'access_minutes', 'force_wifi5', 'local_bh' ] },
	ztemeshd_acl:    { key: 'acl',    fields: [ 'mac', 'name', 'band', 'bss', 'all_bss' ] },
	ztemeshd_timer:  { key: 'timer',  fields: [ 'start', 'end', 'days', 'scope' ] },
	ztemeshd_client: { key: 'client', fields: [ 'mac', 'action', 'minutes', 'bssid', 'all_bss' ] },
	ztemeshd_node:   { key: 'node',   fields: [ 'mac', 'name' ] }
};
var LIST_TYPES = [ 'ztemeshd_bss', 'ztemeshd_acl', 'ztemeshd_timer', 'ztemeshd_client', 'ztemeshd_node' ];

var ZTM_EYE_ICON = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="2.8"/></svg>';
var ZTM_EYE_OFF_ICON = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18"/><path d="M10.6 5.6A10.9 10.9 0 0 1 12 5.5c6.4 0 10 6.5 10 6.5a18.3 18.3 0 0 1-3.2 4.1"/><path d="M6.2 7.3A17.6 17.6 0 0 0 2 12s3.6 6.5 10 6.5c1.5 0 2.9-.3 4.1-.9"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
var F = function (k, l, t, o) {
	var f = { k: k, l: l, t: t || 'text' };
	if (o) for (var x in o) f[x] = o[x];
	return f;
};
var MAIN_DEFAULTS = {
	bridge: 'br-lan', mesh_role: 'master', apply_local: '0', mesh_compatible: '1',
	mlo_enable: '0', wifi_dual_band_sync: '0', wifi_5g_suffix: '-5G',
	wifi_24g_enabled: '1', wifi_24g_ssid: 'ZTE-MESH-2.4G', wifi_24g_key: 'zte123456',
	wifi_24g_hidden: '0', wifi_24g_security: 'psk-mixed', wifi_24g_beacon_interval: '100',
	wifi_24g_channel: '0', wifi_24g_tx_power: '27', wifi_24g_acl_policy: '',
	wifi_5g_enabled: '1', wifi_5g_ssid: 'ZTE-MESH-5G', wifi_5g_key: 'zte123456', wifi_5g_hidden: '0',
	wifi_5g_security: 'psk-mixed', wifi_5g_beacon_interval: '100', wifi_5g_channel: '0',
	wifi_5g_tx_power: '27', wifi_5g_acl_policy: '',
	// band_steer / roam_force used to default to the opposite of both the Rust
	// `Main::default()` (true / false) and the factory config on the box
	// ('1' / '0'), so a fresh install or a reset wrote inverted values.
	band_steer: '1',
	// 频段引导门限仅在本机生效；mlo_enable 关闭时 band_steer 不下发。
	band_steer_rssi_24g: '-60', band_steer_rssi_5g: '-110',
	roam_rssi_24g: '-60', roam_rssi_5g: '-70', roam_force: '0',
	iface: 'br-lan', al_mac: 'auto', controller_model: 'G100S-G-C',
	controller_serial: 'ZTERUSTCTRL0001', controller_ip: '192.168.1.1',
	announce_secs: '30',
	ban_minutes: '0'
};

var CFG = null;
var ST = {};
var TAB = 'overview';
var OV_SUBVIEW = 'topo';   // 总览页子切换：'topo' 组网拓扑 | 'nodes' 节点清单；render 时按屏宽定默认
var CONTENT = null;
var DIRTY = null;
var CHANGES_SYNCING = false;
var NODE_OPEN = {};   // 子节点终端列表展开状态，按 MAC 记录
var TOPO_OPEN = '';   // 拓扑展开节点：'' | '__root__' | 子节点 MAC（同时只展开一个）
var GUEST_SLOTS_OPEN = false; // WiFi 页“访客 / 备用网络（槽 1–2）”展开状态
var HEAD_STATUS = null;  // 顶部标题下方的控制器状态文字（随刷新更新）
// 顶部“启用”开关：勾选/取消只改草稿，必须点“保存并应用”才真正启停服务。
// SVC_PENDING: null=无待应用改动, true/false=待应用的目标状态。
var SVC_PENDING = null;
var MASTER_CB = null;

function headStatusText() {
	return (ST.running && ST.state && ST.state.running) ? _('控制器运行中') : _('控制器未运行');
}

/* ------------------------------------------------------------------ */
/* config helpers                                                     */
/* ------------------------------------------------------------------ */
function sval(v, d) {
	if (v === undefined || v === null) return String(d === undefined ? '' : d);
	if (Array.isArray(v)) return v.join(' ');
	return String(v);
}
// This LuCI build returns section objects (with .name and all options), not
// plain id strings.  Normalise to an array of section objects so callers can
// read options directly and use .name as the section id.
function sectionList(config, type) {
	var s = uci.sections(config, type) || [];
	if (!Array.isArray(s)) {
		// Older builds: object keyed by id -> type, or array of id strings.
		var out = [];
		Object.keys(s).forEach(function (k) {
			var v = s[k];
			out.push(typeof v === 'string' ? { '.name': k, '.type': v } : v);
		});
		return out;
	}
	return s.map(function (v) {
		return typeof v === 'string' ? { '.name': v } : v;
	});
}
function sectionId(sec, fallback) {
	return (sec && sec['.name']) || fallback;
}
function getPath(path) {
	return path.split('.').reduce(function (o, k) { return o == null ? undefined : o[k]; }, CFG);
}
function setPath(path, v) {
	var p = path.split('.');
	var o = CFG;
	for (var i = 0; i < p.length - 1; i++) {
		var k = p[i];
		if (o[k] == null) o[k] = /^\d+$/.test(p[i + 1]) ? [] : {};
		o = o[k];
	}
	o[p[p.length - 1]] = v;
}
function ensureFixedBss() {
	FIXED_BSS.forEach(function (f) {
		var hit = (CFG.bss || []).find(function (x) {
			return x.band === f.band && String(x.slot) === f.slot;
		});
		if (hit) {
			// 已存在的槽也补齐空字段：所有访客/备用槽都必须有默认
			// SSID/密码/加密，避免空 SSID 被 Rust 校验或 agent 误用。
			if (!String(hit.ssid || '').length) hit.ssid = defaultBssSsid(f);
			if (!String(hit.key || '').length) hit.key = defaultBssKey(f.band);
			if (!String(hit.security || '').length) hit.security = defaultBssSecurity(f.band);
			return;
		}
		CFG.bss.push({
			band: f.band, slot: f.slot, enabled: '0',
			ssid: defaultBssSsid(f), key: defaultBssKey(f.band),
			hidden: '0', security: defaultBssSecurity(f.band), acl_policy: '',
			access_minutes: '0', force_wifi5: '0'
		});
	});
}
function defaultBssSsid(f) {
	var main = String((CFG.main && CFG.main['wifi_' + f.band + '_ssid']) || 'ZTE-MESH');
	var suffix = f.guest ? '-Guest' : '-Spare';
	// 802.11 SSID 上限 31 字节；留出 suffix 空间避免被 Rust validate 拒。
	return main.slice(0, 31 - suffix.length) + suffix;
}
function defaultBssKey(band) {
	return String((CFG.main && CFG.main['wifi_' + band + '_key']) || 'zte123456');
}
function defaultBssSecurity(band) {
	return String((CFG.main && CFG.main['wifi_' + band + '_security']) || 'psk-mixed');
}
function loadCfg() {
	CFG = { main: {}, bss: [], acl: [], timer: [], client: [], node: [] };
	var mainSecs = sectionList('ztemeshd', 'ztemeshd');
	var mainSec = mainSecs.length ? mainSecs[0] : {};
	MAIN_KEYS.forEach(function (k) {
		var v = mainSec[k];
		if (v === undefined || v === null) v = uci.get('ztemeshd', 'main', k);
		if (v !== undefined && v !== null) CFG.main[k] = sval(v, '');
	});
	Object.keys(MAIN_DEFAULTS).forEach(function (k) {
		if (CFG.main[k] === undefined) CFG.main[k] = MAIN_DEFAULTS[k];
	});
	for (var type in LIST_TYPES) {
		var sectionType = LIST_TYPES[type];
		var def = LIST_DEF[sectionType];
		sectionList('ztemeshd', sectionType).forEach(function (sec) {
			var row = {};
			def.fields.forEach(function (k) {
				var v = sec[k];
				if (v === undefined || v === null) v = uci.get('ztemeshd', sectionId(sec), k);
				if (v !== undefined && v !== null) row[k] = sval(v, '');
			});
			CFG[def.key].push(row);
		});
	}
	ensureFixedBss();
	// MLO 关闭时频段引导不可用，加载即归零避免界面/go 出现无效勾选。
	if (String(CFG.main.mlo_enable) !== '1') CFG.main.band_steer = '0';
	// 封禁范围在 UI 里是单个下拉：'__all__' 代表逐 BSSID 下发全部。UCI 里
	// 仍存 all_bss + bssid，读取时折叠成下拉值，保存时再展开（见 saveCfg）。
	(CFG.client || []).forEach(function (x) {
		if (String(x.all_bss) === '1') x.bssid = '__all__';
	});
}
// 幂等写入：优先更新已有段（只写变化的 option），不足才 add，多余才 remove。
// 旧版每次保存都先 remove 全部再 add 全部，一旦某个删除 RPC 丢应答就会
// 成倍累积匿名段（实测 160 个重复 ztemeshd_bss），进而几百个并发 RPC
// 把 ubus 打丢，报 "No related RPC reply"。
function writeList(type, list, fields) {
	var existing = sectionList('ztemeshd', type);
	list.forEach(function (item, i) {
		var sid;
		if (i < existing.length) {
			sid = sectionId(existing[i]);
			fields.forEach(function (k) {
				if (item[k] === undefined || item[k] === null) return;
				var s = String(item[k]);
				var cur = existing[i][k];
				if (cur === undefined || cur === null) cur = '';
				if (String(cur) !== s) uci.set('ztemeshd', sid, k, s);
			});
		} else {
			sid = uci.add('ztemeshd', type);
			fields.forEach(function (k) {
				if (item[k] !== undefined && item[k] !== null) uci.set('ztemeshd', sid, k, String(item[k]));
			});
		}
	});
	for (var i = list.length; i < existing.length; i++)
		uci.remove('ztemeshd', sectionId(existing[i]));
}
// 本视图直接调用 uci.set/save/apply，LuCI 顶栏的全局“未保存的更改”指示器
// 不会自动感知；每次改动和保存后主动同步，避免它停留在旧状态导致再点
// “保存并应用”时提示没有待应用的更改。
function syncChangesIndicator(clearZteMesh) {
	// 保存后的强制清零必须执行，不能被前一次 markDirty 的同步挡掉。
	if (CHANGES_SYNCING && !clearZteMesh) return Promise.resolve();
	CHANGES_SYNCING = true;
	return uci.changes().then(function (changes) {
		var c = changes || {};
		// 本页保存会先 remove 再 add/重写整份 ztemeshd，产生几百条前端
		// changes；新版 LuCI 的 uci.save() 直接落地但不清这份缓存，导致
		// 顶栏一直显示“429 条未保存”。保存成功后把本 config 从缓存里去掉。
		if (clearZteMesh) delete c.ztemeshd;
		if (ui && ui.changes && typeof ui.changes.renderChangeIndicator === 'function')
			ui.changes.renderChangeIndicator(c);
	}).catch(function () {}).then(function () { CHANGES_SYNCING = false; });
}
function saveCfg() {
	try {
		// 联动兜底：本机回程依赖本机 WiFi 接管，接管没勾则强制清掉回程勾。
		if (String(CFG.main.apply_local) !== '1') {
			(CFG.bss || []).forEach(function (b) { b.local_bh = '0'; });
		}
		// MLO 关闭时频段引导置 0，避免写入无效组合。
		if (String(CFG.main.mlo_enable) !== '1') CFG.main.band_steer = '0';
		// 把下拉值展开回 UCI 字段：__all__ -> all_bss=1（Rust 逐 BSSID 下发），
		// 具体 BSSID -> all_bss=0 + bssid（Rust 只封该 BSSID）。只写副本，
		// CFG 仍保留 '__all__' 供页面上继续显示「所有 BSSID」。
		var clientRows = (CFG.client || []).map(function (x) {
			var y = Object.assign({}, x);
			y.action = 'ban'; // 界面不再暴露动作，这里固定写回封禁
			if (String(y.bssid) === '__all__') { y.all_bss = '1'; y.bssid = ''; }
			else y.all_bss = '0';
			return y;
		});
		// 不再先 remove 全部段：由 writeList() 幂等对齐，避免重复保存时
		// 匿名段成倍累积、RPC 并发打满导致 "No related RPC reply"。
		var mainSecs = sectionList('ztemeshd', 'ztemeshd');
		var mainId = sectionId(mainSecs[0], 'main');
		Object.keys(CFG.main).forEach(function (k) {
			// `enabled` follows the master switch draft (SVC_PENDING) and is
			// written here so the footer's "保存并应用" always has a pending
			// change when the switch alone was toggled.  The actual service
			// enable/disable is performed by applyServiceSwitch() after the
			// UCI apply succeeds — never on a bare checkbox click.
			var s = String(CFG.main[k]);
			var cur = mainSecs[0] && mainSecs[0][k];
			if (cur === undefined || cur === null || String(cur) !== s)
				uci.set('ztemeshd', mainId, k, s);
		});
		for (var type in LIST_DEF) {
			var rows = LIST_DEF[type].key === 'client' ? clientRows : CFG[LIST_DEF[type].key];
			if (type === 'ztemeshd_bss') {
				// Rust 校验（2026-12-12 对齐原厂后）：slot 1..3 可任意间隔，
				// 但“已启用”的槽必须有真实 SSID 和 8..63 位 key；禁用的槽
				// 允许空占位（master 会发 role=0x10 让 agent 关掉该槽）。
				// 保留所有“填过 SSID”的槽——含 enabled=0 的禁用槽，这样 UI
				// 上禁用状态持续可见、重新启用时 SSID/key 还在；从未配置的
				// 空占位（ensureFixedBss 生成）才丢弃。不再要求连续前缀。
				rows = (rows || []).filter(function (b) {
					return String(b.ssid || '').length > 0;
				});
			}
			writeList(type, rows, LIST_DEF[type].fields);
		}
	} catch (e) {
		notify(null, E('p', {}, _('保存配置失败：%s').format(e.message || e)));
		return Promise.reject(e);
	}
	// 只写到 UCI 的 pending 区（uci.set + uci.save），不在这里 apply。
	// 真正的 apply 交给 LuCI 官方 ui.changes.apply()（见 handleSaveApply），
	// 这样才有系统自带的「正在等待配置被应用… 87s」倒计时 + 回滚确认，
	// 且 procd 的 reload trigger 会随之重启 ztemeshd 完成下发。
	return uci.save()
		.then(function () { return syncChangesIndicator(false); })
		.catch(function (e) {
			notify(null, E('p', {}, _('保存失败：%s').format(e.message || e)));
			return Promise.reject(e);
		});
}
function markDirty() { if (DIRTY) DIRTY.classList.add('show'); syncChangesIndicator(); }
function markClean() { if (DIRTY) DIRTY.classList.remove('show'); }

// Master "启用" switch, mirroring the FTTR subsystem semantics:
// -刷机默认关；首次打开并“保存并应用”后开机自启；
// -关掉并“保存并应用”后自启也跟着关。
// Clicking the checkbox only updates the draft (SVC_PENDING + UCI `enabled`).
// The real enable+start / disable+stop runs in applyServiceSwitch(), which is
// called by the footer's "保存并应用" handler after UCI apply succeeds.
function masterSwitch() {
	var wrap = E('div', { 'class': 'ztm-field bool', style: 'flex:0 0 auto' });
	var cb = E('input', { 'type': 'checkbox' });
	MASTER_CB = cb;
	cb.disabled = true;
	wrap.appendChild(E('label', {}, _('启用')));
	wrap.appendChild(cb);
	callSvcStatus().then(function (st) {
		cb.checked = !!(st && (st.enabled || st.running));
		cb.disabled = false;
	}).catch(function () { cb.disabled = false; });
	cb.addEventListener('change', function () {
		var on = cb.checked;
		SVC_PENDING = on;
		// 服务真值是 init autostart（luci.ztemeshd-svc），UCI 里没有
		// `enabled` 选项。这里只制造一个值不变的 pending change，让顶栏
		// 出现“未保存更改”、"保存并应用"能落到 applyServiceSwitch()，
		// 不改变任何配置语义。
		var mainSecs = sectionList('ztemeshd', 'ztemeshd');
		var mainId = sectionId(mainSecs[0], 'main');
		uci.set('ztemeshd', mainId, 'mesh_role', CFG.main.mesh_role || 'master');
		markDirty();
	});
	return wrap;
}

// Called from handleSaveApply() after `ui.changes.apply()`.  Only now does
// the checkbox change take effect on the running service and its autostart.
function applyServiceSwitch() {
	if (SVC_PENDING === null) return Promise.resolve();
	var want = SVC_PENDING;
	return callSvcStatus().then(function (st) {
		var running = !!(st && st.running);
		var autostart = !!(st && st.enabled);
		// Both the running process AND the boot autostart flag must match.
		// Comparing only `running` left autostart enabled when the service
		// happened to be stopped while the user switched the master off.
		if (running === want && autostart === want) return null;
		return want
			? callSvcEnable().then(function () { return callSvcStart(); })
			: callSvcDisable().then(function () { return callSvcStop(); });
	}).then(function () {
		SVC_PENDING = null;
		if (MASTER_CB) MASTER_CB.checked = want;
		if (typeof reloadStatus === 'function') return reloadStatus();
	}).catch(function (e) {
		notify(null, E('p', {}, _('应用启用状态失败：%s').format(e && e.message ? e.message : String(e))), 'error');
		return callSvcStatus().then(function (st) {
			if (MASTER_CB) MASTER_CB.checked = !!(st && (st.enabled || st.running));
		}).catch(function () {});
	});
}

function reloadStatus() {
	return callStatus().then(function (st) { ST = st || {}; renderContent(); }).catch(function (e) {
		notify(null, E('p', {}, _('读取控制器状态失败：%s').format(e.message || e)));
	});
}

/* ------------------------------------------------------------------ */
/* small UI helpers                                                   */
/* ------------------------------------------------------------------ */
function esc(s) {
	return String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g, function (c) {
		return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
	});
}
function btn(label, cls, fn) {
	return E('button', { 'type': 'button', 'class': 'ztm-btn ' + (cls || ''), 'click': fn }, label);
}
function field(f, path) {
	var v = getPath(path);
	var wrap = E('div', { 'class': 'ztm-field' + (f.wide ? ' wide' : '') + (f.cmp ? ' cmp' : '') });
	if (f.w) {
		wrap.style.flexBasis = f.w + 'px';
		wrap.style.minWidth = f.w + 'px';
	}
	wrap.appendChild(E('label', {}, f.l));
	var ctl;
	if (f.t === 'bool') {
		ctl = E('input', { 'type': 'checkbox' });
		ctl.checked = v === true || v === 1 || v === '1';
		ctl.addEventListener('change', function () { setPath(path, this.checked ? '1' : '0'); markDirty(); });
		wrap.classList.add('bool');
	} else if (f.t === 'seg') {
		var seg = E('div', { 'class': 'ztm-seg' });
		(f.opts || []).forEach(function (o) {
			var b = E('button', { 'type': 'button', 'class': String(v) === String(o[0]) ? 'on' : '' }, o[1]);
			b.addEventListener('click', function () {
				setPath(path, String(o[0]));
				Array.prototype.forEach.call(seg.children, function (x) { x.classList.remove('on'); });
				b.classList.add('on');
				markDirty();
			});
			seg.appendChild(b);
		});
		wrap.appendChild(seg);
		if (f.hint) wrap.appendChild(E('span', { 'class': 'ztm-hint' }, f.hint));
		return wrap;
	} else if (f.t === 'select') {
		ctl = E('select');
		(f.opts || []).forEach(function (o) { ctl.appendChild(E('option', { 'value': o[0] }, o[1])); });
		ctl.value = sval(v, '');
		ctl.addEventListener('change', function () { setPath(path, this.value); markDirty(); });
	} else {
		// 密码字段默认掩码显示（`/etc/config` 已全局可读，界面不该再泄漏），
		// 右侧内置一个系统样式的眼睛按钮临时切换明文。
		var secret = (f.k === 'key' || f.k === 'wifi_24g_key' || f.k === 'wifi_5g_key');
		ctl = E('input', {
			'type': f.t === 'num' ? 'number' : (secret ? 'password' : 'text'),
			'value': sval(v, '')
		});
		if (f.placeholder) ctl.setAttribute('placeholder', f.placeholder);
		ctl.addEventListener('input', function () { setPath(path, this.value); markDirty(); });
		if (secret) {
			var pwWrap = E('div', { 'class': 'ztm-pw' });
			pwWrap.appendChild(ctl);
			var eye = E('button', {
				'type': 'button', 'class': 'ztm-pw-btn',
				'title': _('显示密码'), 'aria-label': _('显示密码')
			});
			eye.innerHTML = ZTM_EYE_ICON;
			eye.addEventListener('click', function () {
				var show = ctl.type === 'password';
				ctl.type = show ? 'text' : 'password';
				eye.innerHTML = show ? ZTM_EYE_OFF_ICON : ZTM_EYE_ICON;
				var tip = show ? _('隐藏密码') : _('显示密码');
				eye.setAttribute('title', tip);
				eye.setAttribute('aria-label', tip);
			});
			pwWrap.appendChild(eye);
			wrap.appendChild(pwWrap);
			if (f.hint) wrap.appendChild(E('span', { 'class': 'ztm-hint' }, f.hint));
			return wrap;
		}
	}
	wrap.appendChild(ctl);
	if (f.hint) wrap.appendChild(E('span', { 'class': 'ztm-hint' }, f.hint));
	return wrap;
}
function chOpts(list) {
	return list.map(function (c) { return [ String(c), c === 0 ? _('自动') : String(c) ]; });
}
function wifiFields(b) {
	return [
		F('wifi_' + b + '_enabled', _('启用'), 'bool', { cmp: true, w: 48 }),
		F('wifi_' + b + '_hidden', _('隐藏 SSID'), 'bool', { cmp: true, w: 66 }),
		F('wifi_' + b + '_ssid', _('SSID'), 'text', { w: 118, placeholder: b === '5g' ? _('留空 = 与 2.4G 同名') : 'ZTE-MESH-2.4G' }),
		F('wifi_' + b + '_key', _('密码'), 'text', { w: 118, placeholder: _('至少 8 位') }),
		F('wifi_' + b + '_security', _('加密'), 'select', { opts: SEC, w: 112 }),
		F('wifi_' + b + '_channel', _('信道'), 'select', { opts: chOpts(b === '24g' ? CH24 : CH5), w: 62 }),
		F('wifi_' + b + '_tx_power', _('功率'), 'select', { opts: PWR, w: 76 }),
		F('wifi_' + b + '_acl_policy', _('MAC 过滤'), 'select', { opts: ACLP, w: 96 })
	];
}
// 固定槽位行：启用 → 隐藏 SSID → SSID → 密码 → 加密 → MAC 过滤；仅访客行带访客限时。
var BSS_F = [
	F('enabled', _('启用'), 'bool', { cmp: true, w: 48 }),
	F('hidden', _('隐藏 SSID'), 'bool', { cmp: true, w: 66 }),
	F('ssid', _('SSID'), 'text', { w: 118 }),
	F('key', _('密码'), 'text', { w: 118 }),
	F('security', _('加密'), 'select', { opts: SEC, w: 112 }),
	F('acl_policy', _('MAC 过滤'), 'select', { opts: ACLP, w: 96 })
];
var BSS_GUEST_F = BSS_F.concat([ F('access_minutes', _('访客限时'), 'num', { w: 62 }) ]);
var ACL_F = [
	F('mac', _('MAC'), 'text', { placeholder: 'aa:bb:cc:dd:ee:ff' }),
	F('name', _('备注'), 'text'),
	F('band', _('频段'), 'select', { opts: [ [ '', _('两个频段') ], [ '24g', '2.4G' ], [ '5g', '5G' ] ] }),
	// 槽 3 是隐藏回程 BSS：封禁它等于切断该子节点自己的上联，整张 mesh 会断。
	// 后端已硬性拒绝下发到槽 3，这里也不再提供该选项，避免用户以为生效。
	F('bss', _('网络'), 'select', { opts: [ [ '', _('主网络') ], [ '1', _('访客') ], [ '2', _('备用') ] ] }),
	F('all_bss', _('全部 Wi-Fi（不含回程）'), 'bool', { cmp: true, w: 132 })
];
var CTRL = [
	F('iface', _('1905 二层接口')),
	// bridge 是「扫终端用哪个网桥」，iface 是「1905 套接字绑哪个口」。通常两者相同；
	// 留空时后端跟随 iface。此前这个选项没有任何界面入口，改了 iface 的人会一直
	// 在扫默认的 br-lan，终端归属因此全错。
	F('bridge', _('终端扫描网桥'), 'text', { placeholder: _('留空 = 同二层接口') }),
	F('al_mac', _('控制器 AL MAC'), 'text', { placeholder: 'auto' }),
	F('controller_ip', _('控制器 IPv4')),
	F('controller_model', _('控制器型号')),
	F('controller_serial', _('控制器序列号')),
	F('announce_secs', _('拓扑宣告间隔（秒）'), 'num')
];
// 频段引导列：两个开关放在列标题右侧，门限放正文。宽度自适应，两开关间留 2 字符。
var STEER_HEAD = [
	// 频段引导依赖 MLO：mlo_enable 关闭时前端禁用并强制 band_steer=0，
	// 后端同样按 band_steer && mlo_enable 决定是否下发。
	F('mlo_enable', _('启用 MLO'), 'bool'),
	F('band_steer', _('启用频段引导'), 'bool')
];
var STEER_POLICY = [
	// 两套门限：频段引导门限（仅本机阈值）+ 无缝漫游门限（0x8003 子 TLV 4a）。
	// 输入框宽度与右列漫游门限保持一致（132px）。
	F('band_steer_rssi_24g', _('2.4G 引导门限（dBm）'), 'num', { w: 132 }),
	F('band_steer_rssi_5g', _('5G 引导门限（dBm）'), 'num', { w: 132 })
];
var ROAM_HEAD = [
	F('roam_force', _('弱信号强制切换'), 'bool')
];
var ROAM_POLICY = [
	F('roam_rssi_24g', _('2.4G 漫游门限'), 'num', { w: 132 }),
	F('roam_rssi_5g', _('5G 漫游门限'), 'num', { w: 132 })
];
var TIMER_F = [
	F('start', _('关闭时间'), 'text', { placeholder: '23:00' }),
	F('end', _('恢复时间'), 'text', { placeholder: '07:00' }),
	F('days', _('生效日'), 'text', { wide: true }),
	F('scope', _('范围'), 'select', { opts: [ [ 'all', _('全部 Wi-Fi') ], [ 'guest', _('仅访客') ] ] })
];

function card(title, desc, head) {
	var c = E('section', { 'class': 'ztm-card' });
	var h = E('div', { 'class': 'ztm-card-head' });
	h.appendChild(E('h2', {}, title));
	if (head) h.appendChild(head);
	c.appendChild(h);
	if (desc) c.appendChild(E('p', { 'class': 'ztm-desc' }, desc));
	return c;
}
// 标题可点击折叠的卡片：正文统一放进 .ztm-card-body，状态存在 GUEST_SLOTS_OPEN，
// 切换标签页再回来仍保持用户上次的展开/收回状态。
function collapsibleCard(title, desc, open) {
	var c = E('section', { 'class': 'ztm-card ztm-collapsible' + (open ? '' : ' ztm-collapsed') });
	var h = E('div', { 'class': 'ztm-card-head' });
	var h2 = E('h2', { 'class': 'ztm-collapse-title', 'title': _('点击展开或收回') }, title);
	h2.addEventListener('click', function () {
		var collapsed = c.classList.toggle('ztm-collapsed');
		GUEST_SLOTS_OPEN = !collapsed;
	});
	h.appendChild(h2);
	c.appendChild(h);
	var body = E('div', { 'class': 'ztm-card-body' });
	if (desc) body.appendChild(E('p', { 'class': 'ztm-desc' }, desc));
	c.appendChild(body);
	return c;
}
// 拓扑面板里的终端名称：没有名称时显示 MAC，后续状态更新带来名称后自动替换。
function topoClientName(c) {
	if (!c) return _('未命名终端');
	return c.name || c.mac || c.ip || _('未命名终端');
}
function nodeName(n) {
	var alias = (CFG.node || []).find(function (x) { return String(x.mac || '').toLowerCase() === String(n.mac || '').toLowerCase(); });
	return alias && alias.name ? alias.name : (n.model || n.mac);
}
// 总览拓扑 / 节点清单 / 封禁范围下拉共用同一份「按节点名称排序」的子节点列表。
// 别名优先（nodeName），因此用户改了节点别名后三处顺序会一起变。
function sortedNodes() {
	var s = ST.state || {};
	return (s.nodes || []).filter(function (n) { return !n.isLocal; }).slice().sort(function (a, b) {
		return String(nodeName(a)).localeCompare(String(nodeName(b)), 'zh-CN');
	});
}
// 统一拓扑视图：拓扑图与节点清单共用，确保两处的主/子节点判定一致。
// master：本机 OpenWrt 为根，邻居全部为子节点。
// agent/slave：WSC 学到的真主控（controller_mac / is_controller）为根放左面，
//             本机 OpenWrt 作为一个子节点，其余邻居也是子节点。
function topoView() {
	var s = ST.state || {};
	var role = String(ST.role || s.role || CFG.main.mesh_role || 'master');
	var al = String(s.al_mac || '').toLowerCase();
	var cmac = String(s.controller_mac || '').toLowerCase();
	var neighbors = sortedNodes();   // 已排除 isLocal，按名称排序
	if (role === 'master') {
		return {
			root: { mac: al, ip: '192.168.1.1', name: _('本机'), sub: _('主控 Master'),
				online: !!ST.running, clients: s.hosts_local || [], isLocal: true },
			children: neighbors
		};
	}
	// agent / slave：找真主控节点（后端在 is_controller 标记它）
	var rootNode = null;
	if (cmac) {
		rootNode = neighbors.find(function (n) { return String(n.mac || '').toLowerCase() === cmac; });
	}
	if (!rootNode) rootNode = neighbors.find(function (n) { return !!n.is_controller; });
	var children = neighbors.filter(function (n) { return n !== rootNode; });
	// 本机 OpenWrt 作为子节点加入：终端取本机直连的 hosts_local；
	// 到主控的回程链路与主控节点记录的同一物理段，沿用其接入方式，
	// 避免本机子节点显示灰色“链路”而看不到有线/无线。
	children.push({
		mac: al, ip: '192.168.1.1', name: _('本机'), model: _('本机'),
		online: !!ST.running,
		link_type: rootNode ? (rootNode.link_type || '') : '',
		clients: s.hosts_local || [], isLocal: true
	});
	children.sort(function (a, b) {
		return String(nodeName(a)).localeCompare(String(nodeName(b)), 'zh-CN');
	});
	var root = rootNode
		? { mac: rootNode.mac, ip: rootNode.ip || '', name: nodeName(rootNode), sub: _('主控 Master'),
			online: !!rootNode.online, clients: rootNode.clients || [] }
		: { mac: cmac || _('未发现'), ip: '', name: cmac ? _('主控 Master') : _('主控未发现'),
			sub: _('主控 Master'), online: false, clients: [] };
	return { root: root, children: children };
}
// 按 1905 父子关系把子节点排成前序树：一级节点（直连主控）后面紧跟它自己的
// 下游节点。返回 [{node,parentIdx,parent}]，parentIdx=-1 表示直连主控/无父。
// 拓扑图据此把二级节点放到父节点正下方并画父子连线，而不是把所有节点并联
// 挂在主干上。parent 指向不在表里的节点时按一级处理（异常兜底）。
function topoTree(view) {
	var nodes = (view.children || []).slice();
	var macOf = function (n) { return String(n.mac || '').toLowerCase(); };
	var rootMac = macOf(view.root || {});
	var byMac = {};
	nodes.forEach(function (n) { byMac[macOf(n)] = n; });
	var list = [], seen = {}, indexByMac = {};
	function walk(parentMac, parentIdx) {
		nodes.forEach(function (n) {
			var m = macOf(n);
			if (seen[m]) return;
			var p = String(n.parent || '').toLowerCase();
			var mine = parentIdx < 0
				? (!p || p === rootMac || !byMac[p])
				: (p === parentMac);
			if (!mine) return;
			seen[m] = 1;
			indexByMac[m] = list.length;
			list.push({ node: n, parentIdx: parentIdx, parent: p });
			walk(m, list.length - 1);
		});
	}
	walk('', -1);
	// 兜底：parent 形成环或被漏掉的节点，仍要显示，按一级处理。
	nodes.forEach(function (n) {
		if (seen[macOf(n)]) return;
		seen[macOf(n)] = 1;
		indexByMac[macOf(n)] = list.length;
		list.push({ node: n, parentIdx: -1, parent: '' });
	});
	return list;
}
function linkOf(n) {
	var lt = String(n.link_type || '');
	// 级联节点（parent 非空）经上游子节点回程，坐标为真实跳数，显示"经<父节点>"
	// 让拓扑图如实反映多级组网，而不是把所有节点都画成直连主控。
	var via = (n.parent_name || n.parent || '');
	var hopTag = (Number(n.hops) > 1) ? _('第') + n.hops + _('跳') : '';
	if (lt === 'wireless') return { cls: 'wl', mode: _('无线'), icon: '⌁', via: via, hop: hopTag, cascade: !!via };
	if (lt === 'wired') return { cls: 'wd', mode: _('有线'), icon: '▤', via: via, hop: hopTag, cascade: !!via };
	return { cls: 'unk', mode: n.hops === 1 ? _('直连') : _('链路'), icon: '·', via: via, hop: hopTag, cascade: !!via };
}
// SVG 里按字符数截断会中文/英文宽窄不一，这里按近似像素宽度截断，避免列与列互相压住。
function fitText(v, maxW) {
	var s = String(v == null ? '' : v);
	var w = function (ch) {
		var c = ch.charCodeAt(0);
		if (c > 255) return 9;
		if (ch === ' ') return 2.6;
		if ((ch >= '0' && ch <= '9') || ch === ':' || ch === '.' || ch === '-') return 5.4;
		if (ch === 'W' || ch === 'M' || ch === 'I') return 7.2;
		if (ch >= 'A' && ch <= 'Z') return 6.2;
		return 5.1;
	};
	var total = 0, i;
	for (i = 0; i < s.length; i++) total += w(s[i]);
	if (total <= maxW) return s;
	var out = '', used = 0;
	for (i = 0; i < s.length; i++) {
		var cw = w(s[i]);
		if (used + cw + w('…') > maxW - 2) break;
		out += s[i]; used += cw;
	}
	return out + '…';
}

/* ------------------------------------------------------------------ */
/* topology - narrow / mobile (vertical stack)                        */
/* ------------------------------------------------------------------ */
function isNarrowTopo() {
	return (window.matchMedia && window.matchMedia('(max-width: 700px)').matches)
		|| (window.innerWidth || 9999) <= 700;
}

// 接入方式统一显示：只显示介质/频段/信号，不显示接入带宽（1000M / 2.4Gb/s 等）。
// 拓扑终端面板与「节点清单」终端行共用这一份逻辑。
function clientModeText(c) {
	var lt = String(c.link_type || '');
	var d = String(c.link_detail || '').replace(/\s*·\s*/g, ' ').replace(/\s+/g, ' ').trim();
	if (lt === 'wireless') {
		// 接入方式只保留频段 2.4G / 5G，不再显示 "WiFi" 字样或 dBm 信号。
		if (/2\.4\s*g/i.test(d)) return '2.4G';
		if (/5\s*g/i.test(d)) return '5G';
		return d || _('无线');
	}
	if (lt === 'wired') return _('有线');
	return d || lt || '—';
}

// 手机纵向拓扑：主控在顶，子节点串在一条竖线上；点节点在其下方展开终端面板。
function renderTopologyNarrow(box) {
	var view = topoView();
	var tree = topoTree(view);
	var rootClients = view.root.clients || [];
	var W = 360;
	// 并联总线：左侧一条竖直主干，主控和一级子节点用短横线挂到主干上（彼此并联）。
	// 二级及以下节点改为挂在其父节点正下方，用竖直线连接（有线绿实、无线蓝虚）。
	var trunkX = 22;
	var rootX = 40, rootW = 306, rootH = 60;
	var nodeX = 34, nodeW = 288, nodeH = 50; // 子节点整体左移 4 字符(24px)；两行：名称+终端数 / IP
	var subGap = 22, panelGap = 7;
	// 终端面板左侧缩进 12px、右边缘与所属节点框右边缘对齐（x+w 相同），体现上下级。
	// 主/子终端框统一宽度 270，保持一致。
	var ROOT_PANEL_X = rootX + 12, ROOT_PANEL_W = 270;
	var NODE_PANEL_X = nodeX + 12, NODE_PANEL_W = 270;
	var panelH = function (n) { return 46 + Math.max(1, n) * 22; };

	var rootOpen = TOPO_OPEN === '__root__';
	var openIdx = -1;
	tree.forEach(function (e, i) {
		var n = e.node;
		if (TOPO_OPEN && TOPO_OPEN === (n.mac || ('node' + i))) openIdx = i;
	});

	var items = []; // {type:'root'|'node'|'panel', ...}
	var y = 16;
	var rootY = y, rootCy = y + rootH / 2;
	items.push({ type: 'root', y: rootY, cy: rootCy, h: rootH });
	y += rootH;
	if (rootOpen) {
		var rh = panelH(rootClients.length);
		items.push({ type: 'panel', y: y + panelGap, h: rh, x: ROOT_PANEL_X, w: ROOT_PANEL_W,
			title: view.root.name, clients: rootClients, fromY: y });
		y += panelGap + rh;
	}
	// 每个节点框之间统一 subGap；面板展开只是插在节点之后，不改变节点间的固定间距。
	tree.forEach(function (e, i) {
		var n = e.node;
		y += subGap;
		var cy = y + nodeH / 2;
		items.push({ type: 'node', y: y, cy: cy, h: nodeH, node: n, idx: i,
			parentIdx: e.parentIdx, link: linkOf(n) });
		y += nodeH;
		if (openIdx === i) {
			var ph = panelH((n.clients || []).length);
			items.push({ type: 'panel', y: y + panelGap, h: ph, x: NODE_PANEL_X, w: NODE_PANEL_W,
				title: nodeName(n), clients: n.clients || [], fromY: y });
			y += panelGap + ph;
		}
	});
	var H = y + 24;
	var lastCy = rootCy;
	items.forEach(function (it) { if (it.type === 'node' && it.parentIdx < 0) lastCy = it.cy; });

	var svg = '<svg class="ztm-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet">';
	svg += '<defs><linearGradient id="ztmroot" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient></defs>';

	// 主干（灰色竖线）只到最后一个一级节点；主控到主干的水平支线。
	svg += '<path class="ztm-line" d="M' + trunkX + ' ' + rootCy + ' V' + lastCy + '" fill="none"/>';
	svg += '<path class="ztm-line wd" d="M' + trunkX + ' ' + rootCy + ' H' + rootX + '" fill="none"/>';
	items.forEach(function (it) {
		if (it.type !== 'node') return;
		if (it.parentIdx < 0) {
			// 一级节点：从主干水平接入，青点在干线。
			svg += '<path class="ztm-line ' + it.link.cls + (it.node.online ? '' : ' off') + '" d="M' + trunkX + ' ' + it.cy + ' H' + nodeX + '" fill="none"/>';
			svg += '<circle cx="' + trunkX + '" cy="' + it.cy + '" r="2.6" class="ztm-dot ' + (it.node.online ? ' on' : '') + '"/>';
		} else {
			// 二级及以下：父节点框底部 → 正下方子节点框顶部，竖直连线；
			// 线色随子节点回程介质：有线绿实线、无线蓝虚线。
			var p = items.filter(function (x) { return x.type === 'node' && x.idx === it.parentIdx; })[0];
			if (p) {
				var vx = nodeX + nodeW / 2;
				svg += '<path class="ztm-line ' + it.link.cls + (it.link.cls === 'wl' ? ' dense' : '') + (it.node.online ? '' : ' off') +
					'" d="M' + vx + ' ' + (p.y + p.h) + ' V' + it.y + '" fill="none"/>';
			}
		}
	});
	// 节点到其终端面板的短连接线
	items.forEach(function (it) {
		if (it.type !== 'panel') return;
		var pcx = it.x + it.w / 2;
		svg += '<path class="ztm-line-term" d="M' + pcx + ' ' + it.fromY + ' V' + it.y + '" fill="none"/>';
	});

	items.forEach(function (it) {
		if (it.type === 'root') {
			var rsel = rootOpen ? ' sel' : '';
			svg += '<g class="ztm-root' + rsel + '" data-topo-node="__root__" transform="translate(' + rootX + ',' + it.y + ')">' +
				'<rect width="' + rootW + '" height="' + it.h + '" rx="10" fill="url(#ztmroot)"/>' +
				'<text x="14" y="21" class="ztm-tr-t">' + esc(fitText(view.root.name, rootW - 28)) + '</text>' +
				'<text x="14" y="39" class="ztm-tr-s">' + esc(view.root.ip || view.root.mac || '—') + '</text>' +
				'<text x="14" y="55" class="ztm-tr-m big">' + _('终端') + ' ' + rootClients.length + ' · ' + _('点击展开') + '</text></g>';
			return;
		}
		if (it.type === 'node') {
			var n = it.node, key = n.mac || ('node' + it.idx), sel = TOPO_OPEN === key ? ' sel' : '';
			var nClients = n.clients || [];
			var lvl = it.parentIdx < 0 ? ' lvl1' : ' lvl2';
			svg += '<g class="ztm-node' + lvl + (n.online ? '' : ' off') + sel + '" data-topo-node="' + esc(key) + '" transform="translate(' + nodeX + ',' + it.y + ')">' +
				'<rect width="' + nodeW + '" height="' + it.h + '" rx="9" class="ztm-tn-box"/>' +
				'<circle cx="16" cy="17" r="4" class="ztm-dot ' + (n.online ? ' on' : '') + '"/>' +
				'<text x="27" y="21" class="ztm-tn-name">' + esc(fitText(nodeName(n), nodeW - 92)) + '</text>' +
				'<text x="' + (nodeW - 14) + '" y="21" text-anchor="end" class="ztm-tn-cnt">' + _('终端') + '</text>' +
				'<text x="16" y="41" class="ztm-tn-ip">' + esc(fitText(n.ip || n.mac || '—', nodeW - 64)) + '</text>' +
				'<text x="' + (nodeW - 14) + '" y="41" text-anchor="end" class="ztm-tn-cnt num">' + nClients.length + '</text></g>';
			return;
		}
		if (it.type === 'panel') {
			var pw = it.w;
			// 一行三列：名称(左) / IP(中) / 接入方式(右)。
			// 终端框宽 270：IP右移2字符、接入方式相对前版左移1字符，腾出的左侧空间给名称；相邻列留 6px(1字符)。
			var cName = 11, cIp = 122, cMode = 214;
			var out = '<g class="ztm-tp" transform="translate(' + it.x + ',' + it.y + ')">' +
				'<rect width="' + pw + '" height="' + it.h + '" rx="9" class="ztm-tp-box"/>' +
				'<text x="11" y="17" class="ztm-tp-title">' + esc(fitText(it.title, pw - 90)) + ' · ' + _('终端') + ' ' + it.clients.length + '</text>' +
				'<text x="' + cName + '" y="32" class="ztm-tp-head">' + _('名称') + '</text>' +
				'<text x="' + cIp + '" y="32" class="ztm-tp-head">IP</text>' +
				'<text x="' + (cMode + (pw - cMode - 10)/2) + '" y="32" text-anchor="middle" class="ztm-tp-head">' + _('接入方式') + '</text>';
			if (!it.clients.length) out += '<text x="13" y="50" class="ztm-tp-empty">' + _('暂无终端') + '</text>';
			it.clients.forEach(function (c, i) {
				var yy = 48 + i * 22;
				var lt = String(c.link_type || '');
				var mcls = lt === 'wireless' ? ' wl' : lt === 'wired' ? ' wd' : '';
				out += '<text x="' + cName + '" y="' + yy + '" class="ztm-tp-name">' + esc(fitText(topoClientName(c), cIp - cName - 6)) + '</text>' +
					'<text x="' + cIp + '" y="' + yy + '" class="ztm-tp-ip">' + esc(fitText(c.ip || '—', cMode - cIp - 6)) + '</text>' +
					'<text x="' + (cMode + (pw - cMode - 10)/2) + '" y="' + yy + '" text-anchor="middle" class="ztm-tp-mode' + mcls + '">' + esc(fitText(clientModeText(c), pw - cMode - 10)) + '</text>';
			});
			svg += out + '</g>';
		}
	});
	svg += '</svg>';

	box.innerHTML = tree.length
		? '<div class="ztm-legend"><span><i class="wd"></i>' + _('有线回程') + '</span><span><i class="wl"></i>' + _('无线回程') + '</span><span class="ztm-muted">' + _('点击节点展开终端') + '</span></div>' + svg
		: '<div class="ztm-empty">' + _('尚未发现子节点') + '</div>';

	Array.prototype.forEach.call(box.querySelectorAll('[data-topo-node]'), function (g) {
		g.addEventListener('click', function () {
			var key = g.getAttribute('data-topo-node');
			TOPO_OPEN = TOPO_OPEN === key ? '' : key;
			renderTopology(box);
		});
	});
}

/* ------------------------------------------------------------------ */
/* topology - wide / desktop (side-by-side)                           */
/* ------------------------------------------------------------------ */
function renderTopology(box) {
	if (isNarrowTopo()) { renderTopologyNarrow(box); return; }
	var view = topoView();
	var allNodes = view.children;
	var rootClients = view.root.clients || [];
	var cut = function (v, n) { var x = String(v || ''); return x.length > n ? x.slice(0, n - 1) + '…' : x; };

	// 按手绘图：主控在左上，第一个子节点与主控等高；主控终端面板在主控下方，
	// 其余子节点排在中间列，子节点终端面板在右侧，连线只用水平/垂直段。
	var W = 960;
	// 框宽缩到原来的 3/4；主节点框中线与固定不动的主控终端框中线对齐（x=169）。
	var rootX = 105, rootY = 58, rootW = 128, rootH = 58;
	var rootRight = rootX + rootW, rootCy = rootY + rootH / 2;
	// 主干放在主控终端面板右侧，子节点列整体右移；主控展开终端面板时
	// 不改动子节点纵坐标，右侧节点位置始终固定。
	// 主干交点左移 4 字符(24px)，子节点列左移 3 字符(18px)，两行：名称+终端数 / IP。
	var trunkX = 326, childX = 418, childW = 128, childH = 50;
	// 子节点终端框左移 6 字符(36px)；主控终端框(panelRootX)不动。
	// 主/子终端框统一宽度 270，保持一致。
	var detailX = 600, detailW = 270, panelRootW = 270;
	var panelRootX = (rootX + rootW / 2) - panelRootW / 2;
	var panelOf = function (title, clients, py, w, x) {
		var n = clients.length;
		return { title: title, clients: clients, py: py, w: w, x: x,
			h: Math.max(58, 60 + Math.max(0, n - 1) * 18) };
	};
	var rootOpen = TOPO_OPEN === '__root__';
	var rootPanel = rootOpen
		? panelOf(view.root.name, rootClients, rootY + rootH + 18, panelRootW, panelRootX)
		: null;
	// 子节点按 1905 父子关系排成树：一级直连主控，二级紧跟其父节点正下方。
	// 统一行距 rowStep，不再出现「第一个间距大、其余小」的不一致。
	var tree = topoTree(view);
	var childTop = rootY + (rootH - childH) / 2;
	var rowStep = childH + 22;   // 框高 + 固定上下留白，所有相邻节点间距一致
	var childY = function (i) { return childTop + i * rowStep; };
	var openIdx = -1;
	tree.forEach(function (e, i) {
		var n = e.node;
		if (TOPO_OPEN && TOPO_OPEN === (n.mac || ('node' + i))) openIdx = i;
	});
	var nodePanel = null;
	if (openIdx >= 0) {
		var on = tree[openIdx].node;
		// 所有子节点的终端面板都从第一个子节点面板的左上角展开，
		// 右侧空间被完整利用；面板 x/y 不随所点击节点的行位置变化。
		nodePanel = panelOf(nodeName(on), on.clients || [], childY(0) - 12, detailW, detailX);
	}
	var H = tree.length ? childY(tree.length - 1) + childH + 40 : 220;
	if (rootPanel) H = Math.max(H, rootPanel.py + rootPanel.h + 30);
	if (nodePanel) H = Math.max(H, nodePanel.py + nodePanel.h + 30);
	H = Math.max(H, 260);

	var svg = '<svg class="ztm-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet">';
	svg += '<defs><linearGradient id="ztmroot" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3b82f6"/><stop offset="1" stop-color="#1d4ed8"/></linearGradient></defs>';

	// 一级子节点：主控 → 竖直主干 → 水平接入（并联主干保留给直连节点）。
	// 二级及以下：父节点框底部 → 正下方子节点框顶部，一条竖直连接线；
	// 线的颜色沿用子节点自身回程介质：有线绿实线(.wd)、无线蓝虚线(.wl)。
	tree.forEach(function (e, i) {
		var n = e.node, cy = childY(i) + childH / 2, link = linkOf(n);
		if (e.parentIdx < 0) {
			svg += '<path class="ztm-line ' + link.cls + (n.online ? '' : ' off') + '" d="M' + rootRight + ' ' + rootCy + ' H' + trunkX + ' V' + cy + ' H' + childX + '" fill="none"/>';
			// 连线标签只写回程方式，不再写回程带宽。
			var label = cut(link.mode, 20);
			svg += '<g class="ztm-tag" transform="translate(' + ((trunkX + childX) / 2) + ',' + (cy - 14) + ')"><rect x="-32" y="-9" width="64" height="18" rx="9"/><text x="0" y="4" text-anchor="middle" class="ztm-tag-t ' + link.cls + '">' + esc(label) + '</text></g>';
		} else {
			var pcy = childY(e.parentIdx) + childH;   // 父框底部
			var ccy = childY(i);                       // 子框顶部（正下方）
			var vx = childX + childW / 2;              // 同一列，竖直连线
			// 一级↔二级的无线连线用密短线虚线（dense）。
			svg += '<path class="ztm-line ' + link.cls + (link.cls === 'wl' ? ' dense' : '') + (n.online ? '' : ' off') + '" d="M' + vx + ' ' + pcy + ' V' + ccy + '" fill="none"/>';
			var vlabel = cut(link.mode, 14);
			svg += '<g class="ztm-tag" transform="translate(' + (vx + 44) + ',' + ((pcy + ccy) / 2) + ')"><rect x="-26" y="-8" width="52" height="16" rx="8"/><text x="0" y="3" text-anchor="middle" class="ztm-tag-t ' + link.cls + '">' + esc(vlabel) + '</text></g>';
		}
	});

	// 展开节点到其终端面板的连接线
	if (rootPanel) svg += '<path class="ztm-line-term" d="M' + (rootX + rootW / 2) + ' ' + (rootY + rootH) + ' V' + rootPanel.py + '" fill="none"/>';
	if (nodePanel) {
		var ocy = childY(openIdx) + childH / 2;
		// 面板左上角固定，节点可能在它下方很远；先把线走到面板左侧，
		// 再垂直折到面板入口，最后水平接入，避免虚线悬空连不上。
		var bendX = detailX - 20, enterY = nodePanel.py + 16;
		svg += '<path class="ztm-line-term" d="M' + (childX + childW) + ' ' + ocy +
			' H' + bendX + ' V' + enterY + ' H' + detailX + '" fill="none"/>';
	}

	var panelSvg = function (p) {
		// 三列：名称 / IP / 接入方式（不再显示 MAC）。用像素宽度截断，避免长文本串列。
		// 终端框宽 270：IP右移2字符、接入方式相对前版左移1字符，腾出的左侧空间给名称；相邻列留 6px(1字符)。
		var nameX = 12, ipX = 122, modeX = 214;
		// 接入方式文字：只显示介质/频段/信号，不再显示接入带宽（与窄屏终端框一致）。
		var modeOf = function (c) { return clientModeText(c); };
		var out = '<g class="ztm-tp" transform="translate(' + p.x + ',' + p.py + ')">' +
			'<rect width="' + p.w + '" height="' + p.h + '" rx="8" class="ztm-tp-box"/>' +
			'<text x="10" y="17" class="ztm-tp-title">' + esc(fitText(p.title, p.w - 20)) + ' · ' + _('终端') + ' ' + p.clients.length + '</text>' +
			'<text x="' + nameX + '" y="34" class="ztm-tp-head">' + _('名称') + '</text>' +
			'<text x="' + ipX + '" y="34" class="ztm-tp-head">IP</text>' +
			'<text x="' + (modeX + (p.w - modeX - 10)/2) + '" y="34" text-anchor="middle" class="ztm-tp-head">' + _('接入方式') + '</text>';
		if (!p.clients.length) out += '<text x="12" y="52" class="ztm-tp-empty">' + _('暂无终端') + '</text>';
		p.clients.forEach(function (c, i) {
			var y = 50 + i * 18;
			var lt = String(c.link_type || '');
			var mcls = lt === 'wireless' ? ' wl' : lt === 'wired' ? ' wd' : '';
			out += '<text x="' + nameX + '" y="' + y + '" class="ztm-tp-name">' + esc(fitText(topoClientName(c), ipX - nameX - 6)) + '</text>' +
				'<text x="' + ipX + '" y="' + y + '" class="ztm-tp-ip">' + esc(fitText(c.ip || '', modeX - ipX - 6)) + '</text>' +
				'<text x="' + (modeX + (p.w - modeX - 10)/2) + '" y="' + y + '" text-anchor="middle" class="ztm-tp-mode' + mcls + '">' + esc(fitText(modeOf(c), p.w - modeX - 10)) + '</text>';
		});
		return out + '</g>';
	};
	if (rootPanel) svg += panelSvg(rootPanel);
	if (nodePanel) svg += panelSvg(nodePanel);

	var rootSel = rootOpen ? ' sel' : '';
	svg += '<g class="ztm-root' + rootSel + '" data-topo-node="__root__" transform="translate(' + rootX + ',' + rootY + ')">' +
		'<rect width="' + rootW + '" height="' + rootH + '" rx="9" fill="url(#ztmroot)"/>' +
		'<text x="11" y="19" class="ztm-tr-t">' + esc(fitText(view.root.name, 108)) + '</text>' +
		'<text x="11" y="34" class="ztm-tr-s">' + esc(view.root.ip || view.root.mac || '—') + '</text>' +
		'<text x="11" y="49" class="ztm-tr-m big">' + _('终端') + ' ' + rootClients.length + '</text></g>';

	tree.forEach(function (e, i) {
		var n = e.node;
		var cy = childY(i), key = n.mac || ('node' + i), sel = TOPO_OPEN === key ? ' sel' : '';
		var nClients = n.clients || [];
		var lvl = e.parentIdx < 0 ? ' lvl1' : ' lvl2';
		svg += '<g class="ztm-node' + lvl + (n.online ? '' : ' off') + sel + '" data-topo-node="' + esc(key) + '" transform="translate(' + childX + ',' + cy + ')">' +
			'<rect width="' + childW + '" height="' + childH + '" rx="8" class="ztm-tn-box"/>' +
			'<circle cx="11" cy="13" r="3.5" class="ztm-dot ' + (n.online ? ' on' : '') + '"/>' +
			'<text x="20" y="17" class="ztm-tn-name">' + esc(fitText(nodeName(n), 70)) + '</text>' +
			'<text x="' + (childW - 9) + '" y="17" text-anchor="end" class="ztm-tn-cnt">' + _('终端') + '</text>' +
			'<text x="11" y="38" class="ztm-tn-ip">' + esc(fitText(n.ip || n.mac || '—', 76)) + '</text>' +
			'<text x="' + (childW - 9) + '" y="38" text-anchor="end" class="ztm-tn-cnt num">' + nClients.length + '</text></g>';
	});
	svg += '</svg>';

	box.innerHTML = allNodes.length
		? '<div class="ztm-legend"><span><i class="wd"></i>' + _('有线回程') + '</span><span><i class="wl"></i>' + _('无线回程') + '</span><span class="ztm-muted">' + _('点击主控或子节点查看该节点下全部终端（名称 / IP / 接入方式）') + '</span></div>' + svg
		: '<div class="ztm-empty">' + _('尚未发现子节点') + '</div>';

	Array.prototype.forEach.call(box.querySelectorAll('[data-topo-node]'), function (g) {
		g.addEventListener('click', function () {
			var key = g.getAttribute('data-topo-node');
			TOPO_OPEN = TOPO_OPEN === key ? '' : key;
			renderTopology(box);
		});
	});
}

/* ------------------------------------------------------------------ */
/* pages                                                              */
/* ------------------------------------------------------------------ */
function renderOverview() {
	var s = ST.state || {};
	var wrap = E('div', { 'class': 'ztm-stack' });
	var hero = E('section', { 'class': 'ztm-hero' });
	var left = E('div', { 'class': 'ztm-hero-l' });
	var kpis = E('div', { 'class': 'ztm-kpis' });
	var nodes = s.nodes || [];
	var clients = (s.hosts || []).length;
	[
		[ _('在线节点'), nodes.filter(function (n) { return n.online; }).length + ' / ' + nodes.length ],
		[ _('终端总数'), String(clients) ],
		[ _('配置下发'), String(s.config_applied || 0) ]
	].forEach(function (k) {
		var d = E('div', { 'class': 'ztm-kpi' });
		d.appendChild(E('span', {}, k[0]));
		d.appendChild(E('b', {}, k[1]));
		kpis.appendChild(d);
	});
	left.appendChild(kpis);
	hero.appendChild(left);
	wrap.appendChild(hero);

	// 总览卡片：标题右侧一对切换按钮（组网拓扑 / 节点清单），默认组网拓扑。
	// 复用与标签栏一致的按钮风格；切换只重绘总览内容，不影响其它标签页。
	var seg = E('div', { 'class': 'ztm-subtabs' });
	[ [ 'topo', _('组网拓扑') ], [ 'nodes', _('节点清单') ] ].forEach(function (v) {
		var b = E('button', { 'type': 'button', 'class': 'ztm-subtab' + (OV_SUBVIEW === v[0] ? ' active' : ''), 'data-sub': v[0] }, v[1]);
		b.addEventListener('click', function () {
			OV_SUBVIEW = v[0];
			renderContent();
		});
		seg.appendChild(b);
	});
	var viewDesc = OV_SUBVIEW === 'topo'
		? ''
		: _('点击节点行展开 / 收回终端；终端旁可拉黑 / 封禁 / 踢出');
	// 卡片头直接放这两个按钮当标题（组网拓扑在左、节点清单在其右侧），不留空 h2。
	var viewCard = E('section', { 'class': 'ztm-card' });
	var viewHead = E('div', { 'class': 'ztm-card-head ztm-view-head' });
	viewHead.appendChild(seg);
	// 主/子模式按钮放到「节点清单」按钮右面，与子视图切换按钮同一行、右对齐
	var roleField = field(F('mesh_role', '', 'seg', {
		opts: [ [ 'master', _('主模式') ], [ 'agent', _('子模式') ] ]
	}), 'main.mesh_role');
	roleField.classList.add('ztm-role-field');
	viewHead.appendChild(roleField);
	viewCard.appendChild(viewHead);
	if (viewDesc) viewCard.appendChild(E('p', { 'class': 'ztm-desc' }, viewDesc));
	if (OV_SUBVIEW === 'topo') {
		var topoBox = E('div', { 'class': 'ztm-topo' });
		viewCard.appendChild(topoBox);
		wrap.appendChild(viewCard);
		renderTopology(topoBox);
	} else {
		viewCard.appendChild(buildNodeList());
		wrap.appendChild(viewCard);
	}
	return wrap;
}

// 节点清单列表本体：总览页「节点清单」子视图与「终端控制」标签页共用同一份实现。
function buildNodeList() {
	var list = E('div', { 'class': 'ztm-list' });
	// 与拓扑图共用同一份视图：master 时本机为根（主节点），
	// agent/slave 时真主控为根列在第一行，本机 OpenWrt 作为子节点列出。
	var view = topoView();
	var nodes = [ view.root ].concat(view.children);
	nodes.forEach(function (n, idx) {
		var isRoot = idx === 0;
		var mac = n.mac || '';
		var open = !!NODE_OPEN[mac];
		var row = E('div', { 'class': 'ztm-node-row' + (n.online ? '' : ' off') + (open ? ' expanded' : '') });
		var head = E('div', { 'class': 'ztm-node-head' });
		// 行首箭头 + 整行点击展开/收回终端
		head.appendChild(E('span', { 'class': 'ztm-caret' + (open ? ' open' : '') }, '▸'));
		var link = isRoot ? null : linkOf(n);
		// 块1：上=节点名称，下=节点性质
		var nb = E('div', { 'class': 'ztm-nb' });
		nb.appendChild(E('div', { 'class': 'ztm-nb-name' }, isRoot ? (n.name || nodeName(n)) : nodeName(n)));
		nb.appendChild(E('span', { 'class': 'ztm-chip ztm-nb-type ' + (isRoot ? 'role-root' : 'role-child') }, isRoot ? _('主节点') : _('子节点')));
		head.appendChild(nb);
		// 块2：上=IP + 在线状态，下=MAC
		var ib = E('div', { 'class': 'ztm-nb' });
		var ipLine = E('div', { 'class': 'ztm-nb-ipline' });
		ipLine.appendChild(E('span', { 'class': 'ztm-nb-ip' }, n.ip || '—'));
		ipLine.appendChild(E('span', { 'class': 'ztm-chip ' + (n.online ? 'ok' : 'bad') }, n.online ? _('在线') : _('离线')));
		ib.appendChild(ipLine);
		ib.appendChild(E('div', { 'class': 'ztm-nb-mac ztm-mono' }, mac));
		head.appendChild(ib);
		// 块3：上=终端数，下=回程方式
		var sb = E('div', { 'class': 'ztm-nb' });
		var top = E('div', { 'class': 'ztm-nb-top' });
		top.appendChild(E('span', { 'class': 'ztm-chip acc' }, (n.clients || []).length + ' ' + _('终端')));
		sb.appendChild(top);
		// 只显示回程方式（有线/无线），不显示带宽，也不显示「经某子节点 第N跳」。
		var bhText = isRoot ? _('本机') : (link.icon + ' ' + link.mode);
		sb.appendChild(E('div', { 'class': 'ztm-nb-bh ' + (link ? link.cls : '') }, bhText));
		head.appendChild(sb);
		// 主节点（本机或真主控）与本机 OpenWrt 都不提供开灯/重启/删除按钮：
		// 那些是“其余远端子节点”的操作，主控和本机不应被当作子节点管理。
		if (isRoot || n.isLocal) {
			// 仅展示，无远程操作按钮
		}
		// 开灯/关灯/重启只在线时可用，按钮深色文字与白底有足够对比
		else if (n.online) {
			head.appendChild(btn(_('开灯'), 'light', function (e) {
				e.stopPropagation();
				callLight(mac, true).then(function (r) { notify(null, E('p', {}, r.note || _('已开灯'))); });
			}));
			head.appendChild(btn(_('关灯'), 'light', function (e) {
				e.stopPropagation();
				callLight(mac, false).then(function (r) { notify(null, E('p', {}, r.note || _('已关灯'))); });
			}));
			head.appendChild(btn(_('重启'), 'bold', function (e) {
				e.stopPropagation();
				callReboot(mac).then(function (r) { notify(null, E('p', {}, r.note || _('已下发重启'))); });
			}));
		} else {
			// 离线节点只保留本地清理入口：从控制器状态和终端归属中移除。
			// 设备真正重新上线后仍会被 1905 自动发现，不是永久拉黑。
			head.appendChild(btn(_('删除节点'), 'danger', function (e) {
				e.stopPropagation();
				if (!window.confirm(_('确认从控制器中清理这个离线子节点？'))) return;
				callForget(mac).then(function (r) {
					notify(null, E('p', {}, r.note || _('已清理离线节点')));
					return reloadStatus();
				}).catch(function (err) {
					notify(null, E('p', {}, _('清理失败：%s').format(err.message || err)));
				});
			}));
		}
		head.addEventListener('click', function () {
			NODE_OPEN[mac] = !NODE_OPEN[mac];
			renderContent();
		});
		row.appendChild(head);
		if (open) {
			var cs = n.clients || [];
			if (!cs.length) row.appendChild(E('div', { 'class': 'ztm-empty small' }, _('该节点下暂无终端')));
			cs.forEach(function (c) {
				var cr = E('div', { 'class': 'ztm-client' });
				// 层级缩进：└ 前缀让终端相对子节点右移，体现从属关系
				cr.appendChild(E('span', { 'class': 'ztm-client-prefix' }, '└'));
				// 左列：上下为「终端名称 / MAC 地址」
				var idBox = E('div', { 'class': 'ztm-client-id' });
				idBox.appendChild(E('div', { 'class': 'ztm-client-name' }, c.name || _('未命名终端')));
				idBox.appendChild(E('div', { 'class': 'ztm-mono muted' }, c.mac || ''));
				cr.appendChild(idBox);
				// 右列紧跟着：上下为「IP 地址 / 接入方式」
				var lt = String(c.link_type || '');
				var modeText = clientModeText(c), modeCls;
				if (lt === 'wireless') modeCls = 'wl';
				else if (lt === 'wired') modeCls = 'wd';
				else modeCls = 'unk';
				var addrBox = E('div', { 'class': 'ztm-client-addr' });
				addrBox.appendChild(E('div', { 'class': 'ztm-client-ip' }, c.ip || '—'));
				addrBox.appendChild(E('div', { 'class': 'ztm-client-mode ' + modeCls }, modeText));
				cr.appendChild(addrBox);
				cr.appendChild(btn(_('拉黑'), 'light ztm-client-act-first', function () { addBlacklist(c.mac); }));
				cr.appendChild(btn(_('封禁'), 'light', function () { addClientBan(c.mac); }));
				cr.appendChild(btn(_('踢出'), 'light', function () { runClientAction(c.mac, 'kick'); }));
				row.appendChild(cr);
			});
		}
		list.appendChild(row);
	});
	if (!nodes.length) list.appendChild(E('div', { 'class': 'ztm-empty' }, _('尚未发现节点')));
	return list;
}

function buildNodeListCard() {
	var nodeCard = card(_('节点清单'), _('点击节点行展开 / 收回终端；终端旁可拉黑 / 封禁 / 踢出'));
	nodeCard.appendChild(buildNodeList());
	return nodeCard;
}

function renderDevices() {
	var wrap = E('div', { 'class': 'ztm-stack' });
	wrap.appendChild(buildNodeListCard());

	var aclCard = card(_('MAC 过滤名单'), _('“全部 Wi-Fi”覆盖主网络 / 访客 / 备用，不会阻断隐藏回程 SSID'));
	var aclPolicyRow = E('div', { 'class': 'ztm-acl-policy-row' });
	aclPolicyRow.appendChild(field(F('wifi_24g_acl_policy', '2.4G 策略', 'select', { opts: ACLP }), 'main.wifi_24g_acl_policy'));
	aclPolicyRow.appendChild(field(F('wifi_5g_acl_policy', '5G 策略', 'select', { opts: ACLP }), 'main.wifi_5g_acl_policy'));
	aclCard.appendChild(aclPolicyRow);
	(CFG.acl || []).forEach(function (x, i) {
		aclCard.appendChild(editRow(_('过滤规则') + ' #' + (i + 1), ACL_F, 'acl.' + i, function () {
			CFG.acl.splice(i, 1); renderContent(); markDirty();
		}));
	});
	aclCard.appendChild(btn('+ ' + _('添加规则'), '', function () {
		CFG.acl.push({ mac: '', name: '', band: '', bss: '', all_bss: '1' }); renderContent(); markDirty();
	}));
	wrap.appendChild(aclCard);

	var clientCard = card(_('封禁列表'), _('点终端行「封禁」会加入此列表；每条可单独设置时长（永久/1/10/60 分钟）和封禁范围：选「所有 BSSID」时 Rust 逐个真实 BSSID 下发，选某个 2.4G/5G BSSID 时只封该 BSS。保存并应用后生效；踢出请在「节点清单」终端行点击「踢出」'));
	var banOpts = [ [ '0', _('永久') ], [ '1', _('1 分钟') ], [ '10', _('10 分钟') ], [ '60', _('60 分钟') ] ];
	var scopeOpts = banScopeOpts();
	// 「节点清单」终端行上的「封禁」是即时下发（client_action_now），时长取这个
	// 全局值；封禁列表里每条自己的 minutes 只作用于保存并应用后的持久封禁。
	var banGlobal = E('div', { 'class': 'ztm-fields' });
	banGlobal.appendChild(field(F('ban_minutes', _('即时封禁时长'), 'select', { opts: banOpts }), 'main.ban_minutes'));
	clientCard.appendChild(banGlobal);
	(CFG.client || []).forEach(function (x, i) {
		clientCard.appendChild(editRow(_('封禁终端') + ' #' + (i + 1), [
			F('mac', _('终端 MAC'), 'text'),
			F('minutes', _('封禁时长'), 'select', { opts: banOpts }),
			F('bssid', _('封禁范围'), 'select', { opts: scopeOpts })
		], 'client.' + i, function () { CFG.client.splice(i, 1); renderContent(); markDirty(); }));
	});
	clientCard.appendChild(btn('+ ' + _('添加封禁终端'), '', function () {
		CFG.client.push({ mac: '', action: 'ban', minutes: '0', all_bss: '1', bssid: '__all__' }); renderContent(); markDirty();
	}));
	wrap.appendChild(clientCard);

	var aliasCard = card(_('节点别名'), _('仅影响界面显示'));
	(CFG.node || []).forEach(function (x, i) {
		aliasCard.appendChild(editRow(_('节点别名') + ' #' + (i + 1), [
			F('mac', _('节点 MAC'), 'text'), F('name', _('别名'), 'text')
		], 'node.' + i, function () { CFG.node.splice(i, 1); renderContent(); markDirty(); }));
	});
	aliasCard.appendChild(btn('+ ' + _('添加别名'), '', function () {
		CFG.node.push({ mac: '', name: '' }); renderContent(); markDirty();
	}));
	wrap.appendChild(aliasCard);
	return wrap;
}

function editRow(title, fields, prefix, onDelete, head) {
	var row = E('div', { 'class': 'ztm-edit-row' });
	var h = E('div', { 'class': 'ztm-edit-head' });
	h.appendChild(E('b', {}, title));
	if (head) h.appendChild(head);
	if (onDelete) h.appendChild(btn('✕', 'ghost rm', onDelete));
	row.appendChild(h);
	var body = E('div', { 'class': 'ztm-fields compact' });
	fields.forEach(function (f) { body.appendChild(field(f, prefix + '.' + f.k)); });
	row.appendChild(body);
	return row;
}

/* 行首紧凑开关：频段/槽位是固定标题，启用状态直接跟在后面 */
function rowToggle(path, label) {
	var v = getPath(path);
	var wrap = E('span', { 'class': 'ztm-row-toggle' });
	var cb = E('input', { 'type': 'checkbox' });
	cb.checked = v === true || v === 1 || v === '1';
	cb.addEventListener('change', function () { setPath(path, this.checked ? '1' : '0'); markDirty(); });
	wrap.appendChild(cb);
	if (label) wrap.appendChild(E('span', {}, label));
	return wrap;
}

function bssRow(x, i, meta) {
	var band = x.band === '5g' ? '5 GHz' : '2.4 GHz';
	var title = E('span', {}, [
		E('span', { 'class': 'ztm-band-tag' }, band),
		E('span', {}, meta.role + ' · ' + (x.ssid || _('未命名')))
	]);
	// 四个固定槽位不可删除，也不再提供“访客 / 备用”下拉；性质写在标题里。
	return editRow(title, meta.guest ? BSS_GUEST_F : BSS_F, 'bss.' + i, null);
}

function ensureBackhaul() {
	var idx = (CFG.bss || []).findIndex(function (x) { return x.band === '5g' && String(x.slot) === '3'; });
	if (idx >= 0) {
		// 旧配置缺这些字段时补默认：本机回程默认关、SSID 默认隐藏。
		var b = CFG.bss[idx];
		if (b.local_bh === undefined || b.local_bh === null || b.local_bh === '') b.local_bh = '0';
		if (b.hidden === undefined || b.hidden === null || b.hidden === '') b.hidden = '1';
		return idx;
	}
	var alHex = String(ST.state && ST.state.al_mac || '').replace(/[^0-9a-f]/gi, '');
	var ssid = 'CUC-Mesh' + (alHex.length >= 8 ? alHex.slice(-8).toUpperCase() : '');
	CFG.bss.push({ band: '5g', slot: '3', enabled: '1', ssid: ssid,
		key: String(CFG.main.wifi_24g_key || 'zte123456'), hidden: '1', security: 'psk-mixed',
		acl_policy: '', access_minutes: '0', force_wifi5: '0', local_bh: '0' });
	markDirty();
	return CFG.bss.length - 1;
}
function slotPreviewHtml() {
	var used = CFG.bss || [];
	var band = function (name, key) {
		var mainSsid = CFG.main['wifi_' + key + '_ssid'] || (key === '24g' ? 'ZTE-MESH-2.4G' : _('继承 2.4G'));
		var slot = function (n) {
			if (n === 0) return '<div class="ztm-slot main"><span>' + _('槽 0') + '</span><b>' + esc(mainSsid) + '</b><em>' + _('主网络') + '</em></div>';
			var hit = used.find(function (x) { return x.band === key && String(x.slot) === String(n); });
			if (hit) return '<div class="ztm-slot on"><span>' + _('槽') + ' ' + n + '</span><b>' + esc(hit.ssid) + '</b><em>' + (n === 1 ? _('访客') : _('备用')) + '</em></div>';
			return '<div class="ztm-slot off"><span>' + _('槽') + ' ' + n + '</span><b>—</b><em>' + _('未使用') + '</em></div>';
		};
		return '<div class="ztm-slot-band"><b>' + name + '</b><div class="ztm-slot-row">' + slot(0) + slot(1) + slot(2) + '</div></div>';
	};
	return '<div class="ztm-slots">' + band('2.4 GHz', '24g') + band('5 GHz', '5g') + '</div>';
}
function renderWifi() {
	var wrap = E('div', { 'class': 'ztm-stack' });
	// 标题后的开关：双频合一 + 本机 WiFi 接管（apply_local），横向排列。
	// apply_local=1 让 ztemeshd 重建本机 8 个 ztelocal 接口、本机也广播 mesh SSID；
	// =0 则本机 WiFi 保持系统自带配置不改。
	var headSwitches = E('div', { 'class': 'ztm-head-switches' });
	headSwitches.appendChild(field(F('wifi_dual_band_sync', _('双频合一'), 'bool'), 'main.wifi_dual_band_sync'));
	var applyLocalField = field(F('apply_local', _('本机 WiFi 接管'), 'bool'), 'main.apply_local');
	headSwitches.appendChild(applyLocalField);
	var mainCard = card(_('主 Wi-Fi'), null, headSwitches);
	// 2.4G 排在 5G 上方；5G 名称后缀已取消，SSID 可直接填写
	[ [ '24g', '2.4 GHz' ], [ '5g', '5 GHz' ] ].forEach(function (b) {
		var bandRow = E('div', { 'class': 'ztm-wifi-band' });
		bandRow.appendChild(E('b', {}, b[1]));
		var row = E('div', { 'class': 'ztm-fields wifi-row' });
		wifiFields(b[0]).forEach(function (f) { row.appendChild(field(f, 'main.' + f.k)); });
		bandRow.appendChild(row);
		mainCard.appendChild(bandRow);
	});
	// 5G 名称后缀已取消，SSID 直接在各自频段行填写。
	wrap.appendChild(mainCard);

	var bi = ensureBackhaul();
	// 本机回程开关放到标题右侧（与“主 Wi-Fi”后面的双频合一 / 本机 WiFi 接管一致），
	// 只影响本机是否创建 5GHz 槽 3 热点，不影响 M2 下发。
	var bhHeadSwitches = E('div', { 'class': 'ztm-head-switches' });
	var localBhField = field(F('local_bh', _('本机回程'), 'bool'), 'bss.' + bi + '.local_bh');
	bhHeadSwitches.appendChild(localBhField);
	// 联动：本机回程依赖「本机 WiFi 接管」——接管未勾时回程不可勾、且勾会被清掉。
	var applyCb = applyLocalField.querySelector('input[type=checkbox]');
	var bhCb = localBhField.querySelector('input[type=checkbox]');
	var bhPath = 'bss.' + bi + '.local_bh';
	function syncLocalBh() {
		var canBh = applyCb && applyCb.checked;
		if (bhCb) bhCb.disabled = !canBh;
		localBhField.classList.toggle('bh-disabled', !canBh);
		if (!canBh && bhCb && bhCb.checked) {
			bhCb.checked = false;
			setPath(bhPath, '0');
			markDirty();
		}
	}
	if (applyCb) applyCb.addEventListener('change', syncLocalBh);
	syncLocalBh();
	var bhCard = card(_('无线回程槽（独立配置）'), _('5GHz 槽 3 · 隐藏 SSID · 不参与 MAC 过滤'), bhHeadSwitches);
	var bh = E('div', { 'class': 'ztm-fields compact' });
	[
		F('enabled', _('启用'), 'bool', { cmp: true, w: 56 }),
		F('hidden', _('隐藏 SSID'), 'bool', { cmp: true, w: 66 }),
		F('ssid', _('回程 SSID'), 'text', { w: 148 }),
		F('key', _('回程密码'), 'text', { w: 148 }),
		F('security', _('加密'), 'select', { opts: SEC, w: 132 })
	].forEach(function (f) { bh.appendChild(field(f, 'bss.' + bi + '.' + f.k)); });
	bhCard.appendChild(bh);
	var bhHint = E('div', { 'class': 'ztm-hint' },
		_('隐藏 SSID 默认勾选。标题右侧“本机回程”勾选则本机也创建该回程热点；不勾选则只把配置下发给子节点、本机不建。'));
	bhCard.appendChild(bhHint);
	wrap.appendChild(bhCard);

	var guestCard = collapsibleCard(_('访客 / 备用网络（槽 1–2）'),
		_('固定四个槽位：2.4G 备用 / 访客、5G 备用 / 访客；槽位性质写在标题里，5G 槽 3 是无线回程，在上方单独配置'),
		GUEST_SLOTS_OPEN);
	var guestBody = guestCard.querySelector('.ztm-card-body');
	FIXED_BSS.forEach(function (f) {
		var i = (CFG.bss || []).findIndex(function (x) {
			return x.band === f.band && String(x.slot) === f.slot;
		});
		if (i >= 0) guestBody.appendChild(bssRow(CFG.bss[i], i, f));
	});
	wrap.appendChild(guestCard);
	// 频段引导与漫游、定时关闭 Wi-Fi 统一挪到 WiFi 配置页最下方。
	wrap.appendChild(renderPolicyCard());
	wrap.appendChild(renderTimerCard());
	return wrap;
}

function renderPolicyCard() {
	var policy = card(_('频段引导与漫游'));
	var grid = E('div', { 'class': 'ztm-policy-grid' });
	var policyFields = {};
	function col(title, headList, list) {
		var c = E('div', { 'class': 'ztm-policy-col' });
		// 标题与开关同行：标题在左，开关紧跟在右。
		var head = E('div', { 'class': 'ztm-policy-head' });
		head.appendChild(E('span', { 'class': 'ztm-policy-title' }, title));
		function addField(f, into) {
			var el = field(f, 'main.' + f.k);
			policyFields[f.k] = el;
			into.appendChild(el);
		}
		headList.forEach(function (f) { addField(f, head); });
		c.appendChild(head);
		var body = E('div', { 'class': 'ztm-policy-fields' });
		list.forEach(function (f) { addField(f, body); });
		c.appendChild(body);
		return c;
	}
	grid.appendChild(col(_('频段引导'), STEER_HEAD, STEER_POLICY));
	grid.appendChild(col(_('无缝漫游'), ROAM_HEAD, ROAM_POLICY));
	policy.appendChild(grid);
	var steerHint = E('p', { 'class': 'ztm-hint', style: 'margin:4px 0 0' }, _('开启 MLO 后才能启用频段引导（下发条件：频段引导且 MLO）。'));
	policy.appendChild(steerHint);
	var mloCb = policyFields.mlo_enable.querySelector('input');
	var steerCb = policyFields.band_steer.querySelector('input');
	var steerNum = [ 'band_steer_rssi_24g', 'band_steer_rssi_5g' ];
	function updateSteerUI() {
		var mlo = !!mloCb.checked;
		steerCb.disabled = !mlo;
		policyFields.band_steer.classList.toggle('bh-disabled', !mlo);
		if (!mlo && steerCb.checked) {
			steerCb.checked = false;
			setPath('main.band_steer', '0');
			markDirty();
		}
		steerNum.forEach(function (k) {
			var inp = policyFields[k].querySelector('input');
			if (inp) inp.disabled = !mlo;
			policyFields[k].classList.toggle('bh-disabled', !mlo);
		});
		steerHint.style.display = mlo ? 'none' : '';
	}
	mloCb.addEventListener('change', updateSteerUI);
	updateSteerUI();
	return policy;
}

function renderTimerCard() {
	var timers = card(_('定时关闭 Wi-Fi'), _('到点关闭、到点恢复；跨零点自动顺延'));
	(CFG.timer || []).forEach(function (x, i) {
		timers.appendChild(editRow(_('定时窗口') + ' #' + (i + 1), TIMER_F, 'timer.' + i, function () {
			CFG.timer.splice(i, 1); renderContent(); markDirty();
		}));
	});
	timers.appendChild(btn('+ ' + _('添加定时窗口'), '', function () {
		CFG.timer.push({ start: '23:00', end: '07:00', days: 'mon tue wed thu fri sat sun', scope: 'all' });
		renderContent(); markDirty();
	}));
	return timers;
}

function renderAdvanced() {
	var wrap = E('div', { 'class': 'ztm-stack' });
	// 「兼容原厂 Mesh」紧跟卡片标题（标题右侧开关）。
	var headSw = E('div', { 'class': 'ztm-head-switches' });
	headSw.appendChild(field(F('mesh_compatible', _('兼容原厂 Mesh'), 'bool'), 'main.mesh_compatible'));
	var ctrl = card(_('IEEE 1905.1 参数'), _('控制器身份与诊断通道'), headSw);
	CTRL.forEach(function (f) { ctrl.appendChild(field(f, 'main.' + f.k)); });
	wrap.appendChild(ctrl);
	return wrap;
}

/* ------------------------------------------------------------------ */
/* 封禁范围下拉：第一项「所有 BSSID」；其后按节点名称排序，每个节点内部
   先 2.4G 再 5G（子节点1 2.4G、子节点1 5G、子节点2 2.4G、子节点2 5G…）。
   数据源是状态接口里每个节点的 bss_detail（Rust 从 0x8013/0x8008 学到），
   因此这里列出的就是 Rust 能定向下发的真实 BSSID。 */
function banScopeOpts() {
	var opts = [ [ '__all__', _('所有 SSID（逐 BSSID 下发）') ] ];
	// 5G slot 3 是 mesh 回程 BSS：封禁它等于切断到该子节点的控制面，
	// 所以下拉里不列出它，Rust 侧「所有 SSID」下发也会跳过它。
	var bh = (CFG.bss || []).find(function (x) {
		return String(x.slot) === '3' && String(x.band) === '5g';
	});
	var bhSsid = bh ? String(bh.ssid || '') : '';
	sortedNodes().forEach(function (n) {
		if (n.online === false) return;
		var groups = { '24': [], '5': [] };
		(n.bss_detail || []).forEach(function (b) {
			if (!b.bssid) return;
			if (bhSsid && String(b.ssid || '') === bhSsid) return;
			// `devmac` 里装的是 radio ID（"MAP24G"），名字有误导；后端现在同时给
			// `radio`，这里优先用它，旧字段只作为老版本后端的兜底。
			var rid = String(b.radio || b.devmac || '');
			var is24 = /24G|2\.4/i.test(rid) ||
				String(b.band || '').indexOf('24') >= 0;
			var label = nodeName(n) + ' · ' + (is24 ? '2.4G' : '5G') + ' · ' +
				(b.ssid || rid || _('未命名')) + ' (' + b.bssid + ')';
			groups[is24 ? '24' : '5'].push([ b.bssid, label ]);
		});
		opts = opts.concat(groups['24'], groups['5']);
	});
	// 已保存但当前没上报的 BSSID（节点离线/刚重启）仍要显示在下拉里，
	// 否则 select 会显示空白，用户一保存就把原值改掉。
	(CFG.client || []).forEach(function (x) {
		var v = String(x.bssid || '');
		if (!v || v === '__all__') return;
		if (!opts.some(function (o) { return String(o[0]) === v; }))
			opts.push([ v, v + ' ' + _('（当前未上报）') ]);
	});
	return opts;
}

/* quick actions                                                      */
/* ------------------------------------------------------------------ */
function addBlacklist(mac) {
	if (!mac) return;
	var dup = (CFG.acl || []).some(function (r) { return String(r.mac || '').toLowerCase() === String(mac).toLowerCase() && r.all_bss === '1'; });
	if (dup) { notify(null, E('p', {}, _('该终端已在全部 Wi-Fi 黑名单中'))); return; }
	CFG.acl.push({ mac: mac, name: 'blacklist-' + String(mac).replace(/:/g, '').slice(-6),
		band: '', bss: '', all_bss: '1' });
	CFG.main.wifi_24g_acl_policy = 'ban';
	CFG.main.wifi_5g_acl_policy = 'ban';
	(CFG.bss || []).forEach(function (b) { if (String(b.slot) !== '3') b.acl_policy = 'ban'; });
	markDirty();
	renderContent();
	notify(null, E('p', {}, _('已拉黑，保存后在所有前台 Wi-Fi 生效')));
}
// 终端行「封禁」按钮：不即时下发，改为加入「封禁列表」（CFG.client），
// 与手动添加的规则一样，点「保存并应用」后由 apply() 统一下发 0x8016。
function addClientBan(mac) {
	if (!mac) return;
	var dup = (CFG.client || []).some(function (r) {
		return String(r.mac || '').toLowerCase() === String(mac).toLowerCase() && r.action === 'ban';
	});
	if (dup) { notify(null, E('p', {}, _('该终端已在封禁列表中'))); return; }
	// 默认「所有 BSSID」：ZTE 设备忽略广播 BSSID 的 0x8016，必须逐 BSSID 下发。
	// 若只想封某个 SSID，在封禁列表的「封禁范围」下拉里改成具体 BSSID。
	CFG.client.push({ mac: mac, action: 'ban', minutes: '0', all_bss: '1', bssid: '__all__' });
	markDirty();
	renderContent();
	notify(null, E('p', {}, _('已加入封禁列表（默认永久、所有 SSID 逐 BSSID 下发），可在封禁列表改时长或改为单个 BSSID，点击「保存并应用」后生效')));
}
// 终端行「踢出」按钮：立即下发 0x8014，不写 UCI、不入列表，无需点保存。
// 踢出的唯一入口就是“节点清单 → 节点 → 终端行 → 踢出”。
function runClientAction(mac, action) {
	if (!mac) return;
	return callClientAction(mac, action).then(function (res) {
		var r = res && res.result !== undefined ? res.result : (res && res.note ? 0 : -1);
		if (r !== 0) {
			notify(null, E('p', {}, _('踢出失败：%s').format((res && res.note) || r)));
			return;
		}
		notify(null, E('p', {}, _('踢出已立即执行：%s').format((res && res.note) || '')));
		return reloadStatus();
	}).catch(function (e) {
		notify(null, E('p', {}, _('踢出失败：%s').format(e && e.message || e)));
	});
}

/* ------------------------------------------------------------------ */
/* shell                                                              */
/* ------------------------------------------------------------------ */
function renderContent() {
	if (!CONTENT) return;
	if (HEAD_STATUS) HEAD_STATUS.textContent = headStatusText();
	CONTENT.innerHTML = '';
	if (TAB === 'overview') CONTENT.appendChild(renderOverview());
	else if (TAB === 'devices') CONTENT.appendChild(renderDevices());
	else if (TAB === 'wifi') CONTENT.appendChild(renderWifi());
	else CONTENT.appendChild(renderAdvanced());
}
function styleText() {
	return [
		'.ztm{display:flex;flex-direction:column;gap:11px;padding:12px 16px 70px;width:100%;max-width:1120px;margin:0 auto}',
		'.ztm-content,.ztm-stack{width:100%;min-width:0}',
		'.ztm-card{width:100%;min-width:0;overflow:hidden}',
		'.ztm *{box-sizing:border-box}',
		'.ztm-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:var(--background-color-secondary,#f5f6f8);border:1px solid var(--border-color,#d1d5db);border-radius:10px;padding:10px 14px;margin-bottom:10px}',
		'.ztm-head h1{font-size:15px;margin:0;font-weight:700}',
		'.ztm-brand{display:flex;flex-direction:column;gap:2px}',
		'.ztm-brand-status{font-size:11px;color:var(--muted-color,#6b7280)}',
		'.ztm-head .ztm-field{flex:0 0 auto;min-width:0;flex-direction:row;align-items:center;gap:6px;white-space:nowrap}',
		'.ztm-head .ztm-field>label{order:0;font-size:11px;color:var(--fg-color,#1f2937)}',
		'.ztm-head .ztm-field input{order:1}',
		'.ztm-spacer{flex:1}',
		'.ztm-tabs{display:flex;gap:8px;flex-wrap:wrap;margin:2px 0 6px}',
		'.ztm-tab{box-sizing:border-box;width:96px;flex:0 0 auto;text-align:center;white-space:nowrap;padding:6px 8px;cursor:pointer;border:1px solid var(--border-color,#d1d5db);border-radius:6px;background:var(--bg-color,#fff);color:var(--fg-color,#1f2937);font-size:12px;line-height:1.4}',
		'.ztm-tab:hover{border-color:#93c5fd;color:#2563eb}',
		'.ztm-tab.active{background:#2563eb;border-color:#2563eb;color:#fff;font-weight:700}',
		'.ztm-tab.active:hover{color:#fff}',
		'.ztm-subtabs{display:flex;gap:6px}',
		'.ztm-subtab{padding:4px 11px;cursor:pointer;border:1px solid var(--border-color,#d1d5db);border-radius:6px;background:var(--bg-color,#fff);color:var(--fg-color,#1f2937);font-size:11.5px;line-height:1.4}',
		'.ztm-subtab:hover{border-color:#93c5fd;color:#2563eb}',
		'.ztm-subtab.active{background:#2563eb;border-color:#2563eb;color:#fff;font-weight:700}',
		'.ztm-subtab.active:hover{color:#fff}',
		'.ztm-stack{display:flex;flex-direction:column;gap:11px}',
		'.ztm-card{background:var(--card-bg,#fff);border:1px solid var(--border-color,#d1d5db);border-radius:10px;padding:12px 14px}',
		'.ztm-card-head{display:flex;align-items:center;gap:12px;min-height:20px}',
		'.ztm-card h2{font-size:13.5px;margin:0 0 3px;font-weight:700}',
		'.ztm-collapse-title{cursor:pointer;user-select:none}',
		'.ztm-collapse-title:before{content:"▾";display:inline-block;margin-right:6px;color:var(--muted-color,#6b7280);font-size:11px}',
		'.ztm-card.ztm-collapsed .ztm-collapse-title:before{content:"▸"}',
		'.ztm-card.ztm-collapsed .ztm-card-body{display:none}',
		// 标题后的开关（双频合一 / 本机 WiFi 接管）横向排列，字在左、勾选在右，垂直居中
		'.ztm-head-switches{display:flex;flex-wrap:wrap;align-items:center;gap:14px}',
		'.ztm-card-head .ztm-field{flex:0 0 auto;min-width:0;flex-direction:row;align-items:center;justify-content:flex-start;gap:6px;white-space:nowrap}',
		'.ztm-card-head .ztm-field>label{order:0;flex:0 0 auto;display:inline-block;font-size:11px;color:var(--fg-color,#1f2937);white-space:nowrap}',
		'.ztm-card-head .ztm-field input{order:1}',
		'.ztm-desc{font-size:11.5px;color:var(--muted-color,#6b7280);margin:0 0 9px}',
		'.ztm-view-head{margin-bottom:12px}',
		'.ztm-role-field{margin-left:auto}',
		'.ztm-hero{display:block}',
		'.ztm-hero-title-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap}',
		'.ztm-hero-title-row .ztm-field{flex:0 0 auto;min-width:0}',
		'.ztm-hero-title-row .ztm-field>label{display:none}',
		'.ztm-hero h1{font-size:18px;margin:0 0 4px}',
		'.ztm-kpis{display:flex;gap:7px;flex-wrap:wrap}',
		'.ztm-kpi{background:var(--card-bg,#fff);border:1px solid var(--border-color,#d1d5db);border-radius:8px;padding:8px 10px;display:flex;flex-direction:column;gap:2px;flex:1 1 0;min-width:0}',
		'.ztm-kpi span{font-size:10px;color:var(--muted-color,#6b7280)}',
		'.ztm-kpi b{font-size:16px;font-variant-numeric:tabular-nums;white-space:nowrap}',
		'.ztm-kpi-role{justify-content:center;flex:1.6 1 0}',
		'.ztm-kpi-role .ztm-field{min-width:0;flex:1 1 auto;gap:3px}',
		'.ztm-kpi-role .ztm-field>label{display:none}',
		'@media(max-width:900px){.ztm{gap:6px;padding-top:8px}.ztm-head{margin-bottom:0;padding:7px 12px}.ztm-tabs{margin:0 0 3px}.ztm-tab{flex:1 1 0;width:auto;padding:6px 2px}.ztm-stack{gap:6px}.ztm-card{padding:9px 12px}.ztm-kpi{padding:6px 9px}.ztm-kpi{flex:1 1 calc(33.333% - 5px)}}',
		'.ztm-field{display:flex;flex-direction:column;gap:3px;min-width:104px;flex:0 0 132px}',
		'.ztm-field.wide{flex:1 1 200px}',
		'.ztm-field>label{font-size:10.5px;color:var(--muted-color,#6b7280);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
		'.ztm-field input[type=text],.ztm-field input[type=password],.ztm-field input[type=number],.ztm-field select{width:100%;padding:5px 8px;border:1px solid var(--border-color,#d1d5db);border-radius:6px;background:var(--bg-color,#fff);color:var(--fg-color,#1f2937);font-size:11.5px;min-height:30px}',
		// 功率 / 访客限时手工填写，去掉数字上下箭头
		'.ztm-field input[type=number]{appearance:textfield;-moz-appearance:textfield}',
		'.ztm-field input[type=number]::-webkit-inner-spin-button,.ztm-field input[type=number]::-webkit-outer-spin-button{-webkit-appearance:none;appearance:none;margin:0}',
		'.ztm-field.bool{flex-direction:row;align-items:center;justify-content:center;gap:6px}',
		'.ztm-field.bool>label{order:2;color:var(--fg-color,#1f2937);font-size:11px;white-space:normal;display:flex;align-items:center;min-height:20px}',
		'.ztm-field.bool input{order:1}',
		'.ztm-field input[type=checkbox]{width:17px;height:17px;flex:0 0 17px;margin:0;accent-color:#2563eb;cursor:pointer;vertical-align:middle}',
		'.ztm-field.bh-disabled{opacity:.5}',
		'.ztm-field.bh-disabled input{pointer-events:none}',
		'.ztm-field.bh-disabled input[type=checkbox]{cursor:not-allowed}',
		'.ztm-field.bh-disabled input[type=number]{cursor:not-allowed}',
		// 密码框右侧内嵌眼睛按钮（系统样式）
		'.ztm-pw{position:relative;display:flex;align-items:center;width:100%;flex:1 1 auto;min-width:0}',
		'.ztm-pw input{padding-right:28px !important}',
		'.ztm-pw-btn{position:absolute;right:2px;top:50%;transform:translateY(-50%);display:flex;align-items:center;justify-content:center;width:26px;height:26px;padding:0;border:0;border-radius:5px;background:transparent;color:var(--muted-color,#6b7280);cursor:pointer;line-height:0}',
		'.ztm-pw-btn:hover{color:#2563eb;background:rgba(37,99,235,.08)}',
		'.ztm-pw-btn svg{display:block;width:16px;height:16px}',
		// 频段引导 / 漫游左右结构
		'.ztm-policy-grid{display:flex;gap:10px 18px;align-items:flex-start}',
		'.ztm-policy-col{flex:1 1 0;min-width:0}',
		'.ztm-policy-col+.ztm-policy-col{border-left:1px solid var(--border-color,#d1d5db);padding-left:16px}',
		'.ztm-policy-head{display:flex;align-items:center;gap:0 10px;flex-wrap:wrap;margin:0 0 6px}',
		'.ztm-policy-title{font-size:11px;font-weight:700;color:#2563eb;margin:0;white-space:nowrap}',
		'.ztm-policy-head .ztm-field{flex:0 0 auto;min-width:auto;margin:0}',
		'.ztm-policy-head .ztm-field.bool{gap:4px}',
		// 复选框标签单行不折行；「启用 MLO」与「启用频段引导」间距约 2 个字符
		'.ztm-policy-head .ztm-field.bool>label{font-size:11px;color:var(--fg-color,#1f2937);white-space:nowrap;overflow:visible;text-overflow:clip}',
		'.ztm-policy-head .ztm-field.bool+.ztm-field.bool{margin-left:12px}',
		'.ztm-policy-fields{display:flex;gap:6px;flex-wrap:wrap;align-items:flex-start}',
		'.ztm-policy-fields .ztm-field{flex:0 0 auto;min-width:0}',
		'@media(max-width:640px){.ztm-policy-grid{flex-direction:column;gap:10px}.ztm-policy-col+.ztm-policy-col{border-left:0;padding-left:0;border-top:1px solid var(--border-color,#d1d5db);padding-top:8px}}',
		// 上下结构：字在上、勾选在下（启用 / 隐藏 SSID / 全部 Wi-Fi），字与勾选水平垂直都居中
		'.ztm-field.cmp{flex-direction:column;align-items:center;justify-content:center;text-align:center;gap:3px}',
		'.ztm-field.cmp.bool>label{order:0;font-size:10.5px;line-height:1.2;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;display:block;min-height:auto}',
		// 勾选框与同行选择框控件中线对齐：实测上外边距 10.9px 时偏差为 0
		'.ztm-field.cmp.bool input{order:1;display:block;margin:10.9px auto 6.5px;box-sizing:content-box}',
		'.ztm-wifi-band{display:flex;flex-direction:column;gap:2px;margin-top:5px}',
		'.ztm-wifi-band>b{font-size:11px;color:#2563eb}',
		'.ztm-hint{font-size:9.5px;color:var(--muted-color,#6b7280)}',
		'.ztm-seg{display:flex;gap:6px;flex-wrap:wrap}',
		'.ztm-seg button{padding:4px 8px;border:1px solid var(--border-color,#d1d5db);background:transparent;border-radius:6px;cursor:pointer;font-size:10.5px;color:inherit}',
		'.ztm-seg button.on{background:#2563eb;border-color:#2563eb;color:#fff}',
		'.ztm-fields{display:flex;gap:6px;flex-wrap:wrap;align-items:flex-start}',
		'.ztm-fields.compact{overflow-x:auto;flex-wrap:nowrap;padding-bottom:3px}',
		// MAC 过滤名单：2.4G 策略与 5G 策略并排一行（左 2.4G、右 5G）
		'.ztm-acl-policy-row{display:flex;gap:12px;flex-wrap:nowrap;align-items:flex-end;margin-bottom:9px}',
		'.ztm-acl-policy-row .ztm-field{flex:1 1 0;min-width:0}',
		'@media(max-width:640px){.ztm-acl-policy-row{flex-wrap:wrap}}',
		'.wifi-row{display:flex;gap:6px;overflow-x:auto;padding:5px 0;border-bottom:1px solid var(--border-color,#d1d5db);flex-wrap:nowrap}',
		'.wifi-row:last-child{border-bottom:0}',
		'.ztm-btn{padding:5px 9px;border:1px solid var(--border-color,#d1d5db);border-radius:6px;background:var(--bg-color,#fff);color:var(--fg-color,#1f2937);cursor:pointer;font-size:11px}',
		'.ztm-btn.primary{background:#2563eb;border-color:#2563eb;color:#fff}',
		'.ztm-btn.danger{color:#b91c1c;border-color:#dc2626;background:#fef2f2;font-weight:700}',
		'.ztm-btn.bold{color:#111827;font-weight:700;border-color:#9ca3af}',
		'.ztm-btn.light{color:#1d4ed8;border-color:#93c5fd;background:#eff6ff;font-weight:600}',
		'.ztm-btn.ghost{background:transparent}',
		'.ztm-btn.rm{padding:2px 6px}',
		'.ztm-edit-row{border:1px solid var(--border-color,#d1d5db);border-radius:8px;padding:7px 9px;margin:6px 0;background:var(--bg-color,#fff)}',
		'.ztm-edit-head{display:flex;align-items:center;gap:8px;margin-bottom:5px;font-size:11.5px}',
		'.ztm-edit-head>b{margin-right:auto;font-weight:650;display:inline-flex;align-items:center;gap:5px;min-width:0}',
		'.ztm-row-toggle{display:inline-flex;align-items:center;gap:5px;white-space:nowrap;color:var(--muted-color,#6b7280)}',
		'.ztm-band-tag{display:inline-block;font-size:10px;padding:1px 6px;border-radius:5px;background:rgba(37,99,235,.10);color:#2563eb;margin-right:4px}',
		'.ztm-add-bar{display:flex;gap:7px;flex-wrap:wrap;margin-top:8px}',
		'.ztm-list{display:flex;flex-direction:column;gap:7px}',
		'.ztm-node-row{border:1px solid var(--border-color,#d1d5db);border-radius:8px;overflow:hidden}',
		'.ztm-node-row.off{opacity:.65}',
		'.ztm-node-row.expanded{border-color:#2563eb;box-shadow:0 0 0 1px #2563eb}',
		'.ztm-node-row{margin-bottom:0}',
		'.ztm-node-head{display:flex;align-items:center;gap:7px;flex-wrap:wrap;padding:7px 10px;background:var(--bg-color,#f9fafb);font-size:11.5px;cursor:pointer}',
		'.ztm-node-head:hover{background:rgba(37,99,235,.06)}',
		'.ztm-nb{display:flex;flex-direction:column;justify-content:flex-end;gap:0;flex:0 0 auto;height:34px}',
		'.ztm-nb>*{height:17px;line-height:17px;white-space:nowrap}',
		'.ztm-nb-name{font-weight:600;color:var(--fg-color,#1f2937)}',
		'.ztm-nb-sub{font-size:11px;color:var(--muted-color,#6b7280)}',
		'.ztm-nb-ip{color:var(--fg-color,#1f2937)}',
		'.ztm-nb-ipline{display:flex;align-items:center;gap:6px;white-space:nowrap}',
		'.ztm-nb-ipline .ztm-chip{padding:0 6px;line-height:14px;font-size:9.5px}',
		'.ztm-nb-mac{font-size:11px}',
		'.ztm-nb-top{display:flex;gap:4px;align-items:center}',
		'.ztm-nb-top .ztm-chip{padding:0 6px;line-height:15px}',
		'.ztm-nb-bh{font-size:11px;color:var(--muted-color,#6b7280)}',
		'.ztm-nb-bh.wd{color:#059669}.ztm-nb-bh.wl{color:#2563eb}',
		'.ztm-caret{color:#6b7280;font-size:12px;transition:transform .15s;flex:0 0 10px}',
		'.ztm-caret.open{transform:rotate(90deg)}',
		'.ztm-node-head .ztm-btn{margin-left:auto}',
		'.ztm-node-head .ztm-btn~.ztm-btn{margin-left:0}',
		'.ztm-client{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:5px 10px 5px 34px;border-top:1px solid var(--border-color,#d1d5db);font-size:11px;background:rgba(37,99,235,.03)}',
		'.ztm-client-prefix{color:#93c5fd;font-weight:700;flex:0 0 12px}',
		'.ztm-client-name{font-weight:600;color:var(--fg-color,#1f2937);max-width:107px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
		'.ztm-client-id,.ztm-client-addr{display:flex;flex-direction:column;line-height:1.3;flex:0 0 auto}',
		'.ztm-client-addr{margin-left:-2px;min-width:88px}',
		// 终端行三按钮右对齐：首个按钮 auto 左边距，把整组推到行尾
		'.ztm-client-act-first{margin-left:auto}',
		// 窄屏：三个按钮紧贴 IP/接入方式上下组合（抵消容器 gap:8px）；宽屏保留正常间距
		'@media(max-width:900px){.ztm-client-addr{margin-right:-8px}}',
		'.ztm-client-mode{font-size:10px;color:var(--muted-color,#6b7280)}',
		'.ztm-client-mode.wl{color:#2563eb}.ztm-client-mode.wd{color:#059669}',
		'.ztm-client-ip{color:var(--fg-color,#1f2937)}',
		'.ztm-mono{font-family:Consolas,"Liberation Mono","DejaVu Sans Mono","Courier New",monospace;font-size:10.5px;color:var(--muted-color,#6b7280);font-variant-ligatures:none}',
		'.ztm-muted,.muted{color:var(--muted-color,#6b7280)}',
		'.ztm-chip{font-size:10px;padding:2px 7px;border-radius:99px;border:1px solid var(--border-color,#d1d5db);color:var(--muted-color,#6b7280)}',
		'.ztm-chip.wd{color:#059669;border-color:#a7f3d0}.ztm-chip.wl{color:#2563eb;border-color:#bfdbfe}',
		'.ztm-chip.ok{color:#059669;border-color:#a7f3d0}.ztm-chip.bad{color:#dc2626;border-color:#fecaca}',
		'.ztm-chip.acc{color:#2563eb;border-color:#bfdbfe;background:rgba(37,99,235,.06)}',
		'.ztm-nb .ztm-nb-type{height:16px;line-height:14px;padding:0 7px;align-self:flex-start;font-size:10px;font-weight:600}',
		'.ztm-chip.role-root{color:#fff;border-color:#1d4ed8;background:linear-gradient(135deg,#3b82f6,#1d4ed8)}',
		'.ztm-chip.role-child{color:#059669;border-color:#a7f3d0;background:rgba(5,150,105,.08)}',
		'.ztm-empty{padding:18px;text-align:center;color:var(--muted-color,#6b7280);font-size:12px}',
		'.ztm-empty.small{padding:8px;font-size:11px}',
		'.ztm-topo{border:0;border-radius:0;padding:0;background:transparent;overflow:hidden}',
		'.ztm-legend{display:flex;gap:11px;flex-wrap:wrap;font-size:10px;color:var(--muted-color,#6b7280);margin-bottom:5px}',
		'.ztm-legend i{display:inline-block;width:18px;height:3px;border-radius:2px;margin-right:5px;vertical-align:middle}',
		'.ztm-legend i.wd{background:#059669}.ztm-legend i.wl{background:#2563eb}',
		'.ztm-svg{width:100%;height:auto;display:block}',
		'.ztm-line{stroke:#9ca3af;stroke-width:2}.ztm-line.wd{stroke:#059669}.ztm-line.wl{stroke:#2563eb;stroke-dasharray:6 4}.ztm-line.wl.dense{stroke-dasharray:2 2}.ztm-line.off{stroke:#d1d5db;stroke-dasharray:2 4;opacity:.5}',
		'.ztm-tag rect{fill:var(--card-bg,#fff);stroke:var(--border-color,#d1d5db)}',
		'.ztm-tag-t{font-size:9.5px;fill:var(--muted-color,#6b7280);font-weight:600}',
		'.ztm-tag-t.wd{fill:#059669}.ztm-tag-t.wl{fill:#2563eb}',
		'.ztm-tr-t{fill:#fff;font-size:12px;font-weight:650}.ztm-tr-s{fill:#dbeafe;font-size:10.5px}.ztm-tr-m{fill:#bfdbfe;font-size:9px;font-family:monospace}.ztm-tr-m.big{font-size:12px;font-weight:700}',
		'.ztm-root,.ztm-node{cursor:pointer}',
		'.ztm-root.sel rect{stroke:#fff;stroke-width:2}',
		'.ztm-tn-box{fill:var(--card-bg,#fff);stroke:var(--border-color,#d1d5db);stroke-width:1.4}',
		'.ztm-node.lvl1 .ztm-tn-box{stroke:#059669}',
		'.ztm-node.lvl2 .ztm-tn-box{stroke:#93c5fd;stroke-width:2}',
		'.ztm-node:hover .ztm-tn-box,.ztm-node.sel .ztm-tn-box{stroke-width:2.2}',
		'.ztm-node.off .ztm-tn-box{opacity:.55}',
		'.ztm-dot{fill:#9ca3af}.ztm-dot.on{fill:#059669}',
		'.ztm-tn-name{fill:var(--fg-color,#1f2937);font-size:11.5px;font-weight:620}',
		'.ztm-tn-ip,.ztm-tn-rate{fill:var(--muted-color,#6b7280);font-size:10.5px}',
		'.ztm-tn-cnt{fill:var(--muted-color,#6b7280);font-size:9.5px;font-weight:600}.ztm-tn-cnt.num{fill:var(--fg-color,#1f2937);font-size:12px;font-weight:700}',
		'.ztm-line-term{stroke:#7c3aed;stroke-width:1.6;stroke-dasharray:4 3}',
		'.ztm-tp-box{fill:var(--card-bg,#fff);stroke:#c4b5fd;stroke-width:1.2}',
		'.ztm-tp-title{fill:#6d28d9;font-size:11px;font-weight:700}',
		'.ztm-tp-head{fill:var(--muted-color,#6b7280);font-size:9px}',
		'.ztm-tp-name,.ztm-tp-ip{fill:var(--fg-color,#1f2937);font-size:10px}',
		'.ztm-tp-mode{font-size:10px;fill:var(--muted-color,#6b7280)}.ztm-tp-mode.wl{fill:#2563eb}.ztm-tp-mode.wd{fill:#059669}',
		'.ztm-tp-ip{font-family:Consolas,"Liberation Mono","DejaVu Sans Mono","Courier New",monospace}',
		'.ztm-tp-empty{fill:var(--muted-color,#6b7280);font-size:10px}',
		'.ztm-slots{display:flex;flex-direction:column;gap:9px}',
		'.ztm-slot-band>b{font-size:11.5px}',
		'.ztm-slot-row{display:grid;grid-template-columns:repeat(3,1fr);gap:7px;margin-top:5px}',
		'.ztm-slot{border:1px solid var(--border-color,#d1d5db);border-radius:7px;padding:6px 8px;display:flex;flex-direction:column;gap:1px;background:var(--bg-color,#fff)}',
		'.ztm-slot span{font-size:9.5px;color:var(--muted-color,#6b7280)}',
		'.ztm-slot b{font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
		'.ztm-slot em{font-size:9.5px;font-style:normal;color:#2563eb}',
		'.ztm-slot.main{border-color:#bfdbfe;background:rgba(37,99,235,.07)}',
		'.ztm-slot.on{border-color:#a7f3d0}.ztm-slot.on em{color:#059669}',
		'.ztm-slot.off{opacity:.55}',
		'@media(max-width:640px){.ztm-slot-row{grid-template-columns:repeat(2,1fr)}}'
	].join('\n');
}

return view.extend({
	// 使用 LuCI 官方页脚“保存并应用”按钮（由基类渲染）。ComboButton 会把
	// '0'（Save & Apply，带 rollback 倒计时）或 '1'（Apply unchecked）作为
	// 第二个参数传入。这里先把本页配置写进 UCI pending 区，再交给官方
	// ui.changes.apply()——这样才有系统原生的“正在等待配置被应用… 87s”
	// 倒计时与 90 秒回滚确认对话框；ztemeshd 由 procd reload trigger 自动重启下发。
	// 顶部“启用”开关同样只在这里落地：apply 成功后再执行 enable/start 或
	// disable/stop，未点保存并应用时勾选/取消都不影响运行中的服务。
	handleSaveApply: function (ev, mode) {
		var checked = (mode !== '1' && mode !== 1);
		return saveCfg().then(function () {
			// 刷新顶栏 changes 指示器，让官方 apply 看到待应用的 ztemeshd 改动。
			return uci.changes().then(function (changes) {
				if (ui && ui.changes && typeof ui.changes.renderChangeIndicator === 'function')
					ui.changes.renderChangeIndicator(changes || {});
			}).catch(function () {});
		}).then(function () {
			return ui.changes.apply(checked);
		}).then(function () {
			return applyServiceSwitch();
		}).catch(function (e) {
			// ui.changes.apply() 的失败不再被静默吞掉。
			notify(null, E('p', {}, _('应用配置失败：%s').format(e && e.message ? e.message : String(e))), 'error');
			throw e;
		});
	},
	handleSave: null,
	handleReset: null,

	load: function () {
		return Promise.all([
			uci.load('ztemeshd').catch(function () {}),
			callStatus().catch(function () { return {}; })
		]);
	},

	render: function (data) {
		ST = data[1] || {};
		loadCfg();
		// 总览默认子视图随屏宽：宽屏(>900px)默认拓扑图，窄屏默认节点清单。
		// 放在 render 而非 renderContent，用户后续手动切换不会被覆盖。
		OV_SUBVIEW = (window.innerWidth > 900) ? 'topo' : 'nodes';
		var root = E('div', { 'class': 'ztm' });
		root.appendChild(E('style', { 'type': 'text/css' }, styleText()));

		var head = E('div', { 'class': 'ztm-head' });
		// 标题与控制器状态上下结构：ZTE Mesh 在上、状态文字在下。
		var brand = E('div', { 'class': 'ztm-brand' });
		brand.appendChild(E('h1', {}, _('ZTE Mesh')));
		HEAD_STATUS = E('div', { 'class': 'ztm-brand-status' }, headStatusText());
		brand.appendChild(HEAD_STATUS);
		head.appendChild(brand);
		head.appendChild(E('div', { 'class': 'ztm-spacer' }));
		head.appendChild(masterSwitch());
		head.appendChild(btn(_('刷新'), 'ghost', function () { reloadStatus(); }));
		head.appendChild(btn(_('下发'), '', function () {
			callRestart().then(function (r) { notify(null, E('p', {}, r.note || _('已下发'))); });
		}));
		root.appendChild(head);

		var tabs = E('div', { 'class': 'ztm-tabs' });
		[ [ 'overview', _('总览') ], [ 'devices', _('终端控制') ], [ 'wifi', _('WIFI配置') ], [ 'advanced', _('高级') ] ].forEach(function (t) {
			var b = E('button', { 'type': 'button', 'class': 'ztm-tab' + (TAB === t[0] ? ' active' : ''), 'data-tab': t[0] }, t[1]);
			b.addEventListener('click', function () {
				TAB = t[0];
				Array.prototype.forEach.call(tabs.children, function (x) { x.classList.toggle('active', x.getAttribute('data-tab') === TAB); });
				renderContent();
			});
			tabs.appendChild(b);
		});
		root.appendChild(tabs);

		CONTENT = E('div', { 'class': 'ztm-content' });
		root.appendChild(CONTENT);
		// 不再自绘底部“未保存更改”灰条；只保留 LuCI 官方页脚与顶栏指示器
		DIRTY = null;
		renderContent();
		// 页面加载时同样清掉 ztemeshd 的历史 changes：本视图的保存是把
		// set/add/delete 直接落地的，ubus 的 changes 缓存不会自动清，
		// 刷新后顶栏会再次冒出几百条“未保存”。
		syncChangesIndicator(true);
		// 自动刷新拓扑 / 终端：节点上线、终端漫游、踢出结果都能即时反映。
		// 只在总览 / 节点页重绘，避免打断 WiFi / 高级页正在编辑的字段。
		// 仅在状态签名变化时重绘，避免每 10 秒无条件全量重建 SVG / 表格。
		var lastSig = null;
		var sigOf = function (s) {
			var x = (s && s.state) || {};
			return JSON.stringify([ x.nodes, x.hosts, x.hosts_local, x.hosts_unlinked, x.clients, x.rx_frames, x.tx_frames,
				x.wsc_m2_sent, x.vendor_queries, x.config_applied ]);
		};
		var timer = window.setInterval(function () {
			if (TAB !== 'overview' && TAB !== 'devices') return;
			callStatus().then(function (st) {
				var sig = sigOf(st);
				ST = st || {};
				if (sig === lastSig) return;
				lastSig = sig;
				renderContent();
			}).catch(function () {});
		}, 10000);
		root.addEventListener('remove', function () { window.clearInterval(timer); });
		return root;
	}
});
