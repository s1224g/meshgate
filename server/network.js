'use strict';
/*
 * Network discovery (like Atera's network scanner).
 *
 * An admin picks one agent per customer site as its scanner. On "Scan now" the
 * scanner sweeps its LAN (ping, ARP table, a short list of TCP ports, reverse
 * DNS, NetBIOS names, SNMP v2c) and reports what it found. Meshgate keeps an
 * inventory per site, guesses each device's type, matches devices that already
 * run the Meshgate agent, and raises an alert when unknown devices appear.
 *
 * Devices can also be watched: the scanner pings them every minute and an
 * alert opens when one stops answering. From a Windows scanner, admins can
 * push the Meshgate agent onto Windows PCs that don't have it yet, using admin
 * credentials that are used once and never stored.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const ipu = require('./lib/ip');
const { loadKey, box } = require('./lib/secrets');

const AGENT_SEEN_MS = 70_000;
const POLL_WAIT_MS = 25_000;
const SCAN_TIMEOUT_MS = 45 * 60_000;
const DOWN_AFTER_FAILS = 3;
const MONITOR_EVERY_S = 60;
const MAX_SCAN_ADDRESSES = 4096;
const MAX_MONITORED = 200;
const TYPES = ['windows', 'mac', 'linux', 'server', 'printer', 'network', 'firewall', 'wifi', 'nas', 'camera', 'phone', 'mobile', 'tv', 'iot', 'unknown'];
const MESH = '100.64.0.0/10';

// ---------- MAC vendor lookup (IEEE registry, fetched by scripts/fetch-oui.js) ----------
function loadOui(file) {
  const map = new Map();
  try {
    for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
      const tab = line.indexOf('\t');
      if (tab > 0) map.set(line.slice(0, tab), line.slice(tab + 1).trim());
    }
  } catch { /* not downloaded: vendors stay blank */ }
  return map;
}
const isRandomMac = (mac) => !!mac && (parseInt(mac.slice(0, 2), 16) & 2) === 2;

// ---------- device type guess (server side, so it improves without agent updates) ----------
const VENDOR_TYPES = [
  [/hewlett|^hp inc|brother|canon|epson|xerox|lexmark|ricoh|kyocera|konica|sharp corp|oki electric|zebra/i, 'printer?'],
  [/fortinet|sonicwall|watchguard|palo alto|sophos|check point|barracuda|netgate/i, 'firewall'],
  [/cisco|juniper|aruba|hpe|mikrotik|netgear|tp-?link|d-?link|zyxel|ubiquiti|meraki|ruckus|extreme networks|linksys|cambium|draytek|edgecore|allied telesis/i, 'network'],
  [/eero|google.*(wifi|nest)|plume/i, 'wifi'],
  [/synology|qnap|western digital|buffalo|asustor|drobo|netapp/i, 'nas'],
  [/hikvision|dahua|axis comm|amcrest|reolink|hanwha|vivotek|lorex|uniview|mobotix|verkada/i, 'camera'],
  [/yealink|polycom|poly\b|grandstream|mitel|avaya|snom|fanvil|cisco spa|obihai|algo/i, 'phone'],
  [/sonos|roku|vizio|lg electronics|samsung electronics|tcl|hisense|amazon technologies/i, 'tv?'],
  [/espressif|tuya|shelly|raspberry|arduino|particle|ecobee|nest labs|ring|wyze|philips lighting|signify|lutron|honeywell|ezviz/i, 'iot'],
  [/apple/i, 'mac?'],
  [/vmware|microsoft|xensource|qemu|parallels|oracle virtualbox/i, 'server?'],
  [/dell|lenovo|asustek|intel corp|giga-byte|micro-star|acer|liteon|azurewave|realtek|super micro/i, 'computer'],
];

function guessType(d) {
  const ports = new Set(d.ports || []);
  const s = d.snmp || {};
  const descr = `${s.sysDescr || ''} ${s.model || ''}`;
  if (s.supplies?.length || /printer|laserjet|officejet|deskjet|mfp|imagerunner|workcentre|bizhub/i.test(descr)) return 'printer';
  if (/fortigate|sonicwall|pfsense|opnsense|firewall|asa\d|watchguard|sophos/i.test(descr)) return 'firewall';
  if (/switch|router|ios|routeros|junos|edgeos|unifi|procurve|aruba|catalyst|meraki/i.test(descr)) return 'network';
  if (/synology|qnap|diskstation|nas/i.test(descr)) return 'nas';
  if (/windows/i.test(descr)) return 'windows';
  let byVendor = null;
  for (const [re, type] of VENDOR_TYPES) if (re.test(d.vendor || '')) { byVendor = type; break; }
  if (byVendor === 'printer?') return ports.has(9100) || ports.has(631) || ports.has(515) ? 'printer' : 'computer';
  if (byVendor && !byVendor.endsWith('?') && byVendor !== 'computer') return byVendor;
  if (ports.has(9100) || ports.has(515)) return 'printer';
  if (ports.has(3389) || (ports.has(135) && ports.has(445)) || (d.netbios && d.ttl > 64 && d.ttl <= 128)) return 'windows';
  if (byVendor === 'mac?' || ports.has(548)) return 'mac';
  if (ports.has(554) && !ports.has(22)) return 'camera';
  if ((ports.has(5000) || ports.has(5001)) && ports.has(445)) return 'nas';
  if (byVendor === 'tv?') return 'tv';
  if (byVendor === 'server?') return 'server';
  if (ports.has(22) && d.ttl && d.ttl <= 64) return 'linux';
  if (d.ttl && d.ttl > 128) return 'network';
  if (isRandomMac(d.mac)) return 'mobile';
  if (byVendor === 'computer') return 'unknown';
  return 'unknown';
}

// ---------- clean what the agent reports ----------
const str = (v, n) => String(v ?? '').replace(/[\0-\x1f\x7f]/g, ' ').trim().slice(0, n);
function cleanDevice(d) {
  if (!d || typeof d !== 'object') return null;
  const ip = String(d.ip || '');
  if (!ipu.isCidr(ip) || ip.includes('/')) return null;
  const mac = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(String(d.mac || '')) ? String(d.mac).toLowerCase().replace(/-/g, ':') : null;
  const ports = [...new Set((Array.isArray(d.ports) ? d.ports : []).map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b).slice(0, 64);
  let snmp = null;
  if (d.snmp && typeof d.snmp === 'object') {
    const s = d.snmp;
    snmp = {
      sysName: str(s.sysName, 120), sysDescr: str(s.sysDescr, 400), sysObjectID: /^[\d.]{1,120}$/.test(String(s.sysObjectID || '')) ? s.sysObjectID : '',
      sysLocation: str(s.sysLocation, 120), sysContact: str(s.sysContact, 120), model: str(s.model, 120), serial: str(s.serial, 80),
      uptimeS: Number.isFinite(+s.uptimeS) && +s.uptimeS >= 0 ? Math.round(+s.uptimeS) : null,
      interfaces: (Array.isArray(s.interfaces) ? s.interfaces : []).slice(0, 64).map((i) => ({
        name: str(i.name, 80), up: !!i.up, speedMbps: Number.isFinite(+i.speedMbps) ? Math.round(+i.speedMbps) : null,
        mac: /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(String(i.mac || '')) ? i.mac : null,
      })),
      supplies: (Array.isArray(s.supplies) ? s.supplies : []).slice(0, 16).map((x) => ({
        name: str(x.name, 80), percent: Number.isFinite(+x.percent) && +x.percent >= 0 && +x.percent <= 100 ? Math.round(+x.percent) : null,
      })),
    };
  }
  // Switches: forwarding table (which MAC is behind which port) and LLDP neighbours, for the topology map.
  let bridge = null;
  if (d.bridge && typeof d.bridge === 'object') {
    const okMac = (m) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(String(m || ''));
    bridge = {
      fdb: (Array.isArray(d.bridge.fdb) ? d.bridge.fdb : []).slice(0, 8192).filter((x) => okMac(x?.mac)).map((x) => ({ mac: x.mac, port: str(x.port, 60) || '?' })),
      lldp: (Array.isArray(d.bridge.lldp) ? d.bridge.lldp : []).slice(0, 256).map((x) => ({ port: str(x?.port, 60), sysName: str(x?.sysName, 120), portId: str(x?.portId, 60), chassisMac: okMac(x?.chassisMac) ? x.chassisMac : null })),
    };
  }
  return {
    ip, mac, ports, snmp, bridge,
    hostname: str(d.hostname, 253), netbios: str(d.netbios, 15), workgroup: str(d.workgroup, 15),
    ttl: Number.isInteger(+d.ttl) && +d.ttl > 0 && +d.ttl < 256 ? +d.ttl : null,
  };
}

function validSubnets(list) {
  const out = [];
  let total = 0;
  for (const raw of list) {
    const s = String(raw).trim();
    if (!s) continue;
    if (!ipu.isCidr(s)) throw new Error(`"${s}" is not a subnet like 192.168.1.0/24`);
    const c = ipu.normCidr(s.includes('/') ? s : `${s}/32`);
    if (ipu.parseCidr(c).bits < 20) throw new Error(`${c} is too large (use /20 or smaller)`);
    if (ipu.overlaps(c, MESH)) throw new Error(`${c} overlaps the SBS Beacon network`);
    total += 2 ** (32 - ipu.parseCidr(c).bits);
    out.push(c);
  }
  if (total > MAX_SCAN_ADDRESSES) throw new Error(`that is ${total} addresses; scan at most ${MAX_SCAN_ADDRESSES} per site`);
  return [...new Set(out)].slice(0, 16);
}

function install(deps) {
  const { route, db, cfg, requireRole, HttpError, bad, audit, nodeAuth, bus, U, features, deviceFeatures, setDeviceFeatures } = deps;
  const scanOn = (nid) => !!features(nid).network;
  // "Network scan" switched on for a device: it becomes its site's scanner (inventory kept when switched off).
  bus.on('services', (nid) => {
    const n = db.get('SELECT id, tenant_id, managed FROM nodes WHERE id = ?', nid);
    if (!n) return;
    if (scanOn(nid) && n.managed && !db.get('SELECT 1 FROM net_scanners WHERE node_id = ?', nid)) {
      db.run('INSERT INTO net_scanners (node_id, tenant_id, site, subnets, auto_subnets, snmp_enc, alert_new, created_at) VALUES (?,?,?,?,?,?,1,?)',
        nid, n.tenant_id, '', '[]', JSON.stringify(agentAuto.get(nid) || []), secrets.seal(JSON.stringify(['public'])), U.now());
    }
    bus.emit(`net:${nid}`);
  });
  const setScan = (nid, on) => { const cur = deviceFeatures(nid); if (!!cur.network !== on) setDeviceFeatures(nid, Object.keys(cur).filter((k) => (k === 'network' ? on : cur[k]))); };
  const secrets = box(loadKey(cfg.dbPath));
  const oui = loadOui(cfg.ouiFile || path.join(__dirname, 'vendor', 'oui.txt'));
  const agentSeen = new Map(); // nodeId -> last net poll
  const jobs = new Map();      // nodeId -> [job]
  const agentAuto = new Map(); // nodeId -> LAN subnets the agent reported

  const vendorOf = (mac) => {
    if (!mac) return '';
    const hex = mac.replace(/:/g, '').toUpperCase();
    return oui.get(hex.slice(0, 9)) || oui.get(hex.slice(0, 7)) || oui.get(hex.slice(0, 6)) || (isRandomMac(mac) ? 'Private (randomized) address' : '');
  };
  const available = (id) => !!agentSeen.get(id) && U.now() - agentSeen.get(id) < AGENT_SEEN_MS;
  const isWindows = (os) => /windows/i.test(os || '');
  const communities = (sc) => { try { return sc.snmp_enc ? JSON.parse(secrets.open(sc.snmp_enc)) : []; } catch { return []; } };
  const getScanner = (tid, nid) => {
    const sc = db.get('SELECT s.*, n.name AS node_name, n.os AS node_os, n.last_seen FROM net_scanners s JOIN nodes n ON n.id = s.node_id WHERE s.node_id = ? AND s.tenant_id = ?', nid, tid);
    if (!sc) throw new HttpError(404, 'scanner not found');
    return sc;
  };
  const getDevice = (tid, did) => {
    const d = db.get('SELECT * FROM net_devices WHERE id = ? AND tenant_id = ?', did, tid);
    if (!d) throw new HttpError(404, 'device not found');
    return d;
  };
  function queueJob(nodeId, job) {
    jobs.set(nodeId, [...(jobs.get(nodeId) || []), { ...job, queuedAt: U.now() }]);
    bus.emit(`net:${nodeId}`);
  }

  // ---------- alerts (shown on the Monitoring page) ----------
  function openAlert(tid, nodeId, name, key, severity, message) {
    if (nodeId && db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', nodeId)) return null; // not managed: no alerts
    const cur = db.get('SELECT id FROM mon_alerts WHERE node_id = ? AND key = ? AND resolved_at IS NULL', nodeId, key);
    if (cur) return db.run('UPDATE mon_alerts SET severity = ?, message = ?, node_name = ?, updated_at = ? WHERE id = ?', severity, message, name, U.now(), cur.id);
    return db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
      VALUES (?,?,?,?,'network',?,?,?,?,?)`, U.id('alr'), tid, nodeId, name, key, severity, message, U.now(), U.now());
  }
  const resolveAlert = (nodeId, key, by = 'auto') => db.run('UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE node_id = ? AND key = ? AND resolved_at IS NULL', U.now(), by, nodeId, key);

  // ---------- views ----------
  const displayName = (d, snmp) => d.label || snmp?.sysName || d.netbios || d.hostname || d.ip;
  function publicDevices(tid) {
    const nodes = db.all('SELECT id, name, hostname, local_endpoints, ip FROM nodes WHERE tenant_id = ?', tid);
    const byIp = new Map(), byName = new Map();
    for (const n of nodes) {
      for (const e of JSON.parse(n.local_endpoints || '[]')) byIp.set(String(e).split(':')[0], n);
      for (const nm of [n.hostname, n.name]) if (nm) byName.set(nm.toLowerCase().split('.')[0], n);
    }
    const routes = db.all('SELECT approved_routes FROM nodes WHERE tenant_id = ? AND disabled = 0', tid).flatMap((n) => JSON.parse(n.approved_routes));
    const latestDone = (sid) => db.get("SELECT id FROM net_scans WHERE scanner_id = ? AND status = 'done' ORDER BY finished_at DESC LIMIT 1", sid)?.id;
    const doneBy = new Map();
    const pushes = new Map(db.all(`SELECT p.*, k.used_count FROM net_pushes p LEFT JOIN auth_keys k ON k.id = p.key_id WHERE p.tenant_id = ? ORDER BY p.created_at`, tid).map((p) => [p.device_id, p]));
    return db.all('SELECT d.*, s.site, n.name AS scanner_name FROM net_devices d JOIN net_scanners s ON s.node_id = d.scanner_id JOIN nodes n ON n.id = d.scanner_id WHERE d.tenant_id = ? ORDER BY d.scanner_id, d.ip', tid).map((d) => {
      if (!doneBy.has(d.scanner_id)) doneBy.set(d.scanner_id, latestDone(d.scanner_id));
      const snmp = d.snmp ? JSON.parse(d.snmp) : null;
      const ports = JSON.parse(d.ports);
      const vendor = vendorOf(d.mac);
      const typeGuess = guessType({ ports, snmp, vendor, ttl: d.ttl, netbios: d.netbios, mac: d.mac });
      const node = byIp.get(d.ip) || [d.netbios, d.hostname].map((x) => x && byName.get(x.toLowerCase().split('.')[0])).find(Boolean) || null;
      const p = pushes.get(d.id);
      return {
        id: d.id, scannerId: d.scanner_id, site: d.site || d.scanner_name, name: displayName(d, snmp),
        ip: d.ip, mac: d.mac, vendor, randomMac: isRandomMac(d.mac), hostname: d.hostname, netbios: d.netbios, workgroup: d.workgroup,
        type: d.type_override || typeGuess, typeGuess, typeSet: !!d.type_override, ports, snmp, ttl: d.ttl,
        label: d.label, notes: d.notes, known: !!d.known, monitor: !!d.monitor,
        status: d.monitor ? d.status : null, statusSince: d.status_since, latencyMs: d.latency_ms,
        firstSeen: d.first_seen, lastSeen: d.last_seen, inLastScan: !!d.last_scan_id && d.last_scan_id === doneBy.get(d.scanner_id),
        agent: node ? { nodeId: node.id, name: node.name, ip: node.ip } : null,
        rdAddress: !node && routes.some((r) => ipu.ipInCidr(d.ip, r)) ? d.ip : null,
        push: p ? { status: p.status === 'started' && p.used_count > 0 ? 'installed' : p.status, message: p.message, at: p.updated_at, by: p.requested_by } : null,
      };
    });
  }

  function publicScanner(sc) {
    const last = db.get('SELECT * FROM net_scans WHERE scanner_id = ? ORDER BY created_at DESC LIMIT 1', sc.node_id);
    return {
      nodeId: sc.node_id, machine: sc.node_name, os: sc.node_os, site: sc.site, windows: isWindows(sc.node_os), on: scanOn(sc.node_id),
      online: !!sc.last_seen && U.now() - sc.last_seen < AGENT_SEEN_MS, available: available(sc.node_id),
      subnets: JSON.parse(sc.subnets), autoSubnets: JSON.parse(sc.auto_subnets), communities: communities(sc).length, alertNew: !!sc.alert_new,
      lastScan: last && { id: last.id, status: last.status, found: last.found, newCount: last.new_count, message: last.message, by: last.requested_by, at: last.finished_at || last.started_at || last.created_at, subnets: JSON.parse(last.subnets) },
    };
  }

  // ---------- console API ----------
  route('GET', '/api/t/:tid/network', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const scanners = db.all('SELECT s.*, n.name AS node_name, n.os AS node_os, n.last_seen FROM net_scanners s JOIN nodes n ON n.id = s.node_id WHERE s.tenant_id = ? ORDER BY s.site, n.name', p.tid).map(publicScanner);
    const machines = db.all('SELECT id, name, os, last_seen FROM nodes WHERE tenant_id = ? AND managed = 1 AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', p.tid)
      .map((n) => ({ id: n.id, name: n.name, os: n.os, windows: isWindows(n.os), online: !!n.last_seen && U.now() - n.last_seen < AGENT_SEEN_MS, available: available(n.id) }));
    return { scanners, machines, devices: publicDevices(p.tid), types: TYPES, vendorsLoaded: oui.size > 0 };
  });

  // ---------- topology map ----------
  // Per site: Internet → gateway → switches → devices. Where switches answer SNMP, each device hangs off the switch port
  // its MAC was learned on (the port that sees the fewest MACs is the closest one); switch-to-switch links come from LLDP
  // and the forwarding tables. Without switch data, devices hang off the gateway (shown as an assumed link).
  const INFRA = new Set(['network', 'firewall', 'wifi']);
  function topology(tid) {
    const devices = publicDevices(tid);
    const sites = db.all('SELECT s.node_id, s.site, n.name AS node_name, i.gateway FROM net_scanners s JOIN nodes n ON n.id = s.node_id LEFT JOIN net_scanner_info i ON i.node_id = s.node_id WHERE s.tenant_id = ? ORDER BY s.site, n.name', tid);
    return sites.map((sc) => {
      const devs = devices.filter((x) => x.scannerId === sc.node_id);
      const links = db.all('SELECT * FROM net_links WHERE scanner_id = ?', sc.node_id);
      const byMac = new Map(), byName = new Map();
      for (const d of devs) {
        if (d.mac) byMac.set(d.mac, d);
        for (const i of d.snmp?.interfaces || []) if (i.mac && !byMac.has(i.mac)) byMac.set(i.mac, d);
        for (const nm of [d.snmp?.sysName, d.label, d.hostname, d.netbios]) if (nm) byName.set(String(nm).toLowerCase().split('.')[0], d);
      }
      const switches = new Set(links.map((l) => l.device_id));
      const isInfra = (d) => INFRA.has(d.type) || switches.has(d.id);
      // How many MACs each switch port sees.
      const portCount = new Map();
      for (const l of links) if (l.kind === 'fdb') { const k = `${l.device_id}|${l.port}`; portCount.set(k, (portCount.get(k) || 0) + 1); }
      // Candidate attachment for each device: the switch port with the fewest MACs where its MAC appears.
      const best = new Map();
      for (const l of links) {
        if (l.kind !== 'fdb') continue;
        const d = byMac.get(l.mac);
        if (!d || d.id === l.device_id) continue;
        const c = portCount.get(`${l.device_id}|${l.port}`);
        const cur = best.get(d.id);
        if (!cur || c < cur.count) best.set(d.id, { sw: l.device_id, port: l.port, count: c });
      }
      // Gateway
      let gw = sc.gateway ? devs.find((d) => d.ip === sc.gateway) : null;
      const nodes = [{ id: 'internet', kind: 'internet', name: 'Internet' }];
      if (!gw) nodes.push({ id: 'gateway', kind: 'gateway', name: sc.gateway ? `Gateway ${sc.gateway}` : 'Router / gateway', ip: sc.gateway || '', assumed: !sc.gateway });
      const gwId = gw ? gw.id : 'gateway';
      // Infrastructure graph: LLDP links and forwarding-table attachments between switches, explored from the gateway.
      const adj = new Map();
      const linkInfo = new Map();
      const connect = (a, b, info) => {
        if (a === b) return;
        (adj.get(a) || adj.set(a, new Set()).get(a)).add(b);
        (adj.get(b) || adj.set(b, new Set()).get(b)).add(a);
        const k = [a, b].sort().join('|');
        const li = linkInfo.get(k) || { lldp: false, ports: {} };
        if (info.lldp) li.lldp = true;
        if (info.portA && (info.lldp || !li.ports[a])) li.ports[a] = info.portA;
        if (info.portB && (info.lldp || !li.ports[b])) li.ports[b] = info.portB;
        linkInfo.set(k, li);
      };
      for (const l of links) {
        if (l.kind !== 'lldp') continue;
        const r = (l.mac && byMac.get(l.mac)) || (l.remote_name && byName.get(l.remote_name.toLowerCase().split('.')[0]));
        if (r) connect(l.device_id, r.id, { lldp: true, portA: l.port, portB: l.remote_port });
      }
      for (const d of devs) {
        const b = best.get(d.id);
        if (b && (isInfra(d) || d.id === gwId)) connect(b.sw, d.id, { portA: b.port });
      }
      const parent = new Map(), edgePort = new Map(), assumedRoot = new Set();
      const seen = new Set([gwId]);
      const bfs = (root) => {
        const queue = [root];
        while (queue.length) {
          const a = queue.shift();
          for (const b of adj.get(a) || []) {
            if (seen.has(b)) continue;
            seen.add(b); parent.set(b, a);
            const li = linkInfo.get([a, b].sort().join('|'));
            edgePort.set(b, { port: li?.ports[a] || '', remotePort: li?.ports[b] || '', lldp: !!li?.lldp });
            queue.push(b);
          }
        }
      };
      bfs(gwId);
      // Switches the gateway isn't linked to (its MAC wasn't seen): start each group at its core switch — the one whose
      // busiest port carries the smallest share of its MACs (an access switch sends nearly everything up one port).
      const share = (id) => {
        let total = 0, top = 0;
        for (const [k, c] of portCount) if (k.startsWith(`${id}|`)) { total += c; top = Math.max(top, c); }
        return total ? top / total : 1;
      };
      for (;;) {
        const rest = [...adj.keys()].filter((id) => !seen.has(id));
        if (!rest.length) break;
        const group = new Set([rest[0]]);
        for (const q = [rest[0]]; q.length;) for (const b of adj.get(q.shift()) || []) if (!group.has(b)) { group.add(b); q.push(b); }
        const root = [...group].sort((a, b) => share(a) - share(b))[0];
        seen.add(root); parent.set(root, gwId); assumedRoot.add(root); edgePort.set(root, { assumed: true });
        bfs(root);
      }
      // Switches not connected to the gateway's tree: under the gateway (assumed).
      const edges = [{ from: 'internet', to: gwId, kind: 'wan' }];
      for (const d of devs) {
        if (d.id === gwId) continue;
        if (parent.has(d.id)) {
          const e = edgePort.get(d.id);
          edges.push(e.assumed ? { from: gwId, to: d.id, assumed: true } : { from: parent.get(d.id), to: d.id, port: e.port, remotePort: e.remotePort, lldp: e.lldp });
          continue;
        }
        const b = best.get(d.id);
        if (b && !isInfra(d)) edges.push({ from: b.sw, to: d.id, port: b.port });
        else edges.push({ from: gwId, to: d.id, assumed: true });
      }
      // A switch whose own attachment wasn't found but whose children are: make sure it is reachable.
      for (const d of devs) if (switches.has(d.id) && !edges.some((e) => e.to === d.id)) edges.push({ from: gwId, to: d.id, assumed: true });
      nodes.push(...devs.map((d) => ({
        id: d.id, kind: d.id === gwId ? 'gateway' : isInfra(d) ? 'infra' : 'device', name: d.name, ip: d.ip, mac: d.mac, vendor: d.vendor, type: d.type, model: d.snmp?.model || '',
        agent: d.agent, monitor: d.monitor, status: d.status, latencyMs: d.latencyMs, known: d.known, missing: !d.inLastScan, isScanner: !!d.agent && d.agent.nodeId === sc.node_id,
        switchData: switches.has(d.id), ports: d.ports,
      })));
      return { scannerId: sc.node_id, site: sc.site || sc.node_name, gateway: sc.gateway || null, switchData: switches.size > 0, switches: switches.size, nodes, edges };
    });
  }
  route('GET', '/api/t/:tid/network/topology', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    return { sites: topology(p.tid) };
  });

  route('PUT', '/api/t/:tid/network/scanners/:nid', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT id, name, managed FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n || !n.managed) throw new HttpError(404, 'machine not found');
    const cur = db.get('SELECT * FROM net_scanners WHERE node_id = ?', n.id);
    const site = body.site === undefined ? (cur?.site || '') : str(body.site, 60);
    let subnets = cur ? JSON.parse(cur.subnets) : [];
    if (body.subnets !== undefined) {
      const list = Array.isArray(body.subnets) ? body.subnets : String(body.subnets).split(/[\s,]+/);
      try { subnets = validSubnets(list); } catch (e) { throw bad(e.message); }
    }
    let snmpEnc = cur ? cur.snmp_enc : secrets.seal(JSON.stringify(['public']));
    if (body.communities !== undefined) {
      const list = (Array.isArray(body.communities) ? body.communities : String(body.communities).split(/[\n,]+/)).map((c) => String(c).trim()).filter(Boolean);
      if (list.length > 8 || list.some((c) => c.length > 64 || /[\0-\x1f]/.test(c))) throw bad('up to 8 community strings, 64 characters each');
      snmpEnc = secrets.seal(JSON.stringify([...new Set(list)]));
    }
    const alertNew = body.alertNew === undefined ? (cur ? cur.alert_new : 1) : (body.alertNew ? 1 : 0);
    db.run(`INSERT INTO net_scanners (node_id, tenant_id, site, subnets, auto_subnets, snmp_enc, alert_new, created_at) VALUES (?,?,?,?,?,?,?,?)
      ON CONFLICT (node_id) DO UPDATE SET site = excluded.site, subnets = excluded.subnets, snmp_enc = excluded.snmp_enc, alert_new = excluded.alert_new`,
    n.id, p.tid, site, JSON.stringify(subnets), JSON.stringify(agentAuto.get(n.id) || []), snmpEnc, alertNew, U.now());
    audit(p.tid, req.user.email, cur ? 'network.scanner.update' : 'network.scanner.create', n.name, { site, subnets });
    if (!cur) setScan(n.id, true); // a new scanner: Network scan on for this device (billed)
    bus.emit(`net:${n.id}`);
    return publicScanner(getScanner(p.tid, n.id));
  });

  route('DELETE', '/api/t/:tid/network/scanners/:nid', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const sc = getScanner(p.tid, p.nid);
    db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'scanner removed' WHERE node_id = ? AND rule = 'network' AND resolved_at IS NULL", U.now(), sc.node_id);
    db.run('DELETE FROM net_scanners WHERE node_id = ?', sc.node_id);
    setScan(sc.node_id, false);
    audit(p.tid, req.user.email, 'network.scanner.delete', sc.node_name, 'its device inventory was removed');
    bus.emit(`net:${sc.node_id}`);
    return { ok: true };
  });

  route('POST', '/api/t/:tid/network/scanners/:nid/scan', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const sc = getScanner(p.tid, p.nid);
    if (!scanOn(sc.node_id)) throw new HttpError(409, `Network scan is off for ${sc.node_name}`);
    if (!available(sc.node_id)) throw new HttpError(409, `${sc.node_name} is offline, or its agent is too old for network scans (update the agent)`);
    if (db.get("SELECT 1 FROM net_scans WHERE scanner_id = ? AND status IN ('queued','running')", sc.node_id)) throw new HttpError(409, 'a scan is already running at this site');
    const subnets = JSON.parse(sc.subnets).length ? JSON.parse(sc.subnets) : JSON.parse(sc.auto_subnets);
    if (!subnets.length) throw new HttpError(409, `${sc.node_name} did not report a LAN subnet; enter the subnets to scan`);
    const id = U.id('nsc');
    db.run("INSERT INTO net_scans (id, tenant_id, scanner_id, status, requested_by, subnets, created_at) VALUES (?,?,?,'queued',?,?,?)", id, p.tid, sc.node_id, req.user.email, JSON.stringify(subnets), U.now());
    queueJob(sc.node_id, { kind: 'scan', scanId: id, subnets });
    audit(p.tid, req.user.email, 'network.scan', sc.site || sc.node_name, { subnets });
    return { id };
  });

  route('POST', '/api/t/:tid/network/scanners/:nid/known', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const sc = getScanner(p.tid, p.nid);
    db.run('UPDATE net_devices SET known = 1 WHERE scanner_id = ?', sc.node_id);
    db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = ? WHERE node_id = ? AND key LIKE 'net-new:%' AND resolved_at IS NULL", U.now(), req.user.email, sc.node_id);
    return { ok: true };
  });

  route('PATCH', '/api/t/:tid/network/devices/:did', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const d = getDevice(p.tid, p.did);
    const label = body.label === undefined ? d.label : str(body.label, 80);
    const notes = body.notes === undefined ? d.notes : String(body.notes).slice(0, 2000);
    let type = d.type_override;
    if (body.type !== undefined) {
      if (body.type && !TYPES.includes(body.type)) throw bad('unknown device type');
      type = body.type || null;
    }
    const known = body.known === undefined ? d.known : (body.known ? 1 : 0);
    let monitor = d.monitor;
    if (body.monitor !== undefined) {
      monitor = body.monitor ? 1 : 0;
      if (monitor && !d.monitor && db.get('SELECT COUNT(*) AS c FROM net_devices WHERE scanner_id = ? AND monitor = 1', d.scanner_id).c >= MAX_MONITORED) throw bad(`at most ${MAX_MONITORED} watched devices per site`);
    }
    db.run('UPDATE net_devices SET label = ?, notes = ?, type_override = ?, known = ?, monitor = ? WHERE id = ?', label, notes, type, known, monitor, d.id);
    if (monitor !== d.monitor) {
      db.run("UPDATE net_devices SET status = 'unknown', status_since = ?, fails = 0 WHERE id = ?", U.now(), d.id);
      if (!monitor) resolveAlert(d.scanner_id, `net-down:${d.id}`, 'no longer watched');
      bus.emit(`net:${d.scanner_id}`);
    }
    if (known && !d.known) resolveNewAlertsIfAllKnown(d.scanner_id);
    audit(p.tid, req.user.email, 'network.device.update', label || d.ip, { monitor: !!monitor });
    return publicDevices(p.tid).find((x) => x.id === d.id);
  });

  route('DELETE', '/api/t/:tid/network/devices/:did', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const d = getDevice(p.tid, p.did);
    resolveAlert(d.scanner_id, `net-down:${d.id}`, 'device removed');
    db.run('DELETE FROM net_devices WHERE id = ?', d.id);
    if (d.monitor) bus.emit(`net:${d.scanner_id}`);
    audit(p.tid, req.user.email, 'network.device.delete', d.label || d.ip);
    return { ok: true };
  });

  function resolveNewAlertsIfAllKnown(scannerId) {
    if (!db.get('SELECT 1 FROM net_devices WHERE scanner_id = ? AND known = 0', scannerId)) {
      db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'all devices reviewed' WHERE node_id = ? AND key LIKE 'net-new:%' AND resolved_at IS NULL", U.now(), scannerId);
    }
  }

  // Push the agent onto a Windows PC through the site's (Windows) scanner.
  route('POST', '/api/t/:tid/network/devices/:did/push', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const d = getDevice(p.tid, p.did);
    const sc = getScanner(p.tid, d.scanner_id);
    if (!isWindows(sc.node_os)) throw new HttpError(409, `the scanner at this site (${sc.node_name}) is not Windows; installing the agent remotely needs a Windows scanner`);
    if (!available(sc.node_id)) throw new HttpError(409, `${sc.node_name} is offline`);
    const username = str(body.username, 120), password = String(body.password || ''), domain = str(body.domain, 120);
    if (!username || !password) throw bad('an administrator username and password for that PC are required');
    if (password.length > 256) throw bad('password too long');
    const busy = db.get("SELECT 1 FROM net_pushes WHERE device_id = ? AND status IN ('queued','running') AND created_at > ?", d.id, U.now() - 15 * 60_000);
    if (busy) throw new HttpError(409, 'an install is already in progress for this device');
    // A one-time auth key, valid for a day, for this PC only.
    const key = U.token('mgk', 24);
    const keyId = U.id('key');
    db.run(`INSERT INTO auth_keys (id, tenant_id, key_hash, prefix, description, reusable, ephemeral, tags, created_by, expires_at, created_at)
      VALUES (?,?,?,?,?,0,0,'[]',?,?,?)`, keyId, p.tid, U.sha256(key), key.slice(0, 12), `pushed to ${displayName(d, d.snmp && JSON.parse(d.snmp))} (${d.ip})`.slice(0, 120), req.user.id, U.now() + 86400_000, U.now());
    const id = U.id('nps');
    db.run("INSERT INTO net_pushes (id, tenant_id, device_id, key_id, status, requested_by, created_at, updated_at) VALUES (?,?,?,?,'queued',?,?,?)", id, p.tid, d.id, keyId, req.user.email, U.now(), U.now());
    // The credentials only live in this in-memory job until the scanner picks it up.
    queueJob(sc.node_id, { kind: 'push', pushId: id, ip: d.ip, names: [d.netbios, d.hostname].filter(Boolean), username, password, domain, authKey: key });
    audit(p.tid, req.user.email, 'network.push_agent', `${d.label || d.ip}`, { as: domain ? `${domain}\\${username}` : username, via: sc.node_name });
    return { id };
  });

  // ---------- agent API ----------
  function agentConfig(n) {
    const sc = db.get('SELECT * FROM net_scanners WHERE node_id = ?', n.id);
    if (!sc || !scanOn(n.id)) return { scanner: false };
    const monitor = db.all('SELECT id, ip, ports FROM net_devices WHERE scanner_id = ? AND monitor = 1 ORDER BY ip', n.id)
      .map((d) => ({ id: d.id, ip: d.ip, port: JSON.parse(d.ports).find((x) => [80, 443, 22, 445, 3389, 9100, 8080].includes(x)) || JSON.parse(d.ports)[0] || null }));
    return { scanner: true, subnets: JSON.parse(sc.subnets), communities: communities(sc), monitor, monitorEvery: MONITOR_EVERY_S };
  }

  route('POST', '/api/agent/v1/net/poll', async ({ req, res, body }) => {
    const n = nodeAuth(req);
    agentSeen.set(n.id, U.now());
    if (Array.isArray(body.autoSubnets)) {
      let auto = [];
      try { auto = validSubnets(body.autoSubnets.slice(0, 8)); } catch { /* ignore odd reports */ }
      agentAuto.set(n.id, auto); // remembered for when an admin makes this machine a scanner later
      db.run('UPDATE net_scanners SET auto_subnets = ? WHERE node_id = ? AND auto_subnets != ?', JSON.stringify(auto), n.id, JSON.stringify(auto));
    }
    // A scan queued before a server restart lost its in-memory job: hand it out again.
    for (const q of db.all("SELECT id, subnets FROM net_scans WHERE scanner_id = ? AND status = 'queued'", n.id)) {
      if (!(jobs.get(n.id) || []).some((j) => j.scanId === q.id)) jobs.set(n.id, [...(jobs.get(n.id) || []), { kind: 'scan', scanId: q.id, subnets: JSON.parse(q.subnets), queuedAt: U.now() }]);
    }
    const take = () => { const l = (jobs.get(n.id) || []).map(({ queuedAt, ...j }) => j); jobs.delete(n.id); return l; };
    const hash = (c) => crypto.createHash('sha256').update(JSON.stringify(c)).digest('hex').slice(0, 16);
    let config = agentConfig(n);
    if ((jobs.get(n.id) || []).length || body.hash !== hash(config)) return { hash: hash(config), config, jobs: take() };
    await new Promise((resolve) => {
      const ev = `net:${n.id}`;
      const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
      const timer = setTimeout(done, POLL_WAIT_MS);
      bus.on(ev, done);
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    agentSeen.set(n.id, U.now());
    config = agentConfig(n);
    return { hash: hash(config), config, jobs: take() };
  });

  route('POST', '/api/agent/v1/net/scan/start', ({ req, body }) => {
    const n = nodeAuth(req);
    const r = db.run("UPDATE net_scans SET status = 'running', started_at = ? WHERE id = ? AND scanner_id = ? AND status = 'queued'", U.now(), String(body.scanId), n.id);
    if (!r.changes) throw new HttpError(404, 'unknown scan');
    return { ok: true };
  });

  route('POST', '/api/agent/v1/net/scan/finish', ({ req, body }) => {
    const n = nodeAuth(req);
    const scan = db.get("SELECT * FROM net_scans WHERE id = ? AND scanner_id = ? AND status IN ('queued','running')", String(body.scanId), n.id);
    if (!scan) throw new HttpError(404, 'unknown scan');
    if (!body.ok) {
      db.run("UPDATE net_scans SET status = 'failed', message = ?, finished_at = ? WHERE id = ?", str(body.message || 'scan failed', 300), U.now(), scan.id);
      return { ok: true };
    }
    const found = (Array.isArray(body.devices) ? body.devices : []).slice(0, MAX_SCAN_ADDRESSES).map(cleanDevice).filter(Boolean);
    const baseline = !db.get("SELECT 1 FROM net_scans WHERE scanner_id = ? AND status = 'done'", n.id);
    const fresh = [];
    db.tx(() => {
      for (const d of found) {
        const cur = (d.mac && db.get('SELECT * FROM net_devices WHERE scanner_id = ? AND mac = ?', n.id, d.mac))
          || db.get('SELECT * FROM net_devices WHERE scanner_id = ? AND ip = ? AND (mac IS NULL OR ? IS NULL)', n.id, d.ip, d.mac);
        if (cur) {
          db.run(`UPDATE net_devices SET ip = ?, mac = COALESCE(?, mac), hostname = ?, netbios = ?, workgroup = ?, ttl = COALESCE(?, ttl), ports = ?, snmp = COALESCE(?, snmp), last_seen = ?, last_scan_id = ? WHERE id = ?`,
            d.ip, d.mac, d.hostname || cur.hostname, d.netbios || cur.netbios, d.workgroup || cur.workgroup, d.ttl, JSON.stringify(d.ports), d.snmp && JSON.stringify(d.snmp), U.now(), scan.id, cur.id);
        } else {
          db.run(`INSERT INTO net_devices (id, tenant_id, scanner_id, ip, mac, hostname, netbios, workgroup, ttl, ports, snmp, known, first_seen, last_seen, last_scan_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, U.id('ndv'), n.tenant_id, n.id, d.ip, d.mac, d.hostname, d.netbios, d.workgroup, d.ttl, JSON.stringify(d.ports), d.snmp && JSON.stringify(d.snmp), baseline ? 1 : 0, U.now(), U.now(), scan.id);
          if (!baseline) fresh.push(d);
        }
      }
      db.run("UPDATE net_scans SET status = 'done', found = ?, new_count = ?, message = ?, finished_at = ? WHERE id = ?", found.length, fresh.length, str(body.message || '', 300), U.now(), scan.id);
      // Topology: the site's gateway, and what each switch reported (replaced on every scan).
      const gw = ipu.isCidr(String(body.gateway || '')) && !String(body.gateway).includes('/') ? String(body.gateway) : null;
      db.run('INSERT INTO net_scanner_info (node_id, gateway, updated_at) VALUES (?,?,?) ON CONFLICT(node_id) DO UPDATE SET gateway = COALESCE(excluded.gateway, gateway), updated_at = excluded.updated_at', n.id, gw, U.now());
      for (const d of found) {
        if (!d.bridge) continue;
        const dev = (d.mac && db.get('SELECT id FROM net_devices WHERE scanner_id = ? AND mac = ?', n.id, d.mac)) || db.get('SELECT id FROM net_devices WHERE scanner_id = ? AND ip = ?', n.id, d.ip);
        if (!dev) continue;
        db.run('DELETE FROM net_links WHERE device_id = ?', dev.id);
        for (const f of d.bridge.fdb) db.run("INSERT INTO net_links (device_id, scanner_id, kind, port, mac, remote_name, remote_port) VALUES (?,?,'fdb',?,?,'','')", dev.id, n.id, f.port, f.mac);
        for (const l of d.bridge.lldp) db.run("INSERT INTO net_links (device_id, scanner_id, kind, port, mac, remote_name, remote_port) VALUES (?,?,'lldp',?,?,?,?)", dev.id, n.id, l.port, l.chassisMac, l.sysName, l.portId);
      }
    });
    const sc = db.get('SELECT * FROM net_scanners WHERE node_id = ?', n.id);
    if (fresh.length && sc.alert_new) {
      const list = fresh.slice(0, 5).map((d) => `${d.ip}${d.netbios || d.hostname ? ` ${d.netbios || d.hostname}` : ''}${vendorOf(d.mac) ? ` (${vendorOf(d.mac)})` : ''}`).join(', ');
      openAlert(n.tenant_id, n.id, `${sc.site || n.name} network`, `net-new:${scan.id}`, 'warning',
        `${fresh.length} new device${fresh.length === 1 ? '' : 's'} found: ${list}${fresh.length > 5 ? ', …' : ''}`);
    }
    return { ok: true, found: found.length, new: fresh.length };
  });

  route('POST', '/api/agent/v1/net/monitor', ({ req, body }) => {
    const n = nodeAuth(req);
    agentSeen.set(n.id, U.now());
    for (const r of (Array.isArray(body.results) ? body.results : []).slice(0, MAX_MONITORED)) {
      const d = db.get('SELECT * FROM net_devices WHERE id = ? AND scanner_id = ? AND monitor = 1', String(r.id), n.id);
      if (!d) continue;
      const name = `${d.label || d.netbios || d.hostname || d.ip}`;
      if (r.up) {
        const ms = Number.isFinite(+r.ms) ? Math.max(0, Math.round(+r.ms)) : null;
        db.run('UPDATE net_devices SET status = \'up\', status_since = CASE WHEN status = \'up\' THEN status_since ELSE ? END, fails = 0, latency_ms = ?, last_seen = ? WHERE id = ?', U.now(), ms, U.now(), d.id);
        resolveAlert(n.id, `net-down:${d.id}`);
      } else {
        const fails = d.fails + 1;
        const down = fails >= DOWN_AFTER_FAILS;
        db.run('UPDATE net_devices SET fails = ?, status = ?, status_since = CASE WHEN status = ? THEN status_since ELSE ? END WHERE id = ?',
          fails, down ? 'down' : d.status, down ? 'down' : d.status, U.now(), d.id);
        if (down) openAlert(n.tenant_id, n.id, name, `net-down:${d.id}`, 'critical', `${name} (${d.ip}) is not responding`);
      }
    }
    return { ok: true };
  });

  route('POST', '/api/agent/v1/net/push/finish', ({ req, body }) => {
    const n = nodeAuth(req);
    const push = db.get(`SELECT p.* FROM net_pushes p JOIN net_devices d ON d.id = p.device_id WHERE p.id = ? AND d.scanner_id = ?`, String(body.pushId), n.id);
    if (!push) throw new HttpError(404, 'unknown install');
    const status = body.status === 'running' ? 'running' : body.ok ? 'started' : 'failed';
    db.run('UPDATE net_pushes SET status = ?, message = ?, updated_at = ? WHERE id = ?', status, str(body.message, 500), U.now(), push.id);
    if (status === 'failed' && push.key_id) db.run('UPDATE auth_keys SET revoked = 1 WHERE id = ?', push.key_id);
    return { ok: true };
  });

  // Scans whose scanner went away mid-scan; jobs never picked up.
  function sweep() {
    const old = U.now() - SCAN_TIMEOUT_MS;
    db.run("UPDATE net_scans SET status = 'failed', message = 'the scanner did not finish (agent restarted or went offline)', finished_at = ? WHERE status IN ('queued','running') AND COALESCE(started_at, created_at) < ?", U.now(), old);
    db.run("UPDATE net_pushes SET status = 'failed', message = 'the scanner did not pick up the install', updated_at = ? WHERE status = 'queued' AND created_at < ?", U.now(), U.now() - 10 * 60_000);
    // Never keep pushed credentials around: drop jobs the scanner did not collect.
    for (const [id, list] of jobs) {
      const keep = list.filter((j) => U.now() - j.queuedAt < 10 * 60_000);
      if (keep.length) jobs.set(id, keep); else jobs.delete(id);
    }
  }
  const timer = setInterval(() => { try { sweep(); } catch (e) { console.error('network sweep failed', e); } }, 60_000);
  timer.unref();

  return { shutdown: () => clearInterval(timer), sweep, guessType, vendorOf };
}

module.exports = { install, guessType, validSubnets, cleanDevice, loadOui };
