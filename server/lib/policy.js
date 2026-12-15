'use strict';
// Access-control policy engine and per-node network map builder.
const ip = require('./ip');

const DEFAULT_POLICY = {
  // Named sets of users (by email).
  groups: { 'group:admins': [] },
  // Friendly names for addresses / subnets, usable in src/dst.
  hosts: {},
  // Rules are evaluated as a union: anything not accepted is denied.
  acls: [{ action: 'accept', src: ['*'], dst: ['*:*'] }],
};

const TAG_RE = /^tag:[a-z0-9][a-z0-9-]{0,62}$/;
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

function splitDst(entry) {
  const i = entry.lastIndexOf(':');
  if (i <= 0) throw new Error(`dst "${entry}" must be "<target>:<ports>", e.g. "tag:server:22" or "*:*"`);
  return { sel: entry.slice(0, i), ports: entry.slice(i + 1) };
}

function parsePorts(p) {
  if (p === '*') return '*';
  const parts = p.split(',');
  for (const part of parts) {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part);
    if (!m || +m[1] < 1 || +m[1] > 65535 || (m[2] && (+m[2] > 65535 || +m[2] < +m[1]))) {
      throw new Error(`invalid ports "${p}"`);
    }
  }
  return parts.join(',');
}

function checkSelector(sel, policy) {
  if (sel === '*' || sel === 'autogroup:member' || sel === 'autogroup:tagged') return;
  if (sel.startsWith('tag:')) { if (!TAG_RE.test(sel)) throw new Error(`invalid tag "${sel}"`); return; }
  if (sel.startsWith('group:')) { if (!policy.groups?.[sel]) throw new Error(`unknown group "${sel}"`); return; }
  if (sel.includes('@')) return;
  if (policy.hosts?.[sel]) return;
  if (ip.isCidr(sel)) return;
  throw new Error(`unknown selector "${sel}" (use *, tag:x, group:x, an email, a host alias, or a CIDR)`);
}

// Validate and normalise a policy object. Throws with a readable message.
function validate(input) {
  const p = typeof input === 'string' ? JSON.parse(input) : input;
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw new Error('policy must be a JSON object');
  const out = { groups: {}, hosts: {}, acls: [] };
  for (const [g, members] of Object.entries(p.groups || {})) {
    if (!/^group:[a-z0-9][a-z0-9-]*$/.test(g)) throw new Error(`invalid group name "${g}"`);
    if (!Array.isArray(members) || members.some((m) => typeof m !== 'string' || !m.includes('@'))) {
      throw new Error(`group "${g}" must be a list of email addresses`);
    }
    out.groups[g] = members.map((m) => m.toLowerCase());
  }
  for (const [h, v] of Object.entries(p.hosts || {})) {
    if (!NAME_RE.test(h)) throw new Error(`invalid host alias "${h}"`);
    if (!ip.isCidr(v)) throw new Error(`host "${h}" must be an IPv4 address or CIDR`);
    out.hosts[h] = ip.normCidr(v);
  }
  if (!Array.isArray(p.acls)) throw new Error('"acls" must be a list of rules');
  p.acls.forEach((r, i) => {
    const where = `acls[${i}]`;
    if (r.action !== 'accept') throw new Error(`${where}: action must be "accept"`);
    if (!Array.isArray(r.src) || !r.src.length) throw new Error(`${where}: src must be a non-empty list`);
    if (!Array.isArray(r.dst) || !r.dst.length) throw new Error(`${where}: dst must be a non-empty list`);
    r.src.forEach((s) => checkSelector(String(s), out));
    const dst = r.dst.map((d) => {
      const { sel, ports } = splitDst(String(d));
      checkSelector(sel, out);
      return `${sel}:${parsePorts(ports)}`;
    });
    out.acls.push({ action: 'accept', src: r.src.map(String), dst, ...(r.comment ? { comment: String(r.comment) } : {}) });
  });
  return out;
}

// ---- reachability helpers -------------------------------------------------

function isReachable(n) {
  if (n.reachable === 'yes' || n.public_endpoint) return true;
  if (n.reachable === 'no') return false;
  // auto: the address we see the agent coming from is one of its own interface
  // addresses, so it is not behind NAT.
  return !!(n.observed_ip && n.local_endpoints.some((e) => e.split(':')[0] === n.observed_ip));
}

function sameNat(a, b) {
  return !!(a.observed_ip && a.observed_ip === b.observed_ip && a.managed && b.managed);
}

function endpointFor(viewer, peer) {
  if (peer.public_endpoint) return peer.public_endpoint;
  if (sameNat(viewer, peer) && peer.local_endpoints.length) return peer.local_endpoints[0];
  if (isReachable(peer) && peer.observed_ip) return `${peer.observed_ip}:${peer.listen_port}`;
  return null;
}

// ---- flow computation -----------------------------------------------------

function resolve(sel, ctx) {
  const { nodes, policy } = ctx;
  const ipOf = (n) => ({ owner: n.id, prefix: `${n.ip}/32` });
  if (sel === '*') {
    const out = nodes.map(ipOf);
    for (const n of nodes) for (const r of n.approved_routes) out.push({ owner: n.id, prefix: r });
    return out;
  }
  if (sel === 'autogroup:member') return nodes.filter((n) => !n.tags.length && n.owner_email).map(ipOf);
  if (sel === 'autogroup:tagged') return nodes.filter((n) => n.tags.length).map(ipOf);
  if (sel.startsWith('tag:')) return nodes.filter((n) => n.tags.includes(sel)).map(ipOf);
  if (sel.startsWith('group:')) {
    const members = new Set(policy.groups[sel] || []);
    return nodes.filter((n) => !n.tags.length && members.has(n.owner_email)).map(ipOf);
  }
  if (sel.includes('@')) {
    const e = sel.toLowerCase();
    return nodes.filter((n) => !n.tags.length && n.owner_email === e).map(ipOf);
  }
  const cidr = policy.hosts[sel] || (ip.isCidr(sel) ? ip.normCidr(sel) : null);
  if (!cidr) return [];
  const out = [];
  for (const n of nodes) {
    if (ip.ipInCidr(n.ip, cidr)) out.push(ipOf(n));
    for (const r of n.approved_routes) {
      const x = ip.intersect(r, cidr);
      if (x) out.push({ owner: n.id, prefix: x });
    }
  }
  return out;
}

function computeFlows(ctx) {
  const flows = [];
  const seen = new Set();
  for (const rule of ctx.policy.acls) {
    const srcs = rule.src.flatMap((s) => resolve(s, ctx));
    for (const d of rule.dst) {
      const { sel, ports } = splitDst(d);
      const dsts = resolve(sel, ctx);
      for (const s of srcs) for (const t of dsts) {
        if (s.owner === t.owner) continue;
        const k = `${s.owner}|${s.prefix}|${t.owner}|${t.prefix}|${ports}`;
        if (seen.has(k)) continue;
        seen.add(k);
        flows.push({ src: s, dst: { ...t, ports } });
      }
    }
  }
  return flows;
}

// ---- netmap ---------------------------------------------------------------

/**
 * Build the WireGuard view for one node.
 * ctx = { nodes: [active nodes, parsed], policy, tenantCidr, flows? }
 */
function buildNetmap(selfId, ctx) {
  const byId = new Map(ctx.nodes.map((n) => [n.id, n]));
  const self = byId.get(selfId);
  if (!self) throw new Error('node not active');
  const flows = ctx.flows || computeFlows(ctx);

  // peerId -> Set of prefixes that must be routed to / accepted from that peer
  const want = new Map();
  const add = (id, prefix) => {
    if (!want.has(id)) want.set(id, new Set([`${byId.get(id).ip}/32`]));
    want.get(id).add(prefix);
  };
  const filter = new Map();
  for (const f of flows) {
    if (f.src.owner === selfId) add(f.dst.owner, f.dst.prefix);
    if (f.dst.owner === selfId) {
      add(f.src.owner, f.src.prefix);
      const k = `${f.src.prefix}|${f.dst.prefix}|${f.dst.ports}`;
      filter.set(k, { src: f.src.prefix, dst: f.dst.prefix, ports: f.dst.ports });
    }
  }

  const relays = ctx.nodes.filter((n) => n.is_relay && isReachable(n));

  // A relay forwards for everyone, so it needs every node as a peer.
  if (self.is_relay) {
    for (const n of ctx.nodes) {
      if (n.id === selfId) continue;
      add(n.id, `${n.ip}/32`);
      n.approved_routes.forEach((r) => add(n.id, r));
    }
  }

  const peers = new Map(); // peerId -> { node, prefixes:Set, via:[] }
  const entry = (n) => {
    if (!peers.has(n.id)) peers.set(n.id, { node: n, prefixes: new Set([`${n.ip}/32`]), via: [], viaNodes: [] });
    return peers.get(n.id);
  };
  const selfReach = isReachable(self);
  for (const [pid, prefixes] of want) {
    const peer = byId.get(pid);
    const direct = self.is_relay || selfReach || isReachable(peer) || sameNat(self, peer);
    const relay = !direct && relays.find((r) => r.id !== selfId && r.id !== pid);
    const target = relay ? entry(relay) : entry(peer);
    if (relay) { target.via.push(peer.name); target.viaNodes.push({ name: peer.name, ip: peer.ip, os: peer.os || '' }); }
    prefixes.forEach((p) => target.prefixes.add(p));
  }

  // WireGuard needs each prefix on exactly one peer; first (most specific owner) wins.
  const claimed = new Set([`${self.ip}/32`, ...self.approved_routes]);
  const order = [...peers.values()].sort((a, b) => (b.node.last_seen || 0) - (a.node.last_seen || 0));
  const outPeers = [];
  for (const p of order) {
    const allowed = [];
    for (const pre of [...p.prefixes].sort()) {
      if (claimed.has(pre)) continue;
      claimed.add(pre);
      allowed.push(pre);
    }
    if (!allowed.length) continue;
    outPeers.push({
      id: p.node.id,
      name: p.node.name,
      os: p.node.os || '',
      publicKey: p.node.public_key,
      ip: p.node.ip,
      endpoint: endpointFor(self, p.node),
      allowedIps: allowed,
      keepalive: selfReach ? 0 : 25,
      relayFor: p.via,
      relayed: p.viaNodes, // the devices reached through this relay (for device lists)
    });
  }
  outPeers.sort((a, b) => a.name.localeCompare(b.name));

  return {
    self: {
      id: self.id,
      name: self.name,
      ip: self.ip,
      tenantCidr: ctx.tenantCidr,
      listenPort: self.listen_port,
      isRelay: !!self.is_relay,
      routes: self.approved_routes,
      reachable: selfReach,
    },
    peers: outPeers,
    packetFilter: [...filter.values()],
  };
}

// Who can reach whom (for the topology view).
function edges(ctx) {
  const flows = ctx.flows || computeFlows(ctx);
  const set = new Map();
  for (const f of flows) {
    const k = `${f.src.owner}>${f.dst.owner}`;
    if (!set.has(k)) set.set(k, { from: f.src.owner, to: f.dst.owner, subnet: false });
    if (!f.dst.prefix.endsWith('/32') || !f.src.prefix.endsWith('/32')) set.get(k).subnet = true;
  }
  return [...set.values()];
}

module.exports = { DEFAULT_POLICY, validate, computeFlows, buildNetmap, edges, isReachable };
