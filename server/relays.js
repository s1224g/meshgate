'use strict';
/*
 * Built-in relays: the server's own machine relays VPN traffic for every
 * customer, so devices behind home or office routers reach each other with no
 * setup. Two devices that can't connect directly (both behind NAT) send their
 * traffic through their customer's relay.
 *
 * The control plane decides which customers need one: any customer with two or
 * more devices that have VPN on. The relay supervisor ("meshgate-agent relays",
 * run as root by deploy/install.sh on the same machine) asks for that list,
 * enrolls one relay per customer, and runs it in its own network namespace with
 * its own UDP port, so customers' address ranges never meet. When a customer no
 * longer needs a relay, its relay device is removed here and the supervisor
 * tears the namespace down.
 *
 * Relay devices are hidden from device lists, counts and billing.
 * Off unless MESHGATE_RELAY_SECRET is set (the installer sets it).
 */
const crypto = require('node:crypto');

// SQL condition, for a nodes row aliased `n` (or unaliased with `id`), that leaves out built-in relays.
const NOT_RELAY = 'n.id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)';
const NOT_RELAY_ID = 'id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)';
const MAX_SLOTS = 300;

function install(deps) {
  const { route, db, cfg, HttpError, bad, createNode, bump, audit, U, bus } = deps;
  const secret = cfg.relaySecret || '';
  const portBase = cfg.relayPortBase || 41700;

  function auth(req) {
    if (!secret) throw new HttpError(404, 'built-in relays are off on this server');
    const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
    const a = Buffer.from(m ? m[1] : ''), b = Buffer.from(secret);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new HttpError(401, 'bad relay secret');
  }

  // Customers with at least two VPN devices (relays themselves don't count).
  const needed = () => new Set(db.all(`SELECT n.tenant_id AS tid FROM nodes n JOIN node_features f ON f.node_id = n.id AND f.vpn = 1
    WHERE n.disabled = 0 AND ${NOT_RELAY} GROUP BY n.tenant_id HAVING COUNT(*) >= 2`).map((r) => r.tid));

  function removeRelay(r, why) {
    if (r.node_id) {
      const n = db.get('SELECT name FROM nodes WHERE id = ?', r.node_id);
      db.run('DELETE FROM nodes WHERE id = ?', r.node_id);
      if (n) audit(r.tenant_id, 'system', 'relay.remove', n.name, why);
    }
    db.run('DELETE FROM builtin_relays WHERE tenant_id = ?', r.tenant_id);
    bump(r.tenant_id);
  }

  function reconcile() {
    const want = needed();
    return db.tx(() => {
      for (const r of db.all('SELECT * FROM builtin_relays')) if (!want.has(r.tenant_id)) removeRelay(r, 'fewer than two VPN devices');
      const used = new Set(db.all('SELECT slot FROM builtin_relays').map((r) => r.slot));
      for (const tid of want) {
        if (db.get('SELECT 1 FROM builtin_relays WHERE tenant_id = ?', tid)) continue;
        let slot = 0;
        while (used.has(slot)) slot++;
        if (slot >= MAX_SLOTS) break;
        used.add(slot);
        db.run('INSERT INTO builtin_relays (tenant_id, slot, created_at) VALUES (?,?,?)', tid, slot, U.now());
      }
      return db.all('SELECT * FROM builtin_relays ORDER BY slot');
    });
  }

  // The supervisor's view: which relays should run. Long-polls until something changes (or 25 s).
  let gen = 0;
  const changed = () => { gen++; bus.emit('relays'); };
  bus.on('bump', changed); // devices added, removed, switched on or off
  route('POST', '/api/relay/v1/desired', async ({ req, res, body }) => {
    auth(req);
    const view = () => {
      const rows = reconcile();
      return rows.map((r) => ({ tenantId: r.tenant_id, slot: r.slot, port: portBase + r.slot, nodeId: r.node_id || null }));
    };
    let relays = view();
    const sig = JSON.stringify(relays);
    if (body.wait && body.sig === sig) {
      await new Promise((resolve) => {
        const done = () => { clearTimeout(timer); bus.off('relays', done); res.off('close', done); resolve(); };
        const timer = setTimeout(done, cfg.pollWaitMs || 25_000);
        bus.on('relays', done);
        res.on('close', done);
      });
      if (res.destroyed) return undefined;
      relays = view();
    }
    return { sig: JSON.stringify(relays), relays, portBase };
  });

  route('POST', '/api/relay/v1/enroll', ({ req, body }) => {
    auth(req);
    const r = db.get('SELECT * FROM builtin_relays WHERE tenant_id = ?', String(body.tenantId || ''));
    if (!r) throw new HttpError(404, 'this customer does not need a relay right now');
    if (!U.isWgKey(body.publicKey)) throw bad('publicKey must be a WireGuard public key');
    const ep = String(body.endpoint || '');
    if (!/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(ep)) throw bad('endpoint must be ip:port');
    return db.tx(() => {
      if (r.node_id) db.run('DELETE FROM nodes WHERE id = ?', r.node_id);
      const node = createNode(r.tenant_id, { publicKey: body.publicKey, hostname: 'sbs-relay', os: 'Built-in relay', userId: null, tags: [], managed: true, listenPort: portBase + r.slot, features: ['vpn'] });
      db.run("UPDATE nodes SET is_relay = 1, reachable = 'yes', public_endpoint = ? WHERE id = ?", ep, node.id);
      db.run('UPDATE builtin_relays SET node_id = ? WHERE tenant_id = ?', node.id, r.tenant_id);
      bump(r.tenant_id);
      audit(r.tenant_id, 'system', 'relay.add', node.name, ep);
      const t = db.get('SELECT name FROM tenants WHERE id = ?', r.tenant_id);
      return { nodeId: node.id, nodeToken: node.nodeToken, name: node.name, ip: node.ip, organization: t.name };
    });
  });

  return { changed, enabled: !!secret };
}

module.exports = { install, NOT_RELAY, NOT_RELAY_ID };
