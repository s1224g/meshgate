# Meshgate

A self-hosted, multi-tenant WireGuard mesh VPN, in the spirit of Tailscale. One control plane serves many organizations (companies or customers). Each one gets its own private network, with:

- **Device-to-device mesh.** Every machine gets a stable `100.64.x.y` address and connects directly to the peers it is allowed to reach.
- **Site-to-site.** A Linux gateway in each office or VPC advertises its LAN subnets. Once an admin approves a subnet, whole networks can reach each other.
- **Access rules.** A JSON policy covers groups, tags, users, host aliases, subnets and ports. Unmatched traffic is denied. Agents enforce the rules on every machine with iptables.
- **NAT handling.** Peers connect directly when either side is reachable, and use LAN addresses when they sit behind the same NAT. When both sides are behind NAT, traffic goes through a relay you choose.
- **Enrollment.** Machines join with one-off, reusable or ephemeral auth keys, or with an interactive login link (`meshgate-agent up` prints a URL you approve in the console). Phones get a downloadable WireGuard config.
- **Admin console.** Machines, sites and topology, route approval, policy editor with a reachability matrix, auth keys, users and roles (owner, admin, member), an audit log, and switching between organizations.

There are no npm dependencies. It needs Node.js 22.5+ (for the built-in `node:sqlite`) on the server, and Node 18+ with `wireguard-tools`, `iproute2` and `iptables` on Linux agents.

## Try it in your browser (nothing to install)

1. On this repository's GitHub page, click **Code → Codespaces → Create codespace on main**.
2. Wait about a minute. The demo starts by itself, and the console opens in a new tab. If it doesn't, open the **Ports** tab and click the globe next to port 8080.
3. Sign in as `admin@acme.com` / `demo-password`, or click "Create an account" to make your own organization.

The demo keeps its data in memory, so it resets every time it restarts. You can report problems under **Issues → New issue → Tester report**.

## First run (Windows, macOS or Linux)

1. Install **Node.js 22 LTS or newer** from https://nodejs.org. Then open a **new** terminal (Terminal on macOS, PowerShell on Windows) and check that `node --version` prints v22.5 or higher.
2. `cd` into the unzipped `meshgate` folder, the one that contains `package.json`.
3. Run `node scripts/demo.js`. Leave the window open.
4. Open http://localhost:8080 in your browser and sign in as `admin@acme.com` / `demo-password`.

If port 8080 is busy, run `node scripts/demo.js --port 8081`. Don't open `index.html` directly from the folder: the console only works when the server serves it.

## Quick start

```bash
npm run demo        # sample data at http://localhost:8080 — admin@acme.com / demo-password
npm test            # end-to-end tests (tenant isolation, ACLs, site-to-site, relays, agent dry run)

# Real deployment
MESHGATE_PUBLIC_URL=https://vpn.example.com \
MESHGATE_SECURE_COOKIES=true \
MESHGATE_TRUST_PROXY=true \
PORT=8080 npm start
```

Put the server behind HTTPS (Caddy, nginx or a load balancer). The first account you create becomes the **platform admin**, who can see and create every organization. Set `MESHGATE_ALLOW_SIGNUP=false` to stop anyone else from creating organizations. Admins can still add users.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `HOST` | `8080` / `0.0.0.0` | Listen address |
| `MESHGATE_DB` | `data/meshgate.db` | SQLite file |
| `MESHGATE_PUBLIC_URL` | request host | Base URL used in device login links |
| `MESHGATE_ALLOW_SIGNUP` | `true` | Let anyone create an organization |
| `MESHGATE_TRUST_PROXY` | `false` | Use `X-Forwarded-For` to see devices' public IPs. Required behind a proxy, otherwise NAT detection breaks |
| `MESHGATE_SECURE_COOKIES` | `false` | Mark session cookies `Secure` (use with HTTPS) |

## Connecting machines

```bash
sudo curl -fsSL https://vpn.example.com/agent/meshgate-agent.js -o /usr/local/bin/meshgate-agent
sudo chmod +x /usr/local/bin/meshgate-agent

# A server or laptop
sudo meshgate-agent up --server https://vpn.example.com --auth-key mgk-... --once
sudo meshgate-agent install-service --server https://vpn.example.com      # systemd, survives reboots

# An office gateway sharing its LAN (approve the route on the Sites page)
sudo meshgate-agent up --server https://vpn.example.com --auth-key mgk-... \
     --advertise-routes 192.168.10.0/24 --no-snat --once
sudo meshgate-agent install-service --server https://vpn.example.com --advertise-routes 192.168.10.0/24 --no-snat

meshgate-agent status | down | logout     # --dry-run on any command prints instead of changing the system
```

**Site-to-site checklist:**
1. Run a gateway per site with `--no-snat`.
2. Approve each site's routes.
3. On each LAN's router, add a static route for the remote subnets pointing at the local gateway.
4. Allow the subnets in the access rules, e.g. `{"action":"accept","src":["10.1.0.0/16"],"dst":["10.2.0.0/16:*"]}`.

Leave SNAT on (the default) when only mesh devices need to reach the LAN. Then the LAN needs no route changes.

**Relays:** mark one well-connected machine with a public IP (or a forwarded UDP port) as a relay on its machine page. It forwards traffic between peers that are both behind NAT.

## Access policy

```json
{
  "groups": { "group:eng": ["alice@acme.com", "bob@acme.com"] },
  "hosts":  { "office-lan": "192.168.10.0/24" },
  "acls": [
    { "action": "accept", "src": ["group:eng"],  "dst": ["tag:server:22,443", "office-lan:*"] },
    { "action": "accept", "src": ["tag:server"], "dst": ["tag:db:5432"] }
  ]
}
```

Selectors: `*`, `tag:x`, `group:x`, a user email, `autogroup:member`, `autogroup:tagged`, a host alias, or any IPv4 address or CIDR (mesh IPs or LANs behind approved gateways). Ports: `*`, `22`, `80,443` or `8000-8100`.

Machines enrolled with a tagged key belong to the organization. Untagged machines belong to the user who created the key or approved the login.

## How it works

```
server/app.js          HTTP API, auth, tenancy, agent long-poll endpoint
server/lib/policy.js   ACL engine → per-machine network map (peers, AllowedIPs, endpoints, relaying, packet filter)
server/lib/db.js       SQLite schema
server/public/         Admin console (vanilla JS SPA)
agent/meshgate-agent.js  Linux agent: local keygen, register, long-poll, wg syncconf, routes, iptables
```

- Private keys are generated on the device and never sent to the server. The exception is phone configs, which the server generates and shows once.
- Auth keys, node tokens and session tokens are stored only as SHA-256 hashes. Passwords use scrypt.
- Agents long-poll `/api/agent/v1/poll`. Any change (rules, routes, machines) reaches every affected machine within about a second.
- The server sees each agent's public IP. If that IP matches one of the agent's own interface addresses, the machine is directly reachable. Admins can override this or set a public `host:port` endpoint.

## Limits compared with Tailscale

This is a working MVP, not a drop-in replacement. Not yet built:

- UDP hole punching and DERP-style relays over HTTPS. Relays here are ordinary WireGuard peers that need a reachable UDP port.
- MagicDNS, exit nodes (`0.0.0.0/0`), IPv6, and SSO/OIDC login.
- Native agents for macOS, Windows, iOS and Android. Those devices use static WireGuard configs, which must be re-downloaded when their peers change.
- High availability for the control plane. It runs as a single SQLite-backed process. Existing tunnels keep working if it goes down, but changes stop propagating.

Before running it for real customers, add HTTPS, backups of the database file, and a security review.
