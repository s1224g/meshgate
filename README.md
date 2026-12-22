# SBS Command Center

Small Business Solutions' remote management platform. It is built on **Meshgate** (the name you will still see in file names, folders and settings).

A self-hosted, multi-tenant WireGuard mesh VPN, in the spirit of Tailscale. One control plane serves many organizations (companies or customers). Each one gets its own private network, with:

- **Device-to-device mesh.** Every machine gets a stable `100.64.x.y` address and connects directly to the peers it is allowed to reach.
- **Site-to-site.** A Linux gateway in each office or VPC advertises its LAN subnets. Once an admin approves a subnet, whole networks can reach each other.
- **Access rules.** A JSON policy covers groups, tags, users, host aliases, subnets and ports. Unmatched traffic is denied. Agents enforce the rules on every machine with iptables.
- **NAT handling.** Peers connect directly when either side is reachable, and use LAN addresses when they sit behind the same NAT. When both sides are behind NAT, traffic goes through a relay you choose.
- **Enrollment.** Machines join with one-off, reusable or ephemeral auth keys, or with an interactive login link (`meshgate-agent up` prints a URL you approve in the console). Phones get a downloadable WireGuard config.
- **Remote desktop in the browser.** Open Windows, macOS and Linux machines over RDP, VNC or SSH from any browser, with nothing installed on the computer you connect from. See [Remote desktop](#remote-desktop).
- **Machine health monitoring.** Agents report CPU, memory, disks, uptime, temperature and chosen services. Alerts open for offline machines and threshold breaches. See [Monitoring](#monitoring).
- **Admin console.** Machines, monitoring, remote desktop, sites and topology, route approval, policy editor with a reachability matrix, auth keys, users and roles (owner, admin, member), an audit log, and switching between organizations.

There are no npm dependencies. (The remote-desktop window uses the Apache Guacamole browser client, which you download with one command; see below.) It needs Node.js 22.5+ (for the built-in `node:sqlite`) on the server, and Node 18+ with `wireguard-tools`, `iproute2` and `iptables` on Linux agents.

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

## Hosting it for real

To run Meshgate on its own server with a real address and HTTPS, see **[deploy/README.md](deploy/README.md)**. One command on a fresh Ubuntu server sets up the service, HTTPS, the firewall and backups.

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

**Windows 10 / 11 / Server.** Install [Node.js LTS](https://nodejs.org) and [WireGuard for Windows](https://www.wireguard.com/install/). Then, in an **Administrator** PowerShell:

```powershell
New-Item -ItemType Directory -Force "C:\Program Files\Meshgate" | Out-Null
Invoke-WebRequest https://vpn.example.com/agent/meshgate-agent.js -OutFile "C:\Program Files\Meshgate\meshgate-agent.js"
node "C:\Program Files\Meshgate\meshgate-agent.js" up --server https://vpn.example.com --auth-key mgk-... --once
node "C:\Program Files\Meshgate\meshgate-agent.js" install-service --server https://vpn.example.com
```

- **Tunnel:** runs as WireGuard for Windows' own tunnel service. It shows as `meshgate0` in the WireGuard app.
- **Access rules:** become inbound Windows Firewall rules in the `Meshgate` group, and the tunnel interface is set to the Public profile. Existing allow rules that cover all profiles still apply, so review them on machines with sensitive services.
- **Keeping it running:** `install-service` adds a startup task that runs as SYSTEM and restarts if it stops. `uninstall-service` removes the task, and `logout` removes everything.
- **Changes to peers and routes:** peer key and endpoint changes apply in place. Changes to which addresses a peer covers restart the tunnel for about a second.
- **Linux only:** Windows machines can't share LAN subnets (`--advertise-routes`), act as relays, or be the remote-desktop gateway.

**Site-to-site checklist:**
1. Run a gateway per site with `--no-snat`.
2. Approve each site's routes.
3. On each LAN's router, add a static route for the remote subnets pointing at the local gateway.
4. Allow the subnets in the access rules, e.g. `{"action":"accept","src":["10.1.0.0/16"],"dst":["10.2.0.0/16:*"]}`.

Leave SNAT on (the default) when only mesh devices need to reach the LAN. Then the LAN needs no route changes.

**Relays:** mark one well-connected machine with a public IP (or a forwarded UDP port) as a relay on its machine page. It forwards traffic between peers that are both behind NAT.

**Built-in relays (automatic).** Servers set up with `deploy/install.sh` relay for every customer on their own, so devices behind home or office routers reach each other with no setup. As soon as a customer has two devices with VPN on, the server's machine starts a relay for that customer, and it removes the relay when the customer no longer needs one.

- Each customer's relay runs in its own Linux network namespace with its own UDP port (41700, 41701, …), so customers never share a network, even though they use the same 100.64.x.x addresses.
- Devices that can connect directly still do. Only traffic between two devices that are both behind NAT goes through the relay, so that traffic uses the server's bandwidth.
- Relays don't appear in device lists, counts or billing. The tray's device list shows the devices behind a relay, not the relay itself.
- Run by the `meshgate-relays` service (`journalctl -u meshgate-relays -f`). To turn it off, leave `MESHGATE_RELAY_SECRET` empty in `/etc/meshgate.env` and re-run the installer.
- If your cloud provider has its own firewall (for example DigitalOcean Cloud Firewalls), allow inbound **UDP 41700-41999** there. The server's own firewall needs no change.

## Provider and customers (MSP)

Meshgate can run as a managed service provider's platform. One organization is the **provider** (for example, your IT company), and every other organization is a **customer**.

- **Turning it on.** The platform admin (the first account) opens the provider's **Settings** and clicks **Make … the provider**.
- **Provider staff.** The provider's **admins and owners** automatically get the same role in every customer: machines, keys, rules, users, monitoring, remote desktop and screen sharing. The provider's **members** see only the provider. Removing or demoting someone at the provider ends their customer access immediately.
- **Customer staff.** Customer staff are optional. Invite them from the customer's **Users** page; they only ever see their own company.
- **Creating organizations.** Only provider admins can create organizations, and each one is a customer. Public sign-up turns off.
- **Customers dashboard.** The provider's **Customers** page lists every customer's machines, online count and alerts, plus all open alerts across customers.

## Monitoring

Monitoring covers machine health, in the style of an RMM tool like Atera. Every agent reports a small health snapshot with its normal check-in, so nothing extra connects or listens.

- **Reported:** CPU %, load, memory, every real disk, uptime, the hottest temperature sensor, and the state of any systemd services you list with `--monitor-services nginx,postgresql`. Turn reporting off with `--no-metrics`.
- **Alert rules** (per organization, under Monitoring → Alert rules):
  - **Offline:** no report for 5 min. Applies to tagged machines (servers, gateways) by default, so laptops that go to sleep don't raise alarms. You can switch it to all machines or off.
  - **CPU and memory:** 90%+ sustained for 10 min.
  - **Disk:** warning at 85%, critical at 95%.
  - **Temperature:** 85 °C.
  - **Services:** any listed service that is failed or stopped.
- **Alert lifecycle:** an alert updates in place as things get worse, closes by itself when the condition clears, and can be acknowledged or resolved by admins. Mute a machine during maintenance. Alerts show in the Monitoring inbox, and the open count appears in the sidebar.
- **History:** one sample per machine per minute is kept for 7 days, with charts for the last 6 h, 24 h or 7 days. Resolved alerts are kept for 90 days.

Windows machines report drives (C:, D:, …), memory, CPU, uptime and services listed with `--monitor-services` (names as in `sc query`). Temperature is Linux only.

Not yet: macOS agents, checks for network equipment (ping, ports, HTTP, SNMP), and email or Slack notifications.

## Import from Atera

**Admin → Import from Atera** (shown on the provider's menu, for the provider's admins) brings your Atera data into Command Center through Atera's API:

- **Customers**, with their address, phone, fax, website, business number and notes. These appear under each customer's **Settings → Customer details**. The customer's email domain is added to its ticket email domains. An existing customer with the same name is matched, not duplicated.
- **Contacts**: names, emails and phones.
- **Devices**: every computer Atera manages, listed per customer and marked **Agent installed** or **Not yet**, so you can see where the Command Center agent is still missing. Devices aren't enrolled automatically.
- **Tickets**, open and closed: status, priority, type, impact, requester, the technician (matched by email to your users) and the whole conversation, with internal notes kept internal. Tickets get new Command Center numbers.

- **Time entries** on each ticket: technician (matched by email), start, end and duration, description, billable or not, and Atera's rate name and price. Billable ones show as labor on the monthly bill for the month the work was done.
- **Attachments**: Atera's API has no list of ticket attachments, so the import downloads the files and screenshots that are linked or pasted in ticket comments (up to 10 MB each, 20 per ticket, public https links only). Internal comments' files stay internal. A link that can't be downloaded stays in the comment text.

Setup: in Atera, create an API token and paste it on the page. It is checked, then stored encrypted. **Preview** shows how much Atera has, and **Import now** runs in the background with progress. Running it again is safe. Records are matched by their Atera IDs, so a second run updates customers, contacts and ticket status and adds only the new comments.

## Antivirus (Meshgate Protect)

**Protect** shows Microsoft Defender's status on every Windows machine that runs the agent. Nothing extra is installed: Defender is built into Windows 10/11 and Windows Server 2016+.

- Every 15 minutes the agent reads Defender's status and its detections from the last 30 days (read-only PowerShell: `Get-MpComputerStatus`, `Get-MpThreatDetection`). Turn it off per machine with `--no-protect`.
- The console shows each machine as **Protected**, **Needs attention**, **At risk**, **No antivirus**, or **Other antivirus** (when another product such as Sophos is installed, Defender steps aside and Meshgate reports that product's name instead of raising an alert).
- Alerts go to the Monitoring inbox: real-time protection off or no antivirus running (critical), definitions older than 3 days or no scan in 7 days (warnings; both limits are under **Alert rules**). Each threat Defender finds opens its own alert, critical until Defender has quarantined or removed it, and it stays open until an admin acknowledges or resolves it.
- Threat history is kept for 90 days. Customer staff can see their own organization's status; only admins change rules or close alerts.
- To test, download the harmless EICAR antivirus test file (from eicar.org) on a Windows machine. Defender quarantines it and an alert appears within 15 minutes (restart the Meshgate task to see it sooner).

## Device security (find, lock, wipe)

**Device security** finds, locks and wipes lost or stolen Windows computers, in the style of DriveStrike. Only the provider's admins (SBS) can see this page and use it. Customer staff, including customer admins, cannot. On a server with no provider organization, each organization's own admins can. Every action is written to the audit log.

- **Location.** Every 4 hours the agent reports where the computer is, and every 5 minutes once it is marked **lost**. When Windows location services are on, it uses them (GPS / Wi-Fi, accurate to a few metres). Otherwise the server works out an approximate location from the computer's public IP address using [ipinfo.io](https://ipinfo.io). Set `MESHGATE_IPINFO_TOKEN` for higher lookup limits, or `MESHGATE_GEOIP=off` to turn lookups off. Locations are kept for 30 days. The map uses OpenStreetMap tiles. **Tell your customers' employees that company computers report their location.**
- **Lock.** Signs everyone out and blocks sign-in, at the keyboard and over Remote Desktop, for every account that has used the computer: local, Microsoft, domain and Entra ID accounts. Your message appears on the sign-in screen. The lock survives restarts. Unlock it from the console, or without internet: save the unlock code the console shows in a file named `meshgate-unlock.txt` on a USB drive and plug the drive in. The agent itself keeps running, so the computer stays reachable.
- **Message and alarm.** Shows a full-screen message to whoever is signed in, optionally with a 2-minute alarm at full volume.
- **Wipe.** Resets Windows and removes everything, using Windows' built-in remote wipe (the same one Intune uses). To confirm, type the computer's name and your password. You can cancel the wipe until the computer picks it up; after that it can't be undone.
- Turn all of this off on one machine with the agent option `--no-security`.
- Limits: someone who reinstalls Windows from a USB stick gets past the lock, but not past BitLocker if it's on. Lock, message and wipe reach the computer only when it's online. A lock applies the next time the computer connects.

## File backup

File backup covers Windows machines (Linux to follow). It is built on [restic](https://restic.net): encrypted before data leaves the machine, deduplicated (daily backups only store what changed), and versioned.

- **Plans.** Choose folders, a schedule (daily at a time, or every N hours, in each machine's local time) and how much to keep (daily / weekly / monthly), then pick the machines. Open and locked files are included via Windows snapshots (VSS). A machine that was off catches up when it comes back.
- **Storage.** Data goes to **S3-compatible storage** (Backblaze B2, Wasabi, Hetzner Object Storage, AWS…), set once by the platform admin under **Settings → Backup storage**. Meshgate relays the data, so machines never hold storage credentials. Without S3, backups go to the server's own disk (fine for testing).
- **Ransomware-safe.** Each machine's agent has **append-only** access to its own repository: it can add backups but can't overwrite or delete them. Cleaning up old backups (`forget` + `prune`) runs on the server.
- **Keys.** The provider holds the keys: each machine's repository password is stored encrypted with the server key (`secret.key`; keep the installer's backups of it). Admins can browse and restore even when the machine is gone, and a removed machine's backups are kept.
- **Restore.** **Browse & restore** any backup: download a file, or a folder as a .zip, or restore onto the original machine or another one, either in place or to a folder.
- **Alerts.** A failed backup raises a critical alert. A machine with no successful backup for a day (or twice its interval) raises a warning. Both clear on the next success, and both show in Monitoring and on the Customers dashboard.

**Setup.**
- The hosting installer installs restic on the server and downloads restic for Windows, verified against the release's `SHA256SUMS`. Elsewhere, run `node scripts/fetch-restic.js`.
- Agents download restic from the server and check its SHA-256 before using it.


**From the device screen:** click a device under **Devices** to see its backup schedules, run one now, edit it, or add **+ New schedule for this device** (folders, time, how long to keep). It is the same plan as on the Backup page, with that device ticked.

## Billing (add-on pricing)

**Billing** (provider admins) prices each customer's services per month. Every service has an icon on each device, and each device is billed for the icons switched on for it:

| Item | Billed per | Counted from |
|---|---|---|
| VPN, Remote Access, Backup, Network scan | device | devices with that icon on |
| Your own add-ons (e.g. DriveStrike) | device | devices with that add-on's icon on |
| Backup storage | GB | everything stored in that customer's backups |

**Prices** sets the default price list and your own add-ons (each add-on becomes an icon). **Special prices** sets a customer's own prices. Usage is recorded every hour, and each month is billed on its busiest day, so switching a service off part-way through a month takes effect on next month's bill. **Export CSV** gives one line per customer and item, ready for invoicing. The provider's own organization is never billed.

## One VPN per customer

Every customer has its own private network (its own address range); devices never see another customer's devices.

**One network for all VPN devices** (VPN page and Access rules): every device of the customer with VPN on reaches every other one, and its sites' subnets, whatever the access rules say. It is on for customers with the standard rules, and turns on when you click a customer's VPN icon to switch VPN on for all its devices. Turn it off to let only the access rules decide.

**On the PC:** the tray icon's **Devices on the network…** lists the other devices on the customer's VPN (name, address, online, office subnets). Double-click one for Remote Desktop, or copy its address.

## Service icons: VPN, Remote, Backup, Network scan and add-ons

Each device has an icon per service (**Devices → All devices**, and the device's details). Click one to switch that service on or off for that device.

Each customer row on **Customers** (and the customer's **Settings → Services**) shows the same icons with how many devices have each one. Clicking switches it on for all of that customer's devices, or off for all of them when every device already has it. It also becomes the default for that customer's new devices.

- Only the provider's technicians switch services, because they drive billing. Customers see the icons read-only (their own staff may still turn VPN on for a device they add).
- New devices start with what's ticked when you create the install command (Add device) or in the customer's installer (.msi) card.
- Remote, Backup and Network scan need the agent; devices added by hand (routers, phones with a config file) can only have VPN and add-ons.
- **Network scan on:** the device becomes its site's scanner (Network Discovery). Off: it stops scanning.
- **VPN off:** no WireGuard tunnel, and the device is nobody's peer. The agent keeps running for health, antivirus, screen sharing, backup and tickets.
- **Remote off:** no screen sharing or remote desktop sessions to that device.
- **Backup off:** no scheduled or manual backups run. Existing backups can still be browsed and restored.

## Tickets

**The ticket list** (like Atera's):
- **Views:** All Active Tickets, My Tickets, Unassigned, Unread, Waiting on Customer, Scheduled, On Hold, Overdue, Resolved & Closed, All Tickets. **Save View** keeps your own views (in this browser).
- **Search** and **Filters** (status, priority, technician, customer, type, group, read/unread, overdue).
- **Bulk actions** on ticked tickets: **Delete**, **Assign ticket**, **Set status**, **Set priority**, **Merge tickets** (comments, files and time move into one; the others close).
- **Each row:** the customer, details (number, title, customer | contact, created / modified), creation date, SLA (due date: due in / overdue), and drop-downs for technician, priority, **Activity status** (Read / Unread, per technician; a new reply makes it unread again) and **Status**. Statuses: Open, In progress, Scheduled, Waiting on Customer, On Hold, Resolved, Closed.

**New ticket** opens a full page, laid out like Atera's:
- **Requester:** Customer, then Contact (search by name or email; **+ Add contact** for people without a login), then Device (the contact's own devices listed first).
- **Ticket details:** Title, a Description with bold/italic/underline/strike, lists and links, and attachments (up to 10 MB each).
- **Time and scheduling:** "Include ticket creation in work time" (the clock counts while you type), plus a due date under **Schedule ticket**.
- **Assignment:** Group (add your own) and technician.
- **Ticket properties:** Type (Incident, Problem, Request, Change), Priority (Low, Medium, High, Critical) and Impact.

The footer lists the required fields still missing. On a ticket, technicians also change the group, type, impact and due date, attach files (optionally internal), and **+ Add time entry**: a duration (hh:mm:ss) or a start and end (12 h or 24 h clock), a description, billable at a labor rate or not, and the technician. Entries can be edited and deleted.

**Labor rates** (Billing → Prices, per hour; the first is the default) price billable time. Each month's bill adds a "Labor: <rate>" line per customer with the hours started that month, at the rate each entry was logged with. Customers see neither internal files nor work time.

A helpdesk built into the console. Technicians (the provider's admins and owners) see every customer's tickets under **Tickets**. They assign tickets, set status and priority, and write **internal notes** that customers never see. Customers with a login open tickets and follow their own (a customer's admins see all of their organization's), and they can reply, mark tickets solved or reopen them. A customer reply reopens a ticket that is waiting on them.

Tickets also come from:

- **Monitoring alerts:** the **Ticket** button on an alert opens a ticket once, assigned to you, with high priority for critical alerts.
- **The tray icon on a managed PC:** **Request support…** asks for a name, an email and the problem, and the PC's agent files it as a ticket linked to that machine. (Signed-in users can drop requests into `C:\ProgramData\SBS Command Center\support`, but they cannot read other people's.)

### Ticket email (Postmark)

Under **Settings → Ticket email (Postmark)** (provider admins):

1. In Postmark, create a server. Verify your domain (sbsva.com) or the sender address under **Sender signatures**.
2. Paste the server's **API token** and a From address, e.g. `SBS Support <support@sbsva.com>`.
3. Copy the server's **inbound address** (Default Inbound Stream, `…@inbound.postmarkapp.com`) into the console. In Postmark's inbound settings, paste the **inbound webhook URL** that the console shows.
4. Forward your support mailbox (e.g. support@sbsva.com) to that inbound address.

Customers then get a receipt for each request, every public reply from a technician, and a note when a ticket is resolved. When a customer replies, the assigned technician is emailed. Internal notes are never emailed.

Replies are threaded back to the right ticket. Every reply address is signed. A `[#1001]` in the subject is accepted only from the ticket's requester, a login of that customer, or a technician.

New emails open tickets for the sender's customer. The customer is found by the sender's login, then by the customer's **ticket email domains** (set in that customer's Settings). Anything else lands under the provider, where a technician moves it to the right customer. Automatic replies and duplicate deliveries are ignored.

## Patch Management

Windows computers with agent 1.2.0 or later (agents update themselves) report what they're missing. Windows Update comes in by category: security, critical, definitions, updates, drivers and feature packs. Third-party apps come from winget: Chrome, Zoom, Adobe Reader and the like. Each computer scans every 6 hours and after every install.

- **Patch Management** (menu) covers every customer; each customer also has a **Patches** tab.
- **Install on demand:** tick computers and use **Install updates…** to install whole categories, with or without apps. Or click a computer to pick single updates. Choose the restart: never, if needed, or always. A restart shows a 5-minute warning on screen first.
- **Automatic patching:** set per organization the days, the time (each computer's own local time), what to install and the restart rule. The agent scans, installs and restarts at that time.
- **History:** every scan and install, with what was installed and what failed.

## Reports

**Reports** (menu, SBS staff) has four reports. Each can cover all customers or just one, and exports to CSV:
- **Device inventory:** every device with OS, address, agent, CPU cores, memory, disk (free), uptime and last seen.
- **Patch & backup status:** missing updates per category, pending restarts, backup state and last good backup. "Only devices that need attention" narrows the list.
- **Tickets & time:** for a date range, tickets opened and resolved, plus hours, billable hours and amount per customer and per technician. The time entries themselves are listed too.
- **Customer summary:** a one-page monthly report for a customer, covering devices, updates, backups, alerts, tickets, hours and the month's charges. **Print / Save as PDF** prints just the report.

A customer's own admins can open the reports for their organization (`?tenant=` in the API).

## Automatic agent updates

Agents installed as a service (Windows startup task, Linux systemd) update themselves. With each check-in the server says which agent it has. When a PC's copy differs, it downloads the new one, checks its fingerprint and that it parses, keeps the old copy as `meshgate-agent.js.old`, and restarts within about a minute. The tray icon restarts too when it changed. Updating the server (`deploy/install.sh`) is all it takes.

- Turn it off for one machine with `--no-auto-update` on its agent, or for everything with `MESHGATE_AGENT_AUTO_UPDATE=false` in the server's environment.
- Agents from before version 1.1.0 can't update themselves: reinstall those PCs once (uninstall, then the customer's current .msi).

## Windows installer (.msi) per customer

Every organization has its own Windows installer. Get it from **Customers → Download installer** or **Add device → Download .msi**. Double-click it on a PC, or deploy it silently with `msiexec /i SBS-Command-Center-<customer>.msi /qn` through Group Policy, Intune or another RMM.

- It installs Node.js and WireGuard (after checking the Node.js checksum and WireGuard's signature) and the agent, then adds the startup and tray-icon tasks. The PC appears under Machines a few minutes later. Setup runs in the background, because Windows allows only one installation at a time. Its log is at `C:\ProgramData\Meshgate\install.log`.
- It shows the SBS logo in Apps / Programs and Features. Uninstalling it disconnects the PC and removes its tasks.
- The enrollment key inside is reusable, unique to that organization, and stored encrypted. **New installer key** revokes it: older installers stop enrolling new PCs, and PCs that are already enrolled keep working.
- The server builds installers with `wixl` from msitools (`apt install msitools wixl`, which the hosting installer does). CI installs a real .msi on Windows, then uninstalls it.

## Network discovery

**Network** lists every device on each customer site's LAN, like Atera's network scanner. Pick one machine per site as its scanner, preferably a Windows PC or server that is always on. **Scan now** then sweeps that machine's LAN (or the subnets you list, up to 4096 addresses). The sweep uses ping, the ARP table, common TCP ports, reverse DNS, NetBIOS names and SNMP v2c. For each device you get:

- its IP address, MAC address and maker (from the IEEE registry, which the hosting installer downloads with `scripts/fetch-oui.js`)
- its open ports and a guessed type (printer, switch, camera, Windows PC…)
- if it answers SNMP: model, serial number, interfaces and printer toner levels

Other features:

- **New devices:** the first scan is the baseline. Devices that later scans find for the first time are marked *new*, and an alert appears on the Monitoring page.
- **Watch a device:** the scanner pings it every minute. After three missed checks a critical alert opens, and it closes when the device answers again.
- **Remote desktop:** open RDP, VNC or SSH ports can be added as remote desktop targets. This works when the device runs the agent, or when its LAN is shared through a site gateway.
- **Install agent:** from a Windows scanner, Meshgate can install the agent on a Windows PC remotely. It uses an administrator account through WMI, falling back to WinRM, and a one-time auth key. The password is used once and never stored. The PC must allow remote management (domain PCs usually do). The same installer also works by hand: Add device → Windows → "One step".

Community strings are stored encrypted and never sent back to the browser. Network pages are for admins only.

## Screen sharing

Screen sharing works like RemotePC: you see and control the screen of the person signed in to a Windows machine, from your browser. It needs nothing on the computer beyond the Meshgate agent (Node.js 22+), and it works on Windows Home.

- **How it connects.** The agent runs as SYSTEM, so for each session it starts a small helper inside the signed-in user's session. The helper captures the screen and sends only the 128×128 tiles that changed, as JPEG, at up to about 10 frames per second. It also types and clicks for the viewer. Everything goes through the agent's outbound connection; nothing listens on the network.
- **Consent.** By default the person at the computer gets an **Allow / Deny** prompt (it declines by itself after 30 s). Admins can switch the organization to **unattended**. Either way, a red "Your screen is being shared with …" bar with a **Stop sharing** button stays on screen for the whole session. The bar is hidden from the capture itself.
- **Who can view.** Admins can view every machine. People can view their own (untagged) machines. Sessions are logged and audited.
- **Keyboard.** Keys are sent as PC scan codes, so the remote keyboard layout applies. **Type text** sends a whole string.
- **Not yet supported:** the lock screen and UAC prompts (Windows shows them on a protected desktop), multiple monitors (only the primary one is shared), Ctrl+Alt+Del, clipboard sync, file transfer, and macOS/Linux screens.

If something fails on the computer, the reason appears in the viewer window. The helper also logs to `%TEMP%\meshgate-screen.log` for the signed-in user.

## Remote desktop

Remote desktop works like RemotePC, but over your own mesh. Users click **Connect** in the console, and the computer's screen opens in a new browser tab.

```
Browser ──HTTPS/WebSocket──► Meshgate ◄──WebSocket (dials out)── gateway machine ──► guacd ──RDP/VNC/SSH over the mesh──► computer
```

- **Gateway machine.** Each organization picks one of its own Linux machines to run [Apache Guacamole's](https://guacamole.apache.org/) `guacd` on localhost, plus the agent with `--rd-gateway`. The agent connects *out* to Meshgate, so the gateway needs no open ports. It sits inside that organization's mesh only, so organizations never share a gateway.
- **Access rules are automatic.** When remote desktop is turned on for a computer, Meshgate adds a hidden rule that lets only the gateway reach only that computer's remote-desktop port. Your policy doesn't need opening up, and the target's firewall still drops everything else.
- **Who can connect.**
  - Admins can open every computer.
  - Owners can open their own machines.
  - Other people can open a computer when its **Who else can connect** list names them (emails, `group:` names from the access policy, or `autogroup:member`).
  - Members can turn on remote desktop for their own machines, which only they (and admins) can then open.
- **Computers without the agent.** A Windows PC on an office LAN works too. If a site gateway has an approved route for that LAN, add the computer by its LAN address.
- **Credentials.** Saved passwords and SSH keys are encrypted with AES-256-GCM. The key comes from `MESHGATE_SECRET_KEY`, or a random key in `data/secret.key`; back it up with the database. Passwords are decrypted only in memory while a session starts, and never reach the browser. Each Connect click issues a one-time token that expires after 60 seconds.
- **Logs.** Sessions (who, which computer, from where, how long) appear on the Remote desktop page. Configuration changes go in the audit log.

**Setup**

1. On the Meshgate server, download the browser client. It is the only third-party code, and every file is checked against a pinned SHA-256:
   ```bash
   node scripts/fetch-guacamole-client.js
   ```
2. On a Linux machine that is already in the network, start guacd on localhost and run the agent as the gateway. The gateway needs Node.js 22+.
   ```bash
   sudo docker run -d --name guacd --restart unless-stopped -p 127.0.0.1:4822:4822 guacamole/guacd:1.5.5
   sudo meshgate-agent up --server https://vpn.example.com --rd-gateway
   sudo meshgate-agent install-service --server https://vpn.example.com --rd-gateway
   ```
3. In the console, open **Remote desktop**, choose that machine as the gateway, and add computers.

Enable the service on each computer:

| OS | How |
|---|---|
| Windows (Pro/Enterprise) | Settings → System → Remote Desktop |
| macOS | System Settings → General → Sharing → Screen Sharing (choose VNC in Meshgate) |
| Linux | `xrdp` (RDP) or any VNC server, or `sshd` |

If you use a reverse proxy, it must pass WebSocket upgrades for `/api/rd/tunnel` and `/api/agent/v1/rd/tunnel`. Caddy does this by default.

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
server/monitoring.js   Health reports, samples, alert rules and the alerts API
server/backup.js       File backup: restic REST backend (append-only for agents), plans, runs, retention, browse/restore
server/lib/storage.js  S3-compatible object storage client (SigV4) and local-disk storage
server/remote.js       Remote desktop: computers, access, one-time tokens, gateway jobs, Guacamole handshake
server/lib/ws.js       Minimal WebSocket server (browser and gateway tunnels)
server/lib/guac.js     Guacamole protocol encoding / stream parsing
server/lib/db.js       SQLite schema
server/public/         Admin console (vanilla JS SPA); rd.html is the remote-desktop window
agent/meshgate-agent.js  Linux agent: local keygen, register, long-poll, wg syncconf, routes, iptables
```

- Private keys are generated on the device and never sent to the server. The exception is phone configs, which the server generates and shows once.
- Auth keys, node tokens and session tokens are stored only as SHA-256 hashes. Passwords use scrypt.
- Agents long-poll `/api/agent/v1/poll`. Any change (rules, routes, machines) reaches every affected machine within about a second.
- The server sees each agent's public IP. If that IP matches one of the agent's own interface addresses, the machine is directly reachable. Admins can override this or set a public `host:port` endpoint.

## Limits compared with Tailscale

This is a working MVP, not a drop-in replacement. Not yet built:

- UDP hole punching and DERP-style relays over HTTPS. Relays here (including the built-in ones) are ordinary WireGuard peers that need a reachable UDP port.
- MagicDNS, exit nodes (`0.0.0.0/0`), IPv6, and SSO/OIDC login.
- Native agents for macOS, iOS and Android. Those devices use static WireGuard configs, which must be re-downloaded when their peers change. (Windows has an agent; see above.)
- High availability for the control plane. It runs as a single SQLite-backed process. Existing tunnels keep working if it goes down, but changes stop propagating.

Before running it for real customers, add HTTPS, backups of the database file, and a security review.
