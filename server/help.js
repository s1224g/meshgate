'use strict';
// Built-in help: one article per part of SBS Beacon. Shown in the Help center and used by
// "Ask Beacon" to answer how-to questions. `who`: 'all' | 'staff' | 'sysadmin'.

const A = (id, title, who, keywords, body) => ({ id, title, who, keywords, body: body.trim() });

const ARTICLES = [
  A('getting-started', 'Getting around SBS Beacon', 'all', 'menu navigation sidebar layout start overview new', `
**The left menu** has the main areas: Dashboard, Tickets, Customers, Devices, Alerts, Patch Management, Reports, Help Desk, Knowledge Base, Assets, Inventory and Password Vault. **Admin** at the bottom holds Automation (scripts and event log scans), Software, Team, Billing, SLAs & Contracts, Auth keys, Audit log, Settings and Import from Atera (some are for System Administrators only).

**Tabs at the top** of a page show its parts, for example Automation has Scripts and Event log scans.

**The top bar** has:
- **Search** (Ctrl+K, or ⌘K on a Mac): jump to any customer, device, ticket or page.
- **Ask Beacon**: ask questions in plain words or ask it to do something.
- **?**: this Help center.
- **+ New**: a ticket, a remote support session, a customer, a document, a script or a contract.
- **Your initials**: change your password or sign out.

**Quick access** in the left menu is your own list of pinned pages: open a page and click **+** next to Quick access.`),

  A('search-quick-access', 'Search (Ctrl+K) and Quick access', 'all', 'search find jump ctrl k command palette pin favorite bookmark quick access shortcut', `
**Search**: press **Ctrl+K** (⌘K on a Mac) anywhere, or click the search box in the top bar. Type part of a customer name, a device name, an IP address, a signed-in user, a ticket number (like 1042) or words from a ticket subject, or the name of a page. Use ↑ ↓ and Enter to open.

**Quick access** is your own list in the left menu:
1. Open the page you want (a customer, a device tab, a ticket view, a report…).
2. Click **+** next to "Quick access" and confirm the name.
3. Click **✎** to rename, reorder or remove links, or paste the address of any page.
Your list is saved to your account, so it follows you to any computer.`),

  A('user-types', 'User types: System Administrator, Technician, Customer Administrator, Member', 'all', 'roles permissions user types team admin technician system administrator customer administrator member access who can', `
- **System Administrator**: everything, including Billing, Settings, SLAs & Contracts, Import from Atera, the Team, and deleting customers.
- **Technician**: runs every customer (devices, tickets, alerts, scripts, patches, software, documentation, passwords, reports, adding customers and their people) but not billing, settings or the team.
- **Customer Administrator**: manages their own company (contacts, portal access, devices, settings). Usually the primary contact.
- **Member**: their own devices and tickets.

**To add staff** (System Administrators): Admin → **Team** → enter the email, choose Technician or System Administrator, **Add**. They get a temporary password (emailed if email is set up).
**To give a customer's contact a login**: open the customer → **Contacts** → ⋯ next to the contact → **Give portal access…** → choose Member or Customer Administrator.`),

  A('customers', 'Customers', 'staff', 'customer add new company client organization tabs more contacts logo address phone', `
**Add a customer**: **+ New → Customer** (or Customers → Add). Enter the name; it gets its own private network range.

**A customer's page** shows its name, phone and address (click "+ Add phone and address"), service switches (VPN, Remote, Backup, Network scan and add-ons), **Download installer**, and **+ New ticket**.
Tabs: Overview, Devices, Assets, Tickets, Alerts, Documentation, Contacts, and **More ▾** (VPN, Remote, Software, Knowledge, Passwords, Backup, Patches, Network, Antivirus, Device Security, Settings).

The **Overview** shows devices online, open alerts, tickets, backups, what needs attention, open tickets, and the **Contract & SLA**. Click the logo square to add the customer's logo.`),

  A('contacts', 'Contacts and portal access', 'staff', 'contacts people users phone email portal login access customer administrator member primary email tickets', `
Each customer's people are its **Contacts** (customer page → Contacts): first and last name, email, phone, extension, mobile, title, department, location, notes, and flags (primary, billing, VIP).

- **Add**: Contacts → **+ Add contact**. Tick "Portal access" to give them a login at the same time.
- **Portal access later**: ⋯ → **Give portal access…** → Member (own devices and tickets) or Customer Administrator (manages the company).
- **Reset a password** or **Remove portal access** from ⋯.

**Tickets by email** are accepted only from contacts (and logins and technicians) when "Only contacts can open tickets by email" is on (Settings → Ticket email). Others get a reply saying they don't have permission and should contact their administrator.`),

  A('install-agent', 'Adding devices (the agent and the Windows installer)', 'all', 'install agent add device msi installer deploy windows linux mac computer enroll gpo intune silent', `
**Windows**: open the customer → **Download installer** (or Devices → + Add device). It's a ready-made .msi for that customer: double-click it on the PC as an administrator, or deploy it silently with \`msiexec /i <file>.msi /qn\` (Group Policy, Intune or another RMM). The PC appears under the customer's Devices a few minutes later.

The installer card also chooses which **services new devices start with** (VPN, Remote, Backup…). Each service that is on is billed.

**Linux and Mac**: Devices → **+ Add device** shows the one-line install command with the customer's key.

Agents update themselves when a new version is on the server.`),

  A('devices', 'The Devices page', 'staff', 'devices list computers columns totals filter status patches reboot last logged in actions', `
**Devices** lists every customer's devices with totals at the top (devices, online, and how many have each service).
Columns: device, customer, services, IP, agent version, **last logged in**, alerts, **patches** waiting, **reboot** pending, last seen, and **Actions ▾**.
Filters: customer, status (online, offline, with alerts, patches available, reboot pending, no agent) and search (name, IP, OS, user).

Click a device to open its **device page**. **Actions ▾** runs a script, restarts, shuts down, restarts in Safe Mode with Networking, or cancels a pending restart.`),

  A('device-page', 'The device page and its tabs', 'staff', 'device page tabs overview software scripts console powershell cmd services files event viewer registry activity domain ip reboot', `
Click any device to open its page. **Actions ▾** at the top runs scripts and power actions.
- **Overview**: machine name, domain, public and private IP, VPN IP, last login, last reboot, status, OS, agent version, date added, patches, restart pending; **Alerts** (acknowledge, resolve, forward); **Activity log** (technician actions, scripts, remote sessions, alerts, sign-ins); **Settings** (services, name, tags, VPN).
- **Software**: what's installed (search, export CSV); on Windows also **Install from repository**.
- **Scripts**: run a library script or a one-off; this device's runs.
- **Console**: PowerShell or CMD (Bash on Linux/Mac), one command at a time, running as SYSTEM/root. The folder carries over between commands.
- **Services**: start, stop, restart, change startup type.
- **Files**: browse, upload (drag and drop), download files or whole folders (zip), new folder, rename, delete.
- **Event viewer** (Windows) / **Logs** (Linux): filter by log, level, time, source, event ID, text.
- **Registry** (Windows): browse, edit values of every type, new/delete keys, export .reg.
Everything is recorded in the device's history and the audit log.`),

  A('device-actions', 'Restart, shut down, Safe Mode', 'staff', 'restart reboot shutdown shut down safe mode networking cancel power', `
On the Devices page (or a device page) click **Actions ▾**:
- **Restart…** / **Shut down…**: choose when (now, which waits 15 seconds, or in 1, 5, 15 or 60 minutes) and the message shown on the screen (Windows).
- **Restart in Safe Mode with Networking…** (Windows): only the next start is in Safe Mode; any restart after that goes back to normal Windows.
- **Cancel pending restart or shutdown**: stops a countdown (including one from Windows Update).
If the device is offline, the action waits until it comes back (up to a day).`),

  A('tickets', 'Tickets', 'all', 'tickets ticket create new assign status priority time entry timer merge reply internal note views filter help desk', `
**New ticket**: **+ New → Ticket** (or + Ticket on the Tickets page). Choose the customer, contact, device, subject, description, type, impact, priority, group, due date and assignee; you can log work time and attach files.

**The ticket list** has views (All active, My tickets, Unassigned, Unread, Waiting on customer, Overdue, SLA at risk, SLA breached, Resolved & closed…), filters, search, and saved views. Change technician, priority and status right in the row; tick tickets for bulk delete, assign, status, priority or merge.

**On a ticket**: reply to the customer, or add an **internal note** (technicians only). The **timer** keeps time per technician; pausing it opens a time entry. **Time entries** (newest on top) can be billable at a labor rate.

Customers can open tickets in the portal, by email (if set up) and from "Request support" on the tray icon.`),

  A('auto-tickets', 'Automatic tickets', 'sysadmin', 'automatic tickets automation technician backup fails offline not checking in device assign', `
Admin → **Settings** → **Automatic tickets** (System Administrators). The system opens a ticket, filed under that customer, when:
- **An automation task runs**: scheduled automations. One ticket per customer per run, listing each device and its result. Solved right away when every device succeeded; left open when any failed.
- **A backup fails**: a failed backup, no successful backup for too long, or a failed backup check. Solved by itself when the backup works again.
- **A device stops checking in**: when its offline alert opens. Which devices and after how many minutes is set per customer under its Alerts tab → **Alert rules**. Solved by itself when it checks in again.

They are always assigned to **Beacon**, the automatic technician (it can't sign in), and **only SBS sees them**: customers never see automatic tickets, not even their administrators. A backup or offline ticket solves itself only while it's still assigned to Beacon and still Open: reassign it, reply or change its status to take it over. Only things that happen after a switch is turned on make tickets.`),

  A('report-pdf', 'Reports as PDF', 'staff', 'pdf export report print save', `
Every report in **Reports** has a **⬇ PDF** button (next to Export CSV). It opens the print dialog: choose **Save as PDF** as the printer. The PDF has the report's name, the customer and the dates on top; wide reports print sideways. Custom reports have the same button.`),

  A('member-rights', 'What customer Members can do', 'sysadmin', 'member members permissions rights access customer user ticket status close reopen solved', `
Admin → **Settings** → **What customer Members can do** (System Administrators). It applies to every customer's **Members**, their everyday users. **Customer Administrators** and your technicians can always do these.
- **Change a ticket's status**: off by default. When off, Members can't mark their ticket solved or closed, or reopen it; they can still reply, and a reply to a solved ticket reopens it so you see it.`),

  A('ticket-statuses', 'Ticket statuses', 'sysadmin', 'ticket status statuses custom add rename color waiting scheduled on hold', `
Admin → **Settings** → **Ticket statuses** (System Administrators).
- Rename and recolor any status; reorder with ↑ ↓.
- **+ Add status**, then choose what it **counts as**: Open, In progress, Waiting on customer, Resolved or Closed. That decides whether tickets are active, reopen when the customer replies, and close on their own.
- Delete your own statuses (their tickets show what they counted as). The five built-in ones can't be deleted.
Click **Save statuses**.`),

  A('event-log-scans', 'Event log scans and suggested fixes', 'staff', 'event log scan scans event viewer errors windows schedule daily weekly monthly fix suggested approve run ai problems', `
Admin → Automation → **Event log scans** checks each Windows device's **System** and **Application** logs and lists the problems that need fixing.

**Schedules**: click **+ Schedule**. Choose every customer or one, **daily**, **weekly** or **monthly**, the time (Eastern), and whether to include warnings. Each run looks back over its period. **Scan now** runs one right away.

**The To fix list**: repeats of the same event are grouped (with how many times and when). Each one is explained in plain words, with how serious it is, the likely cause and the steps to fix it. Harmless noise goes to **Done** as "No action needed". Suggestions use Ask Beacon, so it must be turned on in Admin → Settings.

**Fixing**: open a problem and read the **fix script** (PowerShell, runs as SYSTEM). **Edit script** to change it. **Approve & run** sends it to the device; the result shows as **Fixed** or **Fix failed** with the output. Nothing runs without a technician approving it. If the problem comes back after a fix it returns to the list marked **Came back**.

Other buttons: **Make ticket** (for work that needs a person, or to bill it), **Mark fixed**, **Ignore** (keeps it off the list), **Suggest again**, **Rescan device**.`),

  A('device-cleanup', 'Clean up and tune-up a device', 'staff', 'clean up cleanup ccleaner tune up tuneup temp files disk space registry cleaner optimize defrag trim sfc chkdsk performance slow computer', `
On a device, open **More ▾ → Clean up** (technicians).

**Cleaner**: click **Analyze** to see how much space each item uses: Windows and user temp files, Windows Update downloads, Delivery Optimization, error reports, memory dumps, old logs, thumbnails, Recycle Bin, browser caches and history, Teams cache, old IIS logs and the previous Windows installation. Tick what you want and click **Clean**. Files in use are skipped.

**Tune-up** items run after cleaning: flush DNS, fix registry problems, clear stuck print jobs, component store cleanup, repair system files (DISM + SFC), check the disk, and optimize drives (TRIM or defragment), always last.

**⚡ Run full tune-up** runs every item marked Recommended in one go. Items that can't be undone (Recycle Bin, browser history, the previous Windows installation, component store) are never ticked for you, and each shows a warning.

**Registry**: **Scan registry** lists entries that point to programs and files that no longer exist (startup items, uninstall entries, app paths, shared DLLs, MUI cache). Tick the ones to fix and click **Back up and fix**. A backup is saved on the device first; **Backups → Restore** puts them back.

Linux and Mac devices get temp files, package cache, old journal, rotated logs, thumbnails, app caches, Trash, unused packages and SSD TRIM. Nothing restarts the computer.`),

  A('alert-to-ticket', 'Convert an alert to a ticket (billable)', 'staff', 'alert ticket convert billable bill time worked create ticket from alert', `
On **Alerts** (or a customer's Alerts tab) click **Convert to ticket**. You can set the subject, priority and technician, add a note, and log **time worked**: tick **Billable** and pick the labor rate so it goes on the customer's bill. Then choose what happens to the alert: acknowledge it, resolve it, or leave it.

Resolved alerts can be converted too, for work you already did. If a ticket is already open for that alert, it opens instead of making a second one.`),

  A('notifications', 'Notifications: SLA warnings and contract reminders', 'staff', 'notification notifications bell alert warning sla at risk breached contract renewal reminder expiring email', `
**The bell** in the top bar shows your notifications; the red number is how many are unread. Click one to open the ticket or contract; **Mark all read** clears the number.

You get:
- **SLA at risk**: a ticket has used most of its response or resolution time (the **Warn at %** of its SLA policy).
- **SLA breached**: a ticket missed its response or resolution target.
These go to the assigned technician, or to every technician when nobody is assigned.
- **Contract ending or renewing**: an active contract ends, or renews automatically, within its **Remind me N days before** window. These go to System Administrators.

Each warning is sent once (per ticket, or per contract term). The check runs every 5 minutes.

**Settings** (System Administrators): Admin → **SLAs & Contracts** → **Notifications**. Turn each kind on or off, choose whether to also send them by email (needs ticket email set up in Settings), and add up to 10 extra addresses (for example a dispatch mailbox). **Check now** runs the check right away.`),

  A('customer-portal', 'The customer portal (what customers see)', 'staff', 'customer portal client login home page welcome contact support phone email hours member administrator', `
When a customer signs in they land on their **Home** page:
- A welcome with buttons to **Get help** (open a ticket), call or email you, and get **Remote help**.
- **Your tickets**: open ones first; tickets waiting on the customer are highlighted, and recently closed ones are folded underneath.
- **Devices**, online first.
- **Help articles** with a search box (articles marked visible to customers).
- **Contact** card with your phone, email, hours and website.
Customer Administrators also see devices online, open tickets and open alerts at a glance.

The left menu keeps it simple: **Get help**, Home, Tickets, Devices, Alerts (administrators), Help articles, and **More** for everything else.

**Set what customers see** (System Administrators): Admin → **Settings** → **Customer portal**: welcome message, support phone, support email and support hours. Phone and email default to your organization's phone and the ticket email address.`),

  A('sla', 'SLAs (service level agreements)', 'staff', 'sla service level response resolution target business hours breach at risk paused priority', `
Admin → **SLAs & Contracts** → **SLA policies** (System Administrators set them up).
A policy has **when the clock runs** (business hours with time zone, days, hours and holidays, or 24×7), a **first response** and **resolution** target for each priority, whether to **pause while waiting on the customer**, and when tickets become **at risk** (default 75% of the time).

A customer's tickets follow the SLA of its **active contract**, or the **default policy**.
- *First response* = the first public reply or status change by a technician.
- *Resolution* = working time while Open or In progress, until resolved.
The ticket list's **SLA** column shows time left, at risk, breached, paused or met; views **SLA at risk** and **SLA breached** list them. Customers never see SLA data.`),

  A('contracts', 'Contracts', 'sysadmin', 'contract contracts managed services retainer block hours time materials project fixed fee renewal overage msp agreement', `
Admin → **SLAs & Contracts** → **Contracts** → **+ New contract** (System Administrators).
Types:
- **Managed services**: monthly fee, per device, per user; labor included (unlimited, or cap the hours); overage rate.
- **Monthly retainer**: monthly fee with hours included each month; overage rate.
- **Block of hours**: prepaid hours over the term, billed once when it starts; overage rate.
- **Time & materials**: break-fix, billed at the labor rates.
- **Fixed-fee project**: one fee, optional hours budget.
Each has an SLA policy, start and end dates, auto-renewal, a warning before it ends, and notes. The list shows value, **hours used**, and status (Ends in N days, Expired…).
**Billing** adds the fees, credits covered labor, and bills overage at the contract rate.`),

  A('billing', 'Billing', 'sysadmin', 'billing invoice prices labor rates monthly export csv services cost', `
Admin → **Billing** (System Administrators).
- **The monthly bill** per customer: each service (VPN, Remote, Backup, Network scan, add-ons) at the month's busiest day count, backup storage, billable **labor** from ticket time entries, and **contract** lines (fees, covered labor, overage).
- **Prices**: the price of each service, add-ons, and **labor rates** (the first is the default for time entries). Special prices per customer.
- **Export CSV** for your accounting system.`),

  A('alerts', 'Alerts and monitoring', 'staff', 'alerts alert monitoring cpu disk memory offline service acknowledge resolve forward email ticket threshold', `
**Alerts** lists every open alert across customers (filter by customer and severity). For each: **Acknowledge**, **Resolve**, **Ticket** (opens a ticket for it), and **Forward** (email it to the customer's contacts or any address).
Alerts come from the agent's health reports: offline devices, CPU, memory, disk space, temperature, watched services, antivirus, backup failures and network devices.
Thresholds (CPU, memory, disk, temperature, services, antivirus) are set per customer on the customer's **Alerts** tab.
A device's alerts also show on its **Overview**.`),

  A('scripts', 'Scripts and automations', 'staff', 'scripts script run powershell batch bash automation schedule library one-off arguments', `
Admin → **Automation** → Scripts.
- **The library**: PowerShell, Batch and Bash scripts (built-in SBS ones and your own). Add or edit scripts with a name, category, description, default arguments and time limit.
- **Run**: pick a script → choose customers or devices → Run. Or **Type a one-off script**. Results (output and exit code) appear under Runs.
- **Automations**: run a script on a schedule (daily, weekly, monthly, in each customer's time zone), once on every **new device** when it first checks in, or **when an alert opens**.
  - **When an alert opens** (disk filling up, a service stopped, high CPU, memory or temperature, a failed backup): it runs on the device with the alert, once per alert. Optional: only alerts mentioning some words, critical only, resolve the alert when the script succeeds, and how long to wait before running again on the same device. In **Arguments**, **{service}** is the stopped service's name, **{disk}** the disk, **{message}** the alert text (example: a restart-service script with the argument **{service}**).
  - **Where**: customers (or all), then **only** some device types (Windows servers, workstations, Macs, Linux) and **except** chosen devices; or devices one by one.
From a device: device page → **Scripts**, or **Actions ▾ → Run a script…**.`),

  A('device-system', 'Hardware, Disks, OS & Security tabs', 'staff', 'hardware disks bitlocker os security serial model bios processor memory mac address windows key product key office key antivirus firewall ssd', `
On a device page (technicians), read from the computer itself (press **Refresh**; it reads again by itself when over an hour old):
- **Hardware**: vendor, model #, serial #, BIOS version and date, processor (cores and threads), memory (and each memory stick), network adapters with MAC addresses.
- **Disks**: each disk with its number, type (SSD or HDD) and connection (NVMe, SATA, USB), and each drive on it: BitLocker on or off, total, used and free space.
- **OS & Security**: OS edition and version, the Windows key (the one in the BIOS from the maker, and the installed one), activation, Office version and the last 5 characters of its key (all Windows keeps), antivirus and anti-spyware (name, on or off, up to date), and the Windows Firewall per profile.`),

  A('device-commands', 'Device commands (Actions ▾)', 'staff', 'device commands actions task manager processes end task service manager command prompt powershell file transfer event viewer registry webroot restart shutdown software inventory install', `
**Actions ▾** on any device, in the **Devices** list, a customer's Devices tab or the device page, has every command for it:
- **Software**: software inventory, install software (from the repository), run a script, **Install Webroot**.
- **Tools**: service manager, **task manager** (running programs with CPU, memory and user; **End task**), Command Prompt, PowerShell (Terminal on Linux and Mac).
- **Files and logs**: file transfer, event viewer, registry editor.
- **Power**: restart, shut down, Safe Mode with Networking, cancel a pending restart.
**Install Webroot** (Windows): enter the customer's Webroot site keycode once (from the Webroot console); it's saved for that customer, so their other computers use it too. It downloads Webroot SecureAnywhere from Webroot and installs it silently; if it's already there, nothing changes. The result shows in the device's Scripts.`),

  A('patches', 'Patch management', 'staff', 'patch patches windows update updates winget apps install scan reboot policy schedule security critical profile profiles maintenance window approval block defer rules', `
**Patch Management** in the left menu (all customers) or a customer's **Patches** tab.
- **Overview**: the share of Windows devices fully patched, a donut per device type, tiles (devices missing critical patches, missing OS patches, pending reboot, missing software updates, failed and available OS patches; click one to see those devices), the top vulnerable devices and the top missing OS patches (click a patch to install it on every device missing it). The filter chips (customers, device types, online/offline, classifications) apply to the Overview and Devices tabs.
- **Devices**: each Windows device's missing security, critical and other updates, apps with updates (winget), restart pending, last scan and install.
- Tick devices → **Scan now** or **Install updates…** (choose categories, apps, and reboot: never, if needed, always).
- Click a device for its updates: **select all** (or tick some), choose the restart, **Install selected**.
- **Profiles** (automatic patching): each profile has
  - **Covers**: all customers or chosen ones, Windows servers and/or workstations, plus chosen devices, except chosen devices. A computer follows the **first** profile in the list (lowest order number) that covers it.
  - **Maintenance window**: days, from and to (it can run past midnight), and the time zone. Installs start when it opens; a computer offline for the whole window waits for the next one, so nothing installs or restarts outside it.
  - **Install**: update categories, apps (winget), and the restart (never, if needed, always; with a 5-minute warning).
  - **Approval rules**: wait a number of days after an update's release, and **never install** chosen KB numbers, app IDs or titles containing some words.
  - **Preview** shows which computers it covers and what it would install on each, and what its rules hold back.
- **History** of installs.`),

  A('software-bundles', 'Software bundles', 'staff', 'software bundle bundles bulk install several programs new workstation', `
Admin → **Software** → **Bundles**: several programs from the repository installed together, in order (for example, everything a new workstation needs).
- **+ New bundle**: a name, who can use it (SBS only, one customer, or everyone), then tick programs and put them in order with ↑ ↓. A customer's bundle can hold that customer's programs as well as ones for everyone.
- **Install…**: choose customers or computers; each Windows computer installs the programs one after another, silently, as SYSTEM. Each program's results show in its install history and in Automation's run history.`),

  A('software', 'Software repository', 'staff', 'software repository install deploy package msi exe winget uninstall', `
Admin → **Software** (global or per customer).
- **Add software**: upload an installer (.msi, .exe, .msix, .ps1, .zip), give a download link, or use a **winget** package ID. Set install arguments (silent defaults are filled in) and an uninstall command.
- **Install**: on the package → Install → choose customers or devices. Or from a device: device page → **Software → Install from repository**.
- Each install shows its result per device.`),

  A('documentation', 'IT Documentation (templates)', 'staff', 'documentation docs it glue template templates network internet firewall wifi microsoft 365 servers active directory vendor expiration', `
A customer's **Documentation** tab (open the customer). Search **IT Documentation** in the search box at the top for every customer's documents and the **Expirations** list.
**Using a template for a customer**: open the customer → **Documentation** → click a template on the left (or **+ add** on the overview) → **+ New …** → fill in the form → Save.
- **Secret** fields (Wi-Fi keys, admin passwords) are encrypted.
- **Link** fields connect the document to devices, assets, passwords, contacts or other documents.
- **Date** fields feed **Expirations** (renewals, domains, licenses).
**Manage templates** changes fields or adds your own templates (they apply to every customer). Documents keep a revision history.`),

  A('knowledge-base', 'Knowledge Base', 'all', 'knowledge base kb article how to guide procedure', `
**Knowledge Base** in the left menu. Each article is one of three kinds, which decides who can read it:
- **SBS only**: your technicians only. It can still be about one customer (for your own notes on them).
- **Customer only**: that customer's users (and your technicians).
- **Everyone**: every customer's users (and your technicians).
Write articles with headings, lists, links and attachments; paste or drag screenshots straight into the text. Each article shows how many times it has been read (a person counts once per 30 minutes). Customers read theirs under Help articles in their portal.

**Software** (Admin → Software) uses the same three kinds for who can use an installer: SBS only (your own computers), Customer only (one customer's computers), or Everyone.`),

  A('passwords', 'Password vault', 'staff', 'password vault passwords credentials secret lastpass unlock export', `
**Password Vault** in the left menu (global) or a customer's **Passwords** tab.
- **Unlock** the vault with your own password; it locks again after a while.
- Add entries (name, username, password, URL, notes), reveal or copy passwords; every view is logged.
- **Export** is for System Administrators only.
Ask Beacon never shows passwords: open the vault instead.`),

  A('inventory', 'Inventory and selling computers', 'staff', 'inventory stock sell sale serial computers parts profit sales report return', `
**Inventory** in the left menu: the computers and parts SBS sells.
- **+ New item** for each model. Keep it **by quantity** (the default: cables, docks, RAM) or **by serial number** (computers: each unit has its own record and purchase price). Set a purchase price, a selling price and a warranty in months.
- **+ Stock** adds serial numbers (one per line; a barcode scanner works) or a quantity. For quantity items the purchase price becomes the average of what is on hand; a minus number takes stock off.
- **Sell**: choose the customer, the serial numbers (or how many), the price and the date. Then, as you tick: it is **added to their Assets** (serial, prices, warranty counted from the sale), **put on their bill** as a one-time charge in Billing for that month, and a **setup ticket** is opened. The dialog shows the profit before you sell.
- **Return** on a sale puts it back in stock and takes it off the customer's assets and bill. The ticket stays.
**Reports → Sales** shows revenue, cost and profit per month and per sale, for a date range and one customer or all. Export to CSV.`),

  A('assets', 'Assets and inventory', 'staff', 'assets inventory hardware stock warranty serial cost', `
**Assets** in the left menu (all customers) or a customer's **Assets** tab: hardware and inventory with type, status (in stock, ordered, in use…), serial number, quantity, purchase price, sold price, warranty, folder, customer and linked device. Custom fields and types are configurable. Export to CSV.`),

  A('reports', 'Reports', 'staff', 'reports report custom writer inventory health tickets time summary export', `
**Reports** has ready-made reports (inventory, patch and backup health, tickets and time, customer summary) and the **custom report writer**: choose a dataset (devices, tickets, time, alerts, patches, backups, sessions, scripts, assets, customers, people, antivirus, network, audit), pick columns, filters, grouping and totals, save it, and export to CSV.`),

  A('backup', 'Backup', 'staff', 'backup backups restore snapshot storage s3 schedule files', `
A customer's **Backup** tab (under More ▾): backup plans (folders, schedule, retention), each device's runs and snapshots; browse a snapshot and download files. **Back up now** runs immediately.
Backup storage (S3-compatible) is set by a System Administrator in Admin → **Settings**.`),

  A('vpn-remote', 'VPN, remote desktop and Help Desk', 'staff', 'vpn remote desktop rdp screen sharing help desk quick support code routes access rules sites', `
- **VPN** (customer → More ▾ → VPN): each customer has its own private network. **Sites & routes** approve subnet routes; **Access rules** control who reaches what.
- **Remote** (customer → More ▾ → Remote): remote desktop and screen sharing to the customer's devices with Remote on.
- **Help Desk** (Tickets → Help Desk, or **+ New → Remote support session**): give a customer a 9-digit code; they enter it at /support and run SBS Quick Support so you can see their screen, even without the agent.`),

  A('network', 'Network scan and topology', 'staff', 'network scan topology map discovery snmp devices switches printers', `
A customer's **Network** tab: devices found on the site's network (by a device with **Network scan** on), their status and type, alerts for new devices, and the **topology map** (switches and what's connected where, from SNMP and the gateway).`),

  A('email-setup', 'Ticket email (Postmark)', 'sysadmin', 'email postmark smtp inbound outbound ticket email forward alerts notifications from address', `
Admin → **Settings** → **Ticket email** (System Administrators). SBS Beacon sends and receives email through Postmark:
1. In Postmark, create a server and verify your sending domain or From address (e.g. support@yourcompany.com).
2. Paste the **Server API token** and the **From address**; send a test.
3. For tickets by email, set Postmark's inbound webhook to the address shown, and forward your support mailbox to the inbound address.
Email is needed for ticket notifications, emailed temporary passwords, and forwarding alerts.`),

  A('atera-import', 'Import from Atera', 'sysadmin', 'atera import migrate customers contacts tickets', `
Admin → **Import from Atera** (System Administrators): enter your Atera API key, preview, and import customers, their contacts, devices and tickets (with comments). It's safe to run again: records are matched to what was imported before.`),

  A('admin', 'Admin: Team, Auth keys, Audit log, Settings', 'staff', 'admin settings auth keys audit log team', `
- **Team** (System Administrators): add staff as Technician or System Administrator; reset passwords.
- **Auth keys**: keys that enroll devices into your own organization.
- **Audit log**: who did what, when.
- **Settings** (System Administrators): provider settings, ticket email, ticket statuses, backup storage, and the AI key for Ask Beacon.`),

  A('commander', 'Ask Beacon (AI assistant)', 'all', 'commander ai assistant ask question chat help claude anthropic key', `
**Ask Beacon** (top bar) answers questions in plain words and can look things up or do things for you:
- *How do I…?* ("How do I give a contact portal access?")
- *Look up information* ("Which of Acme's devices need a restart?", "What's breached its SLA today?", "Show me ticket 1042")
- *Do something*: it proposes the action (open a ticket, change a status, acknowledge an alert, restart a device, run a script) and does it only when you click **Confirm**.
It only sees what you're allowed to see, and it never shows passwords.

**Setting it up** (System Administrators): Admin → **Settings** → **Ask Beacon**: paste an Anthropic API key (from console.anthropic.com), choose the model, and turn it on.`),
];

function visible(user) {
  return ARTICLES.filter((a) => a.who === 'all' || (a.who === 'staff' && user.staff) || (a.who === 'sysadmin' && (user.sysadmin || user.staff)));
}
function search(list, q, n = 3) {
  const words = String(q || '').toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 1);
  if (!words.length) return list.slice(0, n);
  return list.map((a) => {
    const t = a.title.toLowerCase(), k = a.keywords, b = a.body.toLowerCase();
    let score = 0;
    for (const w of words) score += (t.includes(w) ? 6 : 0) + (k.includes(w) ? 4 : 0) + Math.min(3, b.split(w).length - 1);
    return { a, score };
  }).filter((x) => x.score > 0).sort((x, y) => y.score - x.score).slice(0, n).map((x) => x.a);
}

function install({ route, requireUser, providerRole }) {
  const who = (u) => ({ staff: !!u.is_superadmin || !!providerRole(u), sysadmin: !!u.sysadmin });
  route('GET', '/api/help', ({ req, url }) => {
    const u = requireUser(req);
    const list = visible(who(u));
    const q = url.searchParams.get('q');
    return { articles: (q ? search(list, q, 10) : list).map(({ id, title, who: w, body }) => ({ id, title, who: w, body })) };
  });
}

module.exports = { install, ARTICLES, visible, search };
