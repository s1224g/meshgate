'use strict';
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  cidr TEXT NOT NULL DEFAULT '100.64.0.0/10',
  policy TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_superadmin INTEGER NOT NULL DEFAULT 0,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memberships (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','member')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_keys (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  reusable INTEGER NOT NULL DEFAULT 0,
  ephemeral INTEGER NOT NULL DEFAULT 0,
  tags TEXT NOT NULL DEFAULT '[]',
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  expires_at INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  public_key TEXT NOT NULL,
  token_hash TEXT,
  ip TEXT NOT NULL,
  managed INTEGER NOT NULL DEFAULT 1,
  listen_port INTEGER NOT NULL DEFAULT 51820,
  local_endpoints TEXT NOT NULL DEFAULT '[]',
  observed_ip TEXT,
  public_endpoint TEXT,
  reachable TEXT NOT NULL DEFAULT 'auto' CHECK (reachable IN ('auto','yes','no')),
  is_relay INTEGER NOT NULL DEFAULT 0,
  advertised_routes TEXT NOT NULL DEFAULT '[]',
  approved_routes TEXT NOT NULL DEFAULT '[]',
  ephemeral INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  agent_version TEXT,
  last_seen INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, public_key),
  UNIQUE (tenant_id, ip)
);
CREATE INDEX IF NOT EXISTS nodes_tenant ON nodes(tenant_id);

CREATE TABLE IF NOT EXISTS login_requests (
  code TEXT PRIMARY KEY,
  public_key TEXT NOT NULL,
  hostname TEXT NOT NULL,
  os TEXT NOT NULL DEFAULT '',
  advertised_routes TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'pending',
  node_id TEXT,
  node_token TEXT,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_tenant ON audit(tenant_id, id);

-- ---- Remote desktop ----
-- Per-organization settings: which machine runs the gateway (guacd + agent).
CREATE TABLE IF NOT EXISTS rd_settings (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  gateway_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  updated_at INTEGER NOT NULL
);

-- A computer people can open in the browser: a mesh machine (node_id), or an
-- address on a LAN behind an approved site route (node_id NULL, address set).
CREATE TABLE IF NOT EXISTS rd_targets (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
  address TEXT,
  name TEXT NOT NULL,
  protocol TEXT NOT NULL CHECK (protocol IN ('rdp','vnc','ssh')),
  port INTEGER NOT NULL,
  username TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '',
  secret_enc TEXT,
  options TEXT NOT NULL DEFAULT '{}',
  allow TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rd_targets_tenant ON rd_targets(tenant_id);

CREATE TABLE IF NOT EXISTS rd_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  target_id TEXT,
  target_name TEXT NOT NULL,
  user_id TEXT,
  user_email TEXT NOT NULL,
  gateway_node_id TEXT,
  client_ip TEXT,
  requested_at INTEGER NOT NULL,
  connected_at INTEGER,
  ended_at INTEGER,
  end_reason TEXT
);
CREATE INDEX IF NOT EXISTS rd_sessions_tenant ON rd_sessions(tenant_id, requested_at);

-- ---- Monitoring ----
CREATE TABLE IF NOT EXISTS mon_settings (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  config TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Latest report per machine, plus per-machine options.
CREATE TABLE IF NOT EXISTS mon_nodes (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  latest TEXT,
  reported_at INTEGER,
  muted INTEGER NOT NULL DEFAULT 0
);

-- One sample per machine per minute at most; kept for 7 days.
CREATE TABLE IF NOT EXISTS mon_samples (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  cpu REAL,
  mem REAL,
  disk REAL,
  temp REAL,
  PRIMARY KEY (node_id, at)
);

CREATE TABLE IF NOT EXISTS mon_alerts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
  node_name TEXT NOT NULL,
  rule TEXT NOT NULL,
  key TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('warning','critical')),
  message TEXT NOT NULL,
  opened_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  resolved_at INTEGER,
  resolved_by TEXT,
  acked_at INTEGER,
  acked_by TEXT
);
CREATE INDEX IF NOT EXISTS mon_alerts_open ON mon_alerts(tenant_id, resolved_at);

-- Antivirus detections reported by Microsoft Defender (Meshgate Protect); kept for 90 days.
CREATE TABLE IF NOT EXISTS av_detections (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  detection_id TEXT NOT NULL,
  name TEXT NOT NULL,
  severity INTEGER NOT NULL,
  status INTEGER NOT NULL,
  resources TEXT NOT NULL,
  detected_at INTEGER NOT NULL,
  first_seen INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (node_id, detection_id)
);
CREATE INDEX IF NOT EXISTS av_detections_tenant ON av_detections(tenant_id, detected_at);

-- Import from Atera: which Atera record became which local one (customer, contact, ticket).
CREATE TABLE IF NOT EXISTS atera_map (
  kind TEXT NOT NULL,
  atera_id TEXT NOT NULL,
  local_id TEXT NOT NULL,
  imported_at INTEGER NOT NULL,
  PRIMARY KEY (kind, atera_id)
);
-- Devices Atera manages, per customer (to see where the SBS Beacon agent is still missing).
CREATE TABLE IF NOT EXISTS atera_devices (
  atera_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT '',
  os TEXT NOT NULL DEFAULT '',
  last_seen INTEGER,
  last_user TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  serial TEXT NOT NULL DEFAULT '',
  online INTEGER NOT NULL DEFAULT 0,
  imported_at INTEGER NOT NULL
);
-- A customer's details: address, phone, website, notes.
CREATE TABLE IF NOT EXISTS customer_profiles (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  address TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '', zip TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '', fax TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
  business_number TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
  atera_id TEXT,
  updated_at INTEGER NOT NULL
);

-- Built-in relays: one per customer that needs one, run on the server's own machine.
CREATE TABLE IF NOT EXISTS builtin_relays (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  slot INTEGER NOT NULL UNIQUE,
  node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);

-- ---- Device security (anti-theft) ----
CREATE TABLE IF NOT EXISTS sec_devices (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  lost INTEGER NOT NULL DEFAULT 0,
  lost_at INTEGER,
  lost_by TEXT,
  lock_on INTEGER NOT NULL DEFAULT 0,
  lock_id TEXT,
  lock_code TEXT,
  lock_caption TEXT,
  lock_text TEXT,
  lock_state TEXT,
  lock_error TEXT,
  lock_requested_by TEXT,
  lock_requested_at INTEGER,
  lock_updated_at INTEGER
);

-- Location reports, kept for 30 days.
CREATE TABLE IF NOT EXISTS sec_locations (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('device','ip','none')),
  lat REAL,
  lon REAL,
  accuracy_m REAL,
  ip TEXT,
  place TEXT,
  device_status TEXT
);
CREATE INDEX IF NOT EXISTS sec_locations_node ON sec_locations(node_id, at);

CREATE TABLE IF NOT EXISTS sec_commands (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('message','locate','wipe')),
  payload TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','sent','started','done','failed','cancelled')),
  requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  sent_at INTEGER,
  done_at INTEGER,
  result TEXT
);
CREATE INDEX IF NOT EXISTS sec_commands_node ON sec_commands(node_id, status);

-- ---- Platform settings (e.g. which organization is the provider / MSP) ----
CREATE TABLE IF NOT EXISTS platform_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- ---- File backup (restic repositories, one per machine, in object storage) ----
CREATE TABLE IF NOT EXISTS backup_plans (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  paths TEXT NOT NULL,           -- JSON list of folders/files to back up
  excludes TEXT NOT NULL,        -- JSON list of exclude patterns
  schedule TEXT NOT NULL,        -- JSON {type:'daily', at:'02:00'} | {type:'hours', every:6}
  retention TEXT NOT NULL,       -- JSON {daily, weekly, monthly}
  node_ids TEXT NOT NULL,        -- JSON list of machine ids
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS backup_plans_tenant ON backup_plans(tenant_id);

-- Kept when a machine is removed: its backups (and the key to read them) must survive it.
CREATE TABLE IF NOT EXISTS backup_repos (
  id TEXT PRIMARY KEY,           -- = the machine's id when created
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_name TEXT NOT NULL,
  password_enc TEXT NOT NULL,    -- restic repository password (encrypted with the server key)
  agent_secret_enc TEXT NOT NULL,-- HTTP credential the machine's agent uses (append-only access)
  last_retention_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_runs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  repo_id TEXT NOT NULL,
  node_id TEXT,
  node_name TEXT NOT NULL,
  plan_id TEXT,
  plan_name TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('backup','restore')),
  status TEXT NOT NULL CHECK (status IN ('queued','running','success','warning','failed')),
  requested_by TEXT,
  detail TEXT NOT NULL DEFAULT '{}',
  message TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS backup_runs_tenant ON backup_runs(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS backup_runs_repo ON backup_runs(repo_id, created_at);

-- ---- Screen sharing (agent captures the signed-in user's screen) ----
CREATE TABLE IF NOT EXISTS screen_settings (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  mode TEXT NOT NULL DEFAULT 'ask' CHECK (mode IN ('ask','unattended')),
  updated_at INTEGER NOT NULL
);

-- Help Desk: ad-hoc support sessions. The customer enters a 9-digit code at /support and runs SBS Quick Support.
CREATE TABLE IF NOT EXISTS support_sessions (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  tenant_id TEXT,
  ticket_id TEXT,
  customer_name TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_by_name TEXT NOT NULL,
  client_token_hash TEXT,
  client_info TEXT NOT NULL DEFAULT '{}',
  client_ip TEXT,
  created_at INTEGER NOT NULL,
  code_expires_at INTEGER NOT NULL,
  joined_at INTEGER,
  client_seen_at INTEGER,
  connected_at INTEGER,
  ended_at INTEGER,
  end_reason TEXT
);
CREATE INDEX IF NOT EXISTS support_sessions_code ON support_sessions(code, ended_at);
CREATE TABLE IF NOT EXISTS screen_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT,
  node_name TEXT NOT NULL,
  user_id TEXT,
  user_email TEXT NOT NULL,
  client_ip TEXT,
  requested_at INTEGER NOT NULL,
  connected_at INTEGER,
  ended_at INTEGER,
  end_reason TEXT
);
CREATE INDEX IF NOT EXISTS screen_sessions_tenant ON screen_sessions(tenant_id, requested_at);

-- On/off switches for VPN, Remote and Backup. Customer level: no row = all on.
-- Device level: no row = all off (devices that existed before the switches were switched on once).
CREATE TABLE IF NOT EXISTS tenant_features (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  vpn INTEGER NOT NULL DEFAULT 1, remote INTEGER NOT NULL DEFAULT 1, backup INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS node_features (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  vpn INTEGER NOT NULL DEFAULT 0, remote INTEGER NOT NULL DEFAULT 0, backup INTEGER NOT NULL DEFAULT 0
);
-- More per-device services: 'network' (the device scans its site's LAN) and your own add-ons (e.g. DriveStrike).
CREATE TABLE IF NOT EXISTS node_services (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  PRIMARY KEY (node_id, service)
);
-- A customer's setting for those services (what its devices get from the customer's icons).
-- One network: every VPN device of the organization reaches every other (on unless turned off).
CREATE TABLE IF NOT EXISTS tenant_mesh (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  mesh INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tenant_services (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, service)
);
-- Billing usage per day and item (devices per service; storage in bytes).
CREATE TABLE IF NOT EXISTS billing_usage_items (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  day TEXT NOT NULL,
  item TEXT NOT NULL,
  quantity REAL NOT NULL,
  PRIMARY KEY (tenant_id, day, item)
);

-- which switches an auth key (including a customer's installer key) turns on for the devices it enrolls
CREATE TABLE IF NOT EXISTS key_features (
  key_id TEXT PRIMARY KEY REFERENCES auth_keys(id) ON DELETE CASCADE,
  features TEXT NOT NULL DEFAULT '[]'
);

-- Helpdesk tickets. Numbers count up across the whole platform (#1001, #1002, ...).
CREATE TABLE IF NOT EXISTS tickets (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  number INTEGER NOT NULL UNIQUE,
  subject TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','waiting','resolved','closed')),
  priority TEXT NOT NULL DEFAULT 'normal' CHECK (priority IN ('low','normal','high','urgent')),
  node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  node_name TEXT NOT NULL DEFAULT '',
  alert_id TEXT,
  requester_name TEXT NOT NULL DEFAULT '',
  requester_email TEXT NOT NULL DEFAULT '',
  requester_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  assignee_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  source TEXT NOT NULL DEFAULT 'web' CHECK (source IN ('web','portal','alert','tray','email')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  resolved_at INTEGER
);
CREATE INDEX IF NOT EXISTS tickets_tenant ON tickets(tenant_id, status, updated_at);
CREATE TABLE IF NOT EXISTS ticket_comments (
  id TEXT PRIMARY KEY,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  author_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  author_name TEXT NOT NULL DEFAULT '',
  author_email TEXT NOT NULL DEFAULT '',
  body TEXT NOT NULL,
  internal INTEGER NOT NULL DEFAULT 0,      -- technicians only
  via TEXT NOT NULL DEFAULT 'web',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_comments_ticket ON ticket_comments(ticket_id, created_at);

-- Ticket details beyond the basics (kept apart: the tickets table cannot gain columns in place).
CREATE TABLE IF NOT EXISTS ticket_props (
  ticket_id TEXT PRIMARY KEY REFERENCES tickets(id) ON DELETE CASCADE,
  type TEXT NOT NULL DEFAULT 'incident',
  impact TEXT NOT NULL DEFAULT 'none',
  grp TEXT NOT NULL DEFAULT '',
  due_at INTEGER
);
-- A customer's logo (shown in the ticket list, the customer's page and Customers).
CREATE TABLE IF NOT EXISTS tenant_logos (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  data BLOB NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Statuses beyond the five built in (Scheduled, On hold): stored next to the ticket's base status.
CREATE TABLE IF NOT EXISTS ticket_substatus (
  ticket_id TEXT PRIMARY KEY REFERENCES tickets(id) ON DELETE CASCADE,
  substatus TEXT NOT NULL
);
-- When each technician last looked at a ticket (Read / Unread).
-- Each technician's work timer on a ticket, kept here so it follows them between computers and phones.
-- The last integrity check (restic check) of each computer's backups.
CREATE TABLE IF NOT EXISTS backup_checks (
  repo_id TEXT PRIMARY KEY,
  checked_at INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ticket_timers (
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  started_at INTEGER,                 -- running since (null: paused)
  acc_seconds INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (ticket_id, user_id)
);
CREATE TABLE IF NOT EXISTS ticket_reads (
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  read_at INTEGER NOT NULL,
  PRIMARY KEY (ticket_id, user_id)
);
-- Work time logged on a ticket.
CREATE TABLE IF NOT EXISTS ticket_time (
  id TEXT PRIMARY KEY,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  user_name TEXT NOT NULL DEFAULT '',
  seconds INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  billable INTEGER NOT NULL DEFAULT 1,
  rate_id TEXT,                    -- a labor rate from Billing → Prices
  rate_name TEXT NOT NULL DEFAULT '',
  rate_price REAL,                 -- per hour, as it was when the time was logged
  started_at INTEGER NOT NULL,
  ended_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_time_ticket ON ticket_time(ticket_id);
CREATE INDEX IF NOT EXISTS ticket_time_started ON ticket_time(started_at);
-- Files attached to a ticket.
-- Knowledge base: global (tenant_id NULL) or one customer's articles, with attachments.
CREATE TABLE IF NOT EXISTS kb_articles (
  id TEXT PRIMARY KEY,
  tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  visibility TEXT NOT NULL DEFAULT 'internal',   -- internal (technicians) | customer (also the customer's users)
  created_by TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  views INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS kb_articles_tenant ON kb_articles(tenant_id, updated_at);
CREATE TABLE IF NOT EXISTS kb_files (
  id TEXT PRIMARY KEY,
  article_id TEXT NOT NULL REFERENCES kb_articles(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  uploaded_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS kb_files_article ON kb_files(article_id);
-- Who read which article last (a person counts once per 30 minutes).
CREATE TABLE IF NOT EXISTS kb_views (
  article_id TEXT NOT NULL REFERENCES kb_articles(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (article_id, user_id)
);
-- Password vault (technicians only). secret_* columns are AES-256-GCM sealed; pw_fp is a keyed hash to spot reuse.
CREATE TABLE IF NOT EXISTS vault_items (
  id TEXT PRIMARY KEY,
  tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,   -- NULL = global
  kind TEXT NOT NULL DEFAULT 'login',
  name TEXT NOT NULL,
  folder TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  username TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '',
  secret_password TEXT,
  secret_notes TEXT,
  secret_totp TEXT,
  pw_score INTEGER,
  pw_fp TEXT,
  pw_changed_at INTEGER NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_items_tenant ON vault_items(tenant_id);
CREATE TABLE IF NOT EXISTS vault_history (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES vault_items(id) ON DELETE CASCADE,
  secret_password TEXT,
  changed_by TEXT NOT NULL DEFAULT '',
  changed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_history_item ON vault_history(item_id, changed_at);
-- Kept when an item is deleted (no foreign key), so the log still shows who looked at it.
CREATE TABLE IF NOT EXISTS vault_log (
  id TEXT PRIMARY KEY,
  item_id TEXT,
  item_name TEXT NOT NULL DEFAULT '',
  tenant_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  field TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_log_time ON vault_log(created_at);
CREATE TABLE IF NOT EXISTS vault_unlocks (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  until INTEGER NOT NULL
);
-- Assets and inventory (technicians only). Types and custom field definitions live in platform_settings.
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  number INTEGER NOT NULL,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'Misc',
  status TEXT NOT NULL DEFAULT 'in_stock',
  serial TEXT NOT NULL DEFAULT '',
  quantity INTEGER NOT NULL DEFAULT 1,
  cost REAL,
  price REAL,
  contact_name TEXT NOT NULL DEFAULT '',
  contact_email TEXT NOT NULL DEFAULT '',
  folder TEXT NOT NULL DEFAULT '',
  purchase_date TEXT NOT NULL DEFAULT '',
  warranty_date TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  created_by TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS assets_tenant ON assets(tenant_id);
CREATE INDEX IF NOT EXISTS assets_node ON assets(node_id);
CREATE TABLE IF NOT EXISTS asset_values (
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  field_id TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (asset_id, field_id)
);
-- Saved custom reports (the report writer); spec is JSON.
CREATE TABLE IF NOT EXISTS custom_reports (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  spec TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Software repository: installers (files kept in <data>/software/<id>), links or winget packages; global or one customer's.
CREATE TABLE IF NOT EXISTS software_packages (
  id TEXT PRIMARY KEY,
  tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,   -- NULL = global
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'upload',   -- upload | url | winget
  kind TEXT,                               -- msi | exe | msix | ps1 | zip | winget
  file_name TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  winget_id TEXT NOT NULL DEFAULT '',
  install_args TEXT NOT NULL DEFAULT '',
  install_cmd TEXT NOT NULL DEFAULT '',
  uninstall_cmd TEXT NOT NULL DEFAULT '',
  timeout_min INTEGER NOT NULL DEFAULT 30,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS software_installs (
  id TEXT PRIMARY KEY,
  package_id TEXT NOT NULL REFERENCES software_packages(id) ON DELETE CASCADE,
  package_name TEXT NOT NULL,
  action TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  requested_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS software_installs_pkg ON software_installs(package_id);
CREATE TABLE IF NOT EXISTS software_tokens (
  token_hash TEXT PRIMARY KEY,
  package_id TEXT NOT NULL REFERENCES software_packages(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  max_uses INTEGER NOT NULL,
  uses INTEGER NOT NULL DEFAULT 0
);
-- IT documentation (IT Glue-style): templates with fields, documents per customer, links, revisions, attachments.
CREATE TABLE IF NOT EXISTS doc_types (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Other',
  icon TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  fields TEXT NOT NULL,              -- JSON [{key, label, type, required, options, expires, target, multi}]
  builtin_key TEXT,
  sort INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS doc_items (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  type_id TEXT NOT NULL REFERENCES doc_types(id),
  name TEXT NOT NULL,
  data TEXT NOT NULL DEFAULT '{}',   -- plain field values
  secrets TEXT NOT NULL DEFAULT '{}',-- sealed secret field values
  expires_on TEXT,                   -- earliest "expires" date
  archived INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doc_items_tenant ON doc_items(tenant_id, type_id);
CREATE TABLE IF NOT EXISTS doc_relations (
  item_id TEXT NOT NULL REFERENCES doc_items(id) ON DELETE CASCADE,
  target TEXT NOT NULL,              -- device | asset | password | contact | article | doc
  target_id TEXT NOT NULL,
  field TEXT NOT NULL DEFAULT ''     -- the link field, or '' for "related items"
);
CREATE INDEX IF NOT EXISTS doc_relations_item ON doc_relations(item_id);
CREATE INDEX IF NOT EXISTS doc_relations_target ON doc_relations(target, target_id);
CREATE TABLE IF NOT EXISTS doc_revisions (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES doc_items(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  data TEXT NOT NULL,
  changed_by TEXT NOT NULL DEFAULT '',
  changed_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doc_revisions_item ON doc_revisions(item_id, changed_at);
CREATE TABLE IF NOT EXISTS doc_files (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES doc_items(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  uploaded_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
-- A customer's own attachments (Attachments tab).
-- Tickets made automatically (autotickets.js): what made each one, so it is made once.
CREATE TABLE IF NOT EXISTS auto_tickets (
  key TEXT PRIMARY KEY,               -- alert:<alert id> | run:<batch id>:<tenant id>
  ticket_id TEXT,
  closed INTEGER NOT NULL DEFAULT 0,  -- alert tickets: the alert cleared and this was handled
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auto_tickets_ticket ON auto_tickets(ticket_id);

-- Each customer's Webroot SecureAnywhere keycode, for "Install Webroot" on its computers (devicelive.js).
CREATE TABLE IF NOT EXISTS webroot_keys (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  keycode TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);

-- Software bundles: several repository packages installed together, in order (software.js).
CREATE TABLE IF NOT EXISTS sw_bundles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE, -- NULL: every customer; else that customer (or SBS)
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sw_bundle_items (
  bundle_id TEXT NOT NULL REFERENCES sw_bundles(id) ON DELETE CASCADE,
  package_id TEXT NOT NULL REFERENCES software_packages(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  PRIMARY KEY (bundle_id, package_id)
);

-- Inventory: what SBS sells. Each item (a model) is counted by serial number (one row per unit) or by quantity.
CREATE TABLE IF NOT EXISTS inv_items (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tracking TEXT NOT NULL DEFAULT 'serial' CHECK (tracking IN ('serial','quantity')),
  type TEXT NOT NULL DEFAULT 'Computer',
  sku TEXT NOT NULL DEFAULT '',
  cost REAL,                          -- purchase price each (the default for new stock)
  price REAL,                         -- selling price each (the default when selling)
  warranty_months INTEGER,
  on_hand INTEGER NOT NULL DEFAULT 0, -- quantity items only
  notes TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS inv_units (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES inv_items(id) ON DELETE CASCADE,
  serial TEXT NOT NULL,
  cost REAL,
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'in_stock' CHECK (status IN ('in_stock','sold')),
  received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS inv_units_item ON inv_units(item_id, status);
-- One line per computer sold (or per quantity of a part sold).
CREATE TABLE IF NOT EXISTS inv_sales (
  id TEXT PRIMARY KEY,
  number INTEGER NOT NULL,            -- the sale (several lines when several computers go together)
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  item_id TEXT REFERENCES inv_items(id) ON DELETE SET NULL,
  item_name TEXT NOT NULL,
  item_type TEXT NOT NULL DEFAULT '',
  unit_id TEXT,
  serial TEXT NOT NULL DEFAULT '',
  quantity INTEGER NOT NULL DEFAULT 1,
  cost REAL,                          -- each
  price REAL NOT NULL,                -- each
  sold_on TEXT NOT NULL,              -- YYYY-MM-DD
  billed INTEGER NOT NULL DEFAULT 1,
  asset_id TEXT,
  ticket_id TEXT,
  note TEXT NOT NULL DEFAULT '',
  sold_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS inv_sales_tenant ON inv_sales(tenant_id, sold_on);
CREATE INDEX IF NOT EXISTS inv_sales_day ON inv_sales(sold_on);

CREATE TABLE IF NOT EXISTS customer_files (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  uploaded_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS customer_files_tenant ON customer_files(tenant_id, created_at);
-- Folders for a customer's attachments (folders can hold folders), and which folder each file is in (none = the top).
CREATE TABLE IF NOT EXISTS customer_file_folders (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  parent_id TEXT,
  name TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS customer_file_folders_tenant ON customer_file_folders(tenant_id, parent_id);
CREATE TABLE IF NOT EXISTS customer_file_in (
  file_id TEXT PRIMARY KEY REFERENCES customer_files(id) ON DELETE CASCADE,
  folder_id TEXT NOT NULL REFERENCES customer_file_folders(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ticket_files (
  id TEXT PRIMARY KEY,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  internal INTEGER NOT NULL DEFAULT 0,
  uploaded_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_files_ticket ON ticket_files(ticket_id);
-- A customer's contacts (people who ask for help, with or without a login).
CREATE TABLE IF NOT EXISTS contacts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS contacts_tenant ON contacts(tenant_id);
-- A contact's details beyond name / email / phone.
CREATE TABLE IF NOT EXISTS contact_info (
  contact_id TEXT PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE,
  first_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL DEFAULT '',
  ext TEXT NOT NULL DEFAULT '',
  mobile TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  department TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  is_primary INTEGER NOT NULL DEFAULT 0,
  is_billing INTEGER NOT NULL DEFAULT 0,
  is_vip INTEGER NOT NULL DEFAULT 0
);

-- Patch Management: what each Windows device is missing (Windows Update and winget apps), jobs, policies.
-- Event log scans: schedules, each device's scan, and the problems found (with suggested fixes).
CREATE TABLE IF NOT EXISTS eventscan_schedules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,  -- null: every customer
  frequency TEXT NOT NULL CHECK (frequency IN ('daily','weekly','monthly')),
  at TEXT NOT NULL DEFAULT '06:00',
  day INTEGER NOT NULL DEFAULT 1,       -- weekly: 0 Sunday … 6 Saturday; monthly: 1 … 28
  levels TEXT NOT NULL DEFAULT 'errors' CHECK (levels IN ('errors','warnings')),
  tz TEXT NOT NULL DEFAULT 'America/New_York',
  enabled INTEGER NOT NULL DEFAULT 1,
  last_run_at INTEGER,
  next_run_at INTEGER,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS eventscan_scans (
  id TEXT PRIMARY KEY,
  schedule_id TEXT,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  node_name TEXT NOT NULL DEFAULT '',
  run_id TEXT,
  hours INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',   -- queued, done, failed
  found INTEGER,
  message TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS eventscan_scans_status ON eventscan_scans(status);
CREATE TABLE IF NOT EXISTS eventscan_findings (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  node_name TEXT NOT NULL DEFAULT '',
  log TEXT NOT NULL,
  source TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  level INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER,
  last_seen INTEGER,
  message TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',      -- open, fixing, fixed, failed, ignored, info
  ai TEXT,                                  -- the suggestion (JSON)
  ai_at INTEGER,
  ai_error TEXT,
  recurred INTEGER NOT NULL DEFAULT 0,
  fix_run_id TEXT,
  fix_by TEXT,
  fix_at INTEGER,
  fix_output TEXT,
  ticket_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (node_id, log, source, event_id)
);
-- Clean up progress: the script reports each step to a one-time link while it runs.
CREATE TABLE IF NOT EXISTS cleanup_progress (
  run_id TEXT PRIMARY KEY,
  token TEXT NOT NULL UNIQUE,
  node_id TEXT NOT NULL,
  mode TEXT NOT NULL,
  steps TEXT NOT NULL,          -- [{ key, label, w }] w: expected seconds
  state TEXT NOT NULL DEFAULT '{}',
  started_at INTEGER,
  updated_at INTEGER,
  created_at INTEGER NOT NULL
);
-- In-app notifications (the bell) and which reminders were already sent.
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  href TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  read_at INTEGER
);
CREATE INDEX IF NOT EXISTS notifications_user ON notifications(user_id, created_at);
CREATE TABLE IF NOT EXISTS notices_sent (
  key TEXT PRIMARY KEY,
  at INTEGER NOT NULL
);
-- Each person's Quick access links (left menu).
CREATE TABLE IF NOT EXISTS user_quicklinks (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  links TEXT NOT NULL DEFAULT '[]',
  updated_at INTEGER NOT NULL
);
-- SLA policies: business hours and response / resolution targets per priority.
CREATE TABLE IF NOT EXISTS sla_policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_default INTEGER NOT NULL DEFAULT 0,
  calendar TEXT NOT NULL,          -- {"mode":"business"|"24x7","tz","days":[1..5],"start":"08:00","end":"17:00","holidays":["2026-12-25"]}
  targets TEXT NOT NULL,           -- {"urgent":{"response":60,"resolution":240},...} in minutes
  pause_waiting INTEGER NOT NULL DEFAULT 1,
  warn_pct INTEGER NOT NULL DEFAULT 75,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Customer contracts (managed services, retainer, block hours, time & materials, project).
CREATE TABLE IF NOT EXISTS contracts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  sla_id TEXT REFERENCES sla_policies(id) ON DELETE SET NULL,
  start_date TEXT NOT NULL,
  end_date TEXT,
  auto_renew INTEGER NOT NULL DEFAULT 0,
  renew_months INTEGER NOT NULL DEFAULT 12,
  monthly_fee REAL,
  per_device REAL,
  per_user REAL,
  hours_included REAL,
  overage_rate REAL,
  hourly_rate REAL,
  fixed_fee REAL,
  notes TEXT NOT NULL DEFAULT '',
  notify_days INTEGER NOT NULL DEFAULT 30,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS contracts_tenant ON contracts(tenant_id);
-- When each ticket entered each status (for SLA clocks that pause while waiting on the customer).
CREATE TABLE IF NOT EXISTS ticket_status_log (
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_status_log_ticket ON ticket_status_log(ticket_id, at);
-- Files moved to or from a device from the device page (kept a day).
CREATE TABLE IF NOT EXISTS file_transfers (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  direction TEXT NOT NULL CHECK (direction IN ('down','up')),
  path TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  size INTEGER,
  token_hash TEXT NOT NULL UNIQUE,
  uses INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  run_id TEXT,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
-- The last user seen signed in on each machine (from agent health reports).
CREATE TABLE IF NOT EXISTS node_logins (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user TEXT NOT NULL,
  first_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS patch_state (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scanned_at INTEGER,
  reboot_pending INTEGER NOT NULL DEFAULT 0,
  last_install_at INTEGER,
  os_error TEXT NOT NULL DEFAULT '',
  apps_error TEXT NOT NULL DEFAULT '',
  apps_supported INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS patch_items (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('os','app')),
  key TEXT NOT NULL,               -- Windows Update ID, or the winget package id
  title TEXT NOT NULL,
  kb TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT 'other',
  severity TEXT NOT NULL DEFAULT '',
  size INTEGER,
  version TEXT NOT NULL DEFAULT '',   -- apps: installed version
  available TEXT NOT NULL DEFAULT '', -- apps: newer version
  reboot INTEGER NOT NULL DEFAULT 0,
  released_at INTEGER,
  first_seen INTEGER NOT NULL,
  PRIMARY KEY (node_id, kind, key)
);
CREATE TABLE IF NOT EXISTS patch_policies (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  days TEXT NOT NULL DEFAULT '[3]',          -- 0 = Sunday … 6 = Saturday
  at TEXT NOT NULL DEFAULT '03:00',          -- the device's local time
  categories TEXT NOT NULL DEFAULT '["security","critical","definitions"]',
  apps INTEGER NOT NULL DEFAULT 0,
  reboot TEXT NOT NULL DEFAULT 'if_needed',  -- never | if_needed | always
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER
);
-- Automation: script library, schedules, runs (server/scripts.js)
CREATE TABLE IF NOT EXISTS scripts (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', shell TEXT NOT NULL, body TEXT NOT NULL,
  timeout_min INTEGER NOT NULL DEFAULT 10, created_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS script_policies (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, script_id TEXT NOT NULL, targets TEXT NOT NULL, schedule TEXT NOT NULL, tz TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, last_key TEXT, last_run_at INTEGER, created_by TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS script_runs (
  id TEXT PRIMARY KEY, batch_id TEXT, script_id TEXT, script_name TEXT NOT NULL, shell TEXT NOT NULL, body TEXT NOT NULL, timeout_min INTEGER NOT NULL,
  tenant_id TEXT NOT NULL, node_id TEXT NOT NULL, node_name TEXT NOT NULL, policy_id TEXT,
  status TEXT NOT NULL, exit_code INTEGER, output TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, sent_at INTEGER, started_at INTEGER, finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS script_runs_node ON script_runs(node_id, status);
CREATE INDEX IF NOT EXISTS script_runs_time ON script_runs(created_at);
-- Category and default arguments of a script; arguments of an automation and of each run.
CREATE TABLE IF NOT EXISTS script_meta (script_id TEXT PRIMARY KEY, category TEXT NOT NULL DEFAULT '', default_args TEXT NOT NULL DEFAULT '');
-- "When an alert opens, run a script": which alert each run answered (so it runs once per alert), and whether it was resolved.
CREATE TABLE IF NOT EXISTS script_alert_runs (
  policy_id TEXT NOT NULL, alert_id TEXT NOT NULL, run_id TEXT, node_id TEXT, created_at INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (policy_id, alert_id)
);
CREATE TABLE IF NOT EXISTS script_policy_args (policy_id TEXT PRIMARY KEY, args TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS script_run_args (run_id TEXT PRIMARY KEY, args TEXT NOT NULL DEFAULT '');

-- Patch profiles (server/patches.js): who they cover, a maintenance window, what to install, approval rules.
-- A device follows the first matching profile that is on (lowest priority number first).
CREATE TABLE IF NOT EXISTS patch_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  targets TEXT NOT NULL,                     -- { all, customers: [], types: ['server','pc'], include: [node], exclude: [node] }
  win TEXT NOT NULL,                         -- { days: [0..6], from: '01:00', to: '05:00', tz }
  install TEXT NOT NULL,                     -- { categories: [], apps: bool }
  approval TEXT NOT NULL DEFAULT '{}',       -- { deferDays, block: ['KB5034441', 'Feature update', 'Google.Chrome'] }
  reboot TEXT NOT NULL DEFAULT 'if_needed',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Each maintenance window a profile has started (so it starts once), and whether its leftovers were dropped.
CREATE TABLE IF NOT EXISTS patch_profile_runs (
  profile_id TEXT NOT NULL,
  win_key TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  queued INTEGER NOT NULL DEFAULT 0,
  ended INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (profile_id, win_key)
);

CREATE TABLE IF NOT EXISTS patch_jobs (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,
  node_name TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,                        -- scan | install | auto
  status TEXT NOT NULL DEFAULT 'queued',     -- queued | sent | running | success | partial | failed
  request TEXT NOT NULL DEFAULT '{}',
  result TEXT NOT NULL DEFAULT '{}',
  message TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS patch_jobs_node ON patch_jobs(node_id, status);
CREATE INDEX IF NOT EXISTS patch_jobs_tenant ON patch_jobs(tenant_id, created_at);

-- Billing: each customer's usage per day (the hourly maximum), and special prices / seats per customer.
CREATE TABLE IF NOT EXISTS billing_usage (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  day TEXT NOT NULL,                 -- YYYY-MM-DD (UTC)
  vpn INTEGER NOT NULL DEFAULT 0, remote INTEGER NOT NULL DEFAULT 0, backup INTEGER NOT NULL DEFAULT 0,
  network INTEGER NOT NULL DEFAULT 0, storage_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, day)
);
CREATE TABLE IF NOT EXISTS billing_overrides (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  item TEXT NOT NULL,                -- vpn | remote | backup | storage | network | an add-on id
  price REAL,                        -- special price for this customer (null: the default)
  quantity REAL,                     -- seats of one of your own add-ons
  PRIMARY KEY (tenant_id, item)
);

-- Email from these domains opens tickets for that customer.
CREATE TABLE IF NOT EXISTS customer_email_domains (
  domain TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE
);

-- the enrollment key built into each organization's Windows installer (.msi)
CREATE TABLE IF NOT EXISTS installer_keys (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  key_id TEXT NOT NULL,
  key_enc TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- network discovery: one scanner machine per customer site
CREATE TABLE IF NOT EXISTS net_scanners (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  site TEXT NOT NULL DEFAULT '',
  subnets TEXT NOT NULL DEFAULT '[]',         -- empty: the scanner's own LAN subnets
  auto_subnets TEXT NOT NULL DEFAULT '[]',    -- what the agent reports for "auto"
  snmp_enc TEXT,                              -- encrypted JSON list of SNMP v2c communities
  alert_new INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
-- Topology: each scanner's default gateway, and what switches report (forwarding table entries and LLDP neighbours).
CREATE TABLE IF NOT EXISTS net_scanner_info (
  node_id TEXT PRIMARY KEY REFERENCES net_scanners(node_id) ON DELETE CASCADE,
  gateway TEXT,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS net_links (
  device_id TEXT NOT NULL REFERENCES net_devices(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL,
  kind TEXT NOT NULL,              -- fdb | lldp
  port TEXT NOT NULL DEFAULT '',
  mac TEXT,
  remote_name TEXT NOT NULL DEFAULT '',
  remote_port TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS net_links_device ON net_links(device_id);
CREATE INDEX IF NOT EXISTS net_links_scanner ON net_links(scanner_id);
CREATE TABLE IF NOT EXISTS net_scans (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL REFERENCES net_scanners(node_id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('queued','running','done','failed')),
  requested_by TEXT NOT NULL,
  subnets TEXT NOT NULL DEFAULT '[]',
  found INTEGER,
  new_count INTEGER,
  message TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  started_at INTEGER,
  finished_at INTEGER
);
CREATE INDEX IF NOT EXISTS net_scans_scanner ON net_scans(scanner_id, created_at);
CREATE TABLE IF NOT EXISTS net_devices (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  scanner_id TEXT NOT NULL REFERENCES net_scanners(node_id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  mac TEXT,
  hostname TEXT NOT NULL DEFAULT '',
  netbios TEXT NOT NULL DEFAULT '',
  workgroup TEXT NOT NULL DEFAULT '',
  ttl INTEGER,
  ports TEXT NOT NULL DEFAULT '[]',
  snmp TEXT,
  label TEXT NOT NULL DEFAULT '',
  type_override TEXT,
  notes TEXT NOT NULL DEFAULT '',
  known INTEGER NOT NULL DEFAULT 0,
  monitor INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('up','down','unknown')),
  status_since INTEGER,
  fails INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  last_scan_id TEXT
);
CREATE INDEX IF NOT EXISTS net_devices_scanner ON net_devices(scanner_id, ip);
CREATE TABLE IF NOT EXISTS net_pushes (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES net_devices(id) ON DELETE CASCADE,
  key_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('queued','running','started','failed')),
  message TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Two-step sign-in (signin.js): the authenticator key (encrypted), one-use backup codes, sign-ins waiting for a code.
CREATE TABLE IF NOT EXISTS user_mfa (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret TEXT NOT NULL,
  enabled_at INTEGER,
  last_step INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_mfa_backup (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER
);
CREATE TABLE IF NOT EXISTS mfa_pending (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
-- Wrong passwords or codes per account, for the lockout.
CREATE TABLE IF NOT EXISTS login_failures (
  email TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  first_at INTEGER NOT NULL,
  locked_until INTEGER
);
-- Ticket automation rules: when a ticket is created (or a customer replies) and matches, set fields on it.
CREATE TABLE IF NOT EXISTS ticket_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  trigger TEXT NOT NULL DEFAULT 'created',
  match TEXT NOT NULL DEFAULT 'all',
  conditions TEXT NOT NULL DEFAULT '[]',
  actions TEXT NOT NULL DEFAULT '[]',
  stop INTEGER NOT NULL DEFAULT 0,
  include_auto INTEGER NOT NULL DEFAULT 0,
  position INTEGER NOT NULL DEFAULT 0,
  runs INTEGER NOT NULL DEFAULT 0,
  last_run_at INTEGER,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_rule_log (
  rule_id TEXT NOT NULL REFERENCES ticket_rules(id) ON DELETE CASCADE,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  trigger TEXT NOT NULL,
  changes TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_rule_log_rule ON ticket_rule_log(rule_id, at);
-- Technician groups: who is in each (the group names are in platform_settings 'ticket_groups').
CREATE TABLE IF NOT EXISTS ticket_group_members (
  grp TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (grp, user_id)
);
-- Quick Reply templates: saved replies for tickets, shared or personal.
CREATE TABLE IF NOT EXISTS quick_replies (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  shared INTEGER NOT NULL DEFAULT 1,
  owner_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- A person's phone number (Team → Add a person / Edit).
CREATE TABLE IF NOT EXISTS user_phones (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  phone TEXT NOT NULL
);
-- More of a customer's profile: its color in Beacon and its public (WAN) IP address(es).
CREATE TABLE IF NOT EXISTS customer_profile_extra (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  color TEXT NOT NULL DEFAULT '',
  public_ip TEXT NOT NULL DEFAULT ''
);
-- A serial-numbered unit's own selling price ("Sell for"), when it differs from the item's.
CREATE TABLE IF NOT EXISTS inv_unit_prices (
  unit_id TEXT PRIMARY KEY REFERENCES inv_units(id) ON DELETE CASCADE,
  price REAL NOT NULL
);
-- Devices with the agent on but "not managed": no patches, monitoring, alerts or automations (remote access and the VPN still work).
CREATE TABLE IF NOT EXISTS node_unmanaged (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  since INTEGER NOT NULL,
  by_email TEXT NOT NULL DEFAULT ''
);
-- Remote access: a device's own "ask first" / "unattended" choice, ahead of its customer's and the default.
CREATE TABLE IF NOT EXISTS screen_node_mode (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  mode TEXT NOT NULL
);
-- Products and expenses: a catalog, and items added to tickets (billed with the month they were added).
CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'product',
  sku TEXT NOT NULL DEFAULT '',
  price REAL NOT NULL DEFAULT 0,
  cost REAL,
  taxable INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  notes TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ticket_items (
  id TEXT PRIMARY KEY,
  ticket_id TEXT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL,
  product_id TEXT,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'product',
  quantity REAL NOT NULL DEFAULT 1,
  price REAL NOT NULL DEFAULT 0,
  cost REAL,
  taxable INTEGER NOT NULL DEFAULT 1,
  billable INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  added_by TEXT NOT NULL DEFAULT '',
  added_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ticket_items_bill ON ticket_items(tenant_id, added_at);
-- Sales tax: a customer that's exempt, or has its own rate.
CREATE TABLE IF NOT EXISTS customer_tax (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  exempt INTEGER NOT NULL DEFAULT 0,
  rate REAL
);
-- Custom fields on customers, devices, contacts and tickets, and their values.
CREATE TABLE IF NOT EXISTS custom_fields (
  id TEXT PRIMARY KEY,
  entity TEXT NOT NULL,
  label TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'text',
  options TEXT NOT NULL DEFAULT '[]',
  required INTEGER NOT NULL DEFAULT 0,
  staff_only INTEGER NOT NULL DEFAULT 1,
  position INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_values (
  field_id TEXT NOT NULL REFERENCES custom_fields(id) ON DELETE CASCADE,
  record_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (field_id, record_id)
);
-- Ticket forms ("New employee setup"): questions whose answers become the ticket's description.
CREATE TABLE IF NOT EXISTS ticket_forms (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  fields TEXT NOT NULL DEFAULT '[]',
  subject TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL DEFAULT '',
  grp TEXT NOT NULL DEFAULT '',
  for_customers INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  position INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- API keys for the /api/v1/ API (stored hashed), and each technician's private calendar feed address.
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'read',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS calendar_feeds (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT 'mine',
  created_at INTEGER NOT NULL
);
-- Your own email templates (Admin -> Templates -> Email templates), sent by ticket automation rules.
CREATE TABLE IF NOT EXISTS email_custom_templates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  to_customer INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
-- Which browser or phone each sign-in is on (Your devices: see them, sign one out).
CREATE TABLE IF NOT EXISTS session_meta (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  agent TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);
-- Phones and browsers that get push notifications (Web Push subscriptions), per technician.
CREATE TABLE IF NOT EXISTS push_subs (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL UNIQUE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_ok_at INTEGER,
  fails INTEGER NOT NULL DEFAULT 0
);
`;

function open(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(SCHEMA);
  const cache = new Map();
  const prep = (sql) => {
    let s = cache.get(sql);
    if (!s) { s = db.prepare(sql); cache.set(sql, s); }
    return s;
  };
  let depth = 0; // open transactions (see tx)
  return {
    raw: db,
    get: (sql, ...a) => prep(sql).get(...a),
    all: (sql, ...a) => prep(sql).all(...a),
    run: (sql, ...a) => prep(sql).run(...a),
    // A transaction; one started inside another becomes a savepoint, so the whole thing still rolls back together.
    tx(fn) {
      if (depth) {
        const sp = `sp${depth}`;
        db.exec(`SAVEPOINT ${sp}`);
        depth++;
        try { const r = fn(); db.exec(`RELEASE ${sp}`); return r; }
        catch (e) { db.exec(`ROLLBACK TO ${sp}`); db.exec(`RELEASE ${sp}`); throw e; }
        finally { depth--; }
      }
      db.exec('BEGIN IMMEDIATE');
      depth = 1;
      try { const r = fn(); db.exec('COMMIT'); return r; }
      catch (e) { db.exec('ROLLBACK'); throw e; }
      finally { depth = 0; }
    },
  };
}

module.exports = { open };
