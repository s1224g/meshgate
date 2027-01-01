#!/usr/bin/env bash
# Meshgate server installer for Ubuntu 24.04 / 22.04 and Debian 12.
#
# First install (as root on a fresh server):
#   curl -fsSL https://raw.githubusercontent.com/s1224g/meshgate/main/deploy/install.sh | bash -s -- meshgate.example.com you@example.com
#
# Update later (keeps data, settings and the setup code):
#   bash /opt/meshgate/deploy/install.sh
#
# Sets up: Node.js 22, Meshgate as a systemd service (127.0.0.1:8080), Caddy with
# automatic HTTPS in front of it, a firewall (SSH, HTTP, HTTPS only) and daily backups.
set -euo pipefail

REPO="${MESHGATE_REPO:-https://github.com/s1224g/meshgate}"
BRANCH="${MESHGATE_BRANCH:-main}"
APP=/opt/meshgate
DATA=/var/lib/meshgate
ENVF=/etc/meshgate.env
BACKUPS=/var/backups/meshgate

say()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!   %s\033[0m\n' "$*"; }
die()  { printf '\n\033[1;31mError: %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root (log in as root, or prefix the command with sudo)"
. /etc/os-release
case "${ID:-}" in ubuntu|debian) ;; *) die "this installer supports Ubuntu and Debian (found ${PRETTY_NAME:-unknown})" ;; esac

# Domain: from the command line, or from a previous install.
DOMAIN="${1:-}"
EMAIL="${2:-}"
if [ -z "$DOMAIN" ] && [ -f "$ENVF" ]; then
  DOMAIN="$(sed -n 's#^MESHGATE_PUBLIC_URL=https://##p' "$ENVF" | head -n1)"
fi
[ -n "$DOMAIN" ] || die "usage: install.sh <domain> [email for HTTPS certificate notices]"
echo "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' || die "\"$DOMAIN\" doesn't look like a domain name"
if [ -n "$EMAIL" ]; then echo "$EMAIL" | grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' || die "\"$EMAIL\" doesn't look like an email address"; fi

export DEBIAN_FRONTEND=noninteractive

say "Installing system packages"
apt-get update -q
apt-get install -y -q ca-certificates curl git sqlite3 ufw caddy restic msitools wixl wireguard-tools iptables iproute2

say "Checking Node.js (22.5 or newer)"
node_ok() { command -v node >/dev/null 2>&1 && node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=5)?0:1)'; }
if ! node_ok; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y -q nodejs
fi
node_ok || die "Node.js 22.5+ could not be installed"
NODE="$(command -v node)"
echo "    $("$NODE" --version) at $NODE"

say "Creating the meshgate user and folders"
id meshgate >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin meshgate
install -d -o meshgate -g meshgate -m 700 "$DATA"
install -d -o root -g root -m 700 "$BACKUPS"

say "Fetching SBS Beacon ($BRANCH)"
if [ -d "$APP/.git" ]; then
  git -C "$APP" fetch -q --depth 1 origin "$BRANCH"
  git -C "$APP" reset -q --hard FETCH_HEAD
else
  git clone -q --depth 1 --branch "$BRANCH" "$REPO" "$APP"
fi
echo "    version $(git -C "$APP" rev-parse --short HEAD)"
# restic for Windows agents (file backup), verified against the release checksums.
"$NODE" "$APP/scripts/fetch-restic.js" --if-missing || warn "could not download restic for Windows; Windows file backups won't run until it is (re-run this installer)"
# Network page: the IEEE list of network-card manufacturers.
"$NODE" "$APP/scripts/fetch-oui.js" || warn "could not download the MAC manufacturer list; the Network page will show devices without their maker (re-run this installer to retry)"
# The browser client for RDP/VNC/SSH sessions (checksummed download from Apache's repository).
"$NODE" "$APP/scripts/fetch-guacamole-client.js" || warn "could not download the remote-desktop browser client; RDP/VNC/SSH in the browser won't work until it is (screen sharing is not affected)"

say "Writing settings ($ENVF)"
if [ -f "$ENVF" ]; then
  sed -i "s#^MESHGATE_PUBLIC_URL=.*#MESHGATE_PUBLIC_URL=https://$DOMAIN#" "$ENVF"
else
  SETUP_CODE="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)"
  umask 077
  cat > "$ENVF" <<EOF
# Meshgate settings. Restart after changes: systemctl restart meshgate
HOST=127.0.0.1
PORT=8080
MESHGATE_DB=$DATA/meshgate.db
MESHGATE_PUBLIC_URL=https://$DOMAIN
MESHGATE_SECURE_COOKIES=true
MESHGATE_TRUST_PROXY=true
MESHGATE_ALLOW_SIGNUP=false
# Needed once, to create the first (platform admin) account.
MESHGATE_SETUP_TOKEN=$SETUP_CODE
EOF
  umask 022
fi
# Built-in relays: a shared secret between the server and the relay supervisor (both on this machine).
if ! grep -q '^MESHGATE_RELAY_SECRET=' "$ENVF"; then
  printf '# Built-in relays (VPN traffic between devices behind routers). Leave it empty to turn them off.\nMESHGATE_RELAY_SECRET=%s\n' "$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)" >> "$ENVF"
fi
chmod 600 "$ENVF"
SETUP_CODE="$(sed -n 's/^MESHGATE_SETUP_TOKEN=//p' "$ENVF" | head -n1)"

say "Installing the meshgate service"
cat > /etc/systemd/system/meshgate.service <<EOF
[Unit]
Description=SBS Beacon
After=network-online.target
Wants=network-online.target

[Service]
User=meshgate
Group=meshgate
EnvironmentFile=$ENVF
WorkingDirectory=$APP
ExecStart=$NODE $APP/server/server.js
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable -q meshgate
systemctl restart meshgate

say "Installing built-in relays (one per customer, UDP 41700 and up)"
# Runs as root: it creates a network namespace, a WireGuard interface and NAT rules per customer.
cat > /etc/systemd/system/meshgate-relays.service <<EOF
[Unit]
Description=SBS Beacon built-in VPN relays
After=network-online.target meshgate.service caddy.service
Wants=network-online.target

[Service]
EnvironmentFile=$ENVF
ExecStart=$NODE $APP/agent/meshgate-agent.js relays --server https://$DOMAIN
Restart=always
RestartSec=5
KillMode=mixed

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
if grep -q '^MESHGATE_RELAY_SECRET=.' "$ENVF"; then
  systemctl enable -q meshgate-relays
  systemctl restart meshgate-relays
else
  systemctl disable -q --now meshgate-relays 2>/dev/null || true
fi

# The customer portal's address (Admin -> Settings -> Customer portal), if one is set: its own site, same app.
PORTAL="$(sqlite3 "$DATA/meshgate.db" "SELECT json_extract(value, '\$.host') FROM platform_settings WHERE key = 'portal_settings'" 2>/dev/null | tr 'A-Z' 'a-z' | head -n1)"
echo "$PORTAL" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' && [ "$PORTAL" != "$DOMAIN" ] || PORTAL=""
say "Configuring HTTPS (Caddy) for $DOMAIN${PORTAL:+ and the customer portal $PORTAL}"
caddy_site() {
  cat <<EOF
$1 {
	encode gzip
	header Strict-Transport-Security "max-age=31536000"
	reverse_proxy 127.0.0.1:8080
}
EOF
}
caddy_file() {
  if [ -n "$EMAIL" ]; then printf '{\n\temail %s\n}\n\n' "$EMAIL"; fi
  caddy_site "$DOMAIN"
  for h in "$@"; do printf '\n'; caddy_site "$h"; done
}
caddy_file $PORTAL > /etc/caddy/Caddyfile.new
if [ -z "$PORTAL" ] || CHECK="$(caddy validate --config /etc/caddy/Caddyfile.new --adapter caddyfile 2>&1)"; then
  mv /etc/caddy/Caddyfile.new /etc/caddy/Caddyfile
else
  warn "Caddy didn't accept the customer portal address $PORTAL; serving $DOMAIN only:"
  echo "$CHECK" | tail -n 3
  rm -f /etc/caddy/Caddyfile.new
  caddy_file > /etc/caddy/Caddyfile
fi
systemctl enable -q caddy
systemctl reload caddy 2>/dev/null || systemctl restart caddy

say "Firewall: allowing SSH, HTTP and HTTPS (relay ports are forwarded, not opened)"
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443 >/dev/null
ufw --force enable >/dev/null
ufw status | sed 's/^/    /'

say "Daily backups ($BACKUPS, kept 14 days)"
cat > /etc/cron.daily/meshgate-backup <<EOF
#!/bin/sh
# Consistent copy of the Meshgate database (safe while running) plus its secret key.
set -e
d=\$(date +%F)
sqlite3 $DATA/meshgate.db ".backup '$BACKUPS/meshgate-\$d.db'"
cp $DATA/secret.key $BACKUPS/secret-\$d.key 2>/dev/null || true
chmod 600 $BACKUPS/*
find $BACKUPS -type f -mtime +14 -delete
EOF
chmod 755 /etc/cron.daily/meshgate-backup

say "Checking"
for i in $(seq 1 20); do
  if curl -fsS http://127.0.0.1:8080/api/config >/dev/null 2>&1; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:8080/api/config >/dev/null || die "the meshgate service did not start; see: journalctl -u meshgate -n 50"
echo "    service is running"

PUBLIC_IP="$(curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null || true)"
DNS_IP="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}')"
if [ -z "$DNS_IP" ]; then
  TARGET_IP="${PUBLIC_IP:-<this server IPv4 address>}"
  warn "$DOMAIN does not resolve yet. Add a DNS A record: $DOMAIN -> $TARGET_IP"
  warn "HTTPS starts working by itself a few minutes after the record is live."
elif [ -n "$PUBLIC_IP" ] && [ "$DNS_IP" != "$PUBLIC_IP" ]; then
  warn "$DOMAIN points to $DNS_IP, but this server is $PUBLIC_IP. Fix the DNS A record; HTTPS starts once it matches."
else
  echo "    DNS: $DOMAIN -> $DNS_IP (this server)"
fi

FIRST_ACCOUNT="$(curl -fsS http://127.0.0.1:8080/api/config 2>/dev/null | grep -o '"needsSetup":true' || true)"
printf '\n\033[1;32mSBS Beacon is installed.\033[0m\n\n'
echo "  Open:            https://$DOMAIN"
if [ -n "$FIRST_ACCOUNT" ]; then
  echo "  Setup code:      $SETUP_CODE   (needed once, for the first account)"
fi
echo "  Update later:    bash $APP/deploy/install.sh"
echo "  Logs:            journalctl -u meshgate -f   (relays: journalctl -u meshgate-relays -f)"
echo "  Relays:          UDP 41700-41999. If your cloud provider has its own firewall (e.g. DigitalOcean Cloud Firewalls), allow these inbound."
echo "  Settings:        $ENVF"
echo "  Backups:         $BACKUPS (daily)"
echo
