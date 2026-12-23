'use strict';
// Built-in documentation templates (IT Glue-style "flexible assets"). Technicians can edit them, or add their own.
// Field types: text, textarea, number, date, select, checkbox, url, email, phone, secret (encrypted),
// link (to a device, asset, password, contact, article or another document; multi = several).
const F = (key, label, type = 'text', extra = {}) => ({ key, label, type, ...extra });
const notes = F('notes', 'Notes', 'textarea');

module.exports = [
  // ---- Network & Internet
  { key: 'internet', name: 'Internet / ISP', category: 'Network & Internet', icon: '🌐', fields: [
    F('provider', 'Provider', 'text', { required: true }), F('account', 'Account number'), F('circuit', 'Circuit ID'),
    F('type', 'Connection type', 'select', { options: ['Fiber', 'Cable', 'DSL', 'Fixed wireless', 'LTE / 5G', 'T1 / ethernet', 'Satellite'] }),
    F('down', 'Download speed (Mbps)', 'number'), F('up', 'Upload speed (Mbps)', 'number'), F('static_ips', 'Static IP addresses', 'textarea'), F('gateway', 'ISP gateway IP'),
    F('support_phone', 'Support phone', 'phone'), F('portal', 'Customer portal', 'url'), F('portal_login', 'Portal login', 'link', { target: 'password' }),
    F('cost', 'Monthly cost', 'number'), F('contract_end', 'Contract ends', 'date', { expires: true }), F('location', 'Location / site'), notes] },
  { key: 'firewall', name: 'Firewall / router', category: 'Network & Internet', icon: '🛡️', fields: [
    F('make_model', 'Make and model', 'text', { required: true }), F('device', 'Device', 'link', { target: 'device' }), F('asset', 'Asset', 'link', { target: 'asset' }),
    F('mgmt_url', 'Management address', 'url'), F('admin_login', 'Admin login', 'link', { target: 'password' }), F('firmware', 'Firmware version'),
    F('wan_ips', 'WAN IP addresses', 'textarea'), F('lan_ip', 'LAN IP'), F('vpn', 'Site-to-site / remote VPN', 'textarea'),
    F('license_expires', 'Security license expires', 'date', { expires: true }), notes] },
  { key: 'wifi', name: 'Wi-Fi network', category: 'Network & Internet', icon: '📶', fields: [
    F('ssid', 'SSID', 'text', { required: true }), F('security', 'Security', 'select', { options: ['WPA3-Personal', 'WPA2/WPA3-Personal', 'WPA2-Personal', 'WPA2/WPA3-Enterprise', 'Open'] }),
    F('passphrase', 'Passphrase', 'secret'), F('vlan', 'VLAN'), F('guest', 'Guest network', 'checkbox'), F('controller', 'Controller / cloud console', 'url'),
    F('controller_login', 'Controller login', 'link', { target: 'password' }), F('access_points', 'Access points', 'link', { target: 'asset', multi: true }), notes] },
  { key: 'lan', name: 'LAN / VLAN & IP plan', category: 'Network & Internet', icon: '🔀', fields: [
    F('name', 'Network name', 'text', { required: true }), F('vlan', 'VLAN ID', 'number'), F('subnet', 'Subnet (CIDR)'), F('gateway', 'Gateway'),
    F('dhcp_range', 'DHCP range'), F('dhcp_server', 'DHCP server'), F('dns', 'DNS servers'), F('purpose', 'Purpose', 'select', { options: ['Data', 'Voice', 'Guest', 'Management', 'Cameras / IoT', 'Servers', 'Other'] }),
    F('switches', 'Switches', 'link', { target: 'asset', multi: true }), notes] },
  { key: 'domain', name: 'Domain & DNS', category: 'Network & Internet', icon: '🔤', fields: [
    F('domain', 'Domain name', 'text', { required: true }), F('registrar', 'Registrar'), F('registrar_login', 'Registrar login', 'link', { target: 'password' }),
    F('dns_host', 'DNS hosted at'), F('nameservers', 'Name servers', 'textarea'), F('expires', 'Domain expires', 'date', { expires: true }), F('auto_renew', 'Auto-renew on', 'checkbox'),
    F('ssl_issuer', 'SSL certificate issuer'), F('ssl_expires', 'SSL certificate expires', 'date', { expires: true }), notes] },

  // ---- Microsoft 365 / email
  { key: 'm365', name: 'Microsoft 365 tenant', category: 'Microsoft 365 & email', icon: '☁️', fields: [
    F('tenant_name', 'Tenant name', 'text', { required: true }), F('tenant_id', 'Tenant ID'), F('primary_domain', 'Primary domain'), F('other_domains', 'Other domains', 'textarea'),
    F('admin_url', 'Admin center', 'url'), F('global_admin', 'Global admin login', 'link', { target: 'password', multi: true }), F('break_glass', 'Break-glass account', 'link', { target: 'password' }),
    F('licenses', 'Licenses', 'textarea'), F('mfa', 'MFA enforced for everyone', 'checkbox'),
    F('policy', 'Sign-in protection', 'select', { options: ['Conditional Access', 'Security defaults', 'Per-user MFA', 'None'] }), F('gdap', 'Partner access (GDAP) set up', 'checkbox'),
    F('renewal', 'Subscription renews', 'date', { expires: true }), notes] },
  { key: 'email', name: 'Email & mail flow', category: 'Microsoft 365 & email', icon: '✉️', fields: [
    F('platform', 'Email platform', 'select', { options: ['Microsoft 365', 'Google Workspace', 'Exchange (on premises)', 'Other hosted'], required: true }),
    F('domains', 'Email domains', 'textarea'), F('mx', 'MX records', 'textarea'), F('spf', 'SPF record'), F('dkim', 'DKIM signing on', 'checkbox'),
    F('dmarc', 'DMARC policy', 'select', { options: ['reject', 'quarantine', 'none', 'not set'] }), F('filter', 'Spam / security filter'), F('backup', 'Email backup'),
    F('smtp_relay', 'Scanners / apps that send mail (SMTP relay)', 'textarea'), notes] },

  // ---- Servers & AD
  { key: 'ad', name: 'Active Directory', category: 'Servers & Active Directory', icon: '🏛️', fields: [
    F('fqdn', 'Domain (FQDN)', 'text', { required: true }), F('netbios', 'NetBIOS name'), F('level', 'Functional level'),
    F('dcs', 'Domain controllers', 'link', { target: 'device', multi: true }), F('domain_admin', 'Domain admin login', 'link', { target: 'password' }), F('dsrm', 'DSRM password', 'secret'),
    F('sync', 'Directory sync to Entra ID', 'select', { options: ['Entra Connect', 'Cloud Sync', 'None'] }), F('gpos', 'Important group policies', 'textarea'), notes] },
  { key: 'server', name: 'Server', category: 'Servers & Active Directory', icon: '🗄️', fields: [
    F('name', 'Server name', 'text', { required: true }), F('device', 'Device', 'link', { target: 'device' }), F('asset', 'Asset', 'link', { target: 'asset' }),
    F('role', 'Roles', 'textarea'), F('os', 'Operating system'), F('ip', 'IP address'), F('host', 'Runs on (host / cloud)'),
    F('admin_login', 'Local admin login', 'link', { target: 'password' }), F('backup', 'Backed up by'), F('warranty', 'Warranty / support ends', 'date', { expires: true }), notes] },
  { key: 'share', name: 'File share', category: 'Servers & Active Directory', icon: '📁', fields: [
    F('name', 'Share name', 'text', { required: true }), F('path', 'Path (\\\\server\\share)'), F('server', 'Server', 'link', { target: 'device' }),
    F('drive', 'Mapped drive letter'), F('access', 'Who has access', 'textarea'), F('backup', 'Backed up', 'checkbox'), notes] },
  { key: 'printer', name: 'Printer / copier', category: 'Servers & Active Directory', icon: '🖨️', fields: [
    F('name', 'Printer name', 'text', { required: true }), F('model', 'Make and model'), F('ip', 'IP address'), F('location', 'Location'), F('asset', 'Asset', 'link', { target: 'asset' }),
    F('driver', 'Driver'), F('scan_to', 'Scan to (email / folder)', 'textarea'), F('vendor', 'Service vendor / lease'), F('lease_ends', 'Lease ends', 'date', { expires: true }), notes] },
  { key: 'backup', name: 'Backup', category: 'Servers & Active Directory', icon: '💾', fields: [
    F('product', 'Backup product', 'text', { required: true }), F('protects', 'What is protected', 'textarea'), F('schedule', 'Schedule'), F('retention', 'Retention'),
    F('offsite', 'Off-site / cloud copy'), F('console', 'Console', 'url'), F('login', 'Console login', 'link', { target: 'password' }), F('encryption_key', 'Encryption key', 'secret'),
    F('last_test', 'Last restore test', 'date'), notes] },

  // ---- Apps & vendors
  { key: 'app', name: 'Line-of-business app', category: 'Apps & vendors', icon: '🧩', fields: [
    F('name', 'Application', 'text', { required: true }), F('vendor', 'Vendor'), F('version', 'Version'), F('installed_on', 'Installed on', 'link', { target: 'device', multi: true }),
    F('server', 'Server / database', 'link', { target: 'device' }), F('license_key', 'License key', 'secret'), F('seats', 'Licenses (seats)', 'number'),
    F('admin_login', 'Admin login', 'link', { target: 'password' }), F('support', 'Vendor support (phone / email)'), F('renewal', 'Support / license renews', 'date', { expires: true }),
    F('install', 'Install and update notes', 'textarea')] },
  { key: 'vendor', name: 'Vendor', category: 'Apps & vendors', icon: '🤝', fields: [
    F('name', 'Vendor', 'text', { required: true }), F('account', 'Account number'), F('website', 'Website', 'url'), F('support_phone', 'Support phone', 'phone'),
    F('support_email', 'Support email', 'email'), F('rep', 'Account rep'), F('portal_login', 'Portal login', 'link', { target: 'password' }),
    F('contract', 'Contract renews', 'date', { expires: true }), notes] },
  { key: 'license', name: 'License / subscription', category: 'Apps & vendors', icon: '🎫', fields: [
    F('product', 'Product', 'text', { required: true }), F('vendor', 'Vendor'), F('seats', 'Seats', 'number'), F('cost', 'Cost', 'number'),
    F('cycle', 'Billing', 'select', { options: ['Monthly', 'Yearly', 'Multi-year', 'One-time'] }), F('license_key', 'License key', 'secret'),
    F('assigned', 'Assigned to', 'textarea'), F('renewal', 'Renews', 'date', { expires: true }), notes] },
];
