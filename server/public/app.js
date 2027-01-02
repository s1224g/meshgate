'use strict';
/* Meshgate admin console — dependency-free SPA. All text goes through textContent (no innerHTML with data). */

// ---------- tiny DOM helper ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const svg = (tag, attrs, ...kids) => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const c of kids.flat()) if (c != null) el.append(c instanceof Node ? c : String(c));
  return el;
};
const $app = document.getElementById('app');
const modal = document.getElementById('modal');
const modalBody = document.getElementById('modal-body');

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg; t.classList.add('show');
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2200);
}

function openModal(title, ...content) {
  delete modalBody.dataset.run;
  modalBody.replaceChildren(h('div', { class: 'mhead' }, h('h2', {}, title), h('button', { class: 'ghost', onclick: closeModal, 'aria-label': 'Close' }, '✕')), ...content.flat().filter((c) => c != null && c !== false));
  if (!modal.open) modal.showModal();
}
function closeModal() { modal.close(); }

function codeBlock(text) {
  return h('div', { class: 'code' }, text, h('button', { onclick: () => { navigator.clipboard.writeText(text); toast('Copied'); } }, 'Copy'));
}
function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name });
  document.body.append(a); a.click(); a.remove();
}

const ago = (t) => {
  if (!t) return 'never';
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};
const fmtDate = (t) => new Date(t).toLocaleString();

// ---------- API ----------
async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: { 'content-type': 'application/json', 'x-meshgate': '1' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.startsWith('/api/auth')) { state.me = null; go('#/login'); throw new Error('signed out'); }
  if (res.status === 423 && path.startsWith('/api/vault')) { if (modal.open) closeModal(); setTimeout(render, 0); } // locked: show the unlock screen
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

// Download the organization's Windows installer (.msi). Built on the server the first time (a few seconds).
async function downloadInstaller(tid) {
  toast('Preparing the installer…');
  const res = await fetch(`/api/t/${tid}/installer/windows.msi`);
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `download failed (${res.status})`);
  const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || 'SBS-Beacon.msi';
  const url = URL.createObjectURL(await res.blob());
  const a = h('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  toast(`Downloaded ${name}`);
}

// Wraps a form submit / button action, showing errors in `errEl`.
function action(fn, errEl) {
  return async (ev) => {
    ev?.preventDefault?.();
    const btn = ev?.submitter || (ev?.currentTarget instanceof HTMLButtonElement ? ev.currentTarget : null);
    if (btn) btn.disabled = true;
    if (errEl) errEl.replaceChildren();
    try { await fn(ev); } catch (e) {
      if (e.message === 'signed out') return;
      if (errEl) errEl.replaceChildren(h('div', { class: 'err' }, e.message)); else toast(e.message);
    } finally { if (btn) btn.disabled = false; }
  };
}

// ---------- state & router ----------
const state = { me: null, config: null, tenant: null, timer: null, openNode: null };
const go = (hash) => { if (location.hash !== hash) location.hash = hash; else render(); };
window.addEventListener('hashchange', render);

async function loadMe() {
  try { state.me = await api('GET', '/api/me'); } catch { state.me = null; }
  if (state.me) state.tenantColors = await api('GET', '/api/tenant-colors').catch(() => ({}));
  if (state.me && !state.me.user.mustChangePassword && !state.me.user.mustSetUpMfa) await Promise.all([loadTicketStatuses(), api('GET', '/api/me/quicklinks').then((r) => { state.quick = r.links; }).catch(() => { state.quick = []; }), isStaff() ? loadNotes() : null]);
}

async function render() {
  clearInterval(state.timer);
  if (modal.open) closeModal();
  const hash = location.hash || '#/';
  if (!state.config) state.config = await api('GET', '/api/config');
  if (hash.startsWith('#/login') || hash.startsWith('#/signup')) return authPage(hash.startsWith('#/signup') ? 'signup' : 'login');
  if (!state.me) await loadMe();
  if (!state.me) {
    sessionStorage.setItem('after', hash);
    return go(state.config.needsSetup ? '#/signup' : '#/login');
  }
  if (state.me.user.mustChangePassword) return choosePasswordPage(); // a temporary password: choose your own first
  if (state.me.user.mustSetUpMfa) return mfaRequiredPage(); // required by an administrator: set up two-step sign-in first
  if (state.config.portal && isStaff()) return portalStaffPage(); // the customer portal is for customers; the team works at the main address
  const after = sessionStorage.getItem('after');
  if (after) { sessionStorage.removeItem('after'); if (after !== hash) return go(after); }
  let m;
  if ((m = /^#\/authorize\/([\w-]+)/.exec(hash))) return authorizePage(m[1]);
  if ((m = /^#\/go\/(\w+)/.exec(hash))) { // the app icon's shortcuts (long-press)
    const prov = state.me.provider?.id, first = state.me.tenants[0]?.id;
    if (!isStaff() || !prov) return go(`#/t/${first}/${m[1] === 'install' ? 'install' : 'overview'}`);
    if (m[1] === 'mytickets') { tkUI.view = 'mine'; tkUI.filters = null; return go(`#/t/${prov}/tickets`); }
    return go(`#/t/${prov}/${m[1] === 'alerts' ? 'alerts' : m[1] === 'install' ? 'install' : 'dashboard'}`);
  }
  // New customer: inside SBS's own frame, so the left menu stays (a first organization has none yet).
  if (hash === '#/new-org') return state.me.provider && isStaff() ? shell(state.me.provider.id, 'customers', newOrgPage) : shell(null, 'new-org', newOrgPage);
  if ((m = /^#\/t\/([\w-]+)\/?(\w*)(?:\/([\w-]+))?(?:\/([\w-]+))?/.exec(hash))) {
    const page = m[2] || 'machines';
    state.routeArg = m[3] || null;
    state.routeArg2 = m[4] || null;
    const pages = { more: phoneMorePage, install: installPage, ticketrules: ticketRulesPage, hours: businessHoursPage, apikeys: apiKeysPage, customfields: customFieldsPage, ticketforms: ticketFormsPage, products: productsPage, configpolicies: configPoliciesPage, alertsettings: alertSettingsPage, remotesettings: remoteSettingsPage, admin: adminHomePage, signin: signinPage, ticketsettings: ticketSettingsPage, files: customerFilesPage, billing: billingPage, dashboard: dashboardPage, customers: customersPage, machines: machinesPage, device: devicePage, contracts: contractsPage, help: helpPage, eventscan: eventScanPage, vpn: vpnPage, tickets: ticketsPage, newticket: newTicketPage, ticket: ticketPage, overview: customerOverviewPage, devices: allDevicesPage, alerts: allAlertsPage, patches: patchesPage, automation: automationPage, helpdesk: helpdeskPage, kb: kbMainPage, knowledge: kbCustomerPage, vault: vaultMainPage, passwords: vaultCustomerPage, assets: assetsPage, inventory: inventoryPage, software: softwarePage, docs: docsPage, reports: reportsPage, monitoring: monitoringPage, protect: protectPage, security: securityPage, atera: ateraPage, network: networkPage, backup: backupPage, remote: remotePage, add: addPage, sites: sitesPage, access: accessPage, keys: keysPage, users: usersPage, contacts: contactsPage, audit: auditPage, settings: settingsPage };
    if (!pages[page]) return go(`#/t/${m[1]}/${landing()}`);
    return shell(m[1], page, pages[page]);
  }
  const last = localStorage.getItem('tenant');
  const t = isStaff() ? { id: state.me.provider.id } : state.me.tenants.find((x) => x.id === last) || state.me.tenants[0];
  return go(t ? `#/t/${t.id}/${landing()}` : '#/new-org');
}

// ---------- auth ----------
function authPage(mode) {
  const err = h('div');
  const signup = mode === 'signup';
  const form = h('form', {
    onsubmit: action(async () => {
      const f = Object.fromEntries(new FormData(form));
      const r = await api('POST', signup ? '/api/auth/signup' : '/api/auth/login', f);
      if (r?.mfa) return codeStep(r.ticket);
      state.me = null;
      go('#/');
    }, err),
  },
  err,
  signup && h('div', { class: 'field' }, h('label', {}, 'Your name'), h('input', { type: 'text', name: 'name', autocomplete: 'name' })),
  h('div', { class: 'field' }, h('label', {}, 'Email'), h('input', { type: 'email', name: 'email', required: true, autocomplete: 'email' })),
  h('div', { class: 'field' }, h('label', {}, 'Password'), h('input', { type: 'password', name: 'password', required: true, minlength: signup ? 10 : null, autocomplete: signup ? 'new-password' : 'current-password' }),
    signup && h('div', { class: 'hint' }, 'At least 10 characters.')),
  signup && state.config.setupCodeRequired && h('div', { class: 'field' }, h('label', {}, 'Setup code'), h('input', { type: 'text', name: 'setupCode', required: true, autocomplete: 'off', spellcheck: 'false' }),
    h('div', { class: 'hint' }, 'Printed by the installer when this server was set up. Only needed for the first account.')),
  signup && h('div', { class: 'field' }, h('label', {}, 'Organization name'), h('input', { type: 'text', name: 'orgName', required: true, placeholder: 'Acme Inc.' }),
    h('div', { class: 'hint' }, 'Each organization is a separate private network with its own machines, users and rules.')),
  h('button', { class: 'primary', type: 'submit', style: 'width:100%;justify-content:center' }, signup ? 'Create account' : 'Sign in'));
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card' },
    h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), state.config.portal ? `${state.config.portal.name} Support` : 'SBS Beacon'),
    h('h1', { style: 'margin-bottom:4px' }, signup ? (state.config.needsSetup ? 'Set up SBS Beacon' : 'Create your network') : 'Sign in'),
    h('p', { class: 'muted' }, signup && state.config.needsSetup ? 'The first account becomes the platform administrator.' : state.config.portal ? 'Open a ticket, check on one, or find help articles.' : 'Private networks for devices and sites.'),
    form,
    h('p', { class: 'muted small', style: 'margin-top:16px;text-align:center' },
      signup ? h('a', { href: '#/login' }, 'I already have an account')
        : state.config.allowSignup ? h('a', { href: '#/signup' }, 'Create an account') : 'Ask an administrator for an invite.'))));
}

// Sign-in, step 2: the 6-digit code from the authenticator app (or a backup code).
function codeStep(ticket) {
  const err = h('div');
  const code = h('input', { type: 'text', name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', required: true, maxlength: 11, placeholder: '123 456', style: 'font-size:20px;letter-spacing:3px;text-align:center' });
  const form = h('form', { onsubmit: action(async () => {
    const r = await api('POST', '/api/auth/mfa', { ticket, code: code.value });
    if (r.usedBackup) sessionStorage.setItem('backupNote', String(r.backupLeft));
    state.me = null; go('#/');
  }, err) }, err,
  h('div', { class: 'field' }, h('label', {}, 'Code from your authenticator app'), code,
    h('div', { class: 'hint' }, 'Lost your phone? Enter one of your backup codes instead (like 3f9a2-c81d0).')),
  h('button', { class: 'primary', type: 'submit', style: 'width:100%;justify-content:center' }, 'Verify'));
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card' },
    h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), 'SBS Beacon'),
    h('h1', { style: 'margin-bottom:4px' }, 'Two-step sign-in'),
    h('p', { class: 'muted' }, 'Open your authenticator app and enter the code for SBS Beacon.'),
    form,
    h('p', { class: 'muted small', style: 'margin-top:16px;text-align:center' }, h('a', { href: '#/login', onclick: () => setTimeout(render, 0) }, 'Start over'), ' · Still stuck? Ask your administrator to reset it.'))));
  code.focus();
}

// Two-step sign-in setup: scan the QR code, enter a code, save the backup codes. Used from My account,
// and as a full page when an administrator requires it.
async function mfaSetup(box, done) {
  const err = h('div');
  const s = await api('POST', '/api/me/mfa/setup');
  const qr = h('div', { style: 'background:#fff;display:inline-block;padding:4px;border-radius:8px;border:1px solid var(--line)' });
  try { qr.innerHTML = qrSvg(s.uri, 4); } catch { qr.textContent = 'QR code unavailable: type the key below.'; }
  const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, placeholder: '123456', style: 'max-width:160px;font-size:18px;letter-spacing:2px' });
  box.replaceChildren(err,
    h('ol', { style: 'padding-left:18px;margin:0 0 12px;line-height:1.6' },
      h('li', {}, 'Install an authenticator app on your phone if you don\'t have one: Microsoft Authenticator, Google Authenticator or similar.'),
      h('li', {}, 'In the app, add an account and scan this code:'),
    ),
    h('div', { class: 'row', style: 'gap:18px;align-items:center;flex-wrap:wrap;margin-bottom:12px' }, qr,
      h('div', { class: 'sub', style: 'max-width:300px' }, 'Can\'t scan? Choose "enter a setup key" in the app and type:', h('div', { class: 'mono', style: 'margin-top:6px;font-size:14px;user-select:all' }, s.secret))),
    h('div', { class: 'field' }, h('label', {}, '3. Enter the 6-digit code the app shows'), code),
    h('button', { class: 'primary', onclick: action(async () => {
      const r = await api('POST', '/api/me/mfa/enable', { code: code.value });
      showBackupCodes(box, r.backupCodes, done);
    }, err) }, 'Turn on two-step sign-in'));
  code.focus();
}
function showBackupCodes(box, codes, done) {
  const text = codes.join('\n');
  box.replaceChildren(
    h('div', { class: 'okbox', style: 'margin-bottom:10px' }, 'Two-step sign-in is on.'),
    h('p', {}, h('b', {}, 'Save these backup codes now.'), ' Each one signs you in once if you lose your phone. They won\'t be shown again.'),
    h('div', { class: 'mono', style: 'display:grid;grid-template-columns:repeat(2,max-content);gap:6px 28px;padding:12px 16px;border:1px dashed var(--line);border-radius:8px;margin-bottom:12px;user-select:all' }, codes.map((c) => h('span', {}, c))),
    h('div', { class: 'row' },
      h('button', { onclick: () => { navigator.clipboard.writeText(text); toast('Copied'); } }, 'Copy'),
      h('button', { onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob([`SBS Beacon backup codes for ${state.me.user.email}\n\n${text}\n`], { type: 'text/plain' })), download: 'sbs-beacon-backup-codes.txt' }); a.click(); } }, 'Download'),
      h('button', { class: 'primary', onclick: done }, 'I saved them')));
}
// An administrator requires two-step sign-in and this person hasn't set it up: nothing else until they do.
function mfaRequiredPage() {
  const box = h('div', {}, h('div', { class: 'sub' }, 'Loading…'));
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card', style: 'max-width:560px' },
    h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), 'SBS Beacon'),
    h('h1', { style: 'margin-bottom:4px' }, 'Set up two-step sign-in'),
    h('p', { class: 'muted' }, `Your administrator requires a code from your phone when you sign in. Set it up to continue (${state.me.user.email}).`),
    box,
    h('p', { class: 'muted small', style: 'margin-top:16px;text-align:center' }, h('a', { href: '#', onclick: action(async (e) => { e.preventDefault(); await api('POST', '/api/auth/logout'); state.me = null; go('#/login'); }) }, 'Sign out')))));
  mfaSetup(box, () => { state.me = null; render(); }).catch((e) => box.replaceChildren(h('div', { class: 'err' }, e.message)));
}
// My account → Two-step sign-in.
async function mfaModal() {
  const st = await api('GET', '/api/me/mfa');
  const box = h('div');
  const err = h('div');
  if (!st.enabled) {
    openModal('Two-step sign-in', box);
    await mfaSetup(box, () => { closeModal(); toast('Two-step sign-in is on'); loadMe().then(render); });
    return;
  }
  const pw = h('input', { type: 'password', autocomplete: 'current-password' });
  const code = h('input', { type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 11, placeholder: '123456', style: 'max-width:160px' });
  openModal('Two-step sign-in', err,
    h('div', { class: 'okbox', style: 'margin-bottom:12px' }, `On since ${new Date(st.enabledAt).toLocaleDateString()}. ${st.backupLeft} backup code${st.backupLeft === 1 ? '' : 's'} left.`),
    st.backupLeft <= 3 ? h('div', { class: 'secret' }, 'You\'re running low on backup codes: make new ones.') : null,
    h('div', { class: 'field' }, h('label', {}, 'Code from your app'), code, h('div', { class: 'hint' }, 'Needed for either button below.')),
    h('div', { class: 'row', style: 'margin-bottom:14px' }, h('button', { onclick: action(async () => {
      const r = await api('POST', '/api/me/mfa/backup-codes', { code: code.value });
      openModal('New backup codes', box); showBackupCodes(box, r.backupCodes, closeModal);
    }, err) }, 'Make new backup codes')),
    st.required ? h('p', { class: 'sub' }, 'Your organization requires two-step sign-in, so it can\'t be switched off. To move it to a new phone, ask a System Administrator to reset it, then set it up again.')
      : [h('div', { class: 'field' }, h('label', {}, 'Your password (to switch it off)'), pw),
        h('button', { class: 'danger', onclick: action(async () => { await api('POST', '/api/me/mfa/disable', { password: pw.value, code: code.value }); closeModal(); toast('Two-step sign-in is off'); await loadMe(); render(); }, err) }, 'Switch off two-step sign-in')]);
}

// Signed in with a temporary password (new account or an admin reset): choose your own before anything else.
function choosePasswordPage() {
  const err = h('div');
  const cur = h('input', { type: 'password', required: true, autocomplete: 'current-password' });
  const pw = h('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
  const pw2 = h('input', { type: 'password', required: true, minlength: 10, autocomplete: 'new-password' });
  const form = h('form', { onsubmit: action(async () => {
    if (pw.value !== pw2.value) throw new Error('the two new passwords do not match');
    if (pw.value === cur.value) throw new Error('choose a password different from the temporary one');
    await api('POST', '/api/me/password', { current: cur.value, password: pw.value });
    state.me = null; toast('Password saved'); render();
  }, err) }, err,
  h('div', { class: 'field' }, h('label', {}, 'Temporary password'), cur, h('div', { class: 'hint' }, 'The one you just signed in with.')),
  h('div', { class: 'field' }, h('label', {}, 'New password'), pw, h('div', { class: 'hint' }, 'At least 10 characters.')),
  h('div', { class: 'field' }, h('label', {}, 'New password again'), pw2),
  h('button', { class: 'primary', type: 'submit', style: 'width:100%;justify-content:center' }, 'Save and continue'));
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card' },
    h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), 'SBS Beacon'),
    h('h1', { style: 'margin-bottom:4px' }, 'Choose your password'),
    h('p', { class: 'muted' }, `Signed in as ${state.me.user.email} with a temporary password. Choose your own to continue.`),
    form,
    h('p', { class: 'muted small', style: 'margin-top:16px;text-align:center' }, h('a', { href: '#', onclick: action(async (e) => { e.preventDefault(); await api('POST', '/api/auth/logout'); state.me = null; go('#/login'); }) }, 'Sign out')))));
  cur.focus();
}

// Your ticket timers, in the menu: running ones count up; click to open the ticket.
const timersBox = h('div', { class: 'timers' });
let timersTick = null;
async function refreshTimers() {
  let list = [];
  try { list = await api('GET', '/api/timers'); } catch { list = []; }
  const got = Date.now();
  clearInterval(timersTick);
  const rows = list.slice(0, 3).map((x) => {
    const t = h('span', { class: 'mono' });
    const show = () => { t.textContent = fmtDur(timerSecs(x, got)); };
    show();
    return { x, t, show };
  });
  timersBox.replaceChildren(...rows.map(({ x, t }) => h('a', { class: `timer-row ${x.running ? 'on' : ''}`, href: `#/t/${state.tenant?.id || state.me.provider?.id}/ticket/${x.ticketId}`, title: `#${x.number} ${x.subject}` },
    h('span', { class: 'timer-ico' }, x.running ? '⏱' : '⏸'), h('span', { class: 'timer-name' }, `#${x.number} ${x.subject}`), t)));
  timersBox.style.display = rows.length ? '' : 'none';
  if (rows.some((r) => r.x.running)) timersTick = setInterval(() => { if (!timersBox.isConnected) return; for (const r of rows) if (r.x.running) r.show(); }, 1000);
}

// ---------- shell ----------
// Provider staff work from one menu (Dashboard … Reports); a customer opens in its own frame with tabs.
const isStaff = () => !!state.me.provider && (!!state.me.provider.staff || !!state.me.user.superadmin);
// User types: System Administrator (full global admin), Technician (runs customers), Customer Administrator, Member.
const isSysAdmin = () => !!state.me.user.sysadmin;
// Technicians don't change customers' details, delete tickets or change the inventory: System Administrators do.
const canEditCustomers = () => !isStaff() || isSysAdmin();
const ROLE_NAMES = { provider: { owner: 'System Administrator', admin: 'Technician', member: 'Member (no customer access)' }, customer: { owner: 'Customer Administrator', admin: 'Customer Administrator', member: 'Member' } };
const roleName = (role, provider) => ROLE_NAMES[provider ? 'provider' : 'customer'][role] || role;
const ROLE_HELP = {
  provider: { owner: 'Everything: every customer, plus settings, billing, email, imports and the team', admin: 'Runs every customer (devices, tickets, scripts, alerts, documentation, passwords) but not settings, billing or the team', member: 'Sees only this organization (older role)' },
  customer: { owner: 'Manages the organization: contacts, devices and settings', admin: 'Manages the organization: contacts, devices and settings', member: 'Their own devices and tickets' },
};
const userTypeLabel = (t) => (state.me.user.sysadmin ? 'System Administrator' : state.me.user.type === 'technician' ? 'Technician' : t ? roleName(t.role, t.isProvider) : '');
const MAIN_PAGES = new Set(['more', 'install', 'ticketrules', 'hours', 'apikeys', 'customfields', 'ticketforms', 'products', 'configpolicies', 'alertsettings', 'remotesettings', 'admin', 'signin', 'ticketsettings', 'eventscan', 'help', 'contracts', 'dashboard', 'tickets', 'newticket', 'ticket', 'automation', 'helpdesk', 'kb', 'vault', 'assets', 'inventory', 'software', 'docs', 'customers', 'devices', 'alerts', 'patches', 'reports', 'billing', 'atera']);
// A customer's tabs (also the menu of a customer's own staff). [page, label, icon, sub-pages, shown?]
function customerTabs(t, admin) {
  return [
    ['overview', 'Overview', 'dashboard'],
    ['machines', 'Devices', 'devices', ['machines', 'add', 'device']],
    ['contacts', 'Users', 'customers', ['contacts', 'users']],
    ['assets', 'Assets', 'box', null, isStaff()],
    ['tickets', 'Tickets', 'tickets', ['tickets', 'newticket', 'ticket'], true, t.stats.tickets],
    ['monitoring', 'Alerts', 'alerts', null, true, t.stats.openAlerts],
    ['passwords', 'Passwords', 'key', null, isStaff()],
    ['patches', 'Patches', 'patch', null, admin],
    ['files', 'Files & photos', 'doc', null, false], // now under Documentation → Files & photos
    // Services (a Services ▾ menu on the customer page)
    ['protect', 'Antivirus', 'antivirus'],
    ['backup', 'Backup', 'backup', null, admin],
    ['security', 'MDM', 'lock', null, !!t.deviceSecurity],
    ['network', 'Network', 'network', null, admin],
    ['remote', 'Remote', 'remote'],
    ['vpn', 'VPN', 'vpn', ['vpn', 'sites', 'access'], true, t.stats.pendingRoutes],
    ['docs', 'Documentation', 'doc', null, isStaff()],
    ['software', 'Software', 'download', null, isStaff()],
    ['knowledge', 'Knowledge', 'kb'],
    ['settings', 'Settings', 'admin', ['settings', 'keys', 'audit']],
  ].filter((x) => x[4] !== false);
}
const SERVICE_TABS = ['protect', 'backup', 'security', 'network', 'remote', 'vpn'];
// Not on the customer page for technicians: in the left menu, where they filter by customer.
const STAFF_HIDDEN_TABS = ['software', 'knowledge'];
const SUBTABS = { vpn: [['vpn', 'Overview'], ['sites', 'Sites & routes'], ['access', 'Access rules']], settings: [['settings', 'Settings'], ['keys', 'Auth keys'], ['audit', 'Audit log', 'admin']] };

async function shell(tid, page, fn) {
  if (tid) {
    try { state.tenant = await api('GET', `/api/t/${tid}`); } catch (e) { if (e.message !== 'signed out') { toast(e.message); localStorage.removeItem('tenant'); go('#/'); } return; }
    localStorage.setItem('tenant', tid);
  } else state.tenant = null;
  const t = state.tenant;
  const admin = t && (t.role === 'admin' || t.role === 'owner');
  const staff = isStaff(), prov = state.me.provider?.id;
  // Staff: provider-wide pages only in the provider organization; everything else is a customer frame.
  if (staff && t && tid !== prov && MAIN_PAGES.has(page) && !['tickets', 'newticket', 'ticket', 'patches', 'assets', 'software', 'docs'].includes(page)) return go(`#/t/${tid}/overview`);
  if (!staff && t && page === 'dashboard') return go(`#/t/${tid}/overview`);
  // Admin is for System Administrators; technicians use the left menu only.
  if (staff && !isSysAdmin() && tid === prov && ADMIN_PAGES.has(page)) return go(`#/t/${prov}/dashboard`);
  const framed = staff && t && !(tid === prov && MAIN_PAGES.has(page));
  const many = !staff && state.me.tenants.length > 1;
  const picker = many && h('select', {
    'aria-label': 'Organization',
    onchange: (e) => (e.target.value === '__new' ? go('#/new-org') : go(`#/t/${e.target.value}/${landing()}`)),
  }, state.me.tenants.map((x) => h('option', { value: x.id, selected: x.id === tid }, x.name)), !tid && h('option', { value: '', selected: true }, 'Choose…'));
  portalTheme(!staff && t ? state.tenantColors?.[t.id] : null);
  const main = h('main');
  const section = staff && !framed && tid === prov ? SECTIONS[sectionOf(page)] : null;
  $app.replaceChildren(h('div', { class: 'shell' },
    h('aside', { class: 'side' },
      h('a', { class: 'brand', href: staff ? `#/t/${prov}/dashboard` : `#/t/${tid}/overview` }, h('img', { src: '/logo-64.png', alt: '' }), h('span', {}, 'SBS', h('b', {}, ' Beacon'))),
      picker ? h('div', { class: 'orgpick' }, picker) : !staff && t ? h('div', { class: 'orgpick' }, h('div', { class: 'orgname' }, t.name), t.managedBy && h('div', { class: 'managed' }, `Managed by ${t.managedBy}`)) : null,
      tid && (staff ? staffNav(t, tid, page, framed) : customerNav(t, tid, page, admin)),
      staff ? timersBox : null),
    h('div', { class: 'work' }, topBar(t, tid, staff),
      staff && !framed && tid === prov && ADMIN_PAGES.has(page) && isSysAdmin() ? adminBar(page) : null,
      section && !(ADMIN_PAGES.has(page) && isSysAdmin()) ? h('nav', { class: 'sec-tabs' }, section.map(([p, label]) => h('a', { href: `#/t/${prov}/${p}`, class: sectionPage(page) === p ? 'on' : '' }, label))) : null,
      main)),
    tid ? phoneNav(t, tid, page, staff) : null);
  document.body.classList.toggle('is-app', matchMedia('(display-mode: standalone)').matches || navigator.standalone === true);
  if (staff) refreshTimers();
  const bn = sessionStorage.getItem('backupNote');
  if (bn !== null) { sessionStorage.removeItem('backupNote'); main.append(h('div', { class: 'secret' }, `You signed in with a backup code; ${bn} left. `, h('a', { href: '#', onclick: (e) => { e.preventDefault(); mfaModal(); } }, 'Make new ones'), ' or set the app up on your new phone.')); }
  if (state.me.user.mustChangePassword) {
    main.append(h('div', { class: 'secret' }, 'You are using a temporary password. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); passwordModal(); } }, 'Set your own password'), '.'));
  }
  let body = main;
  if (framed) body = await customerFrame(main, t, page, admin);
  if (isPhone() && tid && !isApp() && page !== 'install') installBanner(main);
  try { await fn(body, t, admin); } catch (e) { if (e.message !== 'signed out') body.append(h('div', { class: 'err' }, e.message)); }
  const card = sessionStorage.getItem('scrollToCard');
  if (card) {
    sessionStorage.removeItem('scrollToCard');
    const el = [...body.querySelectorAll('h2, h3')].find((x) => x.textContent.trim().startsWith(card));
    if (el) { const c = el.closest('.card') || el; c.scrollIntoView({ block: 'start', behavior: 'smooth' }); c.classList.add('flash'); setTimeout(() => c.classList.remove('flash'), 2200); }
  }
}

// A customer's tabs: the everyday ones in a row, the rest under More ▾ (the one you are on stays visible).
// A customer's tabs (technicians): everything in order, with the services under Services ▾.
function customerTabBar(t, tabs, cur) {
  const tab = ([p, label, , , , count]) => h('a', { href: `#/t/${t.id}/${p}`, class: `cf-tab ${cur === p ? 'on' : ''}` }, label, count ? h('span', { class: 'count' }, count) : null);
  const shown = tabs.filter(([p]) => !STAFF_HIDDEN_TABS.includes(p) || p === cur);
  const services = shown.filter(([p]) => SERVICE_TABS.includes(p));
  const svcBox = h('div', { class: 'tb-menu cf-more-menu', style: 'display:none' }, services.map(([p, label, ic, , , count]) => h('a', { class: `tb-mi ${cur === p ? 'on' : ''}`, href: `#/t/${t.id}/${p}` }, h('span', {}, icon(ic), ' ', label), count ? h('span', { class: 'count' }, count) : null)));
  const svcCur = services.find(([p]) => p === cur);
  const svcBtn = h('button', { type: 'button', class: `cf-tab cf-more ${svcCur ? 'on' : ''}`, onclick: (e) => { e.stopPropagation(); const open = svcBox.style.display === 'none'; for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; svcBox.style.display = open ? '' : 'none'; } },
    svcCur ? `Services: ${svcCur[1]}` : 'Services', services.some((x) => x[5]) ? h('span', { class: 'count' }, services.reduce((a, x) => a + (x[5] || 0), 0)) : null, ' ▾');
  const before = shown.filter(([p]) => !SERVICE_TABS.includes(p) && shown.findIndex((x) => x[0] === p) < shown.findIndex((x) => SERVICE_TABS.includes(x[0])));
  const after = shown.filter(([p]) => !SERVICE_TABS.includes(p) && !before.some((x) => x[0] === p));
  return h('div', { class: 'cf-tabs' }, before.map(tab), services.length ? h('div', { class: 'tb-wrap' }, svcBtn, svcBox) : null, after.map(tab));
}

// The header and tabs of one customer (provider staff).
async function customerFrame(main, t, page, admin) {
  const prov = state.me.provider?.id;
  const [feats, prof] = await Promise.all([api('GET', `/api/t/${t.id}/features`).catch(() => null), api('GET', `/api/t/${t.id}/profile`).catch(() => null)]);
  const tabs = customerTabs(t, admin);
  const addr = prof ? [prof.address, [prof.city, prof.state].filter(Boolean).join(', ') + (prof.zip ? ` ${prof.zip}` : '')].map((x) => (x || '').trim()).filter(Boolean).join(', ') : '';
  const cur = tabs.find(([p, , , subs]) => p === page || subs?.includes(page))?.[0];
  const subs = cur && SUBTABS[cur];
  main.append(
    h('div', { class: 'cf-crumb' }, h('a', { href: `#/t/${prov}/customers` }, 'Customers'), ' › ', t.name),
    h('div', { class: 'cf-head' },
      h('div', { class: 'cf-title' }, t.canManageLogo
        ? h('button', { class: 'cf-logo-btn', title: 'Edit company profile', onclick: () => profileModal(t, prof || {}) }, orgBadge(t.id, t.name, t.logo, 'cf-avatar'), h('span', { class: 'cf-logo-edit' }, t.logo ? '✎' : '+'))
        : orgBadge(t.id, t.name, t.logo, 'cf-avatar'),
        h('div', {}, h('h1', {}, t.name), h('div', { class: 'sub' }, t.isProvider ? 'Your organization' : `Customer · ${t.stats.online} of ${t.stats.nodes} devices online`)),
        prof?.phone || addr ? h('div', { class: 'cf-contact' },
          prof?.phone ? h('div', {}, phoneLink(prof.phone)) : null,
          addr ? h('div', {}, h('a', { href: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(addr)}`, target: '_blank', rel: 'noopener noreferrer', class: 'cf-addr', title: 'Open in Google Maps' }, '📍 ', addr)) : null)
          : t.canManageLogo ? h('button', { class: 'linkbtn cf-addinfo', onclick: () => profileModal(t, prof || {}) }, '+ Add phone and address') : null),
      h('div', { class: 'row' },
        feats && customerPills({ id: t.id, name: t.name, services: feats.counts }, feats.canChange, () => render(), feats.services),
        h('button', { class: 'sm', title: `Windows installer (.msi) for ${t.name}`, onclick: action(() => downloadInstaller(t.id)) }, 'Download installer'),
        h('button', { class: 'sm primary', onclick: () => go(`#/t/${t.id}/newticket`) }, '+ New ticket'))),
    customerTabBar(t, tabs, cur),
    ...(subs ? [h('div', { class: 'cf-subtabs' }, subs.filter((x) => x[2] !== 'admin' || admin).map(([p, label]) => h('a', { href: `#/t/${t.id}/${p}`, class: page === p ? 'on' : '' }, label)))] : []));
  const body = h('div', { class: 'cf-body' });
  main.append(body);
  return body;
}

// Pages grouped under one menu item, shown as tabs at the top.
// Pages that share a tab bar. Everything else is its own item in the left menu (or under Admin).
const SECTIONS = {
  automation: [['automation', 'Scripts'], ['eventscan', 'Event log scans']],
};
const sectionPage = (page) => (page === 'newticket' || page === 'ticket' ? 'tickets' : page);
const sectionOf = (page) => { const p = sectionPage(page); return Object.keys(SECTIONS).find((k) => SECTIONS[k].some(([x]) => x === p)) || p; };

// The bar above every page: search (Ctrl+K), + New, and the account menu.
function topBar(t, tid, staff) {
  const prov = state.me.provider?.id;
  const u = state.me.user;
  const menu = (btn, items) => {
    const box = h('div', { class: 'tb-menu', style: 'display:none' }, items.filter(Boolean));
    btn.addEventListener('click', (e) => { e.stopPropagation(); const open = box.style.display === 'none'; for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; box.style.display = open ? '' : 'none'; });
    return h('div', { class: 'tb-wrap' }, btn, box);
  };
  const mi = (label, hint, fn) => h('button', { type: 'button', class: 'tb-mi', onclick: () => { for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; fn(); } }, h('span', {}, label), hint ? h('span', { class: 'sub' }, hint) : null);
  const newBtn = staff
    ? menu(h('button', { class: 'primary tb-new' }, '+ New'), [
      mi('Ticket', '', () => go(`#/t/${(t && !t.isProvider && tid) || prov}/newticket`)),
      mi('Remote support session', 'Help Desk', () => go(`#/t/${prov}/helpdesk`)),
      mi('Customer', '', () => go('#/new-org')),
      mi('Document', 'IT Documentation', () => go(`#/t/${prov}/docs`)),
      mi('Script', 'Automation', () => go(`#/t/${prov}/automation`)),
      isSysAdmin() ? mi('Contract', 'SLAs & Contracts', () => { slaPageUI.tab = 'contracts'; go(`#/t/${prov}/contracts`); }) : null])
    : tid ? h('button', { class: 'primary tb-new', onclick: () => go(`#/t/${tid}/newticket`) }, 'Request Support') : null;
  const name = u.name || u.email;
  const acct = menu(h('button', { class: 'tb-acct', title: name }, h('span', { class: 'tb-av', style: `background:${avatarColor(name)}` }, initials(name))), [
    h('div', { class: 'tb-who' }, h('b', {}, name), h('div', { class: 'sub' }, u.email), h('span', { class: 'chip' }, userTypeLabel(t) || 'Signed in')),
    mi('Change password', '', () => passwordModal()),
    mi('Two-step sign-in', state.me.user.mfa ? 'On' : 'Off', action(mfaModal)),
    isStaff() ? mi('Calendar in Outlook', '', action(calendarModal)) : null,
    mi('Your devices', 'Where you\'re signed in', action(sessionsModal)),
    !isApp() ? mi('Install the app', 'On your phone', () => go(`#/t/${(staff ? prov : tid) || prov}/install`)) : null,
    mi('Sign out', '', action(async () => { await api('POST', '/api/auth/logout'); state.me = null; go('#/login'); }))]);
  return h('header', { class: 'topbar' },
    staff ? h('button', { class: 'tb-search', onclick: () => searchPalette() }, icon('search'), h('span', {}, 'Search customers, devices, tickets…'), h('kbd', {}, navigator.platform?.includes('Mac') ? '⌘K' : 'Ctrl K')) : h('div', { class: 'tb-title' }, t?.name || ''),
    staff ? h('button', { class: 'tb-ask', title: 'Ask Beacon (Ctrl+J)', onclick: () => commander(true) }, h('span', { class: 'tb-spark' }, '✦'), h('span', {}, 'Ask Beacon')) : null,
    h('div', { class: 'tb-right' }, staff ? bell() : null, h('a', { class: 'tb-help', title: 'Help', href: `#/t/${(staff ? prov : tid) || prov}/help` }, '?'), newBtn, acct));
}
document.addEventListener('click', () => { for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; });

// ---------- On a phone: bottom tabs, card lists, installing the app, signed-in devices ----------
const isPhone = () => matchMedia('(max-width: 700px)').matches;
const isApp = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
{ let was = isPhone(); matchMedia('(max-width: 700px)').addEventListener?.('change', () => { if (isPhone() !== was) { was = isPhone(); if (state.me && !modal.open) render(); } }); }
if ('serviceWorker' in navigator) window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
let installEvt = null; // Android / Chrome: the browser's own "Install app" prompt, kept for our button
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; });
window.addEventListener('appinstalled', () => { installEvt = null; localStorage.setItem('installDone', '1'); });

function phoneNav(t, tid, page, staff) {
  const prov = state.me.provider?.id;
  const counts = state.navCounts || {};
  const tab = (href, ic, label, on, count) => h('a', { href, class: `pn-tab ${on ? 'on' : ''}` }, h('span', { class: 'pn-ic' }, icon(ic), count ? h('span', { class: 'pn-count' }, count > 99 ? '99+' : count) : null), h('span', {}, label));
  if (staff) {
    const cust = tid !== prov;
    return h('nav', { class: 'phone-nav' },
      tab(`#/t/${prov}/tickets`, 'tickets', 'Tickets', ['tickets', 'ticket', 'newticket'].includes(page), counts.tickets),
      tab(`#/t/${prov}/alerts`, 'alerts', 'Alerts', page === 'alerts', counts.alerts),
      tab(`#/t/${prov}/devices`, 'devices', 'Devices', page === 'devices' || page === 'device'),
      tab(`#/t/${prov}/customers`, 'customers', 'Customers', page === 'customers' || (cust && !['tickets', 'ticket', 'device'].includes(page))),
      tab(`#/t/${prov}/more`, 'more', 'More', !cust && !['tickets', 'ticket', 'newticket', 'alerts', 'devices', 'device', 'customers'].includes(page)));
  }
  return h('nav', { class: 'phone-nav' },
    tab(`#/t/${tid}/overview`, 'dashboard', 'Home', page === 'overview'),
    tab(`#/t/${tid}/tickets`, 'tickets', 'Tickets', ['tickets', 'ticket'].includes(page)),
    tab(`#/t/${tid}/newticket`, 'plus', 'Request', page === 'newticket'),
    tab(`#/t/${tid}/machines`, 'devices', 'Devices', page === 'machines' || page === 'device'),
    tab(`#/t/${tid}/knowledge`, 'kb', 'Help', page === 'knowledge'));
}

// The rest of the left menu, as a list (phones).
async function phoneMorePage(main, t) {
  const prov = state.me.provider?.id;
  const u = state.me.user;
  const row = (ic, label, sub, onclick, href) => h(href ? 'a' : 'button', { class: 'pm-row', href, onclick }, h('span', { class: 'pm-ic' }, icon(ic)), h('span', { class: 'pm-txt' }, h('b', {}, label), sub ? h('span', { class: 'sub' }, sub) : null), h('span', { class: 'pm-go' }, '›'));
  const grp = (title, ...rows) => h('div', { class: 'pm-grp' }, title ? h('div', { class: 'pm-title' }, title) : null, h('div', { class: 'card pm-card' }, rows.filter(Boolean)));
  main.append(h('div', { class: 'pm-me' }, h('span', { class: 'tb-av', style: `background:${avatarColor(u.name || u.email)}` }, initials(u.name || u.email)), h('div', {}, h('b', {}, u.name || u.email), h('div', { class: 'sub' }, u.email))),
    grp('Work',
      row('dashboard', 'Dashboard', '', null, `#/t/${prov}/dashboard`),
      row('patch', 'Patch Management', '', null, `#/t/${prov}/patches`),
      row('reports', 'Reports', '', null, `#/t/${prov}/reports`),
      row('helpdesk', 'Help Desk', 'Remote support sessions', null, `#/t/${prov}/helpdesk`),
      row('kb', 'Knowledge Base', '', null, `#/t/${prov}/knowledge`),
      row('box', 'Assets', '', null, `#/t/${prov}/assets`),
      row('cart', 'Inventory', '', null, `#/t/${prov}/inventory`),
      row('lock', 'Password Vault', '', null, `#/t/${prov}/passwords`),
      isSysAdmin() ? row('admin', 'Admin', 'Best on a computer', null, `#/t/${prov}/admin`) : null),
    grp('You',
      row('user', 'Your devices', 'Where you\'re signed in', action(sessionsModal)),
      row('lock', 'Two-step sign-in', u.mfa ? 'On' : 'Off', action(mfaModal)),
      row('lock', 'Change password', '', () => passwordModal()),
      isApp() ? null : row('download', 'Install the app', 'Beacon on your home screen', null, `#/t/${prov}/install`),
      row('more', 'Sign out', '', action(async () => { await api('POST', '/api/auth/logout'); state.me = null; go('#/login'); }))));
}

// Card lists for phones: one tap opens the item.
const pCard = (href, top, title, sub, right) => h('a', { class: 'pc', href }, h('div', { class: 'pc-main' }, top ? h('div', { class: 'pc-top' }, top) : null, h('div', { class: 'pc-title' }, title), sub ? h('div', { class: 'pc-sub' }, sub) : null), right ? h('div', { class: 'pc-right' }, right) : null);
const pSearch = (placeholder, value, onq) => { const i = h('input', { type: 'search', placeholder, value: value || '', class: 'pc-search' }); i.addEventListener('input', () => onq(i.value)); return i; };
const pChips = (opts, cur, onpick) => h('div', { class: 'pc-chips' }, opts.map(([k, l, n]) => h('button', { type: 'button', class: `pc-chip ${cur === k ? 'on' : ''}`, onclick: () => onpick(k) }, l, n != null ? h('span', { class: 'pc-n' }, n) : null)));
const phUI = { tk: 'mine', tq: '', al: '', aq: '', dv: 'all', dq: '', cq: '' };

function phoneTickets(main, t, d) {
  const me = state.me.user.id, mine = (x) => x.assigneeId === me || (!x.assigneeId && x.group && (d.myGroups || []).includes(x.group));
  const active = d.tickets.filter((x) => !['resolved', 'closed'].includes(x.baseStatus || x.status));
  const sets = { mine: active.filter(mine), group: active.filter((x) => x.group && (d.myGroups || []).includes(x.group)), unassigned: active.filter((x) => !x.assigneeId && !x.group), all: active };
  const list = h('div', { class: 'pc-list' });
  const draw = () => {
    const w = phUI.tq.trim().toLowerCase();
    const rows = (sets[phUI.tk] || active).filter((x) => !w || `${x.number} ${x.subject} ${x.customer} ${x.requester?.name || ''}`.toLowerCase().includes(w))
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
    list.replaceChildren(...(rows.length ? rows.map((x) => pCard(`#/t/${x.tenantId}/ticket/${x.id}`,
      [h('span', { class: 'sub' }, `#${x.number} · ${x.customer}`), x.unread ? h('span', { class: 'pc-dot', title: 'Unread' }) : null],
      x.subject, [x.assignee?.name || x.group || 'Unassigned', ' · ', ago(x.updatedAt || x.createdAt)],
      h('div', { class: 'pc-badges' }, tkChip(x.status, x.baseStatus), x.priority !== 'normal' ? h('span', { class: `chip ${x.priority === 'urgent' || x.priority === 'high' ? 'bad' : ''}` }, titleCase(x.priority)) : null)))
      : [h('div', { class: 'empty' }, phUI.tk === 'mine' ? 'Nothing assigned to you.' : 'No tickets.')]));
  };
  main.append(h('div', { class: 'ph-head' }, h('h1', {}, 'Tickets'), h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/newticket`) }, '+ Ticket')),
    pChips([['mine', 'Mine', sets.mine.length], ['group', 'My groups', sets.group.length], ['unassigned', 'Unassigned', sets.unassigned.length], ['all', 'All', active.length]], phUI.tk, (k) => { phUI.tk = k; render(); }),
    pSearch('Search tickets', phUI.tq, (q) => { phUI.tq = q; draw(); }), list);
  draw();
  state.timer = setInterval(() => { if (!modal.open && !document.activeElement?.matches('input')) render(); }, 60_000);
}
function tkChip(status, baseStatus) {
  const base = baseStatus || status;
  return h('span', { class: `chip ${base === 'open' ? 'info' : base === 'waiting' ? 'warn' : base === 'resolved' || base === 'closed' ? 'ok' : ''}` }, T_STATUS[status] || titleCase(status));
}

function phoneAlerts(main, t, d) {
  const list = h('div', { class: 'pc-list' });
  const crit = d.alerts.filter((a) => a.severity === 'critical').length;
  const draw = () => {
    const w = phUI.aq.trim().toLowerCase();
    const rows = d.alerts.filter((a) => (!phUI.al || a.severity === phUI.al) && (!w || `${a.machine} ${a.customer} ${a.message}`.toLowerCase().includes(w)));
    list.replaceChildren(...(rows.length ? rows.map((a) => pCard(a.nodeId ? `#/t/${a.tenantId}/device/${a.nodeId}` : `#/t/${a.tenantId}/alerts`,
      [h('span', { class: `chip ${a.severity === 'critical' ? 'bad' : 'warn'}` }, titleCase(a.severity)), h('span', { class: 'sub' }, ` ${a.customer}`)],
      a.message, [a.machine || '', ' · ', ago(a.openedAt), a.ackedBy ? ' · acknowledged' : '']))
      : [h('div', { class: 'empty' }, 'No open alerts.')]));
  };
  main.append(h('div', { class: 'ph-head' }, h('h1', {}, 'Alerts')),
    pChips([['', 'All', d.alerts.length], ['critical', 'Critical', crit], ['warning', 'Warnings', d.alerts.length - crit]], phUI.al, (k) => { phUI.al = k; render(); }),
    pSearch('Search alerts', phUI.aq, (q) => { phUI.aq = q; draw(); }), list);
  draw();
  state.timer = setInterval(() => { if (!modal.open && !document.activeElement?.matches('input')) render(); }, 60_000);
}

function phoneDevices(main, t, d) {
  const list = h('div', { class: 'pc-list' });
  const devs = d.devices.filter((x) => x.managed);
  const sets = { all: devs, offline: devs.filter((x) => !x.online), alerts: devs.filter((x) => x.alerts) };
  const draw = () => {
    const w = phUI.dq.trim().toLowerCase();
    const rows = (sets[phUI.dv] || devs).filter((x) => !w || `${x.name} ${x.customer} ${x.lastUser?.user || ''} ${(x.lanIps || []).join(' ')}`.toLowerCase().includes(w)).slice(0, 300);
    list.replaceChildren(...(rows.length ? rows.map((x) => pCard(`#/t/${x.tenantId}/device/${x.id}`,
      [h('span', { class: `dot ${x.online ? 'on' : ''}` }), h('span', { class: 'sub' }, ` ${x.customer}`)],
      x.name, [x.os || '', x.lastUser?.user ? ` · ${x.lastUser.user}` : '', x.online ? '' : ` · seen ${x.lastSeen ? ago(x.lastSeen) : 'never'}`],
      x.alerts ? h('span', { class: `chip ${x.critical ? 'bad' : 'warn'}` }, `${x.alerts} alert${x.alerts === 1 ? '' : 's'}`) : null))
      : [h('div', { class: 'empty' }, 'No devices.')]));
  };
  main.append(h('div', { class: 'ph-head' }, h('h1', {}, 'Devices'), h('span', { class: 'sub' }, `${devs.filter((x) => x.online).length} of ${devs.length} online`)),
    pChips([['all', 'All', devs.length], ['offline', 'Offline', sets.offline.length], ['alerts', 'With alerts', sets.alerts.length]], phUI.dv, (k) => { phUI.dv = k; render(); }),
    pSearch('Search devices, users, IPs', phUI.dq, (q) => { phUI.dq = q; draw(); }), list);
  draw();
}

function phoneCustomers(main, t, d) {
  const list = h('div', { class: 'pc-list' });
  const draw = () => {
    const w = phUI.cq.trim().toLowerCase();
    const rows = d.customers.filter((c) => !w || c.name.toLowerCase().includes(w));
    list.replaceChildren(h('a', { class: 'pc', href: `#/t/${t.id}/overview` }, h('div', { class: 'pc-main' }, h('div', { class: 'pc-title' }, `${t.name}`), h('div', { class: 'pc-sub' }, 'Your organization'))),
      ...rows.map((c) => h('a', { class: 'pc', href: `#/t/${c.id}/overview` }, orgBadge(c.id, c.name, c.logo, 'pc-logo'),
        h('div', { class: 'pc-main' }, h('div', { class: 'pc-title' }, c.name), h('div', { class: 'pc-sub' }, `${c.online ?? 0} of ${c.machines ?? 0} devices online${c.openTickets ? ` · ${c.openTickets} open ticket${c.openTickets === 1 ? '' : 's'}` : ''}`)),
        c.critical ? h('div', { class: 'pc-right' }, h('span', { class: 'chip bad' }, `${c.critical} critical`)) : null)));
  };
  main.append(h('div', { class: 'ph-head' }, h('h1', {}, 'Customers'), h('span', { class: 'sub' }, `${d.customers.length}`)), pSearch('Search customers', phUI.cq, (q) => { phUI.cq = q; draw(); }), list);
  draw();
}

// "Add Beacon to your home screen": on a phone's browser, until installed or dismissed.
function installBanner(main) {
  if (localStorage.getItem('installHide') || localStorage.getItem('installDone')) return;
  const prov = state.me.provider?.id || state.tenant?.id;
  const bar = h('div', { class: 'inst-bar' }, h('img', { src: '/icon-192.png', alt: '' }), h('div', {}, h('b', {}, 'Get the Beacon app'), h('div', { class: 'sub' }, 'Add it to your home screen: full screen, with notifications.')),
    h('a', { class: 'btn sm primary', href: `#/t/${prov}/install` }, 'How'), h('button', { class: 'sm', title: 'Hide', onclick: () => { localStorage.setItem('installHide', '1'); bar.remove(); } }, '✕'));
  main.prepend(bar);
}
async function installPage(main) {
  const ua = navigator.userAgent, ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1), android = /Android/.test(ua);
  const step = (n, text) => h('li', {}, h('span', { class: 'inst-n' }, n), h('div', {}, text));
  main.append(header('Install the Beacon app', 'Beacon on your phone\'s home screen: it opens full screen like any app, stays signed in, and (soon) notifies you about tickets and alerts.'));
  if (isApp()) return main.append(h('div', { class: 'card' }, h('p', {}, '✓ You\'re using the installed app.')));
  const iosCard = h('div', { class: 'card inst-card' }, h('h2', {}, ' iPhone or iPad'), h('ol', { class: 'inst-steps' },
    step(1, ['Open ', h('b', {}, location.host), ' in ', h('b', {}, 'Safari'), ' (it has to be Safari).']),
    step(2, ['Tap the ', h('b', {}, 'Share'), ' button (the square with an arrow, at the bottom or top).']),
    step(3, ['Scroll down and tap ', h('b', {}, 'Add to Home Screen'), ', then ', h('b', {}, 'Add'), '.']),
    step(4, ['Open ', h('b', {}, 'Beacon'), ' from your home screen and sign in.'])),
  h('p', { class: 'muted small' }, 'Notifications on iPhone need iOS 16.4 or newer and only work in the installed app.'));
  const andCard = h('div', { class: 'card inst-card' }, h('h2', {}, 'Android'),
    installEvt ? h('button', { class: 'primary', style: 'margin-bottom:10px', onclick: async () => { installEvt.prompt(); const r = await installEvt.userChoice.catch(() => null); if (r?.outcome === 'accepted') { installEvt = null; toast('Installed: find Beacon on your home screen'); } } }, 'Install Beacon') : null,
    h('ol', { class: 'inst-steps' },
      step(1, ['Open ', h('b', {}, location.host), ' in ', h('b', {}, 'Chrome'), '.']),
      step(2, ['Tap the ', h('b', {}, '⋮'), ' menu at the top right.']),
      step(3, ['Tap ', h('b', {}, 'Install app'), ' (or ', h('b', {}, 'Add to Home screen'), '), then ', h('b', {}, 'Install'), '.']),
      step(4, ['Open ', h('b', {}, 'Beacon'), ' from your home screen or app drawer.'])));
  main.append(...(android ? [andCard, iosCard] : ios ? [iosCard, andCard] : [iosCard, andCard]));
  if (!ios && !android) main.append(h('div', { class: 'card' }, h('h2', {}, 'On this computer'), h('p', { class: 'muted small' }, 'Chrome and Edge can install Beacon as a desktop app too: look for the install icon at the right end of the address bar.'),
    h('p', {}, 'Or scan this with your phone\'s camera:'), (() => { const q = h('div', { class: 'inst-qr' }); try { q.innerHTML = qrSvg(`${location.origin}/#/go/install`, 4); } catch { q.textContent = location.origin; } return q; })()));
}

// Where you're signed in: see each browser or phone, sign one (or all the others) out.
async function sessionsModal() {
  const d = await api('GET', '/api/me/sessions');
  const err = h('div');
  const list = h('div', { class: 'pc-list' }, d.sessions.map((x) => h('div', { class: 'pc' }, h('div', { class: 'pc-main' },
    h('div', { class: 'pc-title' }, x.device, x.current ? h('span', { class: 'chip ok', style: 'margin-left:6px' }, 'This one') : null),
    h('div', { class: 'pc-sub' }, `Signed in ${x.signedInAt ? ago(x.signedInAt) : 'earlier'}${x.lastSeenAt ? ` · last used ${ago(x.lastSeenAt)}` : ''}${x.ip ? ` · ${x.ip}` : ''}`)),
    x.current ? null : h('button', { class: 'sm', onclick: action(async () => { await api('DELETE', `/api/me/sessions/${x.id}`); toast('Signed out'); closeModal(); sessionsModal(); }, err) }, 'Sign out'))));
  openModal('Your devices', err, h('p', { class: 'muted small' }, 'Every browser and phone where you\'re signed in. Lost a phone? Sign it out here.'), list,
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:14px' },
      d.sessions.length > 1 ? h('button', { class: 'danger', onclick: action(async () => { const r = await api('DELETE', '/api/me/sessions/others'); toast(`Signed out ${r.ended} other device${r.ended === 1 ? '' : 's'}`); closeModal(); }, err) }, 'Sign out all the others') : h('span'),
      h('button', { onclick: closeModal }, 'Close')));
}

// ---------- Notifications (the bell): SLA warnings and contract reminders ----------
const NOTE_ICON = { sla_breach: ['bad', '!'], sla_risk: ['warn', '⏱'], contract: ['', '📄'] };
async function loadNotes() {
  try { state.notes = await api('GET', '/api/notifications'); } catch { return; }
  for (const b of document.querySelectorAll('.tb-bell .count')) { b.textContent = state.notes.unread > 99 ? '99+' : String(state.notes.unread); b.style.display = state.notes.unread ? '' : 'none'; }
}
setInterval(() => { if (state.me && isStaff() && !document.hidden) loadNotes(); }, 60_000);
function bell() {
  const n = state.notes?.unread || 0;
  const box = h('div', { class: 'tb-menu bell-menu', style: 'display:none', onclick: (e) => e.stopPropagation() });
  const fill = () => {
    const list = state.notes?.notifications || [];
    box.replaceChildren(
      h('div', { class: 'bell-head' }, h('b', {}, 'Notifications'),
        list.some((x) => !x.read) ? h('button', { class: 'linkbtn', onclick: action(async () => { await api('POST', '/api/notifications/read', { all: true }); await loadNotes(); fill(); }) }, 'Mark all read') : null),
      list.length ? h('div', { class: 'bell-list' }, list.map((x) => {
        const [cls, ic] = NOTE_ICON[x.kind] || ['', '•'];
        return h('a', { class: `bell-item ${x.read ? '' : 'unread'}`, href: x.href || '#', onclick: async () => {
          box.style.display = 'none';
          if (!x.read) { await api('POST', '/api/notifications/read', { ids: [x.id] }).catch(() => {}); loadNotes(); }
        } }, h('span', { class: `bell-ic ${cls}` }, ic), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, x.title), h('div', { class: 'sub' }, x.body.split('\n')[0]), h('div', { class: 'sub' }, ago(x.createdAt))));
      })) : h('div', { class: 'muted small', style: 'padding:18px 14px' }, 'Nothing yet. SLA warnings and contract reminders show up here.'),
      isSysAdmin() ? h('a', { class: 'bell-foot', href: `#/t/${state.me.provider?.id}/contracts`, onclick: () => { slaPageUI.tab = 'notices'; box.style.display = 'none'; } }, 'Notification settings') : null);
  };
  const btn = h('button', { class: 'tb-bell', title: 'Notifications', onclick: async (e) => {
    e.stopPropagation();
    const open = box.style.display === 'none';
    for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none';
    if (open) { fill(); box.style.display = ''; await loadNotes(); fill(); }
  } }, icon('bell'), h('span', { class: 'count', style: n ? '' : 'display:none' }, n > 99 ? '99+' : String(n)));
  return h('div', { class: 'tb-wrap' }, btn, box);
}

// ---------- Event log scans (Automation) ----------
const esUI = { tab: 'todo', customer: '', open: new Set(), edit: {} };
const ES_STATUS = { open: ['warn', 'To fix'], fixing: ['', 'Fix running…'], fixed: ['ok', 'Fixed'], failed: ['bad', 'Fix failed'], ignored: ['', 'Ignored'], info: ['', 'No action needed'] };
const ES_SEV = { critical: ['bad', 'Critical'], high: ['bad', 'High'], medium: ['warn', 'Medium'], low: ['', 'Low'], noise: ['', 'Noise'] };
const DOW_LONG = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const esWhen = (s) => (s.frequency === 'daily' ? `Every day at ${s.at}` : s.frequency === 'weekly' ? `Every ${DOW_LONG[s.day]} at ${s.at}` : `Monthly on day ${s.day} at ${s.at}`);
async function eventScanPage(main) {
  const q = new URLSearchParams({ status: esUI.tab === 'done' ? 'done' : 'todo' });
  if (esUI.customer) q.set('tenantId', esUI.customer);
  const d = await api('GET', `/api/eventscan?${q}`);
  const c = d.counts, todo = (c.open || 0) + (c.fixing || 0) + (c.failed || 0), done = (c.fixed || 0) + (c.ignored || 0) + (c.info || 0);
  main.append(h('div', { class: 'row', style: 'justify-content:space-between;align-items:flex-start' },
    header('Event log scans', 'Each Windows device\'s System and Application logs are checked on a schedule. Problems that need fixing are listed with a suggested fix; nothing runs until you approve it.'),
    h('div', { class: 'row' }, h('button', { onclick: () => esScheduleModal() }, '+ Schedule'), h('button', { class: 'primary', onclick: () => esScanModal(d.customers) }, 'Scan now'))));
  if (!d.aiEnabled) main.append(h('div', { class: 'secret', style: 'margin-bottom:14px' }, 'Suggested fixes use Ask Beacon, which is off. ', isSysAdmin() ? h('a', { href: `#/t/${state.me.provider.id}/settings` }, 'Turn it on in Admin → Settings') : 'Ask a System Administrator to turn it on in Admin → Settings', '. Scans still run and list what they find.'));
  if (!d.schedules.length) main.append(h('div', { class: 'card', style: 'display:flex;gap:14px;align-items:center' }, h('div', { style: 'font-size:26px' }, '🗓'),
    h('div', { style: 'flex:1' }, h('b', {}, 'No scan schedule yet'), h('div', { class: 'sub' }, 'Add a daily, weekly or monthly schedule, for every customer or just one.')), h('button', { class: 'primary', onclick: () => esScheduleModal() }, 'Add a schedule')));
  const tabs = [['todo', 'To fix', todo], ['done', 'Done', done], ['schedules', 'Schedules', d.schedules.length], ['history', 'Scan history', null]];
  const cust = h('select', { style: 'width:auto', onchange: (e) => { esUI.customer = e.target.value; render(); } }, h('option', { value: '' }, 'All customers'), d.customers.map((x) => h('option', { value: x.id, selected: x.id === esUI.customer }, x.name)));
  main.append(h('div', { class: 'row', style: 'justify-content:space-between;margin:6px 0 14px' },
    h('div', { class: 'bk-tabs', style: 'padding:0;margin:0' }, tabs.map(([k, l, n]) => h('button', { class: `bk-tab ${esUI.tab === k ? 'on' : ''}`, onclick: () => { esUI.tab = k; render(); } }, l, n ? h('span', { class: 'count' }, n) : null))),
    ['todo', 'done'].includes(esUI.tab) ? cust : null));
  if (esUI.tab === 'schedules') return esSchedules(main, d);
  if (esUI.tab === 'history') return esHistory(main, d);
  if (!d.findings.length) {
    main.append(h('div', { class: 'empty' }, esUI.tab === 'todo' ? (d.scans.length ? 'Nothing to fix. 🎉 The last scans found nothing that needs action.' : 'No scans yet. Click Scan now, or add a schedule.') : 'Nothing here yet.'));
  } else main.append(h('div', { class: 'es-list' }, d.findings.map((f) => esFinding(f))));
  if (d.findings.some((f) => f.status === 'fixing') || d.scans.some((x) => x.status === 'queued')) state.timer = setInterval(() => { if (!modal.open && !document.activeElement?.closest?.('.es-script')) render(); }, 15_000);
}
function esFinding(f) {
  const open = esUI.open.has(f.id);
  const ai = f.ai;
  const [sc, sl] = ai ? ES_SEV[ai.severity] || ['', ai.severity] : [f.level === 'Critical' ? 'bad' : f.level === 'Error' ? 'warn' : '', f.level];
  const [stc, stl] = ES_STATUS[f.status] || ['', f.status];
  const err = h('div');
  const toggle = () => { if (open) esUI.open.delete(f.id); else esUI.open.add(f.id); render(); };
  const head = h('div', { class: 'es-head', onclick: toggle },
    h('span', { class: `chip ${sc}`, style: 'min-width:64px;text-align:center' }, sl),
    h('div', { style: 'min-width:0;flex:1' },
      h('div', { class: 'name' }, ai?.title || `${f.source} · event ${f.eventId}`),
      h('div', { class: 'sub' }, `${f.device} · ${f.customer} · ${f.log} · seen ${f.count}× · last ${ago(f.lastSeen)}`)),
    f.recurred ? h('span', { class: 'chip bad', title: 'It happened again after it was fixed' }, 'Came back') : null,
    f.ticket ? h('a', { class: 'chip', href: `#/t/${f.ticket.tenantId}/ticket/${f.ticket.id}`, onclick: (e) => e.stopPropagation() }, `Ticket #${f.ticket.number}`) : null,
    h('span', { class: `chip ${stc}` }, stl), h('span', { class: 'sub' }, open ? '▴' : '▾'));
  if (!open) return h('div', { class: `card es-item ${f.status}` }, head);
  const script = ai?.script || '';
  const editing = esUI.edit[f.id] !== undefined;
  const box = editing ? h('textarea', { class: 'es-script mono', rows: 14, oninput: (e) => { esUI.edit[f.id] = e.target.value; } }, esUI.edit[f.id]) : script ? h('pre', { class: 'es-script' }, script) : null;
  const call = (path, body, msg) => action(async () => { await api('POST', `/api/eventscan/findings/${f.id}/${path}`, body || {}); if (msg) toast(msg); render(); }, err);
  const approve = action(async () => {
    const body = editing ? { script: esUI.edit[f.id] } : {};
    if (!confirm(`Run this ${editing ? 'edited ' : ''}script on ${f.device} now?${ai?.reboot ? '\n\nThe fix needs a restart afterwards; the script will not restart the computer.' : ''}`)) return;
    await api('POST', `/api/eventscan/findings/${f.id}/approve`, body);
    delete esUI.edit[f.id]; toast(`Fix sent to ${f.device}`); render();
  }, err);
  return h('div', { class: `card es-item ${f.status} open` }, head, h('div', { class: 'es-body' }, err,
    ai ? h('div', { class: 'es-ai' },
      h('p', {}, ai.explanation),
      ai.cause ? h('p', {}, h('b', {}, 'Likely cause: '), ai.cause) : null,
      ai.fix ? h('div', {}, h('b', {}, 'Suggested fix'), cmdMd(ai.fix)) : null,
      script ? h('div', { class: 'row', style: 'gap:8px;margin:10px 0 6px;flex-wrap:wrap' }, h('b', {}, 'Fix script'),
        h('span', { class: `chip ${ai.risk === 'high' ? 'bad' : ai.risk === 'medium' ? 'warn' : 'ok'}` }, `${ai.risk} risk`),
        ai.reboot ? h('span', { class: 'chip warn' }, 'Needs a restart after') : null,
        h('span', { class: 'sub' }, 'PowerShell, runs as SYSTEM. Read it before you approve.'),
        ['open', 'failed'].includes(f.status) ? h('button', { class: 'linkbtn', style: 'margin-left:auto', onclick: () => { if (editing) delete esUI.edit[f.id]; else esUI.edit[f.id] = script; render(); } }, editing ? 'Undo edits' : 'Edit script') : null) : h('div', { class: 'sub', style: 'margin:8px 0' }, ai.severity === 'noise' ? 'No action needed.' : 'No script: this needs a person to fix (see the steps above). Make a ticket to track it.'),
      box)
      : h('div', { class: 'sub', style: 'margin-bottom:8px' }, f.aiError ? `No suggestion yet: ${f.aiError}` : 'No suggestion yet.'),
    f.fixOutput ? h('details', { open: f.status === 'failed' }, h('summary', {}, f.status === 'failed' ? 'Fix failed: output' : `Fix ran ${f.fixAt ? ago(f.fixAt) : ''}${f.fixBy ? ` (approved by ${f.fixBy})` : ''}: output`), h('pre', { class: 'es-out' }, f.fixOutput)) : null,
    f.status === 'fixing' ? h('div', { class: 'sub', style: 'margin:8px 0' }, `Running on ${f.device}… `, f.fixRunId ? h('a', { href: `#/t/${state.me.provider.id}/automation` }, 'see it in Scripts') : null) : null,
    h('details', {}, h('summary', {}, 'The event'), h('div', { class: 'sub' }, `${f.log} log · ${f.source} · event ID ${f.eventId} · ${f.level} · first seen ${fmtDate(f.firstSeen)}`), h('pre', { class: 'es-out' }, f.message)),
    h('div', { class: 'row', style: 'margin-top:12px;flex-wrap:wrap' },
      script && ['open', 'failed'].includes(f.status) ? h('button', { class: 'primary', onclick: approve }, editing ? 'Approve & run edited script' : 'Approve & run') : null,
      ['open', 'failed', 'info'].includes(f.status) ? h('button', { onclick: call('suggest', null, 'Suggestion updated') }, ai ? 'Suggest again' : 'Suggest a fix') : null,
      !f.ticket ? h('button', { onclick: action(async () => { const r = await api('POST', `/api/eventscan/findings/${f.id}/ticket`); toast(`Ticket #${r.ticket.number} opened`); render(); }, err) }, 'Make ticket') : null,
      ['open', 'failed'].includes(f.status) ? h('button', { onclick: call('status', { status: 'fixed' }, 'Marked fixed') }, 'Mark fixed') : null,
      ['open', 'failed', 'info'].includes(f.status) ? h('button', { class: 'ghost', onclick: call('status', { status: 'ignored' }, 'Ignored: it stays off the list') }, 'Ignore') : null,
      ['fixed', 'ignored', 'info'].includes(f.status) ? h('button', { onclick: call('status', { status: 'open' }, 'Back on the list') }, 'Reopen') : null,
      h('button', { class: 'ghost', onclick: action(async () => { await api('POST', '/api/eventscan/scan', { nodeId: f.nodeId, period: 'daily' }); toast(`Scanning ${f.device}`); }, err) }, 'Rescan device'))));
}
function esSchedules(main, d) {
  main.append(d.schedules.length ? h('div', { class: 'card', style: 'padding:0' }, h('table', {}, h('thead', {}, h('tr', {}, ['Schedule', 'Customers', 'When', 'Checks', 'Next run', 'Last run', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.schedules.map((s) => h('tr', {},
      h('td', { class: 'name' }, s.name), h('td', {}, s.customer), h('td', {}, esWhen(s), h('div', { class: 'sub' }, s.tz.replace('_', ' '))), h('td', {}, s.levels === 'warnings' ? 'Errors and warnings' : 'Errors'),
      h('td', {}, s.enabled ? (s.nextRunAt ? fmtDate(s.nextRunAt) : '—') : h('span', { class: 'chip' }, 'Off')), h('td', { class: 'sub' }, s.lastRunAt ? ago(s.lastRunAt) : 'Never'),
      h('td', { style: 'white-space:nowrap;text-align:right' },
        h('button', { class: 'sm', onclick: action(async () => { await api('PUT', `/api/eventscan/schedules/${s.id}`, { enabled: !s.enabled }); render(); }) }, s.enabled ? 'Turn off' : 'Turn on'),
        h('button', { class: 'sm', style: 'margin-left:6px', onclick: () => esScheduleModal(s) }, 'Edit'),
        h('button', { class: 'sm danger', style: 'margin-left:6px', onclick: action(async () => { if (!confirm(`Delete the schedule "${s.name}"?`)) return; await api('DELETE', `/api/eventscan/schedules/${s.id}`); render(); }) }, 'Delete')))))))
    : h('div', { class: 'empty' }, 'No schedules yet.'));
}
function esHistory(main, d) {
  main.append(d.scans.length ? h('div', { class: 'card', style: 'padding:0' }, h('table', {}, h('thead', {}, h('tr', {}, ['Device', 'Customer', 'Period', 'Result', 'Started by', 'When'].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.scans.map((x) => h('tr', {},
      h('td', { class: 'name' }, x.device), h('td', {}, x.customer), h('td', {}, x.hours <= 24 ? 'Last day' : x.hours <= 168 ? 'Last week' : 'Last month'),
      h('td', {}, x.status === 'queued' ? h('span', { class: 'chip' }, 'Waiting for the device') : x.status === 'failed' ? h('span', { class: 'chip bad', title: x.message }, 'Failed') : `${x.found} kind${x.found === 1 ? '' : 's'} of problem`),
      h('td', { class: 'sub' }, x.requestedBy), h('td', { class: 'sub' }, ago(x.createdAt))))))) : h('div', { class: 'empty' }, 'No scans yet.'));
}
function esScanModal(customers) {
  const err = h('div');
  const cust = h('select', {}, h('option', { value: '' }, 'Every customer'), customers.map((x) => h('option', { value: x.id, selected: x.id === esUI.customer }, x.name)));
  const period = h('select', {}, [['daily', 'The last day'], ['weekly', 'The last week'], ['monthly', 'The last month']].map(([v, l]) => h('option', { value: v }, l)));
  const levels = h('select', {}, h('option', { value: 'errors' }, 'Errors and critical'), h('option', { value: 'warnings' }, 'Errors, critical and warnings'));
  openModal('Scan event logs now', err, h('p', { class: 'muted small' }, 'Each Windows device with the agent checks its System and Application logs. Offline devices scan when they come back. Results show up here in a few minutes, with suggested fixes.'),
    h('div', { class: 'field' }, h('label', {}, 'Customers'), cust), h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Look back over'), period), h('div', { class: 'field' }, h('label', {}, 'Include'), levels)),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      const r = await api('POST', '/api/eventscan/scan', { tenantId: cust.value || undefined, period: period.value, levels: levels.value });
      closeModal(); esUI.tab = 'history'; toast(`Scanning ${r.queued} device${r.queued === 1 ? '' : 's'}${r.devices > r.queued ? ` (${r.devices - r.queued} already had a scan waiting)` : ''}`); render();
    }, err) }, 'Scan'), h('button', { onclick: closeModal }, 'Cancel')));
}
async function esScheduleModal(s) {
  const d = await api('GET', '/api/eventscan?status=todo');
  const err = h('div');
  const name = h('input', { type: 'text', value: s?.name || '', placeholder: 'e.g. Weekly event log scan' });
  const cust = h('select', {}, h('option', { value: '' }, 'Every customer'), d.customers.map((x) => h('option', { value: x.id, selected: x.id === s?.tenantId }, x.name)));
  const freq = h('select', {}, [['daily', 'Daily'], ['weekly', 'Weekly'], ['monthly', 'Monthly']].map(([v, l]) => h('option', { value: v, selected: v === (s?.frequency || 'weekly') }, l)));
  const dow = h('select', {}, DOW_LONG.map((l, i) => h('option', { value: i, selected: i === (s?.frequency === 'weekly' ? s.day : 1) }, l)));
  const dom = h('input', { type: 'number', min: 1, max: 28, value: s?.frequency === 'monthly' ? s.day : 1, style: 'width:90px' });
  const at = h('input', { type: 'time', value: s?.at || '06:00', style: 'width:130px' });
  const levels = h('select', {}, h('option', { value: 'errors' }, 'Errors and critical'), h('option', { value: 'warnings', selected: s?.levels === 'warnings' }, 'Errors, critical and warnings'));
  const dayBox = h('div', { class: 'field' });
  const showDay = () => dayBox.replaceChildren(...(freq.value === 'weekly' ? [h('label', {}, 'Day'), dow] : freq.value === 'monthly' ? [h('label', {}, 'Day of the month'), dom] : []));
  freq.addEventListener('change', showDay); showDay();
  openModal(s ? 'Edit scan schedule' : 'New scan schedule', err,
    h('p', { class: 'muted small' }, 'Each run looks back over its period: a day, a week or a month. Times are Eastern.'),
    h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Customers'), cust),
    h('div', { class: 'row', style: 'gap:14px;align-items:flex-end;flex-wrap:wrap' }, h('div', { class: 'field' }, h('label', {}, 'How often'), freq), dayBox, h('div', { class: 'field' }, h('label', {}, 'Time'), at)),
    h('div', { class: 'field' }, h('label', {}, 'Include'), levels),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      const body = { name: name.value, tenantId: cust.value || null, frequency: freq.value, day: freq.value === 'weekly' ? +dow.value : +dom.value, at: at.value, levels: levels.value };
      if (s) await api('PUT', `/api/eventscan/schedules/${s.id}`, body); else await api('POST', '/api/eventscan/schedules', body);
      closeModal(); esUI.tab = 'schedules'; toast('Saved'); render();
    }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
}

// Alert → ticket: subject, priority, technician, a note, time worked (billable or not), and what happens to the alert.
async function convertAlertModal(tid, a) {
  const o = await api('GET', '/api/tickets/options').catch(() => ({ technicians: [], rates: [], me: state.me.user.id }));
  const err = h('div');
  const subject = h('input', { type: 'text', value: `${a.nodeName || a.machine || ''}: ${a.message}`.slice(0, 200) });
  const prio = h('select', {}, [['low', 'Low'], ['normal', 'Medium'], ['high', 'High'], ['urgent', 'Urgent']].map(([v, l]) => h('option', { value: v, selected: v === (a.severity === 'critical' ? 'high' : 'normal') }, l)));
  const tech = h('select', {}, h('option', { value: '' }, 'Unassigned'), o.technicians.map((u) => h('option', { value: u.id, selected: u.id === o.me }, u.name || u.email)));
  const note = h('textarea', { rows: 3, placeholder: 'What you found or did (added to the ticket)' });
  const mins = h('input', { type: 'number', min: 0, step: 5, value: '', placeholder: '0', style: 'width:110px' });
  const billable = h('input', { type: 'checkbox', checked: true });
  const rate = h('select', { style: 'width:auto' }, o.rates.map((r) => h('option', { value: r.id }, `${r.name}${r.price != null ? ` (${r.price}/h)` : ''}`)));
  const timeNote = h('input', { type: 'text', placeholder: 'Work note (shows on the bill)' });
  const alertAct = h('select', {}, a.resolvedAt ? h('option', { value: 'keep' }, 'Already resolved') : [
    h('option', { value: 'ack' }, 'Acknowledge it (it stays until the problem clears)'), h('option', { value: 'resolve' }, 'Resolve it now'), h('option', { value: 'keep' }, 'Leave it as it is')]);
  billable.addEventListener('change', () => { rate.disabled = !billable.checked; });
  openModal('Convert alert to ticket', err,
    h('div', { class: 'sub', style: 'margin-bottom:10px' }, sevChip(a.severity), ' ', a.message),
    h('div', { class: 'field' }, h('label', {}, 'Subject'), subject),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Priority'), prio), h('div', { class: 'field' }, h('label', {}, 'Technician'), tech)),
    h('div', { class: 'field' }, h('label', {}, 'Note'), note),
    h('div', { class: 'card', style: 'padding:12px 14px;margin:4px 0 12px;background:var(--soft);box-shadow:none' },
      h('div', { class: 'row', style: 'gap:12px;flex-wrap:wrap;align-items:center' },
        h('label', { style: 'font-weight:600' }, 'Time worked'), mins, h('span', { class: 'sub' }, 'minutes'),
        h('label', { class: 'check', style: 'margin:0' }, billable, h('span', {}, 'Billable')), o.rates.length ? rate : null),
      h('div', { style: 'margin-top:8px' }, timeNote),
      h('div', { class: 'hint' }, 'Optional. Billable time goes on the customer\'s bill under Billing like any ticket time.')),
    h('div', { class: 'field' }, h('label', {}, 'The alert'), alertAct),
    h('div', { class: 'row' },
      h('button', { class: 'primary', onclick: action(async () => {
        const body = { subject: subject.value, priority: prio.value, assigneeId: tech.value, note: note.value, alert: alertAct.value };
        if (+mins.value > 0) body.time = { minutes: +mins.value, billable: billable.checked, rateId: rate.value || undefined, note: timeNote.value };
        const k = await api('POST', `/api/t/${tid}/alerts/${a.id}/ticket`, body);
        closeModal();
        toast(k.existing ? `Ticket #${k.number} was already open for this alert` : `Ticket #${k.number} opened`);
        ticketModal(k.id);
      }, err) }, 'Create ticket'),
      h('button', { onclick: closeModal }, 'Cancel')));
}

// SLAs & Contracts → Notifications: who is told about SLA trouble and contracts ending.
async function noticesTab(body) {
  const s = await api('GET', '/api/notices/settings');
  const err = h('div');
  const box = (k, label, hint) => { const c = h('input', { type: 'checkbox', checked: !!s[k], disabled: !s.canEdit }); c.dataset.k = k; return h('label', { class: 'check', style: 'align-items:flex-start' }, c, h('span', {}, h('b', {}, label), h('div', { class: 'sub' }, hint))); };
  const boxes = [
    box('slaRisk', 'SLA at risk', 'A ticket has used most of its response or resolution time (the "Warn at" % of its SLA policy). Goes to the assigned technician, or to every technician when nobody is assigned.'),
    box('slaBreach', 'SLA breached', 'A ticket missed its response or resolution target. Same people as above.'),
    box('contracts', 'Contract ending or renewing', 'An active contract ends, or renews automatically, within its "Remind me" window. Goes to the System Administrators.'),
    box('email', 'Also send these by email', s.emailReady ? 'Each person gets an email as well as the bell.' : 'Email is not set up yet (Admin → Settings → Ticket email), so for now these only show in the bell.'),
  ];
  const extra = h('input', { type: 'text', value: s.extra.join(', '), placeholder: 'e.g. dispatch@sbsva.com', disabled: !s.canEdit });
  body.append(h('div', { class: 'card', style: 'max-width:760px' }, h('h2', {}, 'Notifications'), err,
    h('p', { class: 'muted small' }, 'Warnings show in the bell at the top of the page. Each warning is sent once per ticket (or once per contract term). The check runs every 5 minutes.'),
    h('div', { style: 'display:grid;gap:12px;margin:10px 0 14px' }, boxes),
    h('div', { class: 'field' }, h('label', {}, 'Also email every warning to'), extra, h('div', { class: 'hint' }, 'Optional. Up to 10 addresses, separated by commas. Needs ticket email set up.')),
    s.canEdit ? h('div', { class: 'row' },
      h('button', { class: 'primary', onclick: action(async () => {
        const b = { extra: extra.value };
        for (const l of boxes) { const c = l.querySelector('input'); b[c.dataset.k] = c.checked; }
        await api('PUT', '/api/notices/settings', b); toast('Saved');
      }, err) }, 'Save'),
      h('button', { onclick: action(async () => { const r = await api('POST', '/api/notices/check'); await loadNotes(); render(); toast(r.sla || r.contracts ? `Sent ${r.sla} SLA warning${r.sla === 1 ? '' : 's'} and ${r.contracts} contract reminder${r.contracts === 1 ? '' : 's'}` : 'Nothing new to send'); }, err) }, 'Check now')) : null));
}

function portalStaffPage() {
  const main = state.config.portal.mainUrl || '/';
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card' },
    h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), `${state.config.portal.name} Support`),
    h('h1', { style: 'margin-bottom:4px' }, 'This is the customer portal'),
    h('p', { class: 'muted' }, `You're signed in as ${state.me.user.email}, a member of the ${state.config.portal.name} team. The team works in SBS Beacon at its own address.`),
    h('button', { class: 'primary', style: 'width:100%;justify-content:center', onclick: () => { location.href = main; } }, `Open SBS Beacon (${main.replace(/^https?:\/\//, '')})`),
    h('p', { class: 'muted small', style: 'margin-top:16px;text-align:center' }, h('a', { href: '#', onclick: action(async (e) => { e.preventDefault(); await api('POST', '/api/auth/logout'); state.me = null; go('#/login'); }) }, 'Sign out')))));
}

// Admin → Settings: how customers reach you (shown on their portal home page).
async function portalCard(main) {
  const d = await api('GET', '/api/platform/portal').catch(() => null);
  if (!d) return;
  const err = h('div');
  const inp = (k, ph) => h('input', { type: 'text', value: d.saved[k] || '', placeholder: ph || '' });
  const f = { phone: inp('phone', d.shown.phone || '804-555-0100'), email: inp('email', d.shown.email || 'support@sbsva.com'), hours: inp('hours', 'Mon–Fri 8am–5pm ET') };
  const welcome = h('textarea', { rows: 2, placeholder: 'e.g. Need something? Open a ticket below or call us. For anything urgent, please call.' }, d.saved.welcome || '');
  const host = h('input', { type: 'text', value: d.saved.host || '', placeholder: 'e.g. support.sbsva.com', spellcheck: false });
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Customer portal'), err,
    h('p', { class: 'muted small' }, 'What your customers see on their home page when they sign in. Leave phone or email empty to use your organization\'s phone and the ticket email address.'),
    h('div', { class: 'field' }, h('label', {}, 'Welcome message'), welcome),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Support phone'), f.phone), h('div', { class: 'field' }, h('label', {}, 'Support email'), f.email)),
    h('div', { class: 'field', style: 'max-width:420px' }, h('label', {}, 'Support hours'), f.hours),
    h('div', { class: 'field', style: 'max-width:420px' }, h('label', {}, 'Portal address'), host,
      h('div', { class: 'hint' }, `Optional. Customers sign in here, and links in their emails point here; your team keeps using ${d.mainHost || 'the main address'}. First add a DNS A record for it pointing to this server. After saving a new address, run the install script on the server once: that turns on HTTPS for it.`)),
    d.saved.host ? h('p', { class: 'small' }, 'Portal: ', h('a', { href: `https://${d.saved.host}`, target: '_blank', rel: 'noopener' }, `https://${d.saved.host}`)) : null,
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', '/api/platform/portal', { welcome: welcome.value, phone: f.phone.value, email: f.email.value, hours: f.hours.value, host: host.value }); toast('Saved'); render();
    }, err) }, 'Save'))));
}
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && state.me && isStaff()) { e.preventDefault(); searchPalette(); }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'j' && state.me && isStaff()) { e.preventDefault(); commander(true); }
});

function passwordModal() {
  const err = h('div');
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const pw = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
  openModal('Change password', err,
    h('div', { class: 'field' }, h('label', {}, 'Current password'), cur),
    h('div', { class: 'field' }, h('label', {}, 'New password'), pw, h('div', { class: 'hint' }, 'At least 10 characters.')),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
      await api('POST', '/api/me/password', { current: cur.value, password: pw.value });
      closeModal(); toast('Password changed'); await loadMe(); render();
    }, err) }, 'Change password')));
  setTimeout(() => cur.focus(), 0);
}

// Search everything: pages, customers, devices, tickets. Ctrl+K anywhere.
let searchCache = null;
async function searchPalette() {
  if (document.querySelector('.palette')) return;
  const prov = state.me.provider.id;
  const input = h('input', { type: 'text', class: 'pal-input', placeholder: 'Search customers, devices, tickets, pages…', autocomplete: 'off', spellcheck: false });
  const list = h('div', { class: 'pal-list' });
  const box = h('div', { class: 'palette' }, h('div', { class: 'pal-box' }, h('div', { class: 'pal-top' }, icon('search'), input, h('kbd', {}, 'Esc')), list));
  const close = () => { box.remove(); document.removeEventListener('keydown', keys, true); };
  box.addEventListener('mousedown', (e) => { if (e.target === box) close(); });
  document.body.append(box);
  input.focus();
  const pages = [
    ['Dashboard', 'dashboard'], ['Tickets', 'tickets'], ['New ticket', 'newticket'], ['Help Desk', 'helpdesk'], ['Alerts', 'alerts'], ['Customers', 'customers'], ['Devices', 'devices'],
    ['Scripts', 'automation'], ['Patch Management', 'patches'], ['Software', 'software'], ['IT Documentation', 'docs'], ['Knowledge Base', 'kb'], ['Passwords', 'vault'], ['Assets', 'assets'], ['Inventory', 'inventory'], ['Reports', 'reports'],
    ['Admin (all settings)', 'admin'], ...(isSysAdmin() ? [['API keys', 'apikeys']] : []), ['Custom fields', 'customfields'], ['Ticket forms', 'ticketforms'], ['Products and expenses', 'products'], ['Configuration policies', 'configpolicies'], ['Alert settings', 'alertsettings'], ...(isSysAdmin() ? [['Remote access settings', 'remotesettings']] : []), ['Ticket settings', 'ticketsettings'], ['Quick replies', 'ticketsettings'], ['Auth keys', 'keys'], ['Audit log', 'audit'], ...(isSysAdmin() ? [['Security & sign-in', 'signin'], ['Team', 'users'], ['Billing', 'billing'], ['SLAs & Contracts', 'contracts'], ['Settings', 'settings'], ['Import from Atera', 'atera']] : []),
  ].map(([label, p]) => ({ kind: 'Pages', label, sub: '', href: `#/t/${prov}/${p}` }));
  if (!searchCache || Date.now() - searchCache.at > 60_000) {
    list.replaceChildren(h('div', { class: 'pal-empty' }, 'Loading…'));
    const [c, d, k] = await Promise.all([api('GET', '/api/provider/customers').catch(() => ({ customers: [] })), api('GET', '/api/provider/devices').catch(() => ({ devices: [] })), api('GET', `/api/t/${prov}/tickets?status=all`).catch(() => ({ tickets: [] }))]);
    searchCache = { at: Date.now(), items: [
      ...c.customers.map((x) => ({ kind: 'Customers', label: x.name, sub: `${x.machines ?? ''} devices`, href: `#/t/${x.id}/overview`, hay: x.name })),
      ...d.devices.map((x) => ({ kind: 'Devices', label: x.name, sub: [x.customer, x.os, x.ip, x.lastUser?.user].filter(Boolean).join(' · '), href: `#/t/${x.tenantId}/device/${x.id}`, hay: [x.name, x.hostname, x.ip, x.customer, x.lastUser?.user].join(' '), dot: x.online })),
      ...k.tickets.map((x) => ({ kind: 'Tickets', label: `#${x.number} ${x.subject}`, sub: [x.customer, T_STATUS[x.status] || x.status].filter(Boolean).join(' · '), ticket: x.id, hay: `${x.number} #${x.number} ${x.subject} ${x.customer} ${x.requester?.name || ''} ${x.requester?.email || ''}` })),
    ] };
  }
  let sel = 0, shown = [];
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    const words = q.split(/\s+/).filter(Boolean);
    const hit = (x) => words.every((w) => `${x.label} ${x.hay || ''}`.toLowerCase().includes(w));
    const groups = q ? [['Customers', 5], ['Devices', 8], ['Tickets', 8], ['Pages', 5]] : [['Pages', 8]];
    shown = groups.flatMap(([g, n]) => (g === 'Pages' ? pages : searchCache.items).filter((x) => x.kind === g && (!q || hit(x))).slice(0, n));
    sel = Math.min(sel, Math.max(0, shown.length - 1));
    let last = '';
    list.replaceChildren(...(shown.length ? shown.flatMap((x, i) => {
      const head = x.kind !== last ? [h('div', { class: 'pal-group' }, (last = x.kind))] : [];
      return [...head, h('button', { type: 'button', class: `pal-item ${i === sel ? 'on' : ''}`, onmouseenter: () => { sel = i; draw(); }, onclick: () => open(x) },
        x.dot !== undefined ? h('span', { class: `dot ${x.dot ? 'on' : ''}` }) : null, h('span', { class: 'pal-label' }, x.label), x.sub ? h('span', { class: 'pal-sub' }, x.sub) : null)];
    }) : [h('div', { class: 'pal-empty' }, 'Nothing found.')]));
    list.querySelector('.pal-item.on')?.scrollIntoView({ block: 'nearest' });
  };
  const open = (x) => { close(); if (x.ticket) ticketModal(x.ticket); else go(x.href); };
  function keys(e) {
    if (e.key === 'Escape') { e.preventDefault(); close(); } else if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(shown.length - 1, sel + 1); draw(); } else if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, sel - 1); draw(); } else if (e.key === 'Enter' && shown[sel]) { e.preventDefault(); open(shown[sel]); }
  }
  document.addEventListener('keydown', keys, true);
  input.addEventListener('input', () => { sel = 0; draw(); });
  draw();
}

// Provider staff: the same menu everywhere.
function staffNav(t, tid, page, framed) {
  const prov = state.me.provider.id;
  const on = (p) => (framed ? p === 'customers' : tid === prov && sectionOf(page) === p);
  const item = (p, label, ic, count) => h('a', { href: `#/t/${prov}/${p}`, class: `item ${on(p) ? 'on' : ''}` }, icon(ic), h('span', { class: 'lbl' }, label), count ? h('span', { class: 'count' }, count) : null);
  if (t.isProvider) state.navCounts = { tickets: t.stats.tickets, alerts: t.stats.allAlerts };
  const s = state.navCounts || {};
  const adminHead = isSysAdmin() ? h('a', { href: `#/t/${prov}/admin`, class: `item grp ${!framed && tid === prov && ADMIN_PAGES.has(page) ? 'on' : ''}` },
    icon('admin'), h('span', { class: 'lbl' }, 'Admin')) : null;
  return h('nav', { class: 'nav' },
    h('div', { class: 'navmain' },
      item('dashboard', 'Dashboard', 'dashboard'),
      item('tickets', 'Tickets', 'tickets', s.tickets),
      item('customers', 'Customers', 'customers'),
      item('devices', 'Devices', 'devices'),
      item('alerts', 'Alerts', 'alerts', s.alerts),
      item('patches', 'Patch Management', 'patch'),
      item('reports', 'Reports', 'reports'),
      item('helpdesk', 'Help Desk', 'helpdesk'),
      item('kb', 'Knowledge Base', 'kb'),
      item('assets', 'Assets', 'box'),
      item('inventory', 'Inventory', 'cart'),
      item('vault', 'Password Vault', 'lock'),
      quickAccess()),
    adminHead ? h('div', { class: 'navbottom' }, adminHead) : null);
}

// A customer's own staff: their organization's tabs as the menu.
// A customer's own menu: the everyday pages, the rest folded under "More".
const PORTAL_MAIN = (admin) => ['overview', 'tickets', 'machines', ...(admin ? ['monitoring'] : []), 'knowledge'];
function customerNav(t, tid, page, admin) {
  const tabs = customerTabs(t, admin), main = PORTAL_MAIN(admin);
  const item = ([p, label, ic, subs, , count]) => {
    const active = p === page || subs?.includes(page);
    const name = { overview: 'Home', machines: admin ? 'Devices' : 'My devices', tickets: admin ? 'Tickets' : 'My tickets', knowledge: 'Knowledge Base' }[p] || label;
    return [h('a', { href: `#/t/${tid}/${p}`, class: `item ${active ? 'on' : ''}` }, icon(p === 'overview' ? 'home' : ic), h('span', { class: 'lbl' }, name), count ? h('span', { class: 'count' }, count) : null),
      active && SUBTABS[p] ? h('div', { class: 'subnav' }, SUBTABS[p].filter((x) => x[2] !== 'admin' || admin).map(([sp, sl]) => h('a', { href: `#/t/${tid}/${sp}`, class: page === sp ? 'on' : '' }, sl))) : null];
  };
  // Just the everyday pages: the rest (users, settings, VPN…) is SBS's to manage.
  return h('nav', { class: 'nav' }, h('div', { class: 'navmain' },
    h('button', { class: 'primary nav-help', onclick: () => go(`#/t/${tid}/newticket`) }, 'Request Support'),
    tabs.filter(([p]) => main.includes(p)).sort((a, b) => main.indexOf(a[0]) - main.indexOf(b[0])).map(item), quickAccess()));
}

// ---------- Quick access: each person's own links in the left menu ----------
const quickLinks = () => state.quick || [];
const saveQuick = async (links) => { state.quick = (await api('PUT', '/api/me/quicklinks', { links })).links; };
// A name for the page you are on: its heading, plus the tab you are on.
function pageTitle() {
  const txt = (sel) => document.querySelector(sel)?.textContent?.trim() || '';
  const tabOf = (sel) => txt(sel).replace(/\s*\d+$/, '');
  const dev = txt('main .dev-title'), cust = txt('main .cf-head h1');
  const parts = dev ? [dev, tabOf('.dev-tabs .bk-tab.on')] : cust ? [cust, tabOf('.cf-tab.on')] : [txt('main h1') || tabOf('.sec-tabs a.on')];
  return [...new Set(parts.filter(Boolean))].join(' · ').slice(0, 60) || 'Page';
}
function quickAccess() {
  const links = quickLinks();
  const here = location.hash;
  const pinned = links.some((l) => l.href === here);
  const pin = () => quickPinModal();
  return h('div', { class: 'quick' },
    h('div', { class: 'quick-head' }, h('span', {}, 'Quick access'),
      h('span', { class: 'quick-tools' },
        h('button', { type: 'button', class: 'quick-btn', title: pinned ? 'This page is pinned' : 'Pin this page', disabled: pinned, onclick: pin }, '+'),
        links.length ? h('button', { type: 'button', class: 'quick-btn', title: 'Edit Quick access', onclick: () => quickEditModal() }, '✎') : null)),
    links.length ? links.map((l) => h('a', { href: l.href, class: `item quick-item ${l.href === here ? 'on' : ''}`, title: l.label }, h('span', { class: 'quick-star' }, '★'), h('span', { class: 'lbl' }, l.label)))
      : h('button', { type: 'button', class: 'quick-empty', onclick: pin }, '☆ Pin this page'));
}
function quickPinModal() {
  const err = h('div');
  const label = h('input', { type: 'text', value: pageTitle(), maxlength: 60 });
  openModal('Pin to Quick access', err,
    h('div', { class: 'field' }, h('label', {}, 'Name in the menu'), label),
    h('div', { class: 'field' }, h('label', {}, 'Page'), h('div', { class: 'mono sub' }, location.hash)),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
      await saveQuick([...quickLinks(), { label: label.value, href: location.hash }]);
      closeModal(); toast('Pinned to Quick access'); render();
    }, err) }, 'Pin')));
  setTimeout(() => label.select(), 0);
}
function quickEditModal() {
  const err = h('div');
  let list = quickLinks().map((l) => ({ ...l }));
  const rows = h('div', { class: 'quick-rows' });
  const draw = () => rows.replaceChildren(...list.map((l, i) => h('div', { class: 'quick-row' },
    h('button', { class: 'sm ghost', title: 'Move up', disabled: i === 0, onclick: () => { [list[i - 1], list[i]] = [list[i], list[i - 1]]; draw(); } }, '↑'),
    h('button', { class: 'sm ghost', title: 'Move down', disabled: i === list.length - 1, onclick: () => { [list[i + 1], list[i]] = [list[i], list[i + 1]]; draw(); } }, '↓'),
    h('input', { type: 'text', value: l.label, maxlength: 60, placeholder: 'Name', oninput: (e) => { l.label = e.target.value; } }),
    h('input', { type: 'text', class: 'mono', value: l.href, placeholder: '#/t/…', oninput: (e) => { l.href = e.target.value; } }),
    h('button', { class: 'sm danger', title: 'Remove', onclick: () => { list.splice(i, 1); draw(); } }, '✕'))));
  draw();
  openModal('Edit Quick access', err,
    h('p', { class: 'muted small' }, 'Your own links in the left menu. Pin any page with + in the menu, or paste the address of a page here.'),
    rows,
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:12px' },
      h('button', { onclick: () => { list.push({ label: pageTitle(), href: location.hash }); draw(); } }, '+ Add this page'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
        await saveQuick(list.filter((l) => l.label.trim() || l.href.trim()));
        closeModal(); toast('Quick access saved'); render();
      }, err) }, 'Save'))));
}

// Side menu: one list with icons (Atera-style). VPN and Admin open in place to show their pages.
const ICON = {
  dashboard: () => [svg('rect', { x: 3.5, y: 3.5, width: 7, height: 7, rx: 1.5 }), svg('rect', { x: 13.5, y: 3.5, width: 7, height: 7, rx: 1.5 }), svg('rect', { x: 3.5, y: 13.5, width: 7, height: 7, rx: 1.5 }), svg('rect', { x: 13.5, y: 13.5, width: 7, height: 7, rx: 1.5 })],
  tickets: () => [svg('path', { d: 'M3.5 7h17v3.2a1.8 1.8 0 0 0 0 3.6V17h-17v-3.2a1.8 1.8 0 0 0 0-3.6z' }), svg('path', { d: 'M9.5 7.5v1.5M9.5 11.2v1.6M9.5 15v1.5' })],
  customers: () => [svg('circle', { cx: 9, cy: 8.5, r: 3.2 }), svg('path', { d: 'M3 19.5c.3-3.3 2.8-5.4 6-5.4s5.7 2.1 6 5.4' }), svg('circle', { cx: 16.8, cy: 9.2, r: 2.4 }), svg('path', { d: 'M16.6 14.1c2.4.1 4.1 2 4.4 4.9' })],
  devices: () => [svg('rect', { x: 3, y: 4.5, width: 18, height: 12, rx: 2 }), svg('path', { d: 'M8.5 20h7M12 16.5V20' })],
  alerts: () => [svg('path', { d: 'M12 3.8 2.8 19.5h18.4z' }), svg('path', { d: 'M12 9.5v4.5M12 16.6v.4' })],
  antivirus: () => [svg('path', { d: 'M12 3.2 19.5 6v5.6c0 4.3-3.1 7.6-7.5 9.1-4.4-1.5-7.5-4.8-7.5-9.1V6z' }), svg('path', { d: 'm8.7 12 2.3 2.3 4.4-4.6' })],
  network: () => [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('circle', { cx: 12, cy: 12, r: 4.5 }), svg('path', { d: 'm12 12 6-6' }), svg('circle', { cx: 12, cy: 12, r: 1 })],
  vpn: () => [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('path', { d: 'M3.5 12h17M12 3.5c2.3 2.4 3.5 5.2 3.5 8.5s-1.2 6.1-3.5 8.5c-2.3-2.4-3.5-5.2-3.5-8.5s1.2-6.1 3.5-8.5z' })],
  remote: () => [svg('rect', { x: 3, y: 4.5, width: 18, height: 12, rx: 2 }), svg('path', { d: 'M8.5 20h7' }), svg('path', { d: 'M10.5 7.8v6.4l1.7-1.6 1.3 2.6 1.2-.6-1.3-2.5 2.3-.1z' })],
  backup: () => [svg('path', { d: 'M7.2 17.5a4 4 0 0 1-.5-8A5.5 5.5 0 0 1 17.3 9a3.8 3.8 0 0 1 .3 8.5' }), svg('path', { d: 'M12 12v8M9 14.8l3-3 3 3' })],
  admin: () => [svg('path', { d: 'M4 7h4.5M12.5 7H20M4 17h9.5M17.5 17H20' }), svg('circle', { cx: 10.5, cy: 7, r: 2 }), svg('circle', { cx: 15.5, cy: 17, r: 2 })],
  add: () => [svg('path', { d: 'M12 5v14M5 12h14' })],
  search: () => [svg('circle', { cx: 11, cy: 11, r: 6.5 }), svg('path', { d: 'm20 20-4.2-4.2' })],
  home: () => [svg('path', { d: 'M3.5 11 12 4l8.5 7' }), svg('path', { d: 'M5.5 9.5V20h13V9.5' }), svg('path', { d: 'M10 20v-5.5h4V20' })],
  plus: () => [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('path', { d: 'M12 8v8M8 12h8' })],
  more: () => [svg('circle', { cx: 6, cy: 12, r: 1.3 }), svg('circle', { cx: 12, cy: 12, r: 1.3 }), svg('circle', { cx: 18, cy: 12, r: 1.3 })],
  bell: () => [svg('path', { d: 'M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z' }), svg('path', { d: 'M10 20.5a2 2 0 0 0 4 0' })],
  user: () => [svg('circle', { cx: 12, cy: 8, r: 3.6 }), svg('path', { d: 'M5 20c.8-3.6 3.6-5.5 7-5.5s6.2 1.9 7 5.5' })],
  users: () => [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('circle', { cx: 12, cy: 12, r: 3 })],
  clock: () => [svg('circle', { cx: 12, cy: 13, r: 7.5 }), svg('path', { d: 'M12 9.5V13l2.5 1.5M10 3h4' })],
  ticket: () => [svg('path', { d: 'M4 7.5h16v3a2 2 0 0 0 0 3v3H4v-3a2 2 0 0 0 0-3z' }), svg('path', { d: 'M14 7.5v9' })],
  sliders: () => [svg('path', { d: 'M4 8h9M17 8h3M4 16h3M11 16h9' }), svg('circle', { cx: 15, cy: 8, r: 2 }), svg('circle', { cx: 9, cy: 16, r: 2 })],
  stop: () => [svg('circle', { cx: 12, cy: 12, r: 8.5 }), svg('rect', { x: 9.2, y: 9.2, width: 5.6, height: 5.6, rx: 1 })],
  trash: () => [svg('path', { d: 'M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5' })],
  refresh: () => [svg('path', { d: 'M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4h-4' })],
  chevdown: () => [svg('path', { d: 'M6 9.5l6 6 6-6' })],
  lock: () => [svg('rect', { x: 5, y: 10.5, width: 14, height: 10, rx: 2 }), svg('path', { d: 'M8 10.5V8a4 4 0 0 1 8 0v2.5M12 14.5v2.5' })],
  tag: () => [svg('path', { d: 'M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8 8-9 9z' }), svg('circle', { cx: 8, cy: 8, r: 1.3 })],
  billing: () => [svg('rect', { x: 3, y: 6, width: 18, height: 13, rx: 2 }), svg('path', { d: 'M3 10h18M16 14.5h2' }), svg('path', { d: 'M6 6V5a1.5 1.5 0 0 1 1.5-1.5h9A1.5 1.5 0 0 1 18 5v1' })],
  patch: () => [svg('rect', { x: 4, y: 4, width: 16, height: 16, rx: 2.5 }), svg('path', { d: 'M12 8v6M9 11.5l3 3 3-3M8 17.5h8' })],
  reports: () => [svg('path', { d: 'M5 20V10M10 20V4M15 20v-7M20 20v-4' })],
  doc: () => [svg('path', { d: 'M6.5 3.5h7.5l4 4v13h-11.5z' }), svg('path', { d: 'M13.5 3.5v4.5h4.5M9.5 12h5M9.5 15.5h5' })],
  download: () => [svg('path', { d: 'M12 3.5v11M7.5 10l4.5 4.5 4.5-4.5' }), svg('path', { d: 'M4 15.5v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3' })],
  cart: () => [svg('path', { d: 'M3 4h2.5l2.2 10.5h10.6L20.5 7H6.6' }), svg('circle', { cx: 9.5, cy: 19, r: 1.4 }), svg('circle', { cx: 17, cy: 19, r: 1.4 })],
  box: () => [svg('path', { d: 'M3.5 7.5 12 3.5l8.5 4v9L12 20.5l-8.5-4z' }), svg('path', { d: 'M3.5 7.5 12 11.5l8.5-4M12 11.5v9' })],
  key: () => [svg('circle', { cx: 8, cy: 15, r: 4.5 }), svg('path', { d: 'M11.2 11.8 20 3M16.5 6.5l2.5 2.5M14.5 8.5l2 2' })],
  kb: () => [svg('path', { d: 'M4.5 5.5c2.6-1 5.1-.8 7.5.8 2.4-1.6 4.9-1.8 7.5-.8v13c-2.6-1-5.1-.8-7.5.8-2.4-1.6-4.9-1.8-7.5-.8z' }), svg('path', { d: 'M12 6.3v13' })],
  automation: () => [svg('path', { d: 'M13 3L5 13.5h6L10 21l8-10.5h-6z' })],
  helpdesk: () => [svg('path', { d: 'M4 14v-2a8 8 0 0 1 16 0v2' }), svg('rect', { x: 3, y: 13.5, width: 4, height: 6, rx: 1.5 }), svg('rect', { x: 17, y: 13.5, width: 4, height: 6, rx: 1.5 }), svg('path', { d: 'M19 19.5c0 1.2-1.5 2-4 2h-2' })],
  chevron: () => [svg('path', { d: 'm9.5 6.5 5.5 5.5-5.5 5.5' })],
};
const icon = (k, cls = 'ico') => svg('svg', { viewBox: '0 0 24 24', class: cls, 'aria-hidden': 'true' }, ICON[k]());
const navOpen = JSON.parse(localStorage.getItem('navOpen') || '{}');
// Where you land in an organization.
const landing = () => (isStaff() ? 'dashboard' : 'overview');

const FEATURE_NAMES = { vpn: 'VPN', remote: 'Remote', backup: 'Backup', network: 'Network scan' };
const AGENT_ONLY = ['remote', 'backup', 'network'];
// Service icons: VPN, Remote, Backup, Network scan, and your own add-ons (DriveStrike and friends).
const serviceIcon = (s) => icon(s.addon ? (/strike|lock|wipe|theft|secur/i.test(s.label) ? 'lock' : 'tag') : s.key === 'remote' ? 'remote' : s.key);
const serviceList = (t) => t.services || Object.entries(FEATURE_NAMES).map(([key, label]) => ({ key, label }));

// One device's icons: click to switch that service on or off for this device.
function featurePills(t, n, admin, onChange) {
  const can = t.canChangeServices;
  return h('span', { class: 'svcs', onclick: (e) => e.stopPropagation() }, serviceList(t).map((sv) => {
    const on = !!n.features[sv.key];
    const needsAgent = !n.managed && AGENT_ONLY.includes(sv.key);
    if (needsAgent) return h('span', { class: 'svci na', title: `${sv.label} needs the agent` }, serviceIcon(sv));
    return h('button', {
      class: `svci ${on ? 'on' : ''}`, disabled: !can, 'aria-pressed': String(on),
      title: `${sv.label}: ${on ? 'on' : 'off'} for ${n.name}${can ? ' (click to switch)' : ''}`,
      onclick: action(async () => { const r = await api('PUT', `/api/t/${t.id}/nodes/${n.id}/features`, { [sv.key]: !on }); toast(`${sv.label} ${!on ? 'on' : 'off'} for ${n.name}`); onChange?.(r); }),
    }, serviceIcon(sv));
  }));
}
// A customer's icons: how many devices have each service; click to switch it for all of them.
function customerPills(c, canChange, onChange, catalog) {
  return h('span', { class: 'svcs', onclick: (e) => e.stopPropagation() }, (catalog || serviceList(c)).map((sv) => {
    const n = c.services?.[sv.key] || { on: 0, total: 0 };
    const all = n.total > 0 && n.on === n.total, some = n.on > 0 && !all;
    return h('button', {
      class: `svci ${all ? 'on' : some ? 'some' : ''}`, disabled: !canChange || !n.total,
      title: `${sv.label}: ${n.on} of ${n.total} device${n.total === 1 ? '' : 's'}${canChange && n.total ? ` (click to switch ${all ? 'off' : 'on'} for all)` : ''}`,
      onclick: action(async () => {
        if (all && !confirm(`Switch ${sv.label} off for all ${n.total} devices of ${c.name}?`)) return;
        const r = await api('PUT', `/api/t/${c.id}/features`, { [sv.key]: !all });
        c.services = r.counts; toast(`${sv.label} ${all ? 'off' : 'on'} for all of ${c.name}'s devices`); onChange?.();
      }),
    }, serviceIcon(sv), n.total ? h('span', { class: 'svcn' }, `${n.on}`) : null);
  }));
}
// One network switch: every VPN device of the organization reaches every other.
async function meshCard(t, after) {
  const m = await api('GET', `/api/t/${t.id}/vpn/mesh`).catch(() => null);
  if (!m) return null;
  const box = h('input', { type: 'checkbox', checked: m.mesh, disabled: !m.canChange });
  box.addEventListener('change', action(async () => {
    await api('PUT', `/api/t/${t.id}/vpn/mesh`, { mesh: box.checked });
    toast(box.checked ? `All of ${t.name}'s VPN devices are on one network` : 'Only the access rules decide who reaches whom'); after?.();
  }));
  return h('div', { class: 'card', style: 'margin-bottom:16px;padding:14px 18px' },
    h('label', { class: 'check', style: 'margin:0' }, box, h('span', {}, h('b', {}, 'One network for all VPN devices'),
      h('div', { class: 'sub' }, m.mesh ? `Every device of ${t.name} with VPN on can reach every other one, and their sites' subnets, over the same tunnel network.`
        : 'Off: only the access rules decide which devices reach each other.'))));
}
// What each icon means.
const serviceLegend = (list, note) => h('div', { class: 'svclegend' }, list.map((sv) => h('span', {}, h('span', { class: 'svci on' }, serviceIcon(sv)), sv.label)), note && h('span', { class: 'sub' }, note));
// (Kept for pages that used to warn when a customer had a service off: switches are per device now.)
function featureOff() { return false; }

const header = (title, sub, ...right) => h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), sub && h('p', {}, sub)), h('div', { class: 'row' }, right));

// ---------- machines ----------
function connBadge(n) {
  if (!n.managed) return h('span', { class: 'chip' }, 'static config');
  if (n.isRelay) return h('span', { class: 'chip accent' }, 'relay');
  return n.directlyReachable ? h('span', { class: 'chip ok' }, 'direct') : h('span', { class: 'chip' }, 'behind NAT');
}

async function machinesPage(main, t, admin) {
  // Technicians: the same as the main Devices page, for this customer.
  if (isStaff()) {
    if (state.openNode) { const id = state.openNode; state.openNode = null; return go(`#/t/${t.id}/device/${id}`); }
    return allDevicesPage(main, t, { t, admin });
  }
  const openTk = ((await api('GET', `/api/t/${t.id}/tickets?status=all`).catch(() => null))?.tickets || []).filter((x) => !['resolved', 'closed'].includes(x.baseStatus || x.status)).length;
  const stats = h('div', { class: 'stats' },
    [['Machines', t.stats.nodes], ['Online', t.stats.online], ['Open tickets', openTk, '', `#/t/${t.id}/tickets`]]
      .map(([l, n, c, href]) => h(href ? 'a' : 'div', { class: `stat ${c || ''}`, href, style: href ? 'text-decoration:none;color:inherit' : null }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l))),
    h('button', { class: 'stat stat-action', onclick: () => go(`#/t/${t.id}/newticket`) }, h('div', { class: 'n' }, '✚'), h('div', { class: 'l' }, 'Request Support')));
  const filter = h('input', { type: 'text', placeholder: 'Filter by name, IP, tag or owner…', style: 'max-width:320px' });
  const wrap = h('div', { class: 'tablewrap' });
  main.append(header('All devices', `${t.name}: every computer and device, and which services each one has.`, filter, h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/add`) }, '+ Add device')), stats,
    serviceLegend(serviceList(t), t.canChangeServices ? 'Click an icon to switch it for one device; each one switched on is billed.' : ''), wrap);
  let nodes = [];
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const list = nodes.filter((n) => !q || [n.name, n.ip, n.owner, n.hostname, ...n.tags].join(' ').toLowerCase().includes(q));
    if (!nodes.length) {
      wrap.replaceChildren(h('div', { class: 'empty' }, h('p', {}, 'No machines yet.'), h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/add`) }, 'Add your first device')));
      return;
    }
    wrap.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Device', 'Services', 'Owner / tags', 'Last seen', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((n) => h('tr', { class: 'click', onclick: () => go(`#/t/${t.id}/device/${n.id}`) },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${n.online ? 'on' : ''}` }), n.name), h('div', { class: 'sub' }, [n.os, n.disabled && 'disabled', n.ephemeral && 'ephemeral'].filter(Boolean).join(' · '))),
        h('td', {}, featurePills(t, n, admin, () => refresh())),
        h('td', {}, n.tags.length ? n.tags.map((x) => h('span', { class: 'chip tag' }, x)) : h('span', { class: 'sub' }, n.owner || '—')),
        h('td', { class: 'sub' }, n.managed ? (n.online ? 'Connected' : ago(n.lastSeen)) : 'n/a'),
        h('td', { style: 'text-align:right' }, isStaff() && n.managed && !n.disabled ? h('button', { class: 'sm', title: 'Software, scripts, services, task manager, command prompt, PowerShell, files, event viewer, registry, Webroot, restart and shut down', onclick: (e) => { e.stopPropagation(); deviceActions(n); } }, 'Actions ▾') : null))))));
  };
  const refresh = async () => { nodes = await api('GET', `/api/t/${t.id}/nodes`); draw(); };
  filter.addEventListener('input', draw);
  await refresh();
  if (state.openNode) { const id = state.openNode; state.openNode = null; if (nodes.some((x) => x.id === id)) return go(`#/t/${t.id}/device/${id}`); }
  state.timer = setInterval(() => refresh().catch(() => {}), 10_000);
}

async function vpnPage(main, t, admin) {
  const filter = h('input', { type: 'text', placeholder: 'Filter…', style: 'max-width:260px' });
  const wrap = h('div', { class: 'tablewrap' });
  main.append(header('VPN', `${t.name} · address range ${t.cidr}. Devices with VPN on join ${t.name}'s own private network, separate from every other customer's.`, filter, h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/add`) }, '+ Add device')));
  const mc = await meshCard(t, () => render());
  if (mc) main.append(mc);
  main.append(wrap);
  let nodes = [];
  const draw = () => {
    const q = filter.value.trim().toLowerCase();
    const list = nodes.filter((n) => !q || [n.name, n.ip, n.owner, ...n.tags].join(' ').toLowerCase().includes(q));
    const on = list.filter((n) => n.active.vpn), off = list.filter((n) => !n.active.vpn);
    wrap.replaceChildren(nodes.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Device', 'VPN', 'Address', 'Connectivity', 'Subnet routes'].map((x) => h('th', {}, x)))),
      h('tbody', {}, [...on, ...off].map((n) => h('tr', { class: 'click', onclick: () => go(`#/t/${t.id}/device/${n.id}`), style: n.active.vpn ? '' : 'opacity:.55' },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${n.online ? 'on' : ''}` }), n.name), h('div', { class: 'sub' }, n.os)),
        h('td', {}, h('span', { class: 'svcs', onclick: (e) => e.stopPropagation() }, h('button', {
          class: `svc ${n.features.vpn ? 'on' : ''}`, disabled: !t.canChangeServices,
          onclick: action(async () => { await api('PUT', `/api/t/${t.id}/nodes/${n.id}/features`, { vpn: !n.features.vpn }); await refresh(); }),
        }, n.features.vpn ? 'On' : 'Off'))),
        h('td', { class: 'mono' }, n.active.vpn ? n.ip : '—'),
        h('td', {}, n.active.vpn ? connBadge(n) : h('span', { class: 'sub' }, 'no tunnel'), n.disabled && h('span', { class: 'chip bad' }, 'disabled')),
        h('td', {}, n.advertisedRoutes.length ? n.advertisedRoutes.map((r) => h('span', { class: `chip ${n.approvedRoutes.includes(r) ? 'ok' : 'warn'}`, title: n.approvedRoutes.includes(r) ? 'approved' : 'awaiting approval' }, r)) : h('span', { class: 'sub' }, '—'))))))
      : h('div', { class: 'empty' }, 'No devices yet.'));
  };
  const refresh = async () => { nodes = await api('GET', `/api/t/${t.id}/nodes`); draw(); };
  filter.addEventListener('input', draw);
  await refresh();
  state.timer = setInterval(() => refresh().catch(() => {}), 10_000);
}

function machineModal(t, n, admin, refresh) { openModal(n.name, machineForm(t, n, admin, refresh)); }
// The device's settings: services, VPN, name, tags, routes. In the popup, or on the device page (inline).
function machineForm(t, n, admin, refresh, inline) {
  const finish = inline ? () => render() : () => { closeModal(); refresh(); };
  const err = h('div');
  const own = n.userId === state.me.user.id && !n.tags.length;
  const name = h('input', { type: 'text', value: n.name, disabled: !(admin || own) });
  const tags = h('input', { type: 'text', value: n.tags.join(', '), placeholder: 'tag:server, tag:nyc', disabled: !admin });
  const routeBoxes = n.advertisedRoutes.map((r) => h('input', { type: 'checkbox', value: r, checked: n.approvedRoutes.includes(r), disabled: !admin }));
  const relay = h('input', { type: 'checkbox', checked: n.isRelay, disabled: !admin });
  const reach = h('select', { disabled: !admin }, [['auto', 'Detect automatically'], ['yes', 'Directly reachable'], ['no', 'Behind NAT / firewall']].map(([v, l]) => h('option', { value: v, selected: n.reachable === v }, l)));
  const pub = h('input', { type: 'text', value: n.publicEndpoint || '', placeholder: 'vpn.office.example.com:51820', disabled: !admin });
  const out = h('div');
  const save = action(async () => {
    const body = {};
    if (name.value !== n.name) body.name = name.value;
    if (admin) {
      body.tags = tags.value.split(',').map((s) => s.trim()).filter(Boolean);
      body.approvedRoutes = routeBoxes.filter((b) => b.checked).map((b) => b.value);
      body.isRelay = relay.checked;
      body.reachable = reach.value;
      body.publicEndpoint = pub.value.trim() || null;
    }
    await api('PATCH', `/api/t/${t.id}/nodes/${n.id}`, body);
    toast('Saved'); finish();
  }, err);
  return [
    err,
    h('div', { style: 'margin-bottom:14px' }, h('h3', {}, 'Services'), featurePills(t, n, admin, (r) => { if (inline) return render(); closeModal(); refresh?.(); machineModal(t, r, admin, refresh); }),
      h('div', { class: 'hint', style: 'margin-top:6px' }, 'VPN: joins the private network. Remote: screen sharing and remote desktop. Backup: file backups run. Network scan: this device scans its site\'s network. Each service that is on is billed from your price list.')),
    admin && n.managed && deviceBackup(t, n),
    !inline && isStaff() && n.managed && deviceScripts(n),
    isStaff() && deviceDocs(n),
    h('div', { class: 'grid2' },
      h('div', {}, h('h3', {}, 'VPN address'), h('p', { class: 'mono' }, n.active?.vpn ? n.ip : 'VPN off')),
      h('div', {}, h('h3', {}, 'Status'), h('p', {}, h('span', { class: `dot ${n.online ? 'on' : ''}` }), n.managed ? (n.online ? 'Connected' : `Last seen ${ago(n.lastSeen)}`) : 'Static WireGuard config'))),
    h('div', { class: 'grid2' },
      h('div', {}, h('h3', {}, 'Seen from'), h('p', { class: 'mono small' }, n.observedIp || '—')),
      h('div', {}, h('h3', {}, 'Local endpoints'), h('p', { class: 'mono small' }, n.localEndpoints.join(', ') || '—'))),
    h('div', { class: 'field' }, h('label', {}, 'Machine name'), name),
    h('div', { class: 'field' }, h('label', {}, 'Tags'), tags, h('div', { class: 'hint' }, 'Tagged machines belong to the organization rather than a person. Use tags in access rules.')),
    n.advertisedRoutes.length > 0 && h('div', { class: 'field' }, h('label', {}, 'Subnet routes'),
      routeBoxes.map((b) => h('label', { class: 'check' }, b, h('span', { class: 'mono' }, b.value), n.approvedRoutes.includes(b.value) ? '' : h('span', { class: 'chip warn' }, 'pending'))),
      h('div', { class: 'hint' }, 'Approving a route lets other machines reach that LAN through this one (subject to access rules).')),
    admin && h('div', { class: 'section' },
      h('h3', {}, 'Connectivity'),
      h('div', { class: 'grid2' },
        h('div', { class: 'field' }, h('label', {}, 'Reachability'), reach),
        h('div', { class: 'field' }, h('label', {}, 'Public endpoint override'), pub)),
      h('label', { class: 'check' }, relay, h('span', {}, 'Use as relay', h('div', { class: 'hint' }, 'Machines that are both behind NAT send traffic through a reachable relay. The relay needs a public IP or a port forward.')))),
    h('div', { class: 'row', style: 'margin-top:12px' },
      (admin || own) && h('button', { class: 'primary', onclick: save }, 'Save'),
      admin && h('button', { onclick: action(async () => { out.replaceChildren(codeBlock(JSON.stringify(await api('GET', `/api/t/${t.id}/nodes/${n.id}/netmap`), null, 2))); }, err) }, 'View network map'),
      !n.managed && h('button', { onclick: action(async () => { const r = await api('GET', `/api/t/${t.id}/nodes/${n.id}/config`); download(`${n.name}.conf`, r.config); }, err) }, 'Download config'),
      admin && h('button', { onclick: action(async () => { await api('PATCH', `/api/t/${t.id}/nodes/${n.id}`, { disabled: !n.disabled }); toast(n.disabled ? 'Enabled' : 'Disabled'); finish(); }, err) }, n.disabled ? 'Enable' : 'Disable'),
      (admin || own) && h('button', { class: 'danger', onclick: action(async () => {
        if (!confirm(`Remove ${n.name}? It will lose access immediately.`)) return;
        await api('DELETE', `/api/t/${t.id}/nodes/${n.id}`); toast('Removed'); if (inline) return go(`#/t/${t.id}/machines`); closeModal(); refresh();
      }, err) }, 'Remove')),
    out];
}

// ---------- add device ----------
async function installerCard(t) {
  const err = h('div');
  const info = await api('GET', `/api/t/${t.id}/installer`).catch(() => null);
  const k = info?.key;
  return h('div', { class: 'card', style: 'margin-bottom:22px' },
    h('div', { class: 'row', style: 'justify-content:space-between;flex-wrap:nowrap;align-items:flex-start' },
      h('div', { class: 'row', style: 'flex-wrap:nowrap;align-items:flex-start;gap:14px' }, h('img', { src: '/logo-64.png', alt: '', style: 'width:40px;height:40px;margin-top:2px' }),
        h('div', {}, h('h2', { style: 'margin:0 0 4px' }, `Windows installer for ${t.name}`),
          h('p', { class: 'muted small', style: 'margin:0' }, 'A ready-made .msi for this organization. Double-click it on any Windows 10/11 PC or server (as an administrator), or deploy it with Group Policy, Intune or another RMM. ',
            'It installs Node.js, WireGuard and the agent, adds the tray icon, and the PC appears under Machines a few minutes later. For silent installs: ', h('code', {}, 'msiexec /i <file>.msi /qn')))),
      h('button', { class: 'primary', disabled: info && !info.available, title: info && !info.available ? 'The server needs msitools (re-run the hosting installer)' : '', onclick: action(() => downloadInstaller(t.id), err) }, 'Download .msi')),
    err,
    info && !info.available && h('div', { class: 'secret', style: 'margin-top:12px' }, 'This server cannot build installers yet. On the server, run ', h('code', {}, 'bash /opt/meshgate/deploy/install.sh'), ' (it adds msitools).'),
    info && h('div', { class: 'row', style: 'margin-top:12px' }, h('span', { class: 'small' }, 'PCs from this installer start with:'),
      serviceList(t).map((sv) => {
        const f = sv.key;
        const box = h('input', { type: 'checkbox', checked: info.features.includes(f), disabled: !t.canChangeServices && f !== 'vpn' });
        box.addEventListener('change', action(async () => {
          const on = serviceList(t).map((x) => x.key).filter((x) => (x === f ? box.checked : info.features.includes(x)));
          info.features = (await api('PUT', `/api/t/${t.id}/installer/features`, { features: on })).features;
          toast('Saved: applies to installers already downloaded, too');
        }, err));
        return h('label', { class: 'check', style: 'margin:0' }, box, h('span', {}, sv.label));
      })),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('span', { class: 'sub' }, k ? `Installer key ${k.prefix}… made ${fmtDate(k.createdAt)} by ${k.createdBy}; it has enrolled ${k.enrolled} PC${k.enrolled === 1 ? '' : 's'}.` : 'The installer key is created with the first download.'),
      k && h('button', { class: 'sm', onclick: action(async () => {
        if (!confirm(`Make a new installer key for ${t.name}? Installers downloaded before stop enrolling new PCs. PCs already enrolled keep working.`)) return;
        await api('POST', `/api/t/${t.id}/installer/rotate`); toast('New installer key: download the installer again'); render();
      }, err) }, 'New installer key')));
}

async function addPage(main, t, admin) {
  const origin = location.origin;
  const install = `sudo curl -fsSL ${origin}/agent/meshgate-agent.js -o /usr/local/bin/meshgate-agent\nsudo chmod +x /usr/local/bin/meshgate-agent`;
  main.append(header('Add a device', 'Connect laptops, servers, cloud VMs, phones, or a whole office network.'));
  if (admin) main.append(await installerCard(t));

  // Agent with auth key
  const err1 = h('div'), res1 = h('div');
  const osSel = h('select', {}, h('option', { value: 'linux' }, 'Linux'), h('option', { value: 'windows' }, 'Windows 10 / 11 / Server'));
  const kind = h('select', {}, h('option', { value: 'device' }, 'A single device (server, laptop, VM)'), h('option', { value: 'site' }, 'A site gateway (shares a LAN with the network)'));
  const siteOpt = kind.querySelector('option[value=site]');
  osSel.addEventListener('change', () => { siteOpt.disabled = osSel.value === 'windows'; if (siteOpt.disabled && kind.value === 'site') { kind.value = 'device'; kind.dispatchEvent(new Event('change')); } res1.replaceChildren(); });
  const routes = h('input', { type: 'text', placeholder: '192.168.1.0/24, 10.20.0.0/16' });
  const tags = h('input', { type: 'text', placeholder: admin ? 'tag:server' : 'only admins can tag', disabled: !admin });
  const reusable = h('input', { type: 'checkbox' }), ephemeral = h('input', { type: 'checkbox' });
  // New devices start with what you tick (customers' own staff may only ask for VPN).
  const featBoxes = Object.fromEntries(serviceList(t).map((sv) => [sv.key, h('input', { type: 'checkbox', checked: sv.key !== 'vpn' && !!t.features[sv.key] && t.canChangeServices, disabled: !t.canChangeServices && sv.key !== 'vpn' })]));
  const routesField = h('div', { class: 'field', style: 'display:none' }, h('label', {}, 'LAN subnets behind this gateway'), routes, h('div', { class: 'hint' }, 'An admin approves these on the Sites page before they are used.'));
  kind.addEventListener('change', () => { routesField.style.display = kind.value === 'site' ? '' : 'none'; if (kind.value === 'site' && admin && !tags.value) tags.value = 'tag:site'; if (kind.value === 'site') featBoxes.vpn.checked = true; });
  const gen = action(async () => {
    const tagList = tags.value.split(',').map((s) => s.trim()).filter(Boolean);
    const k = await api('POST', `/api/t/${t.id}/keys`, { description: kind.value === 'site' ? 'site gateway' : 'device', reusable: reusable.checked, ephemeral: ephemeral.checked, tags: tagList,
      features: Object.keys(featBoxes).filter((f) => featBoxes[f].checked) });
    const r = routes.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (osSel.value === 'windows') {
      const exe = '"C:\\Program Files\\Meshgate\\meshgate-agent.js"';
      res1.replaceChildren(
        h('div', { class: 'secret' }, 'This auth key is shown only once. ', reusable.checked ? 'It can enroll many machines.' : 'It can enroll one machine.'),
        h('h3', {}, 'One step: paste into PowerShell (as Administrator)'),
        codeBlock(`& ([scriptblock]::Create((irm ${origin}/agent/install.ps1))) -Server ${origin} -AuthKey ${k.key}`),
        h('p', { class: 'muted small' }, 'Installs Node.js and WireGuard if needed (checking their checksums and signatures), then the agent and its startup task. Or do it step by step:'),
        h('h3', {}, '1 · Install Node.js LTS and WireGuard'),
        h('p', { class: 'small' }, 'From ', h('a', { href: 'https://nodejs.org', target: '_blank', rel: 'noopener' }, 'nodejs.org'), ' and ', h('a', { href: 'https://www.wireguard.com/install/', target: '_blank', rel: 'noopener' }, 'wireguard.com/install'), '. Then open PowerShell as Administrator (right-click → Run as administrator).'),
        h('h3', {}, '2 · Download the agent'),
        codeBlock(`New-Item -ItemType Directory -Force "C:\\Program Files\\Meshgate" | Out-Null\nInvoke-WebRequest ${origin}/agent/meshgate-agent.js -OutFile ${exe}`),
        h('h3', {}, '3 · Register and connect'), codeBlock(`node ${exe} up --server ${origin} --auth-key ${k.key} --once`),
        h('h3', {}, '4 · Keep it running after reboots'), codeBlock(`node ${exe} install-service --server ${origin}`),
        h('p', { class: 'muted small' }, 'The tunnel appears in the WireGuard app as "meshgate0". Access rules become Windows Firewall rules in the "Meshgate" group. Add --monitor-services Spooler,W32Time to report Windows services on the Monitoring page.'));
      return;
    }
    const up = `sudo meshgate-agent up --server ${origin} --auth-key ${k.key}${kind.value === 'site' && r.length ? ` --advertise-routes ${r.join(',')}` : ''}`;
    res1.replaceChildren(
      h('div', { class: 'secret' }, 'This auth key is shown only once. ', reusable.checked ? 'It can enroll many machines.' : 'It can enroll one machine.'),
      h('h3', {}, '1 · Install (Linux, Node.js 18+, wireguard-tools)'), codeBlock(install),
      h('h3', {}, '2 · Register and connect'), codeBlock(`${up} --once`),
      h('h3', {}, '3 · Run as a service (now and after reboots)'), codeBlock(`sudo meshgate-agent install-service --server ${origin}${kind.value === 'site' && r.length ? ` --advertise-routes ${r.join(',')}` : ''}`),
      kind.value === 'site' && h('p', { class: 'muted small' }, 'For site-to-site links where both LANs should see each other’s real addresses, add --no-snat and point each LAN’s router at its gateway for the remote subnets.'));
  }, err1);

  // Manual WireGuard config
  const err2 = h('div'), res2 = h('div');
  const devName = h('input', { type: 'text', placeholder: 'alice-iphone' });
  const genManual = action(async () => {
    const r = await api('POST', `/api/t/${t.id}/manual-devices`, { name: devName.value || 'phone', os: 'mobile' });
    res2.replaceChildren(
      h('div', { class: 'secret' }, 'This file contains the device’s private key and is shown only once.'),
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => download(`${r.node.name}.conf`, r.config) }, `Download ${r.node.name}.conf`)),
      codeBlock(r.config),
      h('p', { class: 'muted small' }, 'Import into the official WireGuard app (iOS, Android, macOS, Windows). This config is a snapshot: re-download it from the machine’s page after adding peers or changing rules.'));
  }, err2);

  main.append(h('div', { class: 'grid2' },
    h('div', { class: 'card' }, h('h2', {}, 'Agent (recommended)'),
      h('p', { class: 'muted' }, 'The agent creates its key locally, keeps peers and routes up to date automatically, and enforces access rules on the device.'),
      err1,
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Operating system'), osSel), h('div', { class: 'field' }, h('label', {}, 'What are you connecting?'), kind)),
      routesField,
      h('div', { class: 'field' }, h('label', {}, 'Tags'), tags),
      h('label', { class: 'check' }, reusable, h('span', {}, 'Reusable key', h('div', { class: 'hint' }, 'For enrolling a fleet of servers.'))),
      h('label', { class: 'check' }, ephemeral, h('span', {}, 'Ephemeral', h('div', { class: 'hint' }, 'Machine is removed 10 minutes after it goes offline (containers, CI).'))),
      h('div', { class: 'field' }, h('label', {}, 'Turn on for this device'), h('div', { class: 'row' }, serviceList(t).map((sv) => h('label', { class: 'check', style: 'margin:0' }, featBoxes[sv.key], h('span', {}, sv.label)))),
        h('div', { class: 'hint' }, 'New devices start with everything off. You can change this later on All devices.')),
      h('button', { class: 'primary', onclick: gen }, 'Generate install command'),
      h('div', { style: 'margin-top:16px' }, res1)),
    h('div', {},
      h('div', { class: 'card' }, h('h2', {}, 'Phones & other devices'),
        h('p', { class: 'muted' }, 'For devices that can’t run the agent, download a standard WireGuard config.'),
        err2,
        h('div', { class: 'field' }, h('label', {}, 'Device name'), devName),
        h('button', { class: 'primary', onclick: genManual }, 'Create config'),
        h('div', { style: 'margin-top:16px' }, res2)),
      h('div', { class: 'card' }, h('h2', {}, 'Sign in from the device instead'),
        h('p', { class: 'muted' }, 'Run the agent without a key; it prints a link. Open it while signed in here to approve the device.'),
        codeBlock(`sudo meshgate-agent up --server ${origin}`)))));
}

// ---------- authorize (device login link) ----------
async function authorizePage(code) {
  const err = h('div');
  let req;
  try { req = await api('GET', `/api/login-requests/${code}`); } catch (e) { err.append(h('div', { class: 'err' }, e.message)); }
  const tenants = state.me.tenants;
  const sel = h('select', {}, tenants.map((x) => h('option', { value: x.id, selected: x.id === localStorage.getItem('tenant') }, x.name)));
  const tags = h('input', { type: 'text', placeholder: 'optional, e.g. tag:server (admins only)' });
  const body = h('div', {}, err);
  if (req && req.status === 'pending') {
    body.append(
      h('p', {}, 'A device is asking to join one of your networks:'),
      h('div', { class: 'card', style: 'background:var(--soft)' }, h('div', { class: 'name' }, req.hostname), h('div', { class: 'sub' }, req.os || 'unknown OS'),
        req.advertised_routes.length > 0 && h('div', { style: 'margin-top:6px' }, 'Offers subnets: ', req.advertised_routes.map((r) => h('span', { class: 'chip warn' }, r)))),
      h('div', { class: 'field' }, h('label', {}, 'Add to organization'), sel),
      h('div', { class: 'field' }, h('label', {}, 'Tags'), tags),
      h('p', { class: 'muted small' }, 'Only approve devices you just started yourself.'),
      h('button', { class: 'primary', onclick: action(async () => {
        const r = await api('POST', `/api/login-requests/${code}/approve`, { tenantId: sel.value, tags: tags.value.split(',').map((s) => s.trim()).filter(Boolean) });
        body.replaceChildren(h('div', { class: 'okbox' }, `${r.node.name} joined with address ${r.node.ip}. You can close this page.`), h('a', { href: `#/t/${sel.value}/machines` }, 'Go to machines →'));
      }, err) }, 'Authorize device'));
  } else if (req) body.append(h('div', { class: 'okbox' }, 'This device has already been handled.'));
  $app.replaceChildren(h('div', { class: 'auth' }, h('div', { class: 'card' }, h('div', { class: 'brand' }, h('img', { src: '/logo-64.png', alt: '' }), 'SBS Beacon'), h('h1', { style: 'margin-bottom:12px' }, 'Authorize device'), body)));
}

// ---------- sites ----------
async function sitesPage(main, t, admin) {
  const [nodes, graph] = await Promise.all([api('GET', `/api/t/${t.id}/nodes`), api('GET', `/api/t/${t.id}/graph`)]);
  const gws = nodes.filter((n) => n.advertisedRoutes.length);
  main.append(header('Sites & routes', 'Site gateways share whole LANs with the network. Approve each subnet before it is used.'));
  const list = h('div', { class: 'tablewrap', style: 'margin-bottom:18px' });
  if (!gws.length) list.append(h('div', { class: 'empty' }, 'No gateways yet. Use “Add device → A site gateway” on a Linux box inside each office or VPC.'));
  else list.append(h('table', {}, h('thead', {}, h('tr', {}, ['Gateway', 'Address', 'Subnets', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, gws.map((n) => h('tr', {},
      h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${n.online ? 'on' : ''}` }), n.name), h('div', {}, n.tags.map((x) => h('span', { class: 'chip tag' }, x)), connBadge(n))),
      h('td', { class: 'mono' }, n.ip),
      h('td', {}, n.advertisedRoutes.map((r) => {
        const on = n.approvedRoutes.includes(r);
        return h('div', { class: 'row', style: 'margin-bottom:4px' }, h('span', { class: 'mono' }, r), h('span', { class: `chip ${on ? 'ok' : 'warn'}` }, on ? 'approved' : 'pending'),
          admin && h('button', { class: 'sm', onclick: action(async () => {
            const approved = on ? n.approvedRoutes.filter((x) => x !== r) : [...n.approvedRoutes, r];
            await api('PATCH', `/api/t/${t.id}/nodes/${n.id}`, { approvedRoutes: approved }); toast(on ? 'Route disabled' : 'Route approved'); render();
          }) }, on ? 'Disable' : 'Approve'));
      })),
      h('td', {}, admin && n.advertisedRoutes.some((r) => !n.approvedRoutes.includes(r)) && h('button', { class: 'sm primary', onclick: action(async () => {
        await api('PATCH', `/api/t/${t.id}/nodes/${n.id}`, { approvedRoutes: n.advertisedRoutes }); toast('All routes approved'); render();
      }) }, 'Approve all')))))));
  main.append(list);
  main.append(h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:6px' }, h('h2', { style: 'margin:0' }, 'Topology'),
    h('div', { class: 'legend' }, h('span', {}, h('i', { style: 'background:#94a3b8' }), 'machine ↔ machine'), h('span', {}, h('i', { style: 'background:#4392cd' }), 'carries subnet traffic'), h('span', {}, h('i', { style: 'background:#f59e0b' }), 'relay'))),
  topology(graph)));
  main.append(h('div', { class: 'grid2' },
    h('div', { class: 'card' }, h('h2', {}, 'Site-to-site in three steps'),
      h('p', {}, '1. Run a gateway in each site with ', h('code', {}, '--advertise-routes <LAN> --no-snat'), ' and approve the routes here.'),
      h('p', {}, '2. On each site’s router, add a static route for the other site’s LAN pointing at the local gateway’s LAN address.'),
      h('p', {}, '3. Allow the traffic in Access rules, for example:'),
      codeBlock('{ "action": "accept", "src": ["10.1.0.0/16"], "dst": ["10.2.0.0/16:*"] },\n{ "action": "accept", "src": ["10.2.0.0/16"], "dst": ["10.1.0.0/16:*"] }')),
    h('div', { class: 'card' }, h('h2', {}, 'How traffic finds its way'),
      h('p', { class: 'muted' }, 'Machines connect directly whenever at least one side is reachable (a public IP or port forward). Machines on the same office network use their LAN addresses.'),
      h('p', { class: 'muted' }, 'When both sides are behind NAT, traffic goes through a machine marked as a relay. Make one well-connected gateway or cloud VM a relay.'))));
}

function topology(graph) {
  const W = 900, H = 420, cx = W / 2, cy = H / 2;
  const nodes = graph.nodes;
  if (!nodes.length) return h('div', { class: 'empty' }, 'Nothing to draw yet.');
  const pos = new Map(nodes.map((n, i) => {
    const a = (2 * Math.PI * i) / nodes.length - Math.PI / 2;
    return [n.id, nodes.length === 1 ? [cx, cy, a] : [cx + (W / 2 - 110) * Math.cos(a), cy + (H / 2 - 60) * Math.sin(a), a]];
  }));
  const pair = new Map();
  for (const e of graph.edges) {
    const k = [e.from, e.to].sort().join('|');
    const cur = pair.get(k) || { subnet: false };
    pair.set(k, { a: e.from, b: e.to, subnet: cur.subnet || e.subnet });
  }
  const s = svg('svg', { class: 'topo', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Network topology' });
  for (const e of pair.values()) {
    const [x1, y1] = pos.get(e.a), [x2, y2] = pos.get(e.b);
    s.append(svg('line', { x1, y1, x2, y2, stroke: e.subnet ? '#4392cd' : '#cbd5e1', 'stroke-width': e.subnet ? 2.2 : 1.2 }));
  }
  for (const n of nodes) {
    const [x, y, a] = pos.get(n.id);
    const up = Math.sin(a) < -0.2; // labels go outside the ring
    const ly = up ? y - 34 : y + 26;
    const fill = n.isRelay ? '#f59e0b' : n.advertisedRoutes.length ? '#4392cd' : '#334155';
    s.append(svg('g', {},
      svg('title', {}, `${n.name} ${n.ip}${n.approvedRoutes.length ? ' · ' + n.approvedRoutes.join(', ') : ''}`),
      svg('circle', { cx: x, cy: y, r: n.advertisedRoutes.length || n.isRelay ? 11 : 8, fill, stroke: n.online ? '#22c55e' : '#fff', 'stroke-width': 3 }),
      svg('text', { x, y: ly, 'text-anchor': 'middle', 'font-weight': 600, class: 'halo' }, n.name),
      svg('text', { x, y: ly + 14, 'text-anchor': 'middle', fill: '#64748b', class: 'halo' }, n.approvedRoutes[0] || n.ip)));
  }
  return s;
}

// ---------- access rules ----------
async function accessPage(main, t, admin) {
  const { policy } = await api('GET', `/api/t/${t.id}/policy`);
  const err = h('div'), preview = h('div');
  const ta = h('textarea', { spellcheck: 'false', readonly: !admin, style: 'border:0;border-radius:0' });
  ta.value = policy;
  ta.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') { e.preventDefault(); const s = ta.selectionStart; ta.setRangeText('  ', s, ta.selectionEnd, 'end'); }
  });
  const runPreview = action(async () => {
    const r = await api('POST', `/api/t/${t.id}/policy/preview`, { policy: ta.value });
    preview.replaceChildren(h('div', { class: 'okbox' }, 'Policy is valid.'), matrix(r));
  }, err);
  main.append(header('Access rules', 'Everything is denied unless a rule accepts it. Rules apply to every machine in this organization.',
    h('button', { onclick: runPreview }, 'Check & preview'),
    admin && h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', `/api/t/${t.id}/policy`, { policy: ta.value }); toast('Rules saved — machines update within seconds'); runPreview();
    }, err) }, 'Save rules')));
  const mc = await meshCard(t, runPreview);
  if (mc) main.append(mc);
  main.append(h('div', { class: 'editor' },
    h('div', {}, err, h('div', { class: 'card', style: 'padding:0;overflow:hidden' }, ta), preview),
    h('div', { class: 'card ref' }, h('h2', {}, 'Reference'),
      h('dl', {},
        h('dt', {}, '"src": [ … ]'), h('dd', {}, 'Who starts the connection.'),
        h('dt', {}, '"dst": [ "target:ports" ]'), h('dd', {}, 'What they can reach. Ports: *, 22, 80,443 or 8000-8100.'),
        h('dt', {}, '*'), h('dd', {}, 'Every machine and approved subnet.'),
        h('dt', {}, 'tag:server'), h('dd', {}, 'Machines with that tag.'),
        h('dt', {}, 'group:eng'), h('dd', {}, 'Machines owned by members of a group defined in "groups".'),
        h('dt', {}, 'alice@acme.com'), h('dd', {}, 'Machines owned by one user.'),
        h('dt', {}, 'autogroup:member / autogroup:tagged'), h('dd', {}, 'All user-owned / all tagged machines.'),
        h('dt', {}, '10.1.0.0/16 or a "hosts" alias'), h('dd', {}, 'Addresses: mesh IPs or LANs behind approved gateways. Use subnets in src for site-to-site.')),
      h('h3', { style: 'margin-top:16px' }, 'Example'),
      codeBlock(JSON.stringify({ groups: { 'group:eng': ['alice@acme.com'] }, hosts: { 'office-lan': '192.168.1.0/24' }, acls: [{ action: 'accept', src: ['group:eng'], dst: ['tag:server:22,443', 'office-lan:*'] }, { action: 'accept', src: ['tag:server'], dst: ['tag:db:5432'] }] }, null, 2)))));
  runPreview();
}

function matrix(r) {
  const names = r.nodes;
  if (!names.length) return h('p', { class: 'muted' }, 'Add machines to see who can reach whom.');
  if (names.length > 30) return h('p', { class: 'muted' }, `${r.edges.length} allowed connections between ${names.length} machines.`);
  const allow = new Map(r.edges.map((e) => [`${e.from}>${e.to}`, e]));
  return h('div', { class: 'card' }, h('h2', {}, 'Who can start connections to whom'),
    h('div', { style: 'overflow:auto' }, h('table', { class: 'matrix' },
      h('thead', {}, h('tr', {}, h('th', {}, 'from ↓  to →'), names.map((n) => h('th', {}, n.name)))),
      h('tbody', {}, names.map((a) => h('tr', {}, h('th', { class: 'rowh' }, a.name),
        names.map((b) => {
          if (a.id === b.id) return h('td', { class: 'self' }, '');
          const e = allow.get(`${a.id}>${b.id}`);
          return h('td', { class: e ? (e.subnet ? 'sn' : 'yes') : 'muted', title: e?.subnet ? 'includes subnet traffic' : '' }, e ? (e.subnet ? '◆' : '✓') : '·');
        })))))),
    h('p', { class: 'muted small', style: 'margin-top:8px' }, '✓ machine to machine · ◆ includes LAN subnets behind a gateway'));
}

// ---------- keys ----------
async function keysPage(main, t, admin) {
  const keys = await api('GET', `/api/t/${t.id}/keys`);
  main.append(header('Auth keys', 'Keys let machines join without an interactive sign-in. Keys are stored hashed and shown only once.',
    h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/add`) }, '+ Generate key')));
  main.append(h('div', { class: 'tablewrap' }, keys.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Key', 'Description', 'Type', 'Tags', 'Used', 'Expires', 'Status', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, keys.map((k) => h('tr', {},
      h('td', { class: 'mono' }, `${k.prefix}…`),
      h('td', {}, k.description || '—', h('div', { class: 'sub' }, k.creator || '')),
      h('td', {}, k.reusable ? 'Reusable' : 'One-off', k.ephemeral ? h('div', { class: 'sub' }, 'ephemeral') : null),
      h('td', {}, k.tags.map((x) => h('span', { class: 'chip tag' }, x))),
      h('td', {}, k.usedCount),
      h('td', { class: 'sub' }, fmtDate(k.expiresAt)),
      h('td', {}, h('span', { class: `chip ${k.status === 'active' ? 'ok' : ''}` }, k.status)),
      h('td', {}, k.status === 'active' && h('button', { class: 'sm danger', onclick: action(async () => { await api('DELETE', `/api/t/${t.id}/keys/${k.id}`); toast('Revoked'); render(); }) }, 'Revoke')))))) : h('div', { class: 'empty' }, 'No keys yet.')));
}

// ---------- monitoring ----------
const fmtBytes = (b) => {
  if (b == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b < 10 && i ? b.toFixed(1) : Math.round(b)} ${u[i]}`;
};
const fmtUptime = (s) => (s == null ? '—' : s < 3600 ? `${Math.floor(s / 60)}m` : s < 86400 ? `${Math.floor(s / 3600)}h` : `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`);
const sevChip = (sev) => h('span', { class: `chip ${sev === 'critical' ? 'bad' : 'warn'}` }, sev === 'critical' ? '● critical' : '▲ warning');

// Usage bar + number. Colour changes at the limits, but the number is always shown.
function usage(value, warn, crit) {
  if (value == null) return h('span', { class: 'sub' }, '—');
  const cls = crit != null && value >= crit ? 'bad' : warn != null && value >= warn ? 'warn' : '';
  return h('div', { class: `meter ${cls}`, title: `${value}%` }, h('div', { class: 'track' }, h('div', { class: 'fill', style: `width:${Math.min(value, 100)}%` })), h('span', {}, `${Math.round(value)}%`));
}

async function monitoringPage(main, t, admin) {
  const data = await api('GET', `/api/t/${t.id}/monitoring`);
  const s = data.settings;
  const reporting = data.machines.filter((m) => m.health);
  const crit = data.alerts.filter((a) => a.severity === 'critical').length;
  main.append(header('Monitoring', 'Health reported by the SBS Beacon agent on each machine, and alerts when something needs attention.',
    admin && h('button', { onclick: () => monitorSettingsModal(t, s) }, 'Alert rules')));
  main.append(h('div', { class: 'stats' },
    [['Machines reporting', `${reporting.length} / ${data.machines.length}`], ['Online', data.machines.filter((m) => m.online).length],
      ['Open alerts', data.alerts.length, data.alerts.length ? 'warn' : ''], ['Critical', crit, crit ? 'bad' : '']]
      .map(([l, n, c]) => h('div', { class: `stat ${c || ''}` }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))));

  // Alerts inbox
  const inbox = h('div', { class: 'tablewrap', style: 'margin-bottom:22px' });
  let showAll = false;
  const drawAlerts = async () => {
    const list = showAll ? await api('GET', `/api/t/${t.id}/alerts?state=all`) : data.alerts;
    inbox.replaceChildren(list.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['Severity', 'Machine', 'Problem', 'Since', 'Status', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((a) => h('tr', {},
        h('td', {}, sevChip(a.severity)),
        h('td', { class: 'name' }, a.machine),
        h('td', {}, a.message),
        h('td', { class: 'sub', title: fmtDate(a.openedAt) }, ago(a.openedAt)),
        h('td', { class: 'sub' }, a.resolvedAt ? `Resolved ${ago(a.resolvedAt)}${a.resolvedBy && a.resolvedBy !== 'auto' ? ` by ${a.resolvedBy}` : ' (cleared)'}` : a.ackedAt ? `Acknowledged by ${a.ackedBy}` : 'New'),
        h('td', {}, admin && (!a.resolvedAt || t.tech) && h('div', { class: 'row', style: 'flex-wrap:nowrap' },
          !a.ackedAt && !a.resolvedAt && h('button', { class: 'sm', onclick: action(async () => { await api('POST', `/api/t/${t.id}/alerts/${a.id}/ack`); toast('Acknowledged'); render(); }) }, 'Acknowledge'),
          t.tech && h('button', { class: 'sm', title: 'Turn this alert into a ticket (with billable time if you like)', onclick: () => convertAlertModal(t.id, { ...a, nodeName: a.nodeName || a.machine }) }, 'Convert to ticket'),
          !a.resolvedAt && h('button', { class: 'sm', title: 'Close it now. If the problem is still there, a new alert opens.', onclick: action(async () => { await api('POST', `/api/t/${t.id}/alerts/${a.id}/resolve`); toast('Resolved'); render(); }) }, 'Resolve'),
          h('button', { class: 'sm ghost', title: 'Email this alert to someone', onclick: () => forwardAlertModal(t.id, t.name, { ...a, nodeName: a.nodeName || a.machine }) }, 'Forward')))))))
      : h('div', { class: 'empty' }, showAll ? 'No alerts in the last 90 days.' : 'No open alerts. Everything that reports is healthy.'));
  };
  main.append(h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:10px' }, h('h2', { style: 'margin:0' }, 'Alerts'),
    h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', onchange: action(async (e) => { showAll = e.target.checked; await drawAlerts(); }) }), h('span', {}, 'Show resolved'))), inbox);
  await drawAlerts();

  // Machines
  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Machines'), h('div', { class: 'tablewrap' }, data.machines.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Machine', 'CPU', 'Memory', 'Disk (fullest)', 'Uptime', 'Services', 'Reported'].map((x) => h('th', {}, x)))),
    h('tbody', {}, data.machines.map((m) => {
      const hl = m.health;
      return h('tr', { class: 'click', onclick: () => healthModal(t, m, s, admin) },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${m.online ? 'on' : ''}` }), m.name, m.severity && h('span', { style: 'margin-left:8px' }, sevChip(m.severity))),
          h('div', { class: 'sub' }, [m.ip, m.tags.join(' '), m.muted && 'alerts muted'].filter(Boolean).join(' · '))),
        h('td', {}, usage(hl?.cpu, s.cpu.percent)),
        h('td', {}, usage(hl?.memPercent, s.memory.percent), hl && h('div', { class: 'sub' }, `${fmtBytes(hl.memUsed)} of ${fmtBytes(hl.memTotal)}`)),
        h('td', {}, usage(hl?.diskPercent, s.disk.warning, s.disk.critical)),
        h('td', { class: 'sub' }, fmtUptime(hl?.uptime)),
        h('td', {}, hl && Object.keys(hl.services).length ? Object.entries(hl.services).map(([k, v]) => h('span', { class: `chip ${v === 'active' ? 'ok' : v === 'unknown' ? '' : 'bad'}`, title: v }, k)) : h('span', { class: 'sub' }, '—')),
        h('td', { class: 'sub' }, m.reportedAt ? ago(m.reportedAt) : 'never'));
    }))) : h('div', { class: 'empty' }, 'No machines run the agent yet.')));
  if (!reporting.length && data.machines.length) {
    main.append(h('p', { class: 'muted small', style: 'margin-top:10px' }, 'Machines start reporting after their agent is updated to this version. Add --monitor-services nginx,postgresql (for example) to report systemd services.'));
  }
  state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// Single-series line chart: 2px line, recessive grid, dashed limit line, hover crosshair + tooltip.
function lineChart(points, key, { max = 100, unit = '%', limit, label }) {
  const W = 560, H = 150, L = 34, R = 10, T = 10, B = 22;
  const pts = points.filter((p) => p[key] != null);
  const wrap = h('div', { class: 'chart' }, h('div', { class: 'chart-title' }, label,
    limit != null && h('span', { class: 'sub', style: 'font-weight:400' }, ` · alert at ${limit}${unit} (dashed line)`)));
  if (pts.length < 2) { wrap.append(h('div', { class: 'sub chart-empty' }, pts.length ? 'Collecting data…' : 'No data yet')); return wrap; }
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t;
  const x = (t) => L + ((t - t0) / Math.max(t1 - t0, 1)) * (W - L - R);
  const y = (v) => T + (1 - Math.min(v, max) / max) * (H - T - B);
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart-svg', role: 'img', 'aria-label': `${label} over time` });
  for (const g of [0, max / 2, max]) {
    s.append(svg('line', { x1: L, x2: W - R, y1: y(g), y2: y(g), class: 'grid' }), svg('text', { x: L - 6, y: y(g) + 4, class: 'axis', 'text-anchor': 'end' }, `${Math.round(g)}`));
  }
  const long = t1 - t0 > 12 * 3600_000;
  const time = (ms) => new Date(ms).toLocaleString([], long ? { weekday: 'short', hour: 'numeric', minute: '2-digit' } : { hour: 'numeric', minute: '2-digit' });
  s.append(svg('text', { x: L, y: H - 4, class: 'axis' }, time(t0)), svg('text', { x: W - R, y: H - 4, class: 'axis', 'text-anchor': 'end' }, time(t1)));
  if (limit != null && limit <= max) {
    s.append(svg('line', { x1: L, x2: W - R, y1: y(limit), y2: y(limit), class: 'limit' }));
  }
  // Break the line where samples are missing (machine was off).
  let d = '', prev = null;
  const gap = (t1 - t0) / pts.length * 4;
  for (const p of pts) { d += `${prev && p.t - prev.t <= gap ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p[key]).toFixed(1)}`; prev = p; }
  s.append(svg('path', { d, class: 'line' }));
  const cross = svg('line', { y1: T, y2: H - B, class: 'cross', visibility: 'hidden' });
  const dot = svg('circle', { r: 4, class: 'hoverdot', visibility: 'hidden' });
  const hit = svg('rect', { x: L, y: 0, width: W - L - R, height: H, fill: 'transparent' });
  const tip = h('div', { class: 'tip', hidden: true });
  s.append(cross, dot, hit);
  hit.addEventListener('mousemove', (ev) => {
    const r = s.getBoundingClientRect();
    const tx = t0 + ((ev.clientX - r.left) * (W / r.width) - L) / (W - L - R) * (t1 - t0);
    const p = pts.reduce((a, b) => (Math.abs(b.t - tx) < Math.abs(a.t - tx) ? b : a));
    cross.setAttribute('x1', x(p.t)); cross.setAttribute('x2', x(p.t)); cross.setAttribute('visibility', 'visible');
    dot.setAttribute('cx', x(p.t)); dot.setAttribute('cy', y(p[key])); dot.setAttribute('visibility', 'visible');
    tip.textContent = `${new Date(p.t).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })} · ${p[key]}${unit}`;
    tip.hidden = false;
    tip.style.left = `${Math.min(Math.max((x(p.t) / W) * r.width - 60, 0), r.width - 150)}px`;
  });
  hit.addEventListener('mouseleave', () => { cross.setAttribute('visibility', 'hidden'); dot.setAttribute('visibility', 'hidden'); tip.hidden = true; });
  wrap.append(h('div', { class: 'chart-plot' }, s, tip));
  return wrap;
}

async function healthModal(t, m, s, admin) {
  const err = h('div');
  const charts = h('div', {}, h('p', { class: 'sub' }, 'Loading…'));
  const range = h('select', { style: 'width:auto' }, [[6, 'Last 6 hours'], [24, 'Last 24 hours'], [168, 'Last 7 days']].map(([v, l]) => h('option', { value: v, selected: v === 24 }, l)));
  const draw = action(async () => {
    const r = await api('GET', `/api/t/${t.id}/nodes/${m.id}/metrics?hours=${range.value}`);
    charts.replaceChildren(
      lineChart(r.points, 'cpu', { label: 'CPU', limit: s.cpu.percent }),
      lineChart(r.points, 'mem', { label: 'Memory', limit: s.memory.percent }),
      lineChart(r.points, 'disk', { label: 'Disk (fullest)', limit: s.disk.warning }),
      r.points.some((p) => p.temp != null) && lineChart(r.points, 'temp', { label: 'Temperature', unit: '°C', max: 110, limit: s.temperature.celsius }));
  }, err);
  range.addEventListener('change', draw);
  const hl = m.health;
  openModal(m.name, err,
    h('div', { class: 'grid3' },
      h('div', {}, h('h3', {}, 'Status'), h('p', {}, h('span', { class: `dot ${m.online ? 'on' : ''}` }), m.online ? 'Online' : `Last seen ${ago(m.lastSeen)}`)),
      h('div', {}, h('h3', {}, 'Uptime'), h('p', {}, fmtUptime(hl?.uptime))),
      h('div', {}, h('h3', {}, 'Load'), h('p', {}, hl?.load1 != null ? `${hl.load1} on ${hl.cores} cores` : '—'))),
    hl && hl.disks.length > 0 && h('div', { class: 'field' }, h('h3', {}, 'Disks'),
      hl.disks.map((d) => h('div', { class: 'row', style: 'flex-wrap:nowrap;margin-bottom:6px' }, h('span', { class: 'mono', style: 'width:140px;overflow:hidden;text-overflow:ellipsis' }, d.mount),
        h('div', { style: 'flex:1' }, usage(d.percent, s.disk.warning, s.disk.critical)), h('span', { class: 'sub', style: 'width:130px;text-align:right' }, `${fmtBytes(d.used)} of ${fmtBytes(d.total)}`)))),
    h('div', { class: 'row', style: 'justify-content:space-between;margin:6px 0 4px' }, h('h3', { style: 'margin:0' }, 'History'), range),
    charts,
    admin && h('div', { class: 'section row' },
      h('button', { onclick: action(async () => { await api('PATCH', `/api/t/${t.id}/nodes/${m.id}/monitoring`, { muted: !m.muted }); toast(m.muted ? 'Alerts on' : 'Alerts muted'); closeModal(); render(); }, err) },
        m.muted ? 'Turn alerts back on' : 'Mute alerts for this machine'),
      h('span', { class: 'sub' }, m.muted ? 'Health is still recorded.' : 'Use this for machines in maintenance or that are often off.')));
  draw();
}

// Alert rules: a customer's own thresholds (t given), or the defaults every other customer follows (t = null).
async function monitorSettingsModal(t, s, opts = {}) {
  const err = h('div');
  let custom = true;
  if (t && !opts.defaults) { try { const m = await api('GET', `/api/t/${t.id}/monitoring`); custom = m.custom; s = m.settings; } catch { /* use what we have */ } }
  const n = (v, min, max) => h('input', { type: 'number', value: v, min, max, style: 'width:90px' });
  const f = {
    scope: h('select', {}, [['tagged', 'Tagged machines (servers, gateways)'], ['all', 'All machines, including laptops'], ['none', 'Off']].map(([v, l]) => h('option', { value: v, selected: s.offline.scope === v }, l))),
    offMin: n(s.offline.minutes, 1, 1440), cpu: n(s.cpu.percent, 1, 100), cpuMin: n(s.cpu.minutes, 0, 1440),
    mem: n(s.memory.percent, 1, 100), memMin: n(s.memory.minutes, 0, 1440), dw: n(s.disk.warning, 1, 100), dc: n(s.disk.critical, 1, 100),
    temp: n(s.temperature.celsius, 30, 150), svc: h('input', { type: 'checkbox', checked: s.services }),
    av: h('input', { type: 'checkbox', checked: s.protection.enabled }), sig: n(s.protection.signatureDays, 1, 60), scan: n(s.protection.scanDays, 1, 90),
  };
  const line = (...k) => h('div', { class: 'row', style: 'margin-bottom:12px' }, ...k);
  const read = () => ({
    offline: { scope: f.scope.value, minutes: +f.offMin.value }, cpu: { percent: +f.cpu.value, minutes: +f.cpuMin.value },
    memory: { percent: +f.mem.value, minutes: +f.memMin.value }, disk: { warning: +f.dw.value, critical: +f.dc.value },
    temperature: { celsius: +f.temp.value }, services: f.svc.checked,
    protection: { enabled: f.av.checked, signatureDays: +f.sig.value, scanDays: +f.scan.value },
  });
  const note = !t ? h('div', { class: 'secret', style: 'margin-bottom:12px' }, 'Every customer without its own alert rules follows these.')
    : custom ? h('div', { class: 'secret', style: 'margin-bottom:12px' }, `${t.name} has its own alert rules. `, h('a', { href: '#', onclick: action(async (e) => { e.preventDefault(); if (!confirm(`Go back to the default alert rules for ${t.name}?`)) return; await api('DELETE', `/api/t/${t.id}/monitoring/settings`); toast('Following the defaults'); closeModal(); (opts.after || render)(); }, err) }, 'Use the defaults instead'))
      : h('div', { class: 'okbox', style: 'margin-bottom:12px' }, `${t.name} follows the default alert rules. Saving here gives it its own.`);
  openModal(t ? `Alert rules: ${t.name}` : 'Default alert rules', err, note,
    h('div', { class: 'field' }, h('label', {}, 'Offline alerts for'), f.scope), line('Alert after', f.offMin, 'minutes without a report'),
    h('h3', {}, 'Thresholds'),
    line('CPU at or above', f.cpu, '% for', f.cpuMin, 'minutes'),
    line('Memory at or above', f.mem, '% for', f.memMin, 'minutes'),
    line('Disk warning at', f.dw, '%, critical at', f.dc, '%'),
    line('Temperature at or above', f.temp, '°C'),
    h('label', { class: 'check' }, f.svc, h('span', {}, 'Alert when a reported service stops', h('div', { class: 'hint' }, 'Choose services per machine with the agent option --monitor-services nginx,postgresql'))),
    h('h3', {}, 'Antivirus (Protect)'),
    h('label', { class: 'check' }, f.av, h('span', {}, 'Alert on antivirus problems and threats', h('div', { class: 'hint' }, 'Windows machines: real-time protection off, no antivirus running, and every threat Microsoft Defender finds'))),
    line('Warn when virus definitions are', f.sig, 'days old'),
    line('Warn when no scan has run for', f.scan, 'days'),
    h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { class: 'primary', onclick: action(async () => {
      if (t) await api('PUT', `/api/t/${t.id}/monitoring/settings`, read());
      else await api('PUT', '/api/monitoring/defaults', read());
      toast(t ? 'Alert rules saved' : 'Default alert rules saved'); closeModal(); (opts.after || render)();
    }, err) }, 'Save')));
}

// ---------- Admin → Configuration policies ----------
async function configPoliciesPage(main) {
  const d = await api('GET', '/api/config-policies');
  const sys = isSysAdmin();
  const dt = d.defaults;
  main.append(header('Configuration policies', 'What applies to each customer: alert thresholds, remote access, the patch profile for its Windows computers, and automations.'));
  main.append(h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h2', {}, 'Defaults'),
    h('div', { class: 'row' },
      sys ? h('button', { onclick: () => monitorSettingsModal(null, dt) }, 'Edit default alert rules') : null,
      sys ? h('button', { onclick: () => go(`#/t/${state.me.provider.id}/remotesettings`) }, 'Remote access settings') : null)),
    h('p', { class: 'muted small', style: 'margin:0' },
      `Alert rules: offline after ${dt.offline.minutes} min (${dt.offline.scope === 'all' ? 'all machines' : dt.offline.scope === 'none' ? 'off' : 'tagged machines'}) · CPU ${dt.cpu.percent}% for ${dt.cpu.minutes} min · memory ${dt.memory.percent}% for ${dt.memory.minutes} min · disk ${dt.disk.warning}% / ${dt.disk.critical}% · ${dt.temperature.celsius}°C · antivirus ${dt.protection.enabled ? 'on' : 'off'}. `,
      `Remote access: ${d.remoteDefault === 'ask' ? 'ask the user first' : 'unattended'}.`)));
  const tag = (txt, cls = '') => h('span', { class: `chip ${cls}` }, txt);
  main.append(h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Customer', 'Devices', 'Alert rules', 'Remote access', 'Patch profile', 'Automations'].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.customers.map((c) => h('tr', {},
      h('td', {}, h('a', { class: 'name', href: `#/t/${c.id}/overview` }, c.name), c.provider ? h('div', { class: 'sub' }, 'Your organization') : null),
      h('td', {}, String(c.devices), c.unmanaged ? h('div', { class: 'sub' }, `${c.unmanaged} not managed`) : null),
      h('td', {}, h('button', { class: 'linkbtn', title: 'Open its alert rules', onclick: () => monitorSettingsModal({ id: c.id, name: c.name }, dt, { after: render }) }, c.thresholds === 'custom' ? tag('Its own', 'warn') : tag('Default'))),
      h('td', {}, c.remote.mode === 'ask' ? 'Ask first' : 'Unattended', h('div', { class: 'sub' }, c.remote.own ? 'its own setting' : 'default')),
      h('td', {}, c.windows ? [c.patch.profiles.map((p) => h('div', {}, p.name, c.patch.profiles.length > 1 ? h('span', { class: 'sub' }, ` (${p.count})`) : null)),
        c.patch.uncovered ? h('div', { class: 'sub', style: 'color:var(--bad)' }, `${c.patch.uncovered} not covered`) : null] : h('span', { class: 'sub' }, 'No Windows computers')),
      h('td', {}, c.automations.length ? h('span', { title: c.automations.join('\n') }, `${c.automations.length}: ${c.automations.slice(0, 2).join(', ')}${c.automations.length > 2 ? '…' : ''}`) : h('span', { class: 'sub' }, 'None'))))))));
}

// ---------- Admin → Alert settings ----------
async function alertSettingsPage(main) {
  const d = await api('GET', '/api/alert-settings');
  const at = isSysAdmin() ? await api('GET', '/api/settings/auto-tickets').catch(() => null) : null;
  const err = h('div');
  const s = structuredClone(d.settings);
  const TICKET = { offline: 'offline', backup: 'backup' };
  const lv = (k, which) => h('select', { style: 'width:auto', disabled: !d.canEdit, onchange: (e) => { s[k][which] = e.target.value; toEl[k].disabled = s[k].email === 'off'; } },
    [['off', 'Off'], ['critical', 'Critical only'], ['all', 'Every alert']].map(([v, l]) => h('option', { value: v, selected: s[k][which] === v }, l)));
  const toEl = {};
  main.append(header('Alert settings', 'Who hears about a new alert, for each kind. The thresholds that open alerts are under Configuration policies.'));
  if (!d.emailOn) main.append(h('div', { class: 'secret' }, 'Ticket email isn\'t switched on yet (Admin → Settings → Ticket email), so the email column won\'t send until it is.'));
  main.append(h('div', { class: 'card' }, err, h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Alert', 'Bell (every technician)', 'Email', 'Email to', 'Automatic ticket'].map((x) => h('th', {}, x)))),
    h('tbody', {}, Object.entries(d.kinds).map(([k, label]) => {
      toEl[k] = h('input', { type: 'text', value: s[k].to.join(', '), placeholder: 'Email addresses, comma between', disabled: !d.canEdit || s[k].email === 'off', oninput: (e) => { s[k].to = e.target.value; } });
      return h('tr', {}, h('td', {}, h('b', {}, label)), h('td', {}, lv(k, 'bell')), h('td', {}, lv(k, 'email')), h('td', { style: 'min-width:220px' }, toEl[k]),
        h('td', { class: 'sub' }, TICKET[k] ? (at ? (at[TICKET[k]] ? 'On (Beacon)' : 'Off') : '—') : k === 'threat' || k === 'protect' ? 'Use a ticket rule' : '—'));
    })))),
    d.canEdit ? h('div', { class: 'row', style: 'justify-content:space-between;margin-top:12px' },
      h('button', { onclick: () => { sessionStorage.setItem('scrollToCard', 'Automatic tickets'); go(`#/t/${state.me.provider.id}/settings`); } }, 'Automatic tickets…'),
      h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/alert-settings', { settings: s }); toast('Alert settings saved'); render(); }, err) }, 'Save')) : h('p', { class: 'sub' }, 'Only a System Administrator can change these.')));
}

// ---------- Admin → Remote access settings ----------
async function remoteSettingsPage(main) {
  if (!isSysAdmin()) { main.append(header('Remote access settings'), h('div', { class: 'err' }, 'Only a System Administrator can change this.')); return; }
  const d = await api('GET', '/api/remote-settings');
  const err = h('div');
  const MODE = { ask: 'Ask the user first', unattended: 'Unattended (connect without asking)' };
  const mode = h('select', { style: 'width:auto' }, Object.entries(MODE).map(([k, l]) => h('option', { value: k, selected: d.settings.mode === k }, l)));
  const who = h('select', { style: 'width:auto' }, [['all', 'Every technician'], ['sysadmin', 'System Administrators only']].map(([k, l]) => h('option', { value: k, selected: d.settings.who === k }, l)));
  main.append(header('Remote access settings', 'Taking control of a computer\'s screen: whether the person at it is asked first, and who may do it.'));
  main.append(h('div', { class: 'card', style: 'max-width:820px' }, h('h2', {}, 'Defaults'), err,
    h('div', { class: 'field' }, h('label', {}, 'When a technician connects'), mode,
      h('div', { class: 'hint' }, '"Ask first" shows the person an Allow / Deny box; "unattended" connects straight away (servers, after hours). Either way a red "being shared" bar shows and every session is logged.')),
    h('div', { class: 'field' }, h('label', {}, 'Who may take control'), who, h('div', { class: 'hint' }, 'Applies to SBS staff. Customer users can still reach their own computers if they\'re allowed to.')),
    h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/remote-settings', { mode: mode.value, who: who.value }); toast('Saved'); render(); }, err) }, 'Save')));
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Customers'),
    h('p', { class: 'muted small' }, 'A customer can have its own choice; the rest follow the default.'),
    h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Customer', 'When a technician connects'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.customers.map((c) => {
        const sel = h('select', { style: 'width:auto', onchange: action(async (e) => { await api('PUT', `/api/t/${c.id}/screen/settings`, { mode: e.target.value }); toast(`${c.name}: saved`); render(); }) },
          h('option', { value: 'default', selected: !c.mode }, `Default (${d.settings.mode === 'ask' ? 'ask first' : 'unattended'})`),
          Object.entries(MODE).map(([k, l]) => h('option', { value: k, selected: c.mode === k }, l)));
        return h('tr', {}, h('td', {}, c.name, c.provider ? h('div', { class: 'sub' }, 'Your organization') : null), h('td', {}, sel));
      }))))));
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Devices with their own setting'),
    h('p', { class: 'muted small' }, 'Set one on a device: Devices → the device → Actions ▾ → Remote access.'),
    d.devices.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Device', 'Customer', 'Setting', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.devices.map((x) => h('tr', {}, h('td', {}, h('a', { href: `#/t/${x.tenantId}/device/${x.id}` }, x.name)), h('td', {}, x.customer), h('td', {}, MODE[x.mode]),
        h('td', { style: 'text-align:right' }, h('button', { class: 'sm', onclick: action(async () => { await api('PUT', `/api/devices/${x.id}/remote-mode`, { mode: null }); toast('Follows its customer'); render(); }) }, 'Follow the customer')))))))
      : h('div', { class: 'empty' }, 'None: every device follows its customer.')));
}

// ---------- protect (antivirus) ----------
const AV_STATE = {
  protected: ['ok', 'Protected'], attention: ['warn', 'Needs attention'], 'at-risk': ['bad', 'At risk'], off: ['bad', 'No antivirus'],
  other: ['', 'Other antivirus'], unknown: ['warn', 'Unknown'], waiting: ['', 'Waiting for agent'],
};
const avChip = (st) => h('span', { class: `chip ${AV_STATE[st]?.[0] || ''}` }, AV_STATE[st]?.[1] || st);
const daysAgo = (t) => (t ? ago(t) : 'never');
const threatChip = (x) => h('span', { class: `chip ${x.needsAction ? 'bad' : 'ok'}` }, x.outcome);

async function protectPage(main, t, admin) {
  const data = await api('GET', `/api/t/${t.id}/protection`);
  const s = data.settings;
  const count = (...st) => data.machines.filter((m) => st.includes(m.protection.state)).length;
  const risk = count('at-risk', 'off');
  const open = data.threats.filter((x) => x.needsAction).length;
  main.append(header('Protect', 'Antivirus status from Microsoft Defender on each Windows machine. Problems and threats also appear in the Monitoring alerts.',
    admin && h('button', { onclick: async () => monitorSettingsModal(t, (await api('GET', `/api/t/${t.id}/monitoring`)).settings) }, 'Alert rules')));
  if (!s.enabled) main.append(h('div', { class: 'secret' }, 'Antivirus alerts are turned off for this organization. Status is still shown here.'));
  main.append(h('div', { class: 'stats' },
    [['Protected', `${count('protected')} / ${data.machines.length}`], ['At risk', risk, risk ? 'bad' : ''], ['Needs attention', count('attention', 'unknown'), count('attention', 'unknown') ? 'warn' : ''],
      [`Threats, last ${data.days} days`, data.threats.length, open ? 'bad' : data.threats.length ? 'warn' : '']]
      .map(([l, n, c]) => h('div', { class: `stat ${c || ''}` }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))));

  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Machines'), h('div', { class: 'tablewrap', style: 'margin-bottom:22px' }, data.machines.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Machine', 'Status', 'Real-time', 'Definitions', 'Last scan', 'Threats', 'Checked'].map((x) => h('th', {}, x)))),
    h('tbody', {}, data.machines.map((m) => {
      const p = m.protection;
      const own = p.state !== 'other' && p.state !== 'waiting' && p.state !== 'off';
      return h('tr', { class: 'click', onclick: () => protectModal(t, m, data.threats.filter((x) => x.nodeId === m.id)) },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${m.online ? 'on' : ''}` }), m.name),
          h('div', { class: 'sub' }, [m.ip, m.muted && 'alerts muted'].filter(Boolean).join(' · '))),
        h('td', {}, avChip(p.state), h('div', { class: 'sub' }, p.state === 'waiting' ? 'Update the agent' : p.provider || '')),
        h('td', {}, own && p.realtime != null ? h('span', { class: `chip ${p.realtime ? 'ok' : 'bad'}` }, p.realtime ? 'On' : 'Off') : h('span', { class: 'sub' }, '—')),
        h('td', { class: 'sub' }, own && p.sigAgeDays != null ? (p.sigAgeDays === 0 ? 'Today' : `${p.sigAgeDays} days old`) : '—'),
        h('td', { class: 'sub' }, own ? daysAgo(p.lastScan) : '—'),
        h('td', {}, m.threats ? h('span', { class: 'chip warn' }, m.threats) : h('span', { class: 'sub' }, '0')),
        h('td', { class: 'sub' }, p.checkedAt ? ago(p.checkedAt) : '—'));
    }))) : h('div', { class: 'empty' }, 'No Windows machines yet. Protect covers Windows machines running the SBS Beacon agent.')));

  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Threats found'), h('div', { class: 'tablewrap' }, data.threats.length ? threatTable(data.threats, true)
    : h('div', { class: 'empty' }, `No threats found in the last ${data.days} days.`)));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 60_000);
}

function threatTable(list, withMachine = true) {
  return h('table', {},
    h('thead', {}, h('tr', {}, ['Found', withMachine && 'Machine', 'Threat', 'Severity', 'Location', 'Outcome'].filter(Boolean).map((x) => h('th', {}, x)))),
    h('tbody', {}, list.map((x) => h('tr', {},
      h('td', { class: 'sub', title: fmtDate(x.detectedAt) }, ago(x.detectedAt)),
      withMachine && h('td', { class: 'name' }, x.machine),
      h('td', { class: 'mono' }, x.name),
      h('td', {}, h('span', { class: `chip ${x.severity === 'severe' || x.severity === 'high' ? 'bad' : x.severity === 'moderate' ? 'warn' : ''}` }, x.severity)),
      h('td', { class: 'mono sub', style: 'max-width:280px;overflow:hidden;text-overflow:ellipsis', title: x.location }, x.location || '—'),
      h('td', {}, threatChip(x))))));
}

function protectModal(t, m, threats) {
  const p = m.protection;
  const row = (k, v) => h('div', { class: 'row', style: 'justify-content:space-between;border-bottom:1px solid var(--line);padding:6px 0' }, h('span', { class: 'sub' }, k), h('span', {}, v ?? '—'));
  openModal(m.name,
    h('div', { class: 'row', style: 'margin-bottom:10px' }, avChip(p.state), h('span', {}, p.provider || ''), h('span', { class: 'sub' }, p.checkedAt ? `checked ${ago(p.checkedAt)}` : '')),
    p.problems?.length ? h('div', { class: 'field' }, p.problems.map((x) => h('div', {}, sevChip(x.severity), ' ', x.message))) : null,
    p.state === 'waiting' ? h('p', { class: 'muted' }, 'This machine has not sent antivirus status yet. Update its SBS Beacon agent to the latest version.') : null,
    p.state === 'other' ? h('p', { class: 'muted' }, `${p.provider} protects this machine, so Microsoft Defender is standing by. Protect reports Defender only.`) : null,
    p.state !== 'waiting' ? h('div', { class: 'field' },
      row('Real-time protection', p.realtime == null ? null : p.realtime ? 'On' : 'Off'),
      row('Tamper protection', p.tamper == null ? null : p.tamper ? 'On' : 'Off'),
      row('Virus definitions', p.sigVersion ? `${p.sigVersion}${p.sigUpdated ? ` · updated ${ago(p.sigUpdated)}` : ''}` : null),
      row('Last quick scan', p.quickScan ? fmtDate(p.quickScan) : 'never'),
      row('Last full scan', p.fullScan ? fmtDate(p.fullScan) : 'never'),
      row('Engine', p.engine), row('Defender mode', p.mode),
      p.otherProducts?.length > 0 && row('Other antivirus products', p.otherProducts.join(', ')),
      p.error && row('Last error', p.error)) : null,
    h('h3', {}, 'Threats found'),
    threats.length ? h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Found', 'Threat', 'Outcome'].map((x) => h('th', {}, x)))),
      h('tbody', {}, threats.map((x) => h('tr', {},
        h('td', { class: 'sub', title: fmtDate(x.detectedAt) }, ago(x.detectedAt)),
        h('td', {}, h('div', { class: 'mono' }, x.name), h('div', { class: 'sub mono', style: 'word-break:break-all' }, `${x.severity} · ${x.location || 'unknown location'}`)),
        h('td', {}, threatChip(x))))))) : h('p', { class: 'sub' }, 'None in this period.'));
}

// ---------- Import from Atera (provider admins) ----------
async function ateraPage(main, t) {
  if (!isSysAdmin()) { main.append(header('Import from Atera', ''), h('div', { class: 'empty' }, 'Only a System Administrator can open the Atera import.')); return; }
  main.append(header('Import from Atera', 'Bring your Atera customers, their contacts, devices and tickets (with comments) into SBS Beacon. Safe to run again: records are matched by their Atera ID, so a second run updates instead of duplicating.'));
  let st;
  try { st = await api('GET', '/api/atera'); } catch (e) { main.append(h('div', { class: 'err' }, e.message)); return; }
  const err = h('div');
  const pct = (j) => (j.total ? Math.min(100, Math.round((j.done / j.total) * 100)) : 0);
  const countsLine = (c) => [
    `${c.customers} customers (${c.newCustomers} new)`, `${c.contacts} contacts (${c.newContacts} new)`, `${c.devices} devices`,
    `${c.tickets} tickets (${c.newTickets} new)`, `${c.comments} comments added`,
    `${c.timeEntries ?? 0} time entries`, `${c.files ?? 0} attachments${c.filesFailed ? ` (${c.filesFailed} couldn't be downloaded; their links stay in the comments)` : ''}`,
  ].join(' · ');

  // 1. Token
  const tok = h('input', { type: 'password', placeholder: st.configured ? `Saved (${st.tokenHint})` : 'Paste the API token from Atera', autocomplete: 'off' });
  main.append(h('div', { class: 'card', style: 'margin-bottom:18px' }, h('h2', {}, '1. Atera API token'), err,
    h('p', { class: 'muted small' }, 'In Atera, open Admin → API, create a token (read access is enough) and paste it here. It is stored encrypted on your server and only used for imports.'),
    h('div', { class: 'row', style: 'flex-wrap:nowrap' }, tok,
      h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/atera/token', { token: tok.value }); toast('Token saved and checked'); render(); }, err) }, st.configured ? 'Replace' : 'Save'),
      st.configured ? h('button', { onclick: action(async () => { await api('DELETE', '/api/atera/token'); render(); }, err) }, 'Remove') : null)));

  if (!st.configured) return;

  // 2. Preview and run
  const opt = (label, hint, on = true) => { const c = h('input', { type: 'checkbox', checked: on }); return [c, h('label', { class: 'check' }, c, h('span', {}, label, h('div', { class: 'hint' }, hint)))]; };
  const [cC, lC] = opt('Contacts', 'People at each customer, for tickets and email');
  const [cD, lD] = opt('Devices', 'The computers Atera manages, to see where the SBS Beacon agent is still missing');
  const [cT, lT] = opt('Tickets with all comments', 'Every ticket (open and closed) with its status, priority, technician and conversation');
  const [cW, lW] = opt('Time entries', 'Work hours logged on each ticket: technician, duration, billable, rate name and price');
  const [cF, lF] = opt('Attachments', 'Files and screenshots linked in ticket comments, downloaded and attached (up to 10 MB each)');
  const sub = (el) => { el.style.marginLeft = '26px'; return el; };
  const previewBox = h('div', { class: 'muted small' }, 'Check what Atera has before importing.');
  const running = st.job?.running;
  main.append(h('div', { class: 'card', style: 'margin-bottom:18px' }, h('h2', {}, '2. Import'),
    h('p', { class: 'muted small' }, 'Customers are always imported, with their address, phone, website, notes and email domain. Existing customers with the same name are matched rather than duplicated.'),
    lC, lD, lT, sub(lW), sub(lF),
    previewBox,
    h('div', { class: 'row', style: 'margin-top:10px' },
      h('button', { disabled: running, onclick: action(async () => {
        previewBox.textContent = 'Asking Atera…';
        const p = await api('POST', '/api/atera/preview');
        previewBox.replaceChildren(h('b', {}, 'In Atera: '), `${p.customers ?? '?'} customers (${p.existingCustomers} already here), ${p.contacts ?? '?'} contacts, ${p.devices ?? '?'} devices, ${p.tickets ?? '?'} tickets.`);
      }, err) }, 'Preview'),
      h('button', { class: 'primary', disabled: running, onclick: action(async () => { await api('POST', '/api/atera/import', { contacts: cC.checked, devices: cD.checked, tickets: cT.checked, time: cW.checked, files: cF.checked }); render(); }, err) }, running ? 'Importing…' : 'Import now'))));

  // 3. Progress / result
  const j = st.job;
  if (j) {
    main.append(h('div', { class: 'card', style: 'margin-bottom:18px' }, h('h2', {}, j.running ? 'Importing…' : j.phase === 'failed' ? 'Import stopped' : 'Import finished'),
      j.running ? h('div', {}, h('div', { class: 'sub' }, `${j.phase}: ${j.done} of ${j.total}`),
        h('div', { style: 'height:8px;background:var(--soft);border-radius:4px;margin:8px 0;overflow:hidden' }, h('div', { style: `height:100%;width:${pct(j)}%;background:var(--accent)` }))) : null,
      h('p', {}, countsLine(j.counts)),
      j.errors.length ? h('details', {}, h('summary', {}, `${j.errors.length} problem(s)`), h('ul', {}, j.errors.map((e) => h('li', { class: 'sub' }, e)))) : null));
    if (j.running) state.timer = setInterval(() => { if (!modal.open) render(); }, 2000);
  } else if (st.lastImport) {
    main.append(h('p', { class: 'sub' }, `Last import ${ago(st.lastImport.at)} by ${st.lastImport.by}: ${countsLine(st.lastImport.counts)}`));
  }

  // Devices still without the agent
  const devs = await api('GET', '/api/atera/devices').catch(() => []);
  if (devs.length) {
    const missing = devs.filter((d) => !d.installed);
    main.append(h('h2', { style: 'margin:6px 0 10px' }, `Devices from Atera (${missing.length} of ${devs.length} without the SBS Beacon agent)`),
      h('div', { class: 'tablewrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Customer', 'Computer', 'OS', 'Last user', 'Last seen in Atera', 'SBS Beacon'].map((x) => h('th', {}, x)))),
        h('tbody', {}, devs.map((d) => h('tr', {},
          h('td', {}, d.customer), h('td', { class: 'name' }, d.name), h('td', { class: 'sub' }, d.os), h('td', { class: 'sub' }, d.lastUser || '—'),
          h('td', { class: 'sub' }, d.lastSeen ? ago(d.lastSeen) : '—'),
          h('td', {}, h('span', { class: `chip ${d.installed ? 'ok' : 'warn'}` }, d.installed ? 'Agent installed' : 'Not yet'))))))));
  }
}

// A customer's details (address, phone…), filled by the Atera import and editable here.
async function customerProfileCard(main, t, admin) {
  const p = await api('GET', `/api/t/${t.id}/profile`).catch(() => null);
  if (!p) return;
  const err = h('div');
  const f = {};
  const field = (k, label, wide) => { f[k] = h(k === 'notes' ? 'textarea' : 'input', { type: 'text', value: p[k], disabled: !admin, rows: 3 }); if (k === 'notes') f[k].value = p[k]; return h('div', { class: 'field', style: wide ? 'grid-column:1/-1' : '' }, h('label', {}, label), f[k]); };
  main.append(h('div', { class: 'card', style: 'margin-top:22px' }, h('h2', {}, 'Customer details'), err,
    p.fromAtera ? h('p', { class: 'muted small' }, 'Imported from Atera. A new import overwrites these fields.') : null,
    h('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:0 16px' },
      field('address', 'Address', true), field('city', 'City'), field('state', 'State'), field('zip', 'ZIP'), field('country', 'Country'),
      field('phone', 'Phone'), field('fax', 'Fax'), field('website', 'Website'), field('domain', 'Email domain'), field('businessNumber', 'Business number'), field('notes', 'Notes', true)),
    admin ? h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', `/api/t/${t.id}/profile`, Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value])));
      toast('Saved');
    }, err) }, 'Save') : null));
}

// ---------- device security ----------
// A small map from OpenStreetMap tiles: no map library, just positioned images.
function tileMap(points, { height = 280, zoom: forceZoom } = {}) {
  const box = h('div', { class: 'tmap', style: `height:${height}px` });
  const pts = points.filter((p) => p.lat != null && p.lon != null);
  if (!pts.length) { box.append(h('div', { class: 'empty-map' }, 'No location reported yet')); return box; }
  const proj = (lat, lon, z) => {
    const n = 256 * 2 ** z, r = (Math.max(Math.min(lat, 85), -85) * Math.PI) / 180;
    return [((lon + 180) / 360) * n, ((1 - Math.log(Math.tan(r) + 1 / Math.cos(r)) / Math.PI) / 2) * n];
  };
  let z = forceZoom;
  if (z == null) {
    if (pts.length === 1) z = pts[0].source === 'device' ? (pts[0].accuracy > 2000 ? 12 : 16) : 11;
    else {
      for (z = 16; z > 2; z--) {
        const xy = pts.map((p) => proj(p.lat, p.lon, z));
        const w = Math.max(...xy.map((q) => q[0])) - Math.min(...xy.map((q) => q[0]));
        const hgt = Math.max(...xy.map((q) => q[1])) - Math.min(...xy.map((q) => q[1]));
        if (w < 520 && hgt < height - 60) break;
      }
    }
  }
  const xy = pts.map((p) => proj(p.lat, p.lon, z));
  const cx = (Math.min(...xy.map((q) => q[0])) + Math.max(...xy.map((q) => q[0]))) / 2;
  const cy = (Math.min(...xy.map((q) => q[1])) + Math.max(...xy.map((q) => q[1]))) / 2;
  const at = (x, y) => `left:calc(50% + ${(x - cx).toFixed(1)}px);top:${(height / 2 + y - cy).toFixed(1)}px`;
  const tx0 = Math.floor(cx / 256), ty0 = Math.floor(cy / 256), max = 2 ** z;
  for (let dx = -4; dx <= 4; dx++) {
    for (let dy = -2; dy <= 2; dy++) {
      const tx = tx0 + dx, ty = ty0 + dy;
      if (ty < 0 || ty >= max) continue;
      box.append(h('img', { class: 'tile', alt: '', loading: 'lazy', referrerpolicy: 'strict-origin-when-cross-origin',
        src: `https://tile.openstreetmap.org/${z}/${((tx % max) + max) % max}/${ty}.png`, style: at(tx * 256, ty * 256) }));
    }
  }
  pts.forEach((p, i) => {
    const [x, y] = xy[i];
    if (p.accuracy && pts.length === 1) {
      const r = p.accuracy / ((156543.03 * Math.cos((p.lat * Math.PI) / 180)) / 2 ** z);
      if (r > 8 && r < 2000) box.append(h('div', { class: 'acc', style: `${at(x - r, y - r)};width:${2 * r}px;height:${2 * r}px` }));
    }
    box.append(h('div', { class: `pin ${p.ok ? 'ok' : ''}`, style: at(x, y), title: p.title || '', onclick: p.onclick }));
    if (p.label) box.append(h('div', { class: 'pin-label', style: at(x, y) }, p.label));
  });
  box.append(h('div', { class: 'attr' }, '© ', h('a', { href: 'https://www.openstreetmap.org/copyright', target: '_blank', rel: 'noopener' }, 'OpenStreetMap'), ' contributors'));
  return box;
}

const locText = (l) => {
  if (!l) return 'No location yet';
  if (l.lat == null) return l.ip ? `No location (IP ${l.ip})` : 'No location';
  return l.source === 'device' ? `${l.lat.toFixed(5)}, ${l.lon.toFixed(5)}${l.accuracy ? ` (±${l.accuracy < 1000 ? `${Math.round(l.accuracy)} m` : `${(l.accuracy / 1000).toFixed(1)} km`})` : ''}`
    : `Near ${l.place || `${l.lat.toFixed(2)}, ${l.lon.toFixed(2)}`}`;
};
const srcChip = (l) => l && l.lat != null && h('span', { class: `chip ${l.source === 'device' ? 'ok' : ''}`, title: l.source === 'device' ? 'Windows location services' : 'Approximate, from the public IP address' }, l.source === 'device' ? 'GPS / Wi-Fi' : 'IP address');
function secChips(d) {
  return [
    d.lost && h('span', { class: 'chip bad' }, 'Lost'),
    d.lock && (d.lock.state === 'failed' ? h('span', { class: 'chip bad', title: d.lock.error || '' }, 'Lock failed')
      : d.lock.on && h('span', { class: `chip ${d.lock.state === 'locked' ? 'bad' : 'warn'}` }, d.lock.state === 'locked' ? 'Locked' : 'Lock pending')),
    d.wipe && ['pending', 'sent', 'started'].includes(d.wipe.status) && h('span', { class: 'chip bad' }, d.wipe.status === 'pending' ? 'Wipe pending' : 'Wiping'),
    d.wipe && d.wipe.status === 'done' && h('span', { class: 'chip bad' }, 'Wiped'),
  ].filter(Boolean);
}

async function securityPage(main, t) {
  const data = await api('GET', `/api/t/${t.id}/security`);
  const ds = data.devices;
  main.append(header('Device security', 'Find, lock or wipe Windows computers. Locations are reported every 4 hours (every 5 minutes for lost devices) and kept for 30 days. Only your provider\'s admins see this page.'));
  main.append(h('div', { class: 'stats' },
    [['Windows devices', ds.length], ['Located', ds.filter((d) => d.location).length], ['Lost', ds.filter((d) => d.lost).length, ds.some((d) => d.lost) ? 'bad' : ''],
      ['Locked', ds.filter((d) => d.lock?.on).length, ds.some((d) => d.lock?.on) ? 'warn' : '']]
      .map(([l, n, c]) => h('div', { class: `stat ${c || ''}` }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))));
  main.append(tileMap(ds.filter((d) => d.location).map((d) => ({ ...d.location, label: d.name, ok: !d.lost, title: `${d.name}: ${locText(d.location)}`, onclick: () => deviceModal(t, d.id) })), { height: 320 }));
  main.append(h('div', { class: 'tablewrap' }, ds.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Device', 'Status', 'Last location', 'Located', 'Last seen', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, ds.map((d) => {
      const stop = (fn) => (e) => { e.stopPropagation(); fn(); };
      const x = { id: d.id, name: d.name, os: d.os || 'Windows', online: d.online, tenantId: t.id };
      return h('tr', { class: 'click', onclick: () => deviceModal(t, d.id) },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${d.online ? 'on' : ''}` }), d.name)),
        h('td', {}, secChips(d).length ? secChips(d) : h('span', { class: 'sub' }, '—')),
        h('td', {}, locText(d.location), ' ', srcChip(d.location)),
        h('td', { class: 'sub' }, d.location ? ago(d.location.at) : '—'),
        h('td', { class: 'sub' }, d.online ? 'Online' : d.lastSeen ? ago(d.lastSeen) : 'never'),
        h('td', { class: 'mdm-acts', onclick: (e) => e.stopPropagation() },
          h('button', { class: 'sm', title: 'Ask for its location now', onclick: action(async () => { await api('POST', `/api/t/${t.id}/security/${d.id}/locate`); toast(`Locating ${d.name}: the map updates when it answers`); }) }, 'Locate'),
          h('button', { class: 'sm', title: d.lock?.on ? 'Locked: open to unlock' : 'Lock it: nobody can sign in', onclick: stop(() => deviceModal(t, d.id)) }, d.lock?.on ? 'Unlock' : 'Lock'),
          h('button', { class: 'sm', title: 'Restart it', onclick: stop(() => powerModal(x, 'restart')) }, 'Reboot'),
          h('button', { class: 'sm', title: 'Turn BitLocker off on its drives', onclick: action(async () => {
            if (!confirm(`Decrypt ${d.name}? This turns BitLocker off on its drives, so the data is no longer protected if the computer is lost or stolen. Windows decrypts in the background.`)) return;
            await api('POST', `/api/devices/${d.id}/decrypt`); toast(`Decrypting ${d.name}: the result shows in the device's Scripts`);
          }) }, 'Decrypt'),
          h('button', { class: 'sm danger', title: 'Erase it (asks you to confirm)', onclick: stop(() => deviceModal(t, d.id)) }, 'Wipe')));
    })))
    : h('div', { class: 'empty' }, 'No Windows computers run the Meshgate agent in this organization yet.')));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 60_000);
}

async function deviceModal(t, id) {
  const base = `/api/t/${t.id}/security/${id}`;
  const err = h('div');
  const body = h('div');
  const act = (fn) => action(async () => { const d = await fn(); draw(d); }, err);
  function draw(d) {
    const pending = d.commands.filter((c) => c.status === 'pending');
    const lockBox = d.lock?.on
      ? h('div', { class: 'secret' },
        h('b', {}, d.lock.state === 'locked' ? 'Locked. ' : 'Lock sent; it applies when the computer next connects. '),
        'Nobody can sign in, at the keyboard or by Remote Desktop. To unlock without the internet, save this code in a file named ', h('span', { class: 'mono' }, 'meshgate-unlock.txt'), ' on a USB drive and plug it in:',
        h('div', { style: 'margin:8px 0' }, h('span', { class: 'codebox' }, d.lock.code)),
        h('div', { class: 'sub' }, `Locked by ${d.lock.requestedBy} ${ago(d.lock.requestedAt)}. Message on the sign-in screen: “${d.lock.text}”`))
      : d.lock?.state === 'failed' ? h('div', { class: 'err' }, `The lock failed on the computer: ${d.lock.error || 'unknown error'}`) : null;
    const msgText = h('textarea', { rows: 2, placeholder: 'This laptop belongs to Acme Dental. Please call 804-555-0100.' });
    const alarm = h('input', { type: 'checkbox' });
    const lockMsg = h('input', { type: 'text', placeholder: `Default: This computer belongs to ${t.name} and has been locked…` });
    const wipeName = h('input', { type: 'text', placeholder: d.name, autocomplete: 'off' });
    const wipePw = h('input', { type: 'password', placeholder: 'Your password', autocomplete: 'current-password' });
    const wiping = d.wipe && ['pending', 'sent', 'started', 'done'].includes(d.wipe.status);
    body.replaceChildren(...[
      h('div', { class: 'row', style: 'margin-bottom:10px' }, h('span', { class: `dot ${d.online ? 'on' : ''}` }), d.online ? 'Online' : `Last seen ${d.lastSeen ? ago(d.lastSeen) : 'never'}`, ...secChips(d)),
      tileMap(d.location ? [{ ...d.location, ok: !d.lost }] : [], { height: 240 }),
      h('p', {}, locText(d.location), ' ', srcChip(d.location), d.location ? h('span', { class: 'sub' }, ` · ${ago(d.location.at)}`) : '',
        d.location?.lat != null ? h('span', {}, ' · ', h('a', { href: `https://www.openstreetmap.org/?mlat=${d.location.lat}&mlon=${d.location.lon}#map=16/${d.location.lat}/${d.location.lon}`, target: '_blank', rel: 'noopener' }, 'Open map')) : ''),
      d.lastReport && d.lastReport.source !== 'device' && d.lastReport.deviceStatus && h('p', { class: 'sub' }, `Windows location services: ${d.lastReport.deviceStatus}. Turn on location in Windows Settings → Privacy & security → Location for exact positions.`),
      h('div', { class: 'row', style: 'margin:6px 0 14px' },
        h('button', { onclick: act(() => api('POST', `${base}/locate`)) }, 'Locate now'),
        h('button', { onclick: act(() => api('POST', `${base}/lost`, { lost: !d.lost })) }, d.lost ? 'Mark as found' : 'Mark as lost'),
        d.lock?.on ? h('button', { onclick: act(() => api('POST', `${base}/unlock`)) }, 'Unlock') : null),
      pending.some((c) => c.kind === 'locate') && h('p', { class: 'sub' }, 'Location request sent; the computer answers when it is online.'),
      lockBox,
      !d.lock?.on && h('div', { class: 'field' }, h('h3', {}, 'Lock'),
        h('div', { class: 'hint', style: 'margin-bottom:6px' }, 'Signs everyone out and blocks sign-in until you unlock it here or with a USB unlock code. Your message appears on the sign-in screen.'),
        h('div', { class: 'row', style: 'flex-wrap:nowrap' }, lockMsg, h('button', { class: 'primary', onclick: act(() => api('POST', `${base}/lock`, { message: lockMsg.value })) }, 'Lock'))),
      h('div', { class: 'field' }, h('h3', {}, 'Message on screen'), msgText,
        h('div', { class: 'row', style: 'margin-top:6px' }, h('label', { class: 'check', style: 'margin:0' }, alarm, h('span', {}, 'Sound an alarm at full volume (2 minutes)')),
          h('button', { onclick: act(async () => { const r = await api('POST', `${base}/message`, { text: msgText.value, alarm: alarm.checked }); toast('Message sent'); return r; }) }, 'Send')),
        h('div', { class: 'hint' }, 'Shown full screen to whoever is signed in. If nobody is signed in, use Lock instead.')),
      h('h3', {}, 'Recent actions'),
      d.commands.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('tbody', {}, d.commands.slice(0, 8).map((c) => h('tr', {},
        h('td', {}, c.kind), h('td', { class: 'sub' }, `${c.requestedBy} · ${ago(c.createdAt)}`),
        h('td', {}, h('span', { class: `chip ${c.status === 'done' ? 'ok' : c.status === 'failed' ? 'bad' : c.status === 'cancelled' ? '' : 'warn'}`, title: c.result || '' }, c.status), c.result ? h('span', { class: 'sub' }, ` ${c.result}`) : ''),
        h('td', {}, c.status === 'pending' && h('button', { class: 'sm', onclick: act(() => api('POST', `${base}/commands/${c.id}/cancel`)) }, 'Cancel'))))))) : h('p', { class: 'sub' }, 'None yet.'),
      h('h3', {}, 'Location history (30 days)'),
      d.history.filter((l) => l.lat != null).length > 1
        ? h('div', { class: 'tablewrap', style: 'max-height:180px;overflow:auto' }, h('table', {}, h('tbody', {}, d.history.filter((l) => l.lat != null).slice(0, 100).map((l) => h('tr', {},
          h('td', { class: 'sub', title: fmtDate(l.at) }, fmtDate(l.at)), h('td', {}, locText(l)), h('td', {}, srcChip(l)), h('td', { class: 'sub mono' }, l.ip || ''))))))
        : h('p', { class: 'sub' }, 'Not enough history yet.'),
      h('div', { class: 'dangerzone' },
        h('h3', { style: 'margin-top:0;color:var(--bad)' }, 'Wipe this computer'),
        wiping
          ? h('p', {}, d.wipe.status === 'pending' ? `Wipe requested by ${d.wipe.requestedBy}. It starts as soon as the computer connects. ` : d.wipe.status === 'done' ? 'Windows reset started on the computer. ' : 'The computer received the wipe. ',
            d.wipe.status === 'pending' && h('button', { class: 'sm', onclick: act(() => api('POST', `${base}/commands/${d.wipe.id}/cancel`)) }, 'Cancel wipe'))
          : [h('p', { class: 'sub', style: 'margin-top:0' }, 'Resets Windows and removes all files, apps and settings. This cannot be undone, and the computer leaves Meshgate. Back up first if you can.'),
            h('div', { class: 'row', style: 'flex-wrap:nowrap' }, wipeName, wipePw,
              h('button', { class: 'danger', onclick: act(() => api('POST', `${base}/wipe`, { confirmName: wipeName.value, password: wipePw.value })) }, 'Wipe')),
            h('div', { class: 'hint' }, `Type the computer's name (${d.name}) and your password to confirm.`)]),
    ].filter((c) => c != null && c !== false));
  }
  const d0 = await api('GET', base);
  openModal(`Device: ${d0.name}`, err, body);
  draw(d0);
  modal.addEventListener('close', () => render(), { once: true });
}

// ---------- backup ----------
const fmtSchedule = (s) => (s.type === 'hours' ? `every ${s.every} h` : `daily at ${s.at}`);
const fmtRetention = (r) => [r.daily && `${r.daily} daily`, r.weekly && `${r.weekly} weekly`, r.monthly && `${r.monthly} monthly`].filter(Boolean).join(', ');
// restic keeps Windows paths as /C/Users/...; show them as C:\Users\...
const showPath = (p) => (/^\/[A-Za-z](\/|$)/.test(p) ? `${p[1]}:\\${p.slice(3).replace(/\//g, '\\')}` : p);
const runChip = (st) => h('span', { class: `chip ${st === 'success' ? 'ok' : st === 'warning' ? 'warn' : st === 'failed' ? 'bad' : ''}` }, st);

// ---------- Backup console: computers grouped by customer, status tabs, bulk actions ----------
const staffAll = (t) => t.isProvider && (state.me.user.superadmin || state.me.provider?.staff);
const bkUI = { tab: 'all', q: '', open: {}, sort: 'name', dir: 1, sel: new Set(), allOpen: null };
const BK_TABS = [['all', 'All'], ['failure', 'Failure'], ['canceled', 'Canceled'], ['notProtected', 'Not Protected'], ['blocked', 'Blocked']];
const BK_STATE = {
  ok: ['ok', 'Succeeded'], running: ['run', 'Backing up…'], failure: ['bad', 'Failed'], canceled: ['', 'Canceled'],
  notProtected: ['warn', 'Not protected'], blocked: ['off', 'Blocked'],
};
function bkStatusText(m) {
  if (m.removed) return 'Computer removed; backups kept';
  if (m.state === 'blocked') return 'Backup is switched off';
  if (m.state === 'notProtected') return !m.plans.length ? 'No backup plan' : 'Never backed up';
  if (m.state === 'ok' && m.last?.status === 'warning') return 'Some files skipped';
  if (m.state === 'failure' || m.state === 'canceled') return m.last?.message || '';
  return '';
}
function bkNext(m) {
  if (!m.next) return '—';
  const parts = [];
  if (m.next.at) parts.push(m.next.at <= Date.now() + 60_000 ? 'Due now' : fmtWhen(m.next.at));
  if (m.next.daily.length) parts.push(`Daily ${m.next.daily.join(', ')}`);
  return parts.join(' · ') || '—';
}
const fmtWhen = (t) => {
  const d = new Date(t), now = new Date();
  const time = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  if (d.toDateString() === now.toDateString()) return `Today ${time}`;
  const tm = new Date(now); tm.setDate(now.getDate() + 1);
  if (d.toDateString() === tm.toDateString()) return `Tomorrow ${time}`;
  return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${time}`;
};

function backupConsole(t, groups, opts) {
  const box = h('div', { class: 'bk' });
  const key = (g, m) => `${g.id}:${m.id}`;
  const vis = (m) => !m.removed || m.hasBackups;
  const match = (m) => {
    const q = bkUI.q.trim().toLowerCase();
    return !q || m.name.toLowerCase().includes(q) || (m.os || '').toLowerCase().includes(q);
  };
  const inTab = (m, tab) => tab === 'all' || m.state === tab;
  const groupOf = new Map();
  for (const g of groups) for (const m of g.machines) groupOf.set(key(g, m), { g, m });
  const sortVal = {
    name: (m) => m.name.toLowerCase(), computer: (m) => (m.online ? 0 : 1), backup: (m) => m.state, storage: (m) => -(m.storageBytes || 0),
    version: (m) => m.agentVersion || '', last: (m) => -(m.last?.at || 0), next: (m) => m.next?.at || Infinity,
  };
  const ctx = (g) => (g.id === t.id ? t : { id: g.id, name: g.name });

  async function runFor(list, what) {
    let done = 0; const fails = [];
    for (const { g, m } of list) {
      try { await api('POST', `/api/t/${g.id}/backup/machines/${m.id}/${what}`, {}); done++; } catch (e) { fails.push(`${m.name}: ${e.message}`); }
    }
    return { done, fails };
  }
  const selected = () => [...bkUI.sel].map((k) => groupOf.get(k)).filter(Boolean);
  async function setupBackup(g, m) {
    const d2 = g.id === t.id ? null : await api('GET', `/api/t/${g.id}/backup`);
    const nodes = g.id === t.id ? opts.thisNodes : (await api('GET', `/api/t/${g.id}/nodes`)).filter((x) => x.managed)
      .map((x) => ({ ...x, available: !!d2.machines.find((y) => y.id === x.id)?.available }));
    planModal(ctx(g), null, nodes, { name: `${m.name} backup`, nodeIds: [m.id], paths: ['C:\\Users'], runNow: m.available ? m.id : null });
  }

  function draw() {
    const counts = Object.fromEntries(BK_TABS.map(([k]) => [k, 0]));
    for (const g of groups) for (const m of g.machines) if (vis(m) && match(m)) { counts.all++; if (counts[m.state] != null) counts[m.state]++; }
    const total = groups.reduce((n, g) => n + g.machines.filter((m) => vis(m) && !m.removed).length, 0);
    const sel = selected();
    const outdated = sel.filter(({ m }) => m.agentVersion && opts.latestAgent && m.agentVersion !== opts.latestAgent);
    const tb = (ic, label, title, fn, disabled) => h('button', { class: 'bk-tool', disabled, title, onclick: action(fn) }, icon(ic), label);
    const toolbar = h('div', { class: 'bk-toolbar' },
      tb('backup', 'Back up now', 'Back up the selected computers now', async () => {
        const r = await runFor(sel.filter(({ m }) => m.plans.length), 'run');
        const noPlan = sel.filter(({ m }) => !m.plans.length).length;
        toast(`Backing up ${r.done} computer${r.done === 1 ? '' : 's'}${noPlan ? ` · ${noPlan} without a plan skipped` : ''}${r.fails.length ? ` · ${r.fails.join('; ')}` : ''}`);
        setTimeout(reload, 2500);
      }, !sel.length),
      tb('stop', 'Stop all current backups', 'Stop the backups running on the selected computers (or on every computer if none is selected)', async () => {
        const list = sel.length ? sel : [...groupOf.values()].filter(({ m }) => m.state === 'running');
        if (!list.length) return toast('No backups are running');
        if (!confirm(`Stop the backups running on ${list.length} computer${list.length === 1 ? '' : 's'}?`)) return;
        const r = await runFor(list, 'cancel');
        toast(`Stopping backups on ${r.done} computer${r.done === 1 ? '' : 's'}${r.fails.length ? ` · ${r.fails.join('; ')}` : ''}`);
        setTimeout(reload, 3000);
      }, false),
      tb('trash', 'Remove from backup', 'Take the selected computers out of their backup plans. Their backups are kept and can still be restored.', async () => {
        if (!confirm(`Take ${sel.length} computer${sel.length === 1 ? '' : 's'} out of backup? Scheduled backups stop; existing backups are kept and can still be restored.`)) return;
        const r = await runFor(sel, 'remove');
        bkUI.sel.clear(); toast(`${r.done} removed from backup${r.fails.length ? ` · ${r.fails.join('; ')}` : ''}`); reload();
      }, !sel.length),
      tb('refresh', 'Update backup agent', 'Agents update themselves within a minute of a server update. Agents older than 1.1.0 need one reinstall.', async () => {
        const old = outdated.filter(({ m }) => m.agentVersion < '1.1.0');
        toast(old.length ? `${old.map(({ m }) => m.name).join(', ')}: too old to update itself; reinstall once with the customer's installer.` : 'Agents update themselves automatically; the selected ones will within a minute.');
      }, !outdated.length),
      h('span', { class: 'bk-selcount' }, sel.length ? `${sel.length} selected` : ''));
    const tabs = h('div', { class: 'bk-tabs' }, BK_TABS.map(([k, label]) => h('button', { class: `bk-tab ${bkUI.tab === k ? 'on' : ''}`, onclick: () => { bkUI.tab = k; draw(); } }, `${label} (${counts[k]})`)));
    const search = h('input', { type: 'search', class: 'bk-search', placeholder: 'Search computers', value: bkUI.q });
    search.addEventListener('input', () => { bkUI.q = search.value; draw(); const s = box.querySelector('.bk-search'); s.focus(); s.setSelectionRange(s.value.length, s.value.length); });

    const filtering = bkUI.tab !== 'all' || bkUI.q.trim();
    const shown = groups.map((g) => ({ g, ms: g.machines.filter((m) => vis(m) && match(m) && inTab(m, bkUI.tab)) }))
      .filter(({ g, ms }) => ms.length || !filtering);
    const sortBy = sortVal[bkUI.sort];
    for (const x of shown) x.ms.sort((a, b) => { const p = sortBy(a), q = sortBy(b); return (p < q ? -1 : p > q ? 1 : a.name.localeCompare(b.name)) * bkUI.dir; });
    const single = groups.length === 1;
    const isOpen = (g) => single || bkUI.q.trim() || (bkUI.open[g.id] ?? bkUI.allOpen ?? (bkUI.tab !== 'all'));
    const allKeys = shown.flatMap(({ g, ms }) => ms.map((m) => key(g, m)));
    const check = (keys) => {
      const on = keys.length > 0 && keys.every((k) => bkUI.sel.has(k)), some = keys.some((k) => bkUI.sel.has(k));
      const c = h('input', { type: 'checkbox', checked: on, disabled: !keys.length, onclick: (e) => e.stopPropagation() });
      c.indeterminate = some && !on;
      c.addEventListener('change', () => { for (const k of keys) c.checked ? bkUI.sel.add(k) : bkUI.sel.delete(k); draw(); });
      return c;
    };
    const chev = (open) => h('span', { class: `bk-chev ${open ? 'open' : ''}` }, icon('chevdown'));
    const COLS = [['name', 'Name'], ['computer', 'Computer Status'], ['backup', 'Backup Status'], ['storage', 'Storage Usage'], ['version', 'Version'], ['last', 'Last Backup'], ['next', 'Next Backup']];
    const head = h('tr', {}, h('th', { class: 'bk-cb' }), COLS.map(([k, label]) => h('th', { class: `bk-sort ${bkUI.sort === k ? 'on' : ''}`, onclick: () => { bkUI.dir = bkUI.sort === k ? -bkUI.dir : 1; bkUI.sort = k; draw(); } },
      label, bkUI.sort === k ? h('span', { class: 'bk-arrow' }, bkUI.dir > 0 ? '↑' : '↓') : null)), h('th', {}));
    const rows = [];
    if (!single) {
      const anyOpen = shown.some(({ g }) => isOpen(g));
      rows.push(h('tr', { class: 'bk-group bk-all', onclick: () => { bkUI.allOpen = !anyOpen; bkUI.open = {}; draw(); } },
        h('td', { class: 'bk-cb' }, check(allKeys)), h('td', { colspan: 7 }, h('b', {}, opts.provider ? 'All Computers' : 'All computers'), h('span', { class: 'bk-badge' }, String(allKeys.length))),
        h('td', { class: 'bk-end' }, chev(anyOpen))));
    }
    for (const { g, ms } of shown) {
      const keys = ms.map((m) => key(g, m));
      const open = isOpen(g);
      if (!single) {
        rows.push(ms.length || filtering
          ? h('tr', { class: 'bk-group', onclick: () => { bkUI.open[g.id] = !open; draw(); } },
            h('td', { class: 'bk-cb' }, check(keys)), h('td', { colspan: 7 }, h('span', { class: 'bk-gname' }, g.name), h('span', { class: 'bk-badge' }, String(ms.length)),
              g.provider ? h('span', { class: 'sub' }, ' (your organization)') : null),
            h('td', { class: 'bk-end' }, chev(open)))
          : h('tr', { class: 'bk-group bk-none' }, h('td', { class: 'bk-cb' }, h('input', { type: 'checkbox', disabled: true })), h('td', { colspan: 8 }, h('span', { class: 'bk-gname' }, g.name), ' ', h('i', { class: 'sub' }, '(No computers found in the group)'))));
      }
      if (!open) continue;
      for (const m of ms) {
        const k = key(g, m);
        const [cls, label] = BK_STATE[m.state] || ['', m.state];
        const st = bkStatusText(m);
        const why = m.removed ? '' : m.state === 'blocked' ? 'Backup is off: switch on its Backup icon (Devices)' : !opts.storage ? 'Backup storage is not set up yet (Settings)' : !m.available ? `${m.name} is offline` : '';
        const old = m.agentVersion && opts.latestAgent && m.agentVersion !== opts.latestAgent;
        rows.push(h('tr', { class: `bk-row ${bkUI.sel.has(k) ? 'sel' : ''}` },
          h('td', { class: 'bk-cb' }, check([k])),
          h('td', {}, h('button', { class: 'bk-namelink', title: 'Open this computer\'s backup', onclick: () => deviceBackupView(ctx(g), m, { onClose: reload }) }, m.name), h('div', { class: 'sub' }, m.removed ? 'removed' : m.os || '')),
          h('td', {}, m.removed ? h('span', { class: 'sub' }, '—') : h('span', { class: 'bk-online' }, h('span', { class: `dot ${m.online ? 'on' : ''}` }), m.online ? 'Online' : 'Offline')),
          h('td', {}, h('span', { class: `bk-state ${cls}` }, label), st ? h('div', { class: 'sub bk-why', title: st }, st) : null),
          h('td', {}, m.storageBytes != null ? fmtBytes(m.storageBytes) : m.hasBackups && opts.storage ? h('span', { class: 'sub', title: 'Counted every few hours' }, 'counting…') : h('span', { class: 'sub' }, '—')),
          h('td', {}, m.agentVersion || h('span', { class: 'sub' }, '—'), old ? h('div', { class: 'sub', title: m.agentVersion < '1.1.0' ? 'Too old to update itself: reinstall once' : 'Updates itself shortly' }, m.agentVersion < '1.1.0' ? 'reinstall to update' : `updating to ${opts.latestAgent}`) : null),
          h('td', {}, m.last?.at ? [h('div', {}, fmtWhen(m.last.at)), h('div', { class: 'sub' }, ago(m.last.at))] : h('span', { class: 'sub' }, 'never')),
          h('td', {}, bkNext(m)),
          h('td', { class: 'bk-actions' }, m.removed ? null : !m.plans.length
            ? h('button', { class: 'sm', title: why || 'Choose folders and a schedule', onclick: action(() => setupBackup(g, m)) }, why ? 'Set up…' : 'Back up…')
            : m.state === 'running'
              ? h('button', { class: 'sm', onclick: action(async () => { await api('POST', `/api/t/${g.id}/backup/machines/${m.id}/cancel`, {}); toast(`Stopping the backup on ${m.name}`); setTimeout(reload, 3000); }) }, 'Stop')
              : h('span', { title: why }, h('button', { class: 'sm', disabled: !!why, onclick: action(async () => { const r = await api('POST', `/api/t/${g.id}/backup/machines/${m.id}/run`, {}); toast(`Backup started on ${m.name}: ${r.plans.join(', ')}`); setTimeout(reload, 2500); }), title: 'Back up now' }, 'Back up')),
          m.hasBackups ? h('button', { class: 'sm ghost', disabled: !opts.resticOnServer, onclick: () => browseModal(ctx(g), m, g.machines) }, 'Restore') : null)));
      }
    }
    if (!rows.length) rows.push(h('tr', {}, h('td', { colspan: 9, class: 'empty' }, filtering ? 'No computers match.' : 'No computers with the agent yet.')));
    box.replaceChildren(
      h('div', { class: 'bk-head' }, h('h2', {}, 'Computers'), h('span', { class: 'bk-total' }, `Total Computers / Servers: ${total}`), h('label', { class: 'bk-searchbox' }, icon('search'), search)),
      toolbar, tabs,
      h('div', { class: 'bk-tablewrap' }, h('table', { class: 'bk-table' }, h('thead', {}, head), h('tbody', {}, rows))));
  }

  // Keep it fresh while backups run.
  let timer = null;
  async function reload() {
    try {
      const fresh = opts.provider ? (await api('GET', '/api/provider/backup')).groups
        : [{ id: t.id, name: t.name, machines: (await api('GET', `/api/t/${t.id}/backup`)).machines }];
      groups.splice(0, groups.length, ...fresh);
      groupOf.clear(); for (const g of groups) for (const m of g.machines) groupOf.set(key(g, m), { g, m });
      for (const k of [...bkUI.sel]) if (!groupOf.has(k)) bkUI.sel.delete(k);
      if (box.isConnected) draw();
    } catch { /* keep the last view */ }
  }
  const tick = () => { if (!box.isConnected) { clearInterval(timer); return; } if (groups.some((g) => g.machines.some((m) => m.state === 'running'))) reload(); };
  timer = setInterval(tick, 10_000);
  draw();
  return box;
}

async function backupPage(main, t, admin) {
  featureOff(main, t, 'backup');
  if (!admin) { main.append(header('Backup'), h('div', { class: 'empty' }, 'Only admins can manage backups.')); return; }
  const d = await api('GET', `/api/t/${t.id}/backup`);
  const nodes = (await api('GET', `/api/t/${t.id}/nodes`)).filter((n) => n.managed)
    .map((n) => ({ ...n, available: !!d.machines.find((m) => m.id === n.id)?.available })); // reachable for the folder picker
  main.append(header('Backup', 'File-level backup of Windows machines: encrypted, deduplicated, versioned. Machines can add backups but never delete them.',
    d.plans.length > 0 && h('button', { onclick: action(async () => {
      const r = await api('POST', `/api/t/${t.id}/backup/run`, {});
      toast(`Backing up ${r.started.length} machine${r.started.length === 1 ? '' : 's'} now${r.skipped.length ? ` · skipped: ${r.skipped.map((x) => x.name).join(', ')}` : ''}`);
      setTimeout(render, 2500);
    }) }, 'Back up all now'),
    h('button', { class: 'primary', onclick: () => planModal(t, null, nodes) }, '+ New plan')));
  if (!d.storage) main.append(h('div', { class: 'err' }, 'Backup storage is not set up. The platform admin can connect S3-compatible storage under Settings.'));
  else if (d.storage.health && !d.storage.health.ok) main.append(h('div', { class: 'err' }, `Backup storage is not working (checked ${ago(d.storage.health.at)}): ${d.storage.health.error}. Backups and restores fail until it is fixed in Settings → Backup storage.`));
  else if (d.storage.kind === 'disk') main.append(h('div', { class: 'secret' }, 'Backups are stored on this server\'s disk. For real use, the platform admin should connect S3-compatible storage (Backblaze B2, Wasabi, Hetzner Object Storage…) under Settings.'));
  if (!d.resticOnServer) main.append(h('div', { class: 'secret' }, 'restic is not installed on this server, so browsing, downloads and old-backup cleanup are unavailable. The hosting installer adds it.'));

  // Computers: every customer's (provider staff in the provider organization), or this organization's.
  const all = staffAll(t) ? await api('GET', '/api/provider/backup').catch(() => null) : null;
  const groups = all ? all.groups : [{ id: t.id, name: t.name, machines: d.machines, plans: d.plans.length }];
  main.append(backupConsole(t, groups, { storage: d.storage, resticOnServer: d.resticOnServer, latestAgent: d.latestAgent, provider: !!all, thisNodes: nodes }));

  // Activity
  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Recent activity'), h('div', { class: 'tablewrap' }, d.runs.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['When', 'Machine', 'What', 'Status', 'Details'].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.runs.map((r) => h('tr', {},
      h('td', { class: 'sub', style: 'white-space:nowrap' }, fmtDate(r.startedAt || r.createdAt)),
      h('td', {}, r.machine),
      h('td', {}, r.kind === 'backup' ? `Backup · ${r.plan}` : `Restore ${showPath(r.item || '')} → ${r.target}${r.targetMachine && r.targetMachine !== r.machine ? ` on ${r.targetMachine}` : ''}`,
        r.requestedBy && r.requestedBy !== 'schedule' && h('div', { class: 'sub' }, `by ${r.requestedBy}`)),
      h('td', {}, runChip(r.status)),
      h('td', { class: 'sub' }, r.message || (r.kind === 'backup' && r.filesTotal != null ? `${r.filesTotal} files, ${fmtBytes(r.bytesAdded)} new` : r.filesRestored != null ? `${r.filesRestored} files restored` : ''))))))
    : h('div', { class: 'empty' }, 'Nothing yet.')));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 20_000);
}

// ---------- One computer's backup, IDrive-style: Backup / Restore / Scheduler / Settings / View Logs ----------
const dbUI = { tab: 'backup' };
async function deviceBackupView(t, m, opts = {}) {
  const root = h('div', { class: 'dbv' }, h('div', { class: 'sub' }, 'Loading…'));
  modal.classList.add('wide');
  openModal(m.name, root);
  let changed = false, editing = null;
  modal.addEventListener('close', () => { modal.classList.remove('wide'); if (changed) (opts.onClose || render)(); }, { once: true });
  const err = h('div');
  async function load() {
    const [d, nodes, runs] = await Promise.all([
      api('GET', `/api/t/${t.id}/backup`), api('GET', `/api/t/${t.id}/nodes`),
      api('GET', `/api/t/${t.id}/backup/machines/${m.id}/runs`).catch(() => []),
    ]);
    const mm = d.machines.find((x) => x.id === m.id) || m;
    const pickNodes = nodes.filter((x) => x.managed).map((x) => ({ ...x, available: !!d.machines.find((y) => y.id === x.id)?.available }));
    return { d, mm, runs, pickNodes, plans: d.plans.filter((p) => p.nodeIds.includes(m.id)) };
  }
  const shared = (p) => (p.nodeIds.length > 1 ? h('div', { class: 'dbv-note' }, `This plan also backs up ${p.nodeIds.length - 1} other computer${p.nodeIds.length > 2 ? 's' : ''}; changes here apply to them too.`) : null);
  const save = async (p, body, msg) => { await api('PATCH', `/api/t/${t.id}/backup/plans/${p.id}`, body); changed = true; toast(msg || 'Saved'); };
  const lastOk = (runs, p) => runs.find((r) => r.kind === 'backup' && r.planId === p.id && (r.status === 'success' || r.status === 'warning') && r.filesTotal != null);

  async function draw() {
    let x;
    try { x = await load(); } catch (e) { root.replaceChildren(h('div', { class: 'err' }, e.message)); return; }
    const { d, mm, runs, pickNodes, plans } = x;
    const why = mm.state === 'blocked' ? 'Backup is switched off for this computer (its Backup icon on Devices).' : !d.storage ? 'Backup storage is not set up yet.' : !mm.available ? `${m.name} is offline, so it can't back up right now.` : '';
    const busy = mm.state === 'running';
    const TABS = [['backup', 'Backup'], ['restore', 'Restore'], ['scheduler', 'Scheduler'], ['settings', 'Settings'], ['logs', 'View Logs']];
    const tabs = h('div', { class: 'dbv-tabs' }, TABS.map(([k, l]) => h('button', { class: `dbv-tab ${dbUI.tab === k ? 'on' : ''}`, onclick: () => { dbUI.tab = k; editing = null; draw(); } }, l)));
    const backUp = h('button', { class: 'primary', disabled: !!why || busy || !plans.some((p) => p.enabled), title: why || (!plans.length ? 'Choose folders first (Change…)' : ''),
      onclick: action(async () => { const r = await api('POST', `/api/t/${t.id}/backup/machines/${m.id}/run`, {}); changed = true; toast(`Backup started: ${r.plans.join(', ')}`); setTimeout(draw, 2500); }, err) }, busy ? 'Backing up…' : 'Back up now');
    const stopBtn = busy ? h('button', { onclick: action(async () => { await api('POST', `/api/t/${t.id}/backup/machines/${m.id}/cancel`, {}); changed = true; toast('Stopping the backup'); setTimeout(draw, 3000); }, err) }, 'Stop') : null;
    let body;

    if (dbUI.tab === 'backup') {
      const where = !d.storage ? 'not set up' : d.storage.kind === 'disk' ? 'SBS server disk' : 'SBS cloud backup storage';
      const rows = [];
      let files = 0, bytes = 0, counted = false;
      for (const p of plans) {
        const ok = lastOk(runs, p);
        if (ok) { files += ok.filesTotal || 0; bytes += ok.bytesTotal || 0; counted = true; }
        if (plans.length > 1) rows.push(h('div', { class: 'dbv-plan' }, h('b', {}, p.name), h('span', { class: 'sub' }, ` · ${fmtSchedule(p.schedule)}${p.enabled ? '' : ' · paused'}`), h('span', { style: 'flex:1' }),
          ok ? h('span', { class: 'sub' }, `${ok.filesTotal.toLocaleString()} files · ${fmtBytes(ok.bytesTotal)}`) : null,
          h('button', { class: 'sm ghost', onclick: () => { editing = p.id; draw(); } }, 'Change…')));
        p.paths.forEach((path) => rows.push(h('div', { class: 'dbv-row' }, h('span', { class: 'dbv-folder' }, '📁'), h('span', { class: 'dbv-path' }, path),
          plans.length === 1 && p.paths.length === 1 && ok ? [h('span', { class: 'dbv-num' }, `${ok.filesTotal.toLocaleString()} files`), h('span', { class: 'dbv-num' }, fmtBytes(ok.bytesTotal))] : null)));
        if (p.excludes.length) rows.push(h('div', { class: 'dbv-row sub', style: 'padding-left:34px' }, `Skipping: ${p.excludes.join(', ')}`));
      }
      // Change…: folder picker for one plan (or a new plan for this computer).
      let editor = null;
      if (editing) {
        const p = plans.find((q) => q.id === editing) || null;
        const paths = h('textarea', { rows: 3 }, (p?.paths || ['C:\\Users']).join('\n'));
        const excludes = h('textarea', { rows: 2 }, (p?.excludes || ['*.tmp', '**\\AppData\\Local\\Temp']).join('\n'));
        const chosen = h('div', { class: 'chips' });
        const drawChosen = () => {
          const list = paths.value.split('\n').map((v) => v.trim()).filter(Boolean);
          chosen.replaceChildren(...(list.length ? list.map((v) => h('span', { class: 'chip pathchip' }, v, h('button', { type: 'button', class: 'ghost', title: 'Remove', onclick: () => { paths.value = list.filter((y) => y !== v).join('\n'); drawChosen(); picker.redraw(); } }, '✕'))) : [h('span', { class: 'sub' }, 'Nothing chosen yet.')]));
        };
        const picker = folderPicker(t, pickNodes, () => [m.id], paths, excludes, drawChosen);
        paths.addEventListener('input', () => { drawChosen(); picker.redraw(); });
        drawChosen();
        editor = h('div', { class: 'dbv-editor' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('b', {}, p ? `Folders for ${p.name}` : `Choose folders to back up on ${m.name}`), picker.openBtn),
          shared(p || { nodeIds: [] }), chosen, picker.panel,
          h('details', { style: 'margin-top:8px' }, h('summary', { class: 'small' }, 'Type paths and skip patterns'), h('div', { class: 'field' }, h('label', {}, 'Folders'), paths), h('div', { class: 'field' }, h('label', {}, 'Skip'), excludes)),
          h('div', { class: 'row', style: 'margin-top:10px' },
            h('button', { class: 'primary', onclick: action(async () => {
              if (p) await save(p, { paths: paths.value, excludes: excludes.value }, 'Folders saved');
              else { await api('POST', `/api/t/${t.id}/backup/plans`, { name: `${m.name} backup`, paths: paths.value, excludes: excludes.value, nodeIds: [m.id], schedule: { type: 'daily', at: '22:00' } }); changed = true; toast('Folders saved; backs up daily at 10 PM (change it under Scheduler)'); }
              editing = null; draw();
            }, err) }, 'Save'),
            h('button', { onclick: () => { editing = null; draw(); } }, 'Cancel')));
        setTimeout(() => { if (!picker.panel.isConnected) return; picker.openBtn.click(); }, 0);
      }
      body = h('div', {},
        h('div', { class: 'dbv-to' }, h('span', {}, 'Backup files to'), h('label', { class: 'dbv-radio' }, h('input', { type: 'radio', checked: true, disabled: true }), h('span', {}, where))),
        h('div', { class: 'dbv-box' }, h('div', { class: 'dbv-boxhead' }, 'Files / folders for online backup'),
          editor || h('div', { class: 'dbv-list' }, rows.length ? rows : h('div', { class: 'empty' }, h('p', {}, 'No folders chosen for this computer yet.'), h('p', { class: 'sub' }, 'Click Change… to pick folders.'))),
          !editor ? h('div', { class: 'dbv-foot' },
            h('button', { class: 'dbv-change', onclick: () => { editing = plans[0]?.id || 'new'; draw(); } }, 'Change …'),
            h('b', {}, counted ? `Total: ${files.toLocaleString()} files / ${fmtBytes(bytes)}` : plans.length ? 'Total: counted after the first backup' : ''),
            mm.storageBytes != null ? h('span', { class: 'sub' }, `Stored: ${fmtBytes(mm.storageBytes)}`) : null,
            h('span', { style: 'flex:1' }), stopBtn, backUp,
            h('button', { onclick: () => { dbUI.tab = 'scheduler'; draw(); } }, 'Schedule')) : null,
          h('div', { class: 'dbv-next' }, `Next Scheduled Event: ${bkNext(mm)}`,
            mm.last?.at ? h('span', { class: 'sub', style: 'margin-left:16px' }, `Last backup: ${fmtWhen(mm.last.at)} · `, runChip(mm.last.status || '')) : null)),
        why ? h('div', { class: 'sub', style: 'margin-top:8px' }, why) : null);
    } else if (dbUI.tab === 'restore') {
      const restores = runs.filter((r) => r.kind === 'restore').slice(0, 10);
      body = h('div', {},
        h('p', {}, mm.hasBackups ? 'Pick a backup, browse its folders and restore files or folders, to this computer or another one.' : 'There are no backups of this computer yet.'),
        h('button', { class: 'primary', disabled: !mm.hasBackups || !d.resticOnServer, title: d.resticOnServer ? '' : 'restic is not installed on the server',
          onclick: () => { modal.classList.remove('wide'); browseModal(t, m, d.machines); } }, 'Browse backups and restore…'),
        restores.length ? h('div', { class: 'tablewrap', style: 'margin-top:16px' }, h('table', {}, h('thead', {}, h('tr', {}, ['When', 'What', 'Status', 'Details'].map((c) => h('th', {}, c)))),
          h('tbody', {}, restores.map((r) => h('tr', {}, h('td', { class: 'sub' }, fmtDate(r.startedAt || r.createdAt)), h('td', {}, `${showPath(r.item || '')} → ${r.target || ''}`), h('td', {}, runChip(r.status)), h('td', { class: 'sub' }, r.message || (r.filesRestored != null ? `${r.filesRestored} files` : ''))))))) : null);
    } else if (dbUI.tab === 'scheduler') {
      body = h('div', {}, plans.length ? plans.map((p) => {
        const kind = h('select', { style: 'width:auto' }, h('option', { value: 'daily', selected: p.schedule.type === 'daily' }, 'Daily at'), h('option', { value: 'hours', selected: p.schedule.type === 'hours' }, 'Every … hours'));
        const at = h('input', { type: 'time', value: p.schedule.at || '22:00', style: 'width:auto' });
        const every = h('input', { type: 'number', min: 1, max: 24, value: p.schedule.every || 4, style: 'width:80px' });
        const on = h('input', { type: 'checkbox', checked: p.enabled });
        const sync = () => { at.style.display = kind.value === 'daily' ? '' : 'none'; every.style.display = kind.value === 'hours' ? '' : 'none'; };
        kind.addEventListener('change', sync); sync();
        return h('div', { class: 'card' }, h('h2', { style: 'margin-top:0' }, p.name), shared(p),
          h('div', { class: 'row' }, kind, at, every, h('span', { class: 'sub' }, "in the computer's own time zone")),
          h('label', { class: 'check', style: 'margin-top:10px' }, on, h('span', {}, 'Scheduled backups are on')),
          h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'primary', onclick: action(async () => {
            await save(p, { schedule: kind.value === 'daily' ? { type: 'daily', at: at.value } : { type: 'hours', every: +every.value }, enabled: on.checked }, 'Schedule saved'); draw();
          }, err) }, 'Save')));
      }) : h('div', { class: 'empty' }, h('p', {}, 'Choose folders first (Backup tab → Change …); then set when it runs here.')),
      h('div', { class: 'sub' }, `Next: ${bkNext(mm)}. A computer that is off at that time catches up when it comes back.`));
    } else if (dbUI.tab === 'settings') {
      body = h('div', {}, plans.length ? plans.map((p) => {
        const name = h('input', { type: 'text', value: p.name });
        const rt = p.retention;
        const keep = (v) => h('input', { type: 'number', min: 0, max: 366, value: v, style: 'width:80px' });
        const kd = keep(rt.daily), kw = keep(rt.weekly), km = keep(rt.monthly);
        const ex = h('textarea', { rows: 3 }, p.excludes.join('\n'));
        return h('div', { class: 'card' }, shared(p),
          h('div', { class: 'field' }, h('label', {}, 'Plan name'), name),
          h('div', { class: 'field' }, h('label', {}, 'Keep backups'), h('div', { class: 'row' }, kd, 'daily', kw, 'weekly', km, 'monthly'), h('div', { class: 'hint' }, 'Older backups are removed by the server, never by the computer.')),
          h('div', { class: 'field' }, h('label', {}, 'Skip files and folders'), ex, h('div', { class: 'hint' }, 'One per line, for example *.tmp or C:\\Users\\*\\AppData')),
          h('div', { class: 'row' },
            h('button', { class: 'primary', onclick: action(async () => { await save(p, { name: name.value, excludes: ex.value, retention: { daily: +kd.value, weekly: +kw.value, monthly: +km.value } }); draw(); }, err) }, 'Save'),
            p.nodeIds.length > 1
              ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Stop backing up ${m.name} with "${p.name}"? Backups already made are kept.`)) return; await save(p, { nodeIds: p.nodeIds.filter((id) => id !== m.id) }, 'Removed from the plan'); draw(); }, err) }, 'Remove this computer from the plan')
              : h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the plan "${p.name}"? Backups already made are kept.`)) return; await api('DELETE', `/api/t/${t.id}/backup/plans/${p.id}`); changed = true; toast('Plan deleted'); draw(); }, err) }, 'Delete plan')));
      }) : h('div', { class: 'empty' }, 'No backup plan for this computer yet.'),
      mm.hasBackups ? h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between' },
        h('div', {}, h('b', {}, 'Backup check'), h('div', { class: `sub ${mm.check && !mm.check.ok ? 'bad-text' : ''}` }, !mm.check ? 'Not checked yet; every computer\'s backups are checked for damage once a week.'
          : `${mm.check.ok ? '✓' : '✕'} ${mm.check.message} · checked ${ago(mm.check.at)}`)),
        h('button', { class: 'sm', disabled: !d.resticOnServer, onclick: action(async (e) => { e.target.textContent = 'Checking…'; const r = await api('POST', `/api/t/${t.id}/backup/machines/${m.id}/check`, {}); toast(r.ok === null ? r.message : r.ok ? 'No problems found' : `Problem found: ${r.message}`); draw(); }, err) }, 'Check now'))) : null,
      h('div', { class: 'sub' }, `Agent ${mm.agentVersion || '—'} · ${m.os || ''}`));
    } else {
      body = runs.length ? h('div', { class: 'tablewrap', style: 'max-height:55vh;overflow:auto' }, h('table', {},
        h('thead', {}, h('tr', {}, ['When', 'What', 'Status', 'Files', 'Details'].map((c) => h('th', {}, c)))),
        h('tbody', {}, runs.map((r) => h('tr', {},
          h('td', { class: 'sub', style: 'white-space:nowrap' }, fmtDate(r.startedAt || r.createdAt)),
          h('td', {}, r.kind === 'backup' ? `Backup · ${r.plan || ''}` : `Restore ${showPath(r.item || '')}`, r.requestedBy && r.requestedBy !== 'schedule' ? h('div', { class: 'sub' }, `by ${r.requestedBy}`) : null),
          h('td', {}, runChip(r.status)),
          h('td', { class: 'sub' }, r.filesTotal != null ? `${r.filesTotal.toLocaleString()} (${fmtBytes(r.bytesAdded || 0)} new)` : r.filesRestored != null ? `${r.filesRestored} restored` : ''),
          h('td', { class: 'sub' }, r.message || '')))))) : h('div', { class: 'empty' }, 'No backups or restores yet.');
    }
    root.replaceChildren(
      h('div', { class: 'dbv-top' }, osIcon(m.os), h('span', { class: 'dbv-ver' }, `Agent ${mm.agentVersion || '—'}`),
        h('span', { class: `chip ${mm.online ? 'ok' : ''}`, style: 'margin-left:8px' }, mm.online ? 'Online' : 'Offline'), t.name ? h('span', { class: 'sub', style: 'margin-left:auto' }, t.name) : null),
      tabs, err, body);
    if (busy && root.isConnected && !editing) setTimeout(() => { if (root.isConnected && !editing) draw(); }, 8000);
  }
  draw();
}

// Folder picker: browse a machine's folders through its agent and tick what to back up.
// Unticking something inside a ticked folder adds it to "Skip".
function folderPicker(t, nodes, getMachineIds, paths, excludes, onChange) {
  const lines = (ta) => ta.value.split('\n').map((x) => x.trim()).filter(Boolean);
  const key = (x) => x.replace(/[\\/]+$/, '').toLowerCase();
  const isUnder = (child, parent) => { const c = key(child), pa = key(parent); return c !== pa && (c.startsWith(`${pa}\\`) || c.startsWith(`${pa}/`) || (pa === '' && c.startsWith('/'))); };
  const selectedAncestor = (x) => lines(paths).find((p) => key(p) === key(x) || isUnder(x, p));
  const excluded = (x) => lines(excludes).some((e) => key(e) === key(x) || isUnder(x, e));
  const state_ = (x) => (selectedAncestor(x) && !excluded(x) ? 'on' : lines(paths).some((p) => isUnder(p, x)) ? 'partial' : 'off');
  const setLines = (ta, list) => { ta.value = [...new Set(list)].join('\n'); };
  function toggle(x, on) {
    if (on) {
      if (selectedAncestor(x)) setLines(excludes, lines(excludes).filter((e) => key(e) !== key(x) && !isUnder(e, x)));
      else {
        setLines(paths, [...lines(paths).filter((p) => !isUnder(p, x)), x]);
        setLines(excludes, lines(excludes).filter((e) => !isUnder(e, x)));
      }
    } else if (lines(paths).some((p) => key(p) === key(x))) {
      setLines(paths, lines(paths).filter((p) => key(p) !== key(x)));
      setLines(excludes, lines(excludes).filter((e) => !isUnder(e, x)));
    } else if (selectedAncestor(x)) setLines(excludes, [...lines(excludes), x]);
    else setLines(paths, lines(paths).filter((p) => !isUnder(p, x)));
    redraw(); onChange();
  }
  const avail = () => { const ids = getMachineIds(); const list = nodes.filter((n) => n.available); return [...list.filter((n) => ids.includes(n.id)), ...list.filter((n) => !ids.includes(n.id))]; };
  const machine = h('select', { style: 'width:auto' });
  const tree = h('div', { class: 'ftree' });
  const err = h('div');
  const boxes = [];
  const fmtSize = (b) => (b == null ? '' : b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(0)} KB` : b < 1073741824 ? `${(b / 1048576).toFixed(1)} MB` : `${(b / 1073741824).toFixed(1)} GB`);
  function redraw() {
    for (const { box, path } of boxes) { const st = state_(path); box.checked = st === 'on'; box.indeterminate = st === 'partial'; }
  }
  async function load(dir, into, depth) {
    into.replaceChildren(h('div', { class: 'sub', style: `padding-left:${depth * 18 + 24}px` }, 'Loading…'));
    let r;
    try { r = await api('GET', `/api/t/${t.id}/backup/machines/${machine.value}/browse?path=${encodeURIComponent(dir)}`); } catch (e) { into.replaceChildren(h('div', { class: 'err', style: `margin-left:${depth * 18}px` }, e.message)); return; }
    if (r.error) { into.replaceChildren(h('div', { class: 'sub', style: `padding-left:${depth * 18 + 24}px` }, `(${r.error})`)); return; }
    if (!r.entries.length) { into.replaceChildren(h('div', { class: 'sub', style: `padding-left:${depth * 18 + 24}px` }, '(empty)')); return; }
    into.replaceChildren(...r.entries.map((e) => {
      const kids = h('div', { style: 'display:none' });
      let opened = false;
      const box = h('input', { type: 'checkbox', onchange: () => toggle(e.path, box.checked) });
      boxes.push({ box, path: e.path });
      const arrow = h('button', { class: 'ghost farrow', type: 'button', disabled: !e.dir, onclick: () => {
        const show = kids.style.display === 'none';
        kids.style.display = show ? '' : 'none'; arrow.textContent = show ? '▾' : '▸';
        if (show && !opened) { opened = true; load(e.path, kids, depth + 1).then(redraw); }
      } }, e.dir ? '▸' : '');
      return h('div', {}, h('div', { class: 'frow', style: `padding-left:${depth * 18}px` }, arrow, h('label', { class: 'fname' }, box, h('span', {}, e.dir ? '📁 ' : '📄 ', e.name)), h('span', { class: 'sub' }, fmtSize(e.size))), kids);
    }), r.truncated ? h('div', { class: 'sub', style: `padding-left:${depth * 18 + 24}px` }, 'Only the first 2,000 items are shown; type other paths below.') : '');
    redraw();
  }
  const start = () => { boxes.length = 0; err.replaceChildren(); load('', tree, 0); };
  const fill = () => {
    const list = avail();
    machine.replaceChildren(...list.map((n) => h('option', { value: n.id }, n.name)));
    if (!list.length) tree.replaceChildren(h('div', { class: 'sub' }, 'No machine with the agent is online to browse. Type paths below instead.'));
    else start();
  };
  machine.addEventListener('change', start);
  const panel = h('div', { class: 'fpicker', style: 'display:none' }, h('div', { class: 'row', style: 'margin-bottom:8px' }, h('span', { class: 'small' }, 'Browse folders on'), machine,
    h('span', { class: 'sub' }, 'Paths are the same on every machine in the plan (for example C:\\Users).')), err, tree);
  const openBtn = h('button', { type: 'button', onclick: () => { const show = panel.style.display === 'none'; panel.style.display = show ? '' : 'none'; openBtn.textContent = show ? 'Hide folder browser' : 'Choose folders…'; if (show) fill(); } }, 'Choose folders…');
  return { panel, openBtn, redraw };
}

// The device's own backup: Back up now, its last backup, and its schedules (plans that include it).
const BACKUP_STATUS = { running: 'Backing up…', success: 'Succeeded', warning: 'Finished with warnings', failed: 'Failed', queued: 'Waiting to start' };
function deviceBackup(t, n) {
  const box = h('div', { style: 'margin-bottom:14px' }, h('h3', {}, 'Backup'), h('div', { class: 'sub' }, 'Loading…'));
  let timer = null, watchUntil = 0;
  const when = (sch) => (sch.type === 'daily' ? `daily at ${sch.at}` : `every ${sch.every} hour${sch.every === 1 ? '' : 's'}`);
  const draw = async () => {
    if (!box.isConnected && timer) { clearTimeout(timer); return; } // modal closed
    const d = await api('GET', `/api/t/${t.id}/backup`);
    const nodes = (await api('GET', `/api/t/${t.id}/nodes`)).filter((x) => x.managed)
      .map((x) => ({ ...x, available: !!d.machines.find((m) => m.id === x.id)?.available }));
    const mine = d.plans.filter((p) => p.nodeIds.includes(n.id) && p.enabled);
    const m = d.machines.find((x) => x.id === n.id) || {};
    const run = d.runs.find((r) => r.nodeId === n.id && r.kind === 'backup');
    const busy = run && (run.status === 'running' || run.status === 'queued');
    const why = !n.features.backup ? 'Backup is off for this device: switch on its Backup icon above.' : !d.storage ? 'Backup storage is not set up yet (Settings).' : !m.available ? `${n.name} is offline, so it can't back up right now.` : '';
    const now = h('button', {
      class: 'primary sm', disabled: !!why || busy,
      onclick: action(async () => {
        if (!mine.length) { planModal(t, null, nodes, { name: `${n.name} backup`, nodeIds: [n.id], paths: ['C:\\Users'], runNow: n.id }); return; }
        const r = await api('POST', `/api/t/${t.id}/backup/machines/${n.id}/run`, {});
        toast(`Backup started: ${r.plans.join(', ')}`);
        watchUntil = Date.now() + 10 * 60_000; setTimeout(draw, 3000);
      }),
    }, busy ? 'Backing up…' : mine.length ? 'Back up now' : 'Back up now…');
    box.replaceChildren(...[h('h3', {}, 'Backup'),
      h('div', { class: 'row', style: 'justify-content:space-between;flex-wrap:nowrap;margin:4px 0 8px' },
        h('div', {}, run ? h('span', {}, h('span', { class: `chip ${run.status === 'failed' ? 'bad' : run.status === 'success' ? 'ok' : ''}` }, BACKUP_STATUS[run.status] || run.status),
          ' ', h('span', { class: 'sub' }, `${run.plan || ''} · ${new Date(run.finishedAt || run.startedAt || run.createdAt).toLocaleString()}`),
          run.message && run.status !== 'success' ? h('div', { class: 'sub' }, run.message) : null)
          : h('span', { class: 'sub' }, 'Not backed up yet.'),
          m.lastSuccessAt && run?.status !== 'success' ? h('div', { class: 'sub' }, `Last good backup: ${new Date(m.lastSuccessAt).toLocaleString()}`) : null),
        h('div', { title: why }, now)),
      why ? h('div', { class: 'sub', style: 'margin-bottom:6px' }, why) : null,
      !mine.length ? h('div', { class: 'sub', style: 'margin-bottom:6px' }, 'No backup schedule yet: "Back up now…" first asks which folders (your Users folder is filled in) and when to back up from then on.') : null,
      ...mine.map((p) => h('div', { class: 'row', style: 'justify-content:space-between;margin:6px 0;flex-wrap:nowrap' },
        h('div', {}, h('b', {}, p.name),
          h('div', { class: 'sub' }, `${when(p.schedule)} · ${p.paths.slice(0, 3).join(', ')}${p.paths.length > 3 ? ` +${p.paths.length - 3}` : ''}${p.nodeIds.length > 1 ? ` · shared with ${p.nodeIds.length - 1} other device${p.nodeIds.length > 2 ? 's' : ''}` : ''}`)),
        h('div', { class: 'row', style: 'flex-wrap:nowrap' },
          mine.length > 1 ? h('button', { class: 'sm', disabled: !!why || busy, onclick: action(async () => { await api('POST', `/api/t/${t.id}/backup/machines/${n.id}/run`, { planId: p.id }); toast(`Backup started: ${p.name}`); watchUntil = Date.now() + 10 * 60_000; setTimeout(draw, 3000); }) }, 'Run this one') : null,
          h('button', { class: 'sm', onclick: () => planModal(t, p, nodes) }, 'Edit')))),
      h('button', { class: 'sm', style: 'margin-top:4px', onclick: () => planModal(t, null, nodes, { name: `${n.name} backup`, nodeIds: [n.id] }) }, '+ New schedule for this device'),
      m.hasBackups ? h('button', { class: 'sm ghost', style: 'margin:4px 0 0 6px', onclick: () => browseModal(t, { id: n.id, name: n.name }, d.machines) }, 'Browse & restore') : null].filter(Boolean));
    // While a backup runs (or was just started), keep the status fresh.
    if (busy || Date.now() < watchUntil) { if (busy) watchUntil = Math.max(watchUntil, Date.now() + 60_000); timer = setTimeout(() => draw().catch(() => {}), 4000); }
  };
  draw().catch((e) => box.replaceChildren(h('h3', {}, 'Backup'), h('div', { class: 'err' }, e.message)));
  return box;
}

function planModal(t, p, nodes, preset) {
  const err = h('div');
  const name = h('input', { type: 'text', value: p?.name || preset?.name || '', placeholder: 'Documents and desktop' });
  const paths = h('textarea', { rows: 4, placeholder: 'C:\\Users\nD:\\Shares\\Accounting' }, (p?.paths || preset?.paths || []).join('\n'));
  const excludes = h('textarea', { rows: 3, placeholder: '*.tmp\nC:\\Users\\*\\AppData' }, (p?.excludes || ['*.tmp', '**\\AppData\\Local\\Temp']).join('\n'));
  const sch = p?.schedule || { type: 'daily', at: '02:00' };
  const kind = h('select', {}, h('option', { value: 'daily', selected: sch.type === 'daily' }, 'Daily at'), h('option', { value: 'hours', selected: sch.type === 'hours' }, 'Every … hours'));
  const at = h('input', { type: 'time', value: sch.at || '02:00' });
  const every = h('input', { type: 'number', min: 1, max: 24, value: sch.every || 4 });
  const sync = () => { at.style.display = kind.value === 'daily' ? '' : 'none'; every.style.display = kind.value === 'hours' ? '' : 'none'; };
  kind.addEventListener('change', sync);
  const rt = p?.retention || { daily: 14, weekly: 8, monthly: 12 };
  const keep = (v) => h('input', { type: 'number', min: 0, max: 366, value: v, style: 'width:80px' });
  const kd = keep(rt.daily), kw = keep(rt.weekly), km = keep(rt.monthly);
  const boxes = nodes.map((n) => h('input', { type: 'checkbox', value: n.id, checked: (p?.nodeIds || preset?.nodeIds || []).includes(n.id) }));
  const enabled = h('input', { type: 'checkbox', checked: p ? p.enabled : true });
  // What is chosen, as removable chips; the picker and the text box both edit the same list.
  const chosen = h('div', { class: 'chips' });
  const drawChosen = () => {
    const list = paths.value.split('\n').map((x) => x.trim()).filter(Boolean);
    chosen.replaceChildren(...(list.length ? list.map((x) => h('span', { class: 'chip pathchip' }, x, h('button', { type: 'button', class: 'ghost', title: 'Remove', onclick: () => {
      paths.value = list.filter((y) => y !== x).join('\n'); drawChosen(); picker.redraw();
    } }, '✕'))) : [h('span', { class: 'sub' }, 'Nothing chosen yet.')]));
  };
  const picker = folderPicker(t, nodes, () => boxes.filter((b) => b.checked).map((b) => b.value), paths, excludes, drawChosen);
  paths.addEventListener('input', () => { drawChosen(); picker.redraw(); });
  excludes.addEventListener('input', () => picker.redraw());
  drawChosen();
  const save = action(async () => {
    const body = {
      name: name.value, paths: paths.value, excludes: excludes.value, enabled: enabled.checked,
      schedule: kind.value === 'daily' ? { type: 'daily', at: at.value } : { type: 'hours', every: +every.value },
      retention: { daily: +kd.value, weekly: +kw.value, monthly: +km.value },
      nodeIds: boxes.filter((b) => b.checked).map((b) => b.value),
    };
    if (p) await api('PATCH', `/api/t/${t.id}/backup/plans/${p.id}`, body); else await api('POST', `/api/t/${t.id}/backup/plans`, body);
    if (preset?.runNow && body.nodeIds.includes(preset.runNow)) {
      try { await api('POST', `/api/t/${t.id}/backup/machines/${preset.runNow}/run`, {}); toast('Plan saved; backup started'); } catch (e) { toast(`Plan saved; not started: ${e.message}`); }
    } else toast('Plan saved');
    closeModal(); render();
  }, err);
  openModal(p ? `Edit ${p.name}` : preset?.runNow ? 'Back up now: what and when' : 'New backup plan', err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), name),
    h('div', { class: 'field' }, h('label', {}, 'Folders to back up'), chosen, h('div', { class: 'row', style: 'margin:6px 0' }, picker.openBtn), picker.panel,
      h('details', { style: 'margin-top:8px' }, h('summary', { class: 'small' }, 'Type paths instead'), paths,
        h('div', { class: 'hint' }, 'One per line, as paths on the machine. Files that are open are included (Windows snapshots).'))),
    h('div', { class: 'field' }, h('label', {}, 'Skip'), excludes, h('div', { class: 'hint' }, 'Folders you untick inside a chosen folder appear here. You can also add patterns, one per line (e.g. *.tmp).')),
    h('div', { class: 'field' }, h('label', {}, 'When'), h('div', { class: 'row' }, h('div', { style: 'width:160px' }, kind), h('div', { style: 'width:140px' }, at, every)),
      h('div', { class: 'hint' }, 'In each machine\'s own time zone. Machines that are off catch up when they come back.')),
    h('div', { class: 'field' }, h('label', {}, 'Keep'), h('div', { class: 'row' }, kd, 'daily', kw, 'weekly', km, 'monthly'),
      h('div', { class: 'hint' }, 'Older backups are removed by the server, never by the machine.')),
    h('div', { class: 'field' }, h('label', {}, 'Machines'), nodes.length ? h('div', { style: 'max-height:180px;overflow:auto' }, nodes.map((n, i) => h('label', { class: 'check' }, boxes[i], h('span', {}, n.name, h('span', { class: 'sub' }, ` · ${n.os || ''}`))))) : h('div', { class: 'sub' }, 'No machines yet.')),
    h('label', { class: 'check' }, enabled, h('span', {}, 'Plan is active')),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: save }, preset?.runNow ? 'Save and back up now' : 'Save'),
      p && h('button', { class: 'danger', onclick: action(async () => {
        if (!confirm(`Delete the plan "${p.name}"? Backups already made are kept.`)) return;
        await api('DELETE', `/api/t/${t.id}/backup/plans/${p.id}`); toast('Plan deleted'); closeModal(); render();
      }, err) }, 'Delete plan')));
  sync();
}

async function browseModal(t, m, machines) {
  const err = h('div');
  const list = h('div', { class: 'sub' }, 'Loading backups…');
  const crumbs = h('div', { class: 'row', style: 'gap:4px;margin:8px 0' });
  const restoreBox = h('div');
  openModal(`Backups of ${m.name}`, err, list);
  let snaps;
  try { snaps = await api('GET', `/api/t/${t.id}/backup/machines/${m.id}/snapshots`); } catch (e) { list.replaceChildren(h('div', { class: 'err' }, e.message)); return; }
  if (!snaps.length) { list.replaceChildren(h('div', { class: 'empty' }, 'No backups yet.')); return; }
  const pick = h('select', {}, snaps.map((s) => h('option', { value: s.id }, `${new Date(s.time).toLocaleString()}${s.plan ? ` · ${s.plan}` : ''}${s.bytes != null ? ` · ${fmtBytes(s.bytes)}` : ''}`)));
  const table = h('div', { class: 'tablewrap', style: 'max-height:50vh;overflow:auto' });
  let cur = '/';
  const targets = machines.filter((x) => !x.removed && x.available);
  function restoreForm(item) {
    const target = h('select', {}, targets.map((x) => h('option', { value: x.id, selected: x.id === m.id }, x.name)));
    const where = h('select', {}, h('option', { value: 'folder' }, 'To a folder'), h('option', { value: 'original' }, 'To the original location (overwrites changed files)'));
    const folder = h('input', { type: 'text', value: 'C:\\Restored' });
    const sync = () => {
      const same = target.value === m.id;
      where.querySelector('option[value=original]').disabled = !same;
      if (!same) where.value = 'folder';
      folder.style.display = where.value === 'folder' ? '' : 'none';
    };
    target.addEventListener('change', sync); where.addEventListener('change', sync);
    restoreBox.replaceChildren(h('div', { class: 'card', style: 'margin-top:12px' },
      h('h2', {}, `Restore ${showPath(item.path)}`),
      targets.length ? [h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Machine'), target), h('div', { class: 'field' }, h('label', {}, 'Where'), where)),
        h('div', { class: 'field' }, folder),
        h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
          await api('POST', `/api/t/${t.id}/backup/machines/${m.id}/restore`, { snapshotId: pick.value, path: item.path, isDir: item.type === 'dir', targetNodeId: target.value, targetDir: where.value === 'folder' ? folder.value : null });
          toast('Restore started — see Recent activity'); closeModal(); render();
        }, err) }, 'Start restore'), h('button', { onclick: () => restoreBox.replaceChildren() }, 'Cancel'))]
        : h('p', { class: 'muted' }, 'No machine is online to restore to. You can still download.')));
    sync();
  }
  async function show(dir) {
    cur = dir;
    restoreBox.replaceChildren();
    const parts = dir.split('/').filter(Boolean);
    crumbs.replaceChildren(h('button', { class: 'sm ghost', onclick: () => show('/') }, 'All drives'),
      ...parts.map((p, i) => [h('span', { class: 'sub' }, '›'), h('button', { class: 'sm ghost', onclick: () => show(`/${parts.slice(0, i + 1).join('/')}`) }, i === 0 && /^[A-Za-z]$/.test(p) ? `${p}:` : p)]).flat());
    table.replaceChildren(h('div', { class: 'sub', style: 'padding:12px' }, 'Loading…'));
    const r = await api('GET', `/api/t/${t.id}/backup/machines/${m.id}/snapshots/${pick.value}/ls?path=${encodeURIComponent(dir)}`);
    const dl = (it) => `/api/t/${t.id}/backup/machines/${m.id}/snapshots/${pick.value}/download?path=${encodeURIComponent(it.path)}${it.type === 'dir' ? '&dir=1' : ''}`;
    table.replaceChildren(r.items.length ? h('table', {}, h('tbody', {}, r.items.map((it) => h('tr', {},
      h('td', {}, it.type === 'dir' ? h('a', { href: '#', onclick: (e) => { e.preventDefault(); show(it.path).catch((x) => toast(x.message)); } }, `📁 ${it.name}`) : `📄 ${it.name}`),
      h('td', { class: 'sub', style: 'text-align:right' }, it.type === 'file' ? fmtBytes(it.size) : ''),
      h('td', { style: 'text-align:right;white-space:nowrap' },
        h('a', { class: 'btn sm', href: dl(it), download: '' }, it.type === 'dir' ? 'Download .zip' : 'Download'), ' ',
        h('button', { class: 'sm', onclick: () => restoreForm(it) }, 'Restore…')))))) : h('div', { class: 'empty' }, 'Empty folder.'));
  }
  pick.addEventListener('change', () => show(cur).catch((e) => toast(e.message)));
  list.replaceChildren(h('div', { class: 'field' }, h('label', {}, 'Backup from'), pick), crumbs, table, restoreBox);
  await show('/').catch((e) => list.append(h('div', { class: 'err' }, e.message)));
}

// Ticket email through Postmark (provider admins).
// Settings → Ticket statuses: rename, recolor, reorder, add and delete. Each custom status counts as a built-in one.
const ST_BASE = { open: 'Open', in_progress: 'In progress', waiting: 'Waiting on customer', resolved: 'Resolved', closed: 'Closed' };
async function ticketStatusesCard(main) {
  const d = await api('GET', '/api/tickets/statuses');
  let list = d.statuses.map((x) => ({ ...x }));
  const err = h('div');
  const tbody = h('tbody');
  const saveBtn = h('button', { class: 'primary', disabled: true }, 'Save statuses');
  const dirty = () => { saveBtn.disabled = false; };
  const draw = () => tbody.replaceChildren(...list.map((x, i) => {
    const sw = h('span', { class: `st-swatch ${x.color}` });
    const color = h('select', { class: 'sm-select', onchange: (e) => { x.color = e.target.value; sw.className = `st-swatch ${x.color}`; dirty(); } }, d.colors.map((c) => h('option', { value: c, selected: c === x.color }, c[0].toUpperCase() + c.slice(1))));
    const name = h('input', { type: 'text', value: x.label, maxlength: 40, oninput: (e) => { x.label = e.target.value; dirty(); } });
    const base = x.builtin ? h('span', { class: 'sub' }, 'Built in') : h('select', { class: 'sm-select', onchange: (e) => { x.base = e.target.value; dirty(); } }, Object.entries(ST_BASE).map(([k, l]) => h('option', { value: k, selected: k === x.base }, l)));
    const move = (dir) => { const j = i + dir; if (j < 0 || j >= list.length) return; [list[i], list[j]] = [list[j], list[i]]; dirty(); draw(); };
    return h('tr', {},
      h('td', { style: 'white-space:nowrap' }, h('button', { class: 'sm ghost', title: 'Move up', disabled: i === 0, onclick: () => move(-1) }, '↑'), h('button', { class: 'sm ghost', title: 'Move down', disabled: i === list.length - 1, onclick: () => move(1) }, '↓')),
      h('td', {}, sw, ' ', color), h('td', {}, name), h('td', {}, base),
      h('td', { class: 'sub' }, x.tickets === undefined ? 'new' : `${x.tickets} ticket${x.tickets === 1 ? '' : 's'}`),
      h('td', { style: 'text-align:right' }, x.builtin ? null : h('button', { class: 'sm danger', onclick: () => {
        if (x.tickets && !confirm(`Delete "${x.label}"? Its ${x.tickets} ticket${x.tickets === 1 ? '' : 's'} will show "${list.find((y) => y.key === x.base)?.label || ST_BASE[x.base]}" instead.`)) return;
        list.splice(i, 1); dirty(); draw();
      } }, 'Delete')));
  }));
  draw();
  saveBtn.onclick = action(async () => {
    await api('PUT', '/api/tickets/statuses', { statuses: list.map(({ key, label, color, base }) => ({ key, label, color, base })) });
    await loadTicketStatuses();
    toast('Ticket statuses saved');
    const fresh = await api('GET', '/api/tickets/statuses');
    list = fresh.statuses.map((x) => ({ ...x })); draw(); saveBtn.disabled = true;
  }, err);
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Ticket statuses'),
    h('p', { class: 'muted small' }, 'Rename, recolor and reorder statuses, and add your own. Each status you add counts as one of the five built-in ones, which decides how tickets behave: whether they are active, reopen when the customer replies, or close on their own after being resolved.'),
    err,
    h('div', { class: 'tablewrap' }, h('table', { class: 'st-table' }, h('thead', {}, h('tr', {}, ['', 'Color', 'Name', 'Counts as', 'Tickets', ''].map((x) => h('th', {}, x)))), tbody)),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { onclick: () => { list.push({ label: 'New status', color: 'purple', base: 'in_progress' }); dirty(); draw(); tbody.lastChild?.querySelector('input')?.select(); } }, '+ Add status'), h('span', { style: 'flex:1' }), saveBtn)));
}

async function ticketEmailCard(main) {
  const d = await api('GET', '/api/platform/email').catch(() => null);
  if (!d) return;
  const err = h('div');
  const from = h('input', { type: 'text', value: d.from, placeholder: 'SBS Support <support@sbsva.com>' });
  const tok = h('input', { type: 'password', autocomplete: 'off', placeholder: d.tokenSet ? 'saved; leave blank to keep' : 'Server API token from Postmark' });
  const inbound = h('input', { type: 'text', value: d.inboundAddress, placeholder: 'abc123…@inbound.postmarkapp.com' });
  const contactsOnly = h('input', { type: 'checkbox', checked: d.contactsOnly });
  main.append(h('div', { class: 'card', style: 'margin-top:22px' }, h('h2', {}, 'Ticket email (Postmark)'),
    h('p', { class: 'muted small' }, 'Customers get a receipt for each request, every reply from a technician, and a note when it is resolved; their replies land on the ticket. Emails to your support address open new tickets.'),
    d.configured ? h('div', { class: 'okbox' }, 'Email is on.') : h('div', { class: 'secret' }, 'Email is off until a Postmark token and a From address are saved.'),
    d.lastError && h('div', { class: 'err' }, `Last error: ${d.lastError}`),
    err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'From address'), from, h('div', { class: 'hint' }, 'Must be a sender signature or domain verified in Postmark.')),
      h('div', { class: 'field' }, h('label', {}, 'Postmark server token'), tok)),
    h('div', { class: 'field' }, h('label', {}, 'Postmark inbound address'), inbound, h('div', { class: 'hint' }, 'From Postmark → your server → Default Inbound Stream. Replies are addressed here so they find their ticket. Forward your support mailbox to it too.')),
    h('div', { class: 'field' }, h('label', {}, 'Inbound webhook URL (paste into Postmark → Inbound Stream → Settings)'), codeBlock(d.inboundUrl.startsWith('/') ? location.origin + d.inboundUrl : d.inboundUrl)),
    h('label', { class: 'check' }, contactsOnly, h('span', {}, h('b', {}, 'Only contacts can open tickets by email'), ' — anyone else gets a reply saying they don’t have permission to enter tickets and should contact their administrator. Replies to existing tickets still work.')),
    h('div', { class: 'row', style: 'margin-top:10px' },
      h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/platform/email', { from: from.value, inboundAddress: inbound.value, token: tok.value || undefined, contactsOnly: contactsOnly.checked }); toast('Saved'); render(); }, err) }, 'Save'),
      h('button', { onclick: action(async () => { const r = await api('POST', '/api/platform/email/test', {}); toast(`Test email sent to ${r.to}`); }, err) }, 'Send me a test email'))));
}

async function emailDomainsCard(main, t) {
  const d = await api('GET', `/api/t/${t.id}/email-domains`).catch(() => null);
  if (!d) return;
  const err = h('div');
  const input = h('input', { type: 'text', value: d.domains.join(', '), placeholder: 'acmedental.com' });
  main.append(h('div', { class: 'card', style: 'margin-top:22px' }, h('h2', {}, 'Ticket email domains'),
    h('p', { class: 'muted small' }, `Email from these domains to your support address goes to ${t.name}. While “Only contacts can open tickets by email” is on (Settings → Ticket email), the sender must also be one of ${t.name}’s contacts.`), err,
    h('div', { class: 'field' }, input),
    h('button', { class: 'primary', onclick: action(async () => { const r = await api('PUT', `/api/t/${t.id}/email-domains`, { domains: input.value }); input.value = r.domains.join(', '); toast('Saved'); }, err) }, 'Save')));
}

async function backupStorageCard(main) {
  const s = await api('GET', '/api/platform/backup-storage');
  const err = h('div');
  const f = {
    endpoint: h('input', { type: 'text', value: s.endpoint || '', placeholder: 'https://s3.us-east-005.backblazeb2.com' }),
    region: h('input', { type: 'text', value: s.region || '', placeholder: 'us-east-005' }),
    bucket: h('input', { type: 'text', value: s.bucket || '', placeholder: 'sbs-meshgate-backups' }),
    prefix: h('input', { type: 'text', value: s.prefix || '', placeholder: 'optional folder in the bucket' }),
    key: h('input', { type: 'text', value: s.accessKeyId || '', autocomplete: 'off' }),
    secret: h('input', { type: 'password', autocomplete: 'new-password', placeholder: s.configured ? 'saved — leave blank to keep' : '' }),
  };
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Backup storage (platform)'),
    h('p', { class: 'muted small' }, s.configured ? h('span', {}, h('span', { class: 'chip ok' }, 'connected'), ` ${s.endpoint} · ${s.bucket}`)
      : 'Where every customer\'s backups are stored. Use an S3-compatible service such as Backblaze B2, Wasabi or Hetzner Object Storage. Data arrives already encrypted by each machine.'),
    !s.resticOnServer && h('div', { class: 'secret' }, 'restic is not installed on this server (needed for browsing, downloads and cleanup). The hosting installer adds it.'),
    s.configured || s.localFallback ? (() => {
      const hl = s.health;
      const line = h('div', { class: `storage-health ${!hl ? '' : hl.ok ? 'ok' : 'bad'}` },
        h('span', {}, !hl ? 'Not checked yet' : hl.ok ? `✓ Storage check passed ${ago(hl.at)} (${hl.ms} ms)` : `✕ Storage check failed ${ago(hl.at)}: ${hl.error}${hl.lastOkAt ? ` · last worked ${ago(hl.lastOkAt)}` : ''}`),
        h('span', { class: 'sub' }, 'Checked every hour; a failure raises a critical alert.'),
        h('button', { class: 'sm', onclick: action(async () => { const r = await api('POST', '/api/platform/backup-storage/check', {}); toast(r.ok ? 'Storage is working' : `Storage check failed: ${r.error}`); render(); }, err) }, 'Check now'));
      const c = s.checks || {};
      return [line, h('div', { class: 'sub', style: 'margin:6px 0 12px' }, c.n ? `Backup checks: ${c.n} computer${c.n === 1 ? '' : 's'} checked${c.bad ? `, ${c.bad} with problems (see Alerts)` : ', no problems found'}. Each computer's backups are checked for damage every week.`
        : 'Each computer\'s backups are checked for damage every week (the first check runs within an hour).')];
    })() : null,
    err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Endpoint'), f.endpoint), h('div', { class: 'field' }, h('label', {}, 'Region'), f.region)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Bucket'), f.bucket), h('div', { class: 'field' }, h('label', {}, 'Folder (prefix)'), f.prefix)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Access key ID'), f.key), h('div', { class: 'field' }, h('label', {}, 'Secret access key'), f.secret)),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', '/api/platform/backup-storage', { endpoint: f.endpoint.value, region: f.region.value, bucket: f.bucket.value, prefix: f.prefix.value, accessKeyId: f.key.value, secretAccessKey: f.secret.value || undefined });
      toast('Storage connected and tested'); render();
    }, err) }, 'Save & test'), h('span', { class: 'sub' }, 'Writes, reads and deletes a small test file before saving.'))));
}

// ---------- remote desktop ----------
const RD_PORTS = { rdp: 3389, vnc: 5900, ssh: 22 };

// ---------- dashboard ----------
async function dashboardPage(main, t, admin) {
  const staff = state.me.provider?.staff && t.isProvider;
  const [prov, mon, tk] = await Promise.all([
    staff ? api('GET', '/api/provider/customers').catch(() => null) : null,
    api('GET', `/api/t/${t.id}/monitoring`).catch(() => ({ alerts: [] })),
    api('GET', `/api/t/${t.id}/tickets`).catch(() => ({ tickets: [], tech: false })),
  ]);
  const own = (mon.alerts || []).filter((a) => !a.resolvedAt).map((a) => ({ ...a, customer: t.name, tenantId: t.id, machine: a.machine || a.nodeName }));
  const alerts = [...own, ...(prov?.alerts || [])].sort((a, b) => (a.severity === 'critical') - (b.severity === 'critical') || 0).reverse();
  const devices = t.stats.nodes + (prov ? prov.customers.reduce((n, c) => n + c.machines, 0) : 0);
  const online = t.stats.online + (prov ? prov.customers.reduce((n, c) => n + c.online, 0) : 0);
  const critical = alerts.filter((a) => a.severity === 'critical').length;
  const me = state.me.user.id;
  const mine = tk.tickets.filter((x) => x.assigneeId === me || (!x.assigneeId && !!x.group && (tk.myGroups || []).includes(x.group))), unassigned = tk.tickets.filter((x) => !x.assigneeId && !x.group); // a ticket given to a group is someone's
  main.append(header('Dashboard', staff ? `Everything you manage, at a glance: ${t.name} and ${prov?.customers.length || 0} customer${prov?.customers.length === 1 ? '' : 's'}.` : t.name));
  const stat = (label, n, cls, href) => h('a', { class: `stat ${cls || ''}`, href, style: 'text-decoration:none;color:inherit' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, label));
  main.append(h('div', { class: 'stats' },
    stat('Critical alerts', critical, critical ? 'bad' : '', `#/t/${t.id}/${staff ? 'alerts' : 'monitoring'}`),
    stat(tk.tech ? 'Unassigned tickets' : 'Open tickets', tk.tech ? unassigned.length : tk.tickets.length, tk.tech && unassigned.length ? 'warn' : '', `#/t/${t.id}/tickets`),
    stat('Devices online', `${online} / ${devices}`, '', `#/t/${t.id}/${staff ? 'devices' : 'machines'}`),
    staff ? stat('Customers', prov?.customers.length || 0, '', `#/t/${t.id}/customers`) : stat('Portal users', t.stats.members, '', `#/t/${t.id}/contacts`)));
  const list = (title, rows, empty, more) => h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h2', { style: 'margin:0' }, title), more),
    rows.length ? h('div', { class: 'dlist' }, rows) : h('p', { class: 'muted small', style: 'margin:0' }, empty));
  main.append(h('div', { class: 'grid2' },
    list('Needs attention', alerts.slice(0, 8).map((a) => h('a', { class: 'drow', href: `#/t/${a.tenantId}/monitoring` }, sevChip(a.severity),
      h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, a.machine), h('div', { class: 'sub' }, [staff && a.customer, a.message].filter(Boolean).join(' · '))), h('span', { class: 'sub' }, ago(a.openedAt)))),
    'Nothing needs attention. 🎉', alerts.length > 8 && h('a', { href: `#/t/${t.id}/${staff ? 'customers' : 'monitoring'}`, class: 'small' }, `All ${alerts.length}`)),
    list(tk.tech ? 'My tickets and unassigned' : 'Your tickets', [...mine, ...unassigned.filter((x) => !mine.includes(x)), ...(tk.tech ? [] : tk.tickets)].slice(0, 8).map((x) => h('a', { class: 'drow', href: '#', onclick: (e) => { e.preventDefault(); ticketModal(x.id); } },
      prioChip(x.priority), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, `#${x.number} ${x.subject}`), h('div', { class: 'sub' }, [x.customer !== t.name && x.customer, x.assignee || 'Unassigned'].filter(Boolean).join(' · '))), h('span', { class: 'sub' }, ago(x.updatedAt)))),
    'No open tickets.', h('a', { href: `#/t/${t.id}/tickets`, class: 'small' }, 'All tickets'))));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// ---------- one customer's dashboard (the Overview tab) ----------
async function customerOverviewPage(main, t, admin) {
  const staff = isStaff();
  if (!staff) return customerHome(main, t, admin);
  const [mon, tk, nodes, bk, bill] = await Promise.all([
    api('GET', `/api/t/${t.id}/monitoring`).catch(() => ({ alerts: [] })),
    api('GET', `/api/t/${t.id}/tickets`).catch(() => ({ tickets: [], tech: false })),
    api('GET', `/api/t/${t.id}/nodes`).catch(() => []),
    admin ? api('GET', `/api/t/${t.id}/backup`).catch(() => null) : null,
    staff && !t.isProvider ? api('GET', '/api/billing').catch(() => null) : null,
  ]);
  const alerts = (mon.alerts || []).filter((a) => !a.resolvedAt);
  const critical = alerts.filter((a) => a.severity === 'critical').length;
  const open = tk.tickets.filter((x) => !['resolved', 'closed'].includes(x.status));
  const offline = nodes.filter((n) => n.managed && !n.online && !n.disabled);
  const bkm = (bk?.machines || []).filter((m) => !m.removed);
  const bkBad = bkm.filter((m) => m.state === 'failure'), bkOk = bkm.filter((m) => m.state === 'ok' || m.state === 'running');
  if (!staff) main.append(header('Dashboard', t.name));
  const stat = (label, n, cls, href, sub) => h('a', { class: `stat ${cls || ''}`, href, style: 'text-decoration:none;color:inherit' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, label), sub ? h('div', { class: 'sub' }, sub) : null);
  main.append(h('div', { class: 'stats' },
    stat('Devices online', `${t.stats.online} / ${t.stats.nodes}`, offline.length ? 'warn' : '', `#/t/${t.id}/machines`, offline.length ? `${offline.length} offline` : 'all reachable'),
    stat('Open alerts', alerts.length, critical ? 'bad' : alerts.length ? 'warn' : '', `#/t/${t.id}/monitoring`, critical ? `${critical} critical` : alerts.length ? 'warnings only' : 'healthy'),
    stat('Open tickets', open.length, open.some((x) => x.priority === 'urgent') ? 'bad' : '', `#/t/${t.id}/tickets`, `${open.filter((x) => !x.assigneeId).length} unassigned`),
    bk ? stat('Backups', `${bkOk.length} / ${bkm.length}`, bkBad.length ? 'bad' : '', `#/t/${t.id}/backup`, bkBad.length ? `${bkBad.length} failing` : !bkm.length ? 'no computers' : bkOk.length === bkm.length ? 'all protected' : `${bkm.length - bkOk.length} not protected`) : null));
  const list = (title, rows, empty, more) => h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h2', { style: 'margin:0' }, title), more || null),
    rows.length ? h('div', { class: 'dlist' }, rows) : h('p', { class: 'muted small', style: 'margin:0' }, empty));
  const attention = [
    ...alerts.map((a) => ({ n: nodes.find((x) => x.id === a.nodeId) || { name: a.nodeName || a.machine, id: a.nodeId }, why: a.message, sev: a.severity })),
    ...offline.filter((n) => !alerts.some((a) => a.nodeId === n.id)).map((n) => ({ n, why: 'Offline' })),
    ...bkBad.filter((m) => !alerts.some((a) => a.nodeId === m.id)).map((m) => ({ n: nodes.find((x) => x.id === m.id) || m, why: `Backup failed: ${m.last?.message || ''}` })),
  ];
  main.append(h('div', { class: 'grid2' },
    list('Needs attention', attention.slice(0, 8).map((x) => h('a', { class: 'drow', href: `#/t/${t.id}/device/${x.n.id}` },
      x.sev ? sevChip(x.sev) : h('span', { class: 'chip warn' }, x.why === 'Offline' ? 'offline' : 'backup'),
      h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, x.n.name), h('div', { class: 'sub' }, x.why)),
      h('span', { class: 'sub' }, x.n.online ? 'online' : x.n.lastSeen ? ago(x.n.lastSeen) : ''))),
      'Nothing needs attention. 🎉', attention.length > 8 ? h('a', { href: `#/t/${t.id}/monitoring`, class: 'small' }, `All ${attention.length}`) : null),
    list('Open tickets', open.slice(0, 8).map((x) => h('a', { class: 'drow', href: `#/t/${t.id}/tickets`, onclick: (e) => { e.preventDefault(); ticketModal(x.id); } },
      prioChip(x.priority), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, `#${x.number} ${x.subject}`), h('div', { class: 'sub' }, [x.requester?.name || x.requester?.email, x.assignee || 'unassigned'].filter(Boolean).join(' · '))),
      h('span', { class: 'sub' }, ago(x.updatedAt)))),
    'No open tickets.', h('a', { href: `#/t/${t.id}/newticket`, class: 'small' }, '+ New ticket'))));
  if (staff) {
    const cov = await api('GET', `/api/t/${t.id}/coverage`).catch(() => null);
    if (cov) {
      const live = cov.contracts.filter((c) => c.state === 'active' || c.state === 'upcoming');
      main.append(h('div', { class: 'card', style: 'margin-top:18px' },
        h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h2', { style: 'margin:0' }, 'Contract & SLA'),
          isSysAdmin() ? h('a', { class: 'small', href: `#/t/${state.me.provider.id}/contracts`, onclick: () => { slaPageUI.tab = 'contracts'; slaPageUI.customer = t.id; } }, 'Manage') : null),
        live.length ? h('div', { class: 'dlist' }, live.map((c) => h('div', { class: 'drow' },
          h('span', { class: `chip ${c.expiringSoon ? 'warn' : CT_STATE[c.state][0]}` }, c.expiringSoon ? `Ends in ${c.daysLeft}d` : CT_STATE[c.state][1]),
          h('div', { style: 'min-width:0;flex:1' }, h('div', { class: 'name' }, c.name), h('div', { class: 'sub' }, `${c.typeLabel} · ${fmtDay(c.termStart)} – ${c.termEnd ? fmtDay(c.termEnd) : 'ongoing'}${c.autoRenew ? ' · auto-renews' : ''}`)),
          hoursCell(c))))
          : h('p', { class: 'muted small' }, 'No contract.', isSysAdmin() ? ' Add one under Admin → SLAs & Contracts.' : ''),
        cov.sla ? h('div', { class: 'sub', style: 'margin-top:10px' }, h('b', {}, `SLA: ${cov.sla.name}`), ` (${calText(cov.sla.calendar)}) · `,
          SLA_PRIO.map(([k, l]) => `${l} ${showDur(cov.sla.targets[k]?.response) || '—'} / ${showDur(cov.sla.targets[k]?.resolution) || '—'}`).join(' · '), h('span', {}, ' (response / resolution)')) : null));
    }
  }
  const thisBill = bill?.customers?.find((c) => c.id === t.id);
  main.append(h('div', { style: 'margin-top:18px' },
    thisBill ? h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h2', { style: 'margin:0' }, `This month so far`), h('a', { class: 'small', href: `#/t/${state.me.provider.id}/billing` }, 'Billing')),
      thisBill.lines.length ? h('table', { class: 'mini' }, h('tbody', {}, thisBill.lines.map((l) => h('tr', {}, h('td', {}, l.label), h('td', { class: 'sub' }, `${l.quantity} ${l.unit}${l.quantity === 1 ? '' : 's'} × ${l.price}`), h('td', { style: 'text-align:right' }, l.amount.toFixed(2)))),
        h('tr', {}, h('td', { colspan: 2 }, h('b', {}, 'Total')), h('td', { style: 'text-align:right' }, h('b', {}, `${thisBill.total.toFixed(2)} ${bill.currency}`))))) : h('p', { class: 'muted small' }, 'Nothing billed yet this month.'))
      : list('Recent alerts', (mon.alerts || []).slice(0, 8).map((a) => h('div', { class: 'drow' }, sevChip(a.severity), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, a.nodeName || a.machine), h('div', { class: 'sub' }, a.message)), h('span', { class: 'sub' }, a.resolvedAt ? 'resolved' : ago(a.openedAt)))), 'No alerts.')));
  main.append(customFieldsCard('customer', t.id, 'More about this customer'));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// ---------- A customer's home page (their own sign-in) ----------
async function customerHome(main, t, admin) {
  const [tk, nodes, mon] = await Promise.all([
    api('GET', `/api/t/${t.id}/tickets?status=all`).catch(() => ({ tickets: [] })),
    api('GET', `/api/t/${t.id}/nodes`).catch(() => []),
    admin ? api('GET', `/api/t/${t.id}/monitoring`).catch(() => ({ alerts: [] })) : null,
  ]);
  const sup = t.support || {}, provName = sup.name || t.managedBy || 'your IT team';
  const first = (state.me.user.name || '').trim().split(/\s+/)[0];
  const hr = new Date().getHours();
  const hello = `${hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening'}${first ? `, ${first}` : ''}`;
  const open = tk.tickets.filter((x) => !['resolved', 'closed'].includes(x.baseStatus || x.status));
  const done = tk.tickets.filter((x) => ['resolved', 'closed'].includes(x.baseStatus || x.status)).sort((a, b) => b.updatedAt - a.updatedAt);
  const mine = nodes.filter((n) => n.managed !== false && !n.disabled);
  const offline = mine.filter((n) => !n.online);
  const alerts = (mon?.alerts || []).filter((a) => !a.resolvedAt);
  const openTicket = (x) => go(`#/t/${t.id}/ticket/${x.id}`);

  // Hero: greeting, the welcome message and the ways to get help.
  main.append(h('section', { class: 'ph-hero' },
    h('div', { class: 'ph-hello' },
      h('h1', {}, hello),
      h('p', {}, sup.welcome || `Need a hand? ${provName} is here to help. Tell us what is going on and we will take it from there.`)),
    h('div', { class: 'ph-ways' },
      h('button', { class: 'ph-way primary ph-way-wide', onclick: () => go(`#/t/${t.id}/newticket`) }, h('span', { class: 'ph-way-ic' }, '✚'), h('span', {}, h('b', {}, 'Request Support'), h('small', {}, 'Tell us what\'s going on'))),
      sup.phone ? h('a', { class: 'ph-way', href: `tel:${sup.phone.replace(/[^+\d]/g, '')}` }, h('span', { class: 'ph-way-ic' }, '☎'), h('span', {}, h('b', {}, sup.phone), h('small', {}, 'Call us'))) : null,
      sup.email ? h('a', { class: 'ph-way', href: `mailto:${sup.email}` }, h('span', { class: 'ph-way-ic' }, '✉'), h('span', {}, h('b', {}, 'Email us'), h('small', {}, sup.email))) : null,
    )));

  // At a glance (administrators): how things are going across the organization.
  if (admin) {
    const crit = alerts.filter((a) => a.severity === 'critical').length;
    const glance = (n, label, sub, cls, href) => h('a', { class: `ph-glance ${cls}`, href }, h('div', { class: 'n' }, n), h('div', {}, h('b', {}, label), h('div', { class: 'sub' }, sub)));
    main.append(h('div', { class: 'ph-glances' },
      glance(`${mine.length - offline.length}/${mine.length}`, 'Devices online', offline.length ? `${offline.length} offline` : mine.length ? 'All reachable' : 'None yet', offline.length ? 'warn' : 'ok', `#/t/${t.id}/machines`),
      glance(open.length, 'Open tickets', open.length ? `${open.filter((x) => (x.baseStatus || x.status) === 'waiting').length} waiting on you` : 'All caught up', open.length ? '' : 'ok', `#/t/${t.id}/tickets`),
      glance(alerts.length, 'Open alerts', crit ? `${crit} critical — we are on it` : alerts.length ? 'Warnings only' : 'Everything healthy', crit ? 'bad' : alerts.length ? 'warn' : 'ok', `#/t/${t.id}/monitoring`)));
  }

  const card = (title, more, ...kids) => h('div', { class: 'card ph-card' }, h('div', { class: 'ph-card-head' }, h('h2', {}, title), more || null), ...kids);
  // Tickets: open first (what is waiting on you stands out), then the last few closed.
  const tRow = (x) => {
    const waiting = (x.baseStatus || x.status) === 'waiting';
    return h('a', { class: `ph-row ${waiting ? 'waiting' : ''}`, href: `#/t/${t.id}/ticket/${x.id}`, onclick: (e) => { e.preventDefault(); openTicket(x); } },
      h('div', { style: 'min-width:0;flex:1' }, h('div', { class: 'name' }, x.subject), h('div', { class: 'sub' }, `#${x.number} · ${x.lastReply ? `${x.lastReply.by} replied ${ago(x.lastReply.at)}` : `opened ${ago(x.createdAt)}`}${admin && x.requester?.name ? ` · ${x.requester.name}` : ''}`)),
      waiting ? h('span', { class: 'chip warn' }, 'Waiting on you') : statusChip(x.status));
  };
  const tickets = card(admin ? 'Tickets' : 'Your tickets', h('a', { class: 'small', href: `#/t/${t.id}/tickets` }, 'View all'),
    open.length ? h('div', { class: 'ph-list' }, open.slice(0, 6).map(tRow))
      : h('div', { class: 'ph-empty' }, h('div', { class: 'ph-empty-ic' }, '✓'), h('div', {}, h('b', {}, 'No open tickets'), h('div', { class: 'sub' }, 'If something is not working, ', h('a', { href: `#/t/${t.id}/newticket` }, 'let us know'), '.'))),
    done.length ? h('details', { class: 'ph-done' }, h('summary', {}, `Recently closed (${Math.min(done.length, 5)})`), h('div', { class: 'ph-list' }, done.slice(0, 5).map(tRow))) : null);

  // Devices: online first.
  const sorted = [...mine].sort((a, b) => (b.online - a.online) || a.name.localeCompare(b.name));
  const devices = card('Devices', h('a', { class: 'small', href: `#/t/${t.id}/machines` }, 'View all'),
    sorted.length ? h('div', { class: 'ph-list' }, sorted.slice(0, 6).map((n) => h('a', { class: 'ph-row', href: `#/t/${t.id}/machines` },
      h('span', { class: `ph-dot ${n.online ? 'on' : ''}` }),
      h('div', { style: 'min-width:0;flex:1' }, h('div', { class: 'name' }, n.name), h('div', { class: 'sub' }, [n.os, n.online ? 'Online' : n.lastSeen ? `Last seen ${ago(n.lastSeen)}` : 'Not connected yet'].filter(Boolean).join(' · '))),
      alerts.some((a) => a.nodeId === n.id) ? h('span', { class: 'chip warn' }, 'Alert') : null)),
      sorted.length > 6 ? h('a', { class: 'small', href: `#/t/${t.id}/machines` }, `+ ${sorted.length - 6} more`) : null)
      : h('div', { class: 'ph-empty' }, h('div', { class: 'ph-empty-ic' }, '🖥'), h('div', {}, h('b', {}, 'No devices yet'), h('div', { class: 'sub' }, `${provName} will add your computers.`))));

  main.append(h('div', { class: 'ph-col' }, tickets, devices));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 60_000);
}

// ---------- every customer's devices (provider staff) ----------
const devUI = { q: '', customer: '', status: '' };
// Patches column: how many updates are waiting, red when security or critical ones are among them.
function devPatchCell(x) {
  if (!x.patches) return h('span', { class: 'sub', title: 'Not scanned (Windows devices with the agent are scanned by Patch Management)' }, '—');
  const n = x.patches.os + x.patches.apps;
  if (!n) return h('span', { class: 'sub' }, 'Up to date');
  const parts = [x.patches.os && `${x.patches.os} Windows`, x.patches.apps && `${x.patches.apps} app`].filter(Boolean).join(', ');
  return h('a', { href: '#', onclick: (e) => { e.preventDefault(); e.stopPropagation(); patchDeviceModal(x); }, title: `${parts} update${n === 1 ? '' : 's'}${x.patches.urgent ? `, ${x.patches.urgent} security/critical` : ''} · scanned ${ago(x.patches.scannedAt)}` },
    h('span', { class: `chip ${x.patches.urgent ? 'bad' : 'warn'}` }, String(n)));
}
// Sortable table headers: click to sort by that column, click again to reverse.
// cols: [label, key or null, natural: 1 smallest first / -1 largest first]; ui.sort = { key, dir: 1 | -1 } (1 = natural).
// The arrow shows the real direction: ▲ smallest / oldest / A first, ▼ largest / newest / Z first.
function sortHead(cols, ui, redraw) {
  return h('tr', {}, cols.map(([label, key, natural = 1]) => {
    if (!key) return h('th', {}, label);
    const on = ui.sort?.key === key, up = on && ui.sort.dir * natural > 0;
    return h('th', { class: `sortable ${on ? 'on' : ''}`, title: `Sort by ${label.toLowerCase()}`, 'aria-sort': on ? (up ? 'ascending' : 'descending') : 'none',
      onclick: () => { ui.sort = on ? { key, dir: -ui.sort.dir } : { key, dir: 1 }; redraw(); } },
      label, h('span', { class: 'sort-arrow' }, on ? (up ? '▲' : '▼') : '↕'));
  }));
}
// Compare for sorting: numbers and dates as numbers, text case-blind, and empty values always last.
function sortBy(list, get, dir) {
  const val = (x) => { const v = get(x); return v === '' || v === undefined ? null : v; };
  return [...list].sort((a, b) => {
    const x = val(a), y = val(b);
    if (x === null && y === null) return 0;
    if (x === null) return 1;
    if (y === null) return -1;
    const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: 'base' });
    return c * dir;
  });
}
const ipNum = (ip) => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(ip || ''); return m ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : null; };
const verNum = (v) => { const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v || ''); return m ? +m[1] * 1e6 + +m[2] * 1e3 + +m[3] : null; };
// Devices page: what each column sorts by. Busiest or newest first when you click once, where that is what you want.
const DEV_SORT = {
  name: [(x) => x.name, 1], customer: [(x) => x.customer, 1],
  services: [(x) => Object.values(x.features || {}).filter(Boolean).length, -1],
  ip: [(x) => ipNum(x.lanIps?.[0] || x.ip), 1], agent: [(x) => (x.managed ? verNum(x.agentVersion) ?? 0 : null), -1],
  lastUser: [(x) => (x.lastUser ? (x.lastUser.signedIn ? Date.now() + 1 : x.lastUser.at || 0) : null), -1],
  alerts: [(x) => (x.criticalCount || null), -1],
  warnings: [(x) => (x.warnings || null), -1],
  patches: [(x) => (x.patches ? x.patches.os + x.patches.apps || null : null), -1],
  reboot: [(x) => (x.rebootPending ? 1 : null), -1],
  lastSeen: [(x) => (x.online ? Date.now() + 1 : x.lastSeen || null), -1],
};
// The Devices page: every customer's devices, or one customer's (its Devices tab, for technicians: `only`).
async function allDevicesPage(main, t, only = null) {
  if (!only?.t) only = null; // called as a page, the third argument is the admin flag
  const d = await api('GET', '/api/provider/devices');
  if (isPhone() && !only) return phoneDevices(main, t, d);
  let nodes = new Map(); // one customer: its devices as the customer page knows them (for switching services)
  if (only) {
    d.devices = d.devices.filter((x) => x.tenantId === only.t.id);
    nodes = new Map((await api('GET', `/api/t/${only.t.id}/nodes`)).map((n) => [n.id, n]));
  }
  const customers = [...new Map(d.devices.map((x) => [x.tenantId, x.customer])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const q = h('input', { type: 'search', placeholder: 'Search name, IP, OS…', value: devUI.q, style: 'max-width:260px' });
  const cust = h('select', { style: only ? 'display:none' : 'width:auto' }, h('option', { value: '' }, 'All customers'), customers.map(([id, name]) => h('option', { value: id, selected: !only && id === devUI.customer }, name)));
  const st = h('select', { style: 'width:auto' }, [['', 'Any status'], ['online', 'Online'], ['offline', 'Offline'], ['alerts', 'With alerts'], ['patches', 'Patches available'], ['reboot', 'Reboot pending'], ['unmanaged', 'Not managed'], ['nogent', 'No agent']].map(([v, l]) => h('option', { value: v, selected: v === devUI.status }, l)));
  const wrap = h('div', { class: 'tablewrap' });
  const online = d.devices.filter((x) => x.online).length;
  // Totals: devices, then how many have each service (for the chosen customer, or everyone).
  const totals = h('div', { class: 'stats dev-stats' });
  if (only) main.append(header('Devices', `${only.t.name}: ${d.devices.length} device${d.devices.length === 1 ? '' : 's'} · ${online} online.${only.t.canChangeServices ? ' Click a service icon to switch it for one device; each one switched on is billed.' : ''}`, q, st, h('button', { class: 'primary', onclick: () => go(`#/t/${only.t.id}/add`) }, '+ Add device')), totals, wrap);
  else main.append(header('Devices', `${d.devices.length} devices across ${customers.length} organization${customers.length === 1 ? '' : 's'} · ${online} online.`, q, cust, st), totals, wrap);
  const drawTotals = () => {
    const pool = d.devices.filter((x) => !cust.value || x.tenantId === cust.value);
    const tile = (n, label, ico, sub, title) => h('div', { class: 'stat dev-stat', title: title || '' }, h('div', { class: 'dev-stat-top' }, ico ? h('span', { class: 'svci on dev-stat-ico' }, ico) : null, h('div', { class: 'n' }, String(n))), h('div', { class: 'l' }, label), sub ? h('div', { class: 'sub' }, sub) : null);
    totals.replaceChildren(
      tile(pool.length, 'Devices', null, `${pool.filter((x) => x.online).length} online`),
      ...d.services.map((sv) => {
        const n = pool.filter((x) => x.features[sv.key]).length;
        return tile(n, sv.label, serviceIcon(sv), pool.length ? `${Math.round((100 * n) / pool.length)}% of devices` : '', `${n} of ${pool.length} devices have ${sv.label}`);
      }));
  };
  const draw = () => {
    devUI.q = q.value; if (!only) devUI.customer = cust.value; devUI.status = st.value;
    drawTotals();
    const s = q.value.trim().toLowerCase();
    const list = d.devices.filter((x) => (!cust.value || x.tenantId === cust.value)
      && (!st.value || (st.value === 'online' ? x.online : st.value === 'offline' ? !x.online && x.managed : st.value === 'alerts' ? x.alerts > 0
        : st.value === 'patches' ? x.patches && x.patches.os + x.patches.apps > 0 : st.value === 'reboot' ? x.rebootPending : st.value === 'unmanaged' ? x.unmanaged : !x.managed))
      && (!s || [x.name, x.hostname, x.ip, x.os, x.customer, x.lastUser?.user].join(' ').toLowerCase().includes(s)));
    // First click on a column sorts the way you'd want (A to Z for names, most first for counts and times).
    const sk = devUI.sort && DEV_SORT[devUI.sort.key];
    const rows = sk ? sortBy(list, sk[0], devUI.sort.dir * sk[1]) : list;
    wrap.replaceChildren(list.length ? h('table', { class: 'devtable' },
      h('thead', {}, sortHead([['Device', 'name'], ...(only ? [] : [['Customer', 'customer']]), ['Services', 'services'], ['IP', 'ip'], ['Agent', 'agent'], ['Last logged in', 'lastUser'], ['Alerts', 'alerts'], ['Warnings', 'warnings'], ['Patches', 'patches'], ['Reboot', 'reboot'], ['Last seen', 'lastSeen'], ['', null]].map(([l, k]) => [l, k, k ? DEV_SORT[k][1] : 1]), devUI, draw)),
      h('tbody', {}, rows.map((x) => h('tr', { class: 'click', onclick: () => go(`#/t/${x.tenantId}/device/${x.id}`) },
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${x.online ? 'on' : ''}` }), x.name, x.unmanaged ? h('span', { class: 'chip', style: 'margin-left:6px', title: 'No patches, monitoring, alerts or automations' }, 'not managed') : null),
          h('div', { class: 'sub' }, [x.os, x.disabled && 'disabled'].filter(Boolean).join(' · '))),
        only ? null : h('td', {}, h('a', { href: `#/t/${x.tenantId}/overview`, onclick: (e) => e.stopPropagation() }, x.customer)),
        h('td', {}, only && nodes.get(x.id) ? featurePills(only.t, nodes.get(x.id), only.admin, () => render())
          : h('span', { class: 'svcs' }, d.services.filter((sv) => x.features[sv.key]).map((sv) => h('span', { class: 'svci on', title: sv.label }, serviceIcon(sv))))),
        h('td', { class: 'mono sub', title: [x.lanIps?.length ? `On its network: ${x.lanIps.join(', ')}` : '', x.publicIp ? `Internet (public): ${x.publicIp}` : '', x.ip ? `Beacon VPN: ${x.ip} (each customer is its own private network, so the same VPN address at different customers is fine)` : ''].filter(Boolean).join('\n') },
          x.lanIps?.length ? [h('div', { style: 'color:var(--text)' }, x.lanIps[0]), x.ip ? h('div', { style: 'font-size:11.5px' }, `VPN ${x.ip}`) : null] : x.ip || ''),
        h('td', { class: 'sub' }, x.managed ? x.agentVersion || '?' : 'no agent'),
        h('td', {}, x.lastUser ? [h('div', {}, x.lastUser.user), h('div', { class: 'sub' }, x.lastUser.signedIn ? 'signed in now' : ago(x.lastUser.at))]
          : h('span', { class: 'sub', title: x.managed ? 'Not reported yet (needs agent 1.3.3)' : 'No agent' }, '—')),
        h('td', {}, x.criticalCount ? h('span', { class: 'chip bad', title: 'Critical alerts' }, String(x.criticalCount)) : h('span', { class: 'sub' }, '—')),
        h('td', {}, x.warnings ? h('span', { class: 'chip warn', title: 'Warnings (open alerts that are not critical: disk filling up, network scan found new devices, antivirus out of date…)' }, String(x.warnings)) : h('span', { class: 'sub' }, '—')),
        h('td', {}, devPatchCell(x)),
        h('td', {}, x.rebootPending ? h('span', { class: 'chip warn', title: 'Windows is waiting for a restart to finish installing updates' }, 'Pending') : h('span', { class: 'sub' }, '—')),
        h('td', { class: 'sub' }, x.online ? 'Online' : x.lastSeen ? ago(x.lastSeen) : 'never'),
        h('td', { style: 'text-align:right' }, x.managed && !x.disabled ? h('button', { class: 'sm', title: 'Software, scripts, services, task manager, command prompt, PowerShell, files, event viewer, registry, Webroot, restart and shut down', onclick: (e) => { e.stopPropagation(); deviceActions(x); } }, 'Actions ▾') : null)))))
      : h('div', { class: 'empty' }, d.devices.length ? 'No devices match.' : only ? h('div', {}, h('p', {}, 'No devices yet.'), h('button', { class: 'primary', onclick: () => go(`#/t/${only.t.id}/add`) }, 'Add the first device')) : 'No devices yet. Download a customer\'s installer from Customers.'));
  };
  for (const el of [q, cust, st]) el.addEventListener(el === q ? 'input' : 'change', draw);
  draw();
  if (only) state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// Forward an alert by email: the customer's contacts and/or typed addresses.
async function forwardAlertModal(tid, customer, a) {
  const err = h('div');
  const d = await api('GET', `/api/t/${tid}/contacts`).catch(() => ({ contacts: [] }));
  const people = d.contacts.filter((c) => c.email);
  const boxes = new Map();
  let q = '';
  const listEl = h('div', { class: 'tp-list fwd-list' });
  const fill = () => listEl.replaceChildren(...(people.filter((c) => !q || `${c.name} ${c.email} ${c.title || ''}`.toLowerCase().includes(q)).map((c) => {
    const box = boxes.get(c.email) || h('input', { type: 'checkbox', value: c.email });
    boxes.set(c.email, box);
    return h('label', { class: 'tp-row fwd-row' }, box, h('span', { style: 'flex:1;min-width:0' }, h('b', {}, c.name || c.email), c.primary ? h('span', { class: 'chip ok', style: 'margin-left:6px' }, 'primary') : null,
      h('div', { class: 'sub' }, [c.email, c.title].filter(Boolean).join(' · '))));
  })));
  fill();
  const search = h('input', { type: 'search', placeholder: `Search ${people.length} contacts` });
  search.addEventListener('input', () => { q = search.value.toLowerCase(); fill(); });
  const other = h('input', { type: 'text', placeholder: 'name@example.com, another@example.com' });
  const note = h('textarea', { rows: 3, placeholder: 'Optional: a note at the top of the email' });
  const prev = h('div', { class: 'fwd-prev' });
  let pt = null;
  const preview = () => { clearTimeout(pt); pt = setTimeout(async () => {
    try {
      const r = await api('POST', `/api/t/${tid}/alerts/${a.id}/forward`, { to: [], note: note.value, preview: true, draft: true });
      const frame = h('iframe', { sandbox: '', style: 'width:100%;height:360px;border:1px solid var(--line);border-radius:8px;background:#f5f7fa' });
      frame.srcdoc = r.html || `<pre style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;white-space:pre-wrap;padding:14px 16px;margin:0;background:#fff">${r.text.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]))}</pre>`;
      prev.replaceChildren(h('div', { class: 'sub', style: 'margin-bottom:6px' }, h('b', {}, 'Subject: '), r.subject, r.draft ? ' · opens in your email program as plain text (ticket email is off)' : ''), frame);
    } catch (e) { prev.replaceChildren(h('div', { class: 'err' }, e.message)); }
  }, 300); };
  note.addEventListener('input', preview);
  preview();
  const send = action(async () => {
    const to = [...[...boxes.values()].filter((b) => b.checked).map((b) => b.value), ...other.value.split(/[,;\s]+/).filter(Boolean)];
    const r = await api('POST', `/api/t/${tid}/alerts/${a.id}/forward`, { to, note: note.value, draft: true });
    closeModal();
    if (r.draft) { // email isn't set up here: open their own email program, filled in
      location.href = `mailto:${r.to.map(encodeURIComponent).join(',')}?subject=${encodeURIComponent(r.subject)}&body=${encodeURIComponent(r.text)}`;
      return toast('Opening your email program with the alert filled in');
    }
    toast(`Alert sent to ${r.sent.join(', ')}${r.failed.length ? ` · couldn't send to ${r.failed.join(', ')}` : ''}`);
  }, err);
  openModal('Forward alert',
    h('div', { class: 'fwd-alert' }, h('span', { class: `chip ${a.severity === 'critical' ? 'bad' : 'warn'}` }, a.severity === 'critical' ? 'Critical' : 'Warning'), ' ', h('b', {}, a.message),
      h('div', { class: 'sub' }, `${a.nodeName || ''}${a.nodeName ? ' · ' : ''}${customer}`)),
    err,
    h('div', { class: 'field' }, h('label', {}, `${customer} contacts`),
      people.length ? [people.length > 6 ? search : null, listEl] : h('div', { class: 'sub' }, 'This customer has no contacts with an email address yet.')),
    h('div', { class: 'field' }, h('label', {}, 'Other email addresses'), other, h('div', { class: 'hint' }, 'Separate several with commas.')),
    h('div', { class: 'field' }, h('label', {}, 'Note'), note),
    h('details', { class: 'fwd-details' }, h('summary', {}, 'Preview the email'), prev),
    h('div', { class: 'row', style: 'justify-content:flex-end;margin-top:10px' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: send }, 'Send')));
}

// ---------- every open alert (provider staff) ----------
const alUI = { customer: '', sev: '' };
async function allAlertsPage(main, t) {
  const d = await api('GET', '/api/provider/alerts');
  if (isPhone()) return phoneAlerts(main, t, d);
  const customers = [...new Map(d.alerts.map((x) => [x.tenantId, x.customer])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const cust = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'All customers'), customers.map(([id, name]) => h('option', { value: id, selected: id === alUI.customer }, name)));
  const sev = h('select', { style: 'width:auto' }, [['', 'All severities'], ['critical', 'Critical'], ['warning', 'Warning']].map(([v, l]) => h('option', { value: v, selected: v === alUI.sev }, l)));
  const crit = d.alerts.filter((a) => a.severity === 'critical').length;
  main.append(header('Alerts', `${d.alerts.length} open alert${d.alerts.length === 1 ? '' : 's'}${crit ? `, ${crit} critical` : ''}, across every customer.`, cust, sev));
  const wrap = h('div', { class: 'tablewrap' });
  main.append(wrap);
  const act = (a, what) => action(async () => { await api('POST', `/api/t/${a.tenantId}/alerts/${a.id}/${what}`); toast(what === 'ack' ? 'Acknowledged' : 'Resolved'); render(); });
  const draw = () => {
    alUI.customer = cust.value; alUI.sev = sev.value;
    const list = d.alerts.filter((a) => (!cust.value || a.tenantId === cust.value) && (!sev.value || a.severity === sev.value));
    wrap.replaceChildren(list.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['Severity', 'Customer', 'Device', 'Problem', 'Since', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((a) => h('tr', {},
        h('td', {}, sevChip(a.severity)),
        h('td', {}, h('a', { href: `#/t/${a.tenantId}/overview` }, a.customer)),
        h('td', {}, a.nodeId ? h('a', { href: `#/t/${a.tenantId}/device/${a.nodeId}` }, a.machine) : a.machine),
        h('td', {}, a.message, a.ackedBy ? h('div', { class: 'sub' }, `Acknowledged by ${a.ackedBy}`) : null),
        h('td', { class: 'sub' }, ago(a.openedAt)),
        h('td', { style: 'white-space:nowrap;text-align:right' },
          !a.ackedBy && h('button', { class: 'sm', onclick: act(a, 'ack') }, 'Acknowledge'),
          h('button', { class: 'sm', style: 'margin-left:6px', onclick: act(a, 'resolve') }, 'Resolve'),
          h('button', { class: 'sm ghost', style: 'margin-left:6px', title: 'Turn this alert into a ticket (with billable time if you like)', onclick: () => convertAlertModal(a.tenantId, { ...a, nodeName: a.machine }) }, 'Convert to ticket'),
          h('button', { class: 'sm ghost', style: 'margin-left:6px', title: 'Email this alert to someone', onclick: () => forwardAlertModal(a.tenantId, a.customer, { ...a, nodeName: a.machine }) }, 'Forward'))))))
      : h('div', { class: 'empty' }, d.alerts.length ? 'No alerts match.' : 'No open alerts at any customer. 🎉'));
  };
  cust.addEventListener('change', draw); sev.addEventListener('change', draw);
  draw();
  state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// Patch Management and Reports: being built next.
// ---------- Patch Management ----------
const PATCH_STATUS = {
  ok: ['ok', 'Up to date'], critical: ['bad', 'Security updates missing'], missing: ['warn', 'Updates available'], not_scanned: ['', 'Not scanned yet'],
  error: ['bad', 'Scan failed'], old_agent: ['', 'Agent too old'], unsupported: ['off', 'Not Windows / no agent'],
};
const REBOOT_LABEL = { never: 'Never restart', if_needed: 'Restart if needed', always: 'Always restart' };
const DAY = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const ptUI = { tab: 'overview', q: '', customer: '', status: '', sel: new Set(), preset: '', f: { customers: new Set(), types: new Set(), avail: new Set(), cats: new Set() } };
const PT_TYPES = { pc: 'Windows PC', server: 'Windows Server', mac: 'Mac', linux: 'Linux' };
const PT_PRESET = { critical: 'Missing critical patches', missing: 'Missing OS patches', reboot: 'Pending reboot', apps: 'Missing software updates', failed: 'Failed OS patches' };
const PT_OS_CATS = ['security', 'critical', 'definitions', 'updates', 'drivers', 'features', 'other'];
// Generic device-type pictures for the donuts.
const ptIcon = (k) => {
  const S = (...kids) => svg('svg', { viewBox: '0 0 24 24', width: 26, height: 26, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.7, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, ...kids);
  if (k === 'pc') return S(svg('rect', { x: 3, y: 4, width: 18, height: 12, rx: 1.5 }), svg('path', { d: 'M9 20h6M12 16v4' }));
  if (k === 'server') return S(svg('rect', { x: 4, y: 3.5, width: 16, height: 7, rx: 1.5 }), svg('rect', { x: 4, y: 13.5, width: 16, height: 7, rx: 1.5 }), svg('path', { d: 'M8 7h.01M8 17h.01' }));
  if (k === 'mac') return S(svg('rect', { x: 5, y: 5, width: 14, height: 10, rx: 1.5 }), svg('path', { d: 'M3 19h18l-2-4H5z' }));
  return S(svg('rect', { x: 3, y: 4, width: 18, height: 16, rx: 2 }), svg('path', { d: 'M7 9l3 3-3 3M12.5 15h4' }));
};
// One donut: up to date (green), missing (amber), the rest (grey).
function ptDonut(k, ok, miss, other) {
  const total = ok + miss + other, r = 42, C = 2 * Math.PI * r;
  const seg = (n, off, color) => (n ? svg('circle', { cx: 50, cy: 50, r, fill: 'none', stroke: color, 'stroke-width': 12, 'stroke-dasharray': `${(n / total) * C} ${C}`, 'stroke-dashoffset': -off * C / total, transform: 'rotate(-90 50 50)' }) : null);
  const ring = svg('svg', { viewBox: '0 0 100 100', class: 'pt-ring' }, svg('circle', { cx: 50, cy: 50, r, fill: 'none', stroke: '#e5e7eb', 'stroke-width': 12 }),
    total ? [seg(ok, 0, '#3aa76d'), seg(miss, ok, '#f0a443'), seg(other, ok + miss, '#d1d5db')] : null);
  return h('div', { class: 'pt-donut', title: total ? `${ok} up to date · ${miss} missing patches · ${other} not scanned or not patched here` : 'No devices' },
    h('div', { class: 'pt-ringwrap' }, ring, h('div', { class: 'pt-ringmid' }, ptIcon(k), h('span', {}, PT_TYPES[k]))),
    h('div', { class: 'sub', style: 'text-align:center' }, total ? (k === 'mac' || k === 'linux' ? `${total} device${total === 1 ? '' : 's'} · not patched here` : `${ok} of ${total} up to date`) : 'No devices'));
}
// A filter chip with a dropdown of tick boxes.
function ptChip(label, ic, options, set, onChange) {
  const box = h('div', { class: 'tb-menu pt-menu', style: 'display:none', onclick: (e) => e.stopPropagation() },
    options.length ? options.map(([v, l]) => { const c = h('input', { type: 'checkbox', checked: set.has(v), onchange: (e) => { if (e.target.checked) set.add(v); else set.delete(v); onChange(); } }); return h('label', { class: 'check pt-opt' }, c, h('span', {}, l)); })
      : h('div', { class: 'sub', style: 'padding:8px 10px' }, 'Nothing to choose'),
    set.size ? h('button', { class: 'linkbtn', style: 'margin:4px 10px 6px', onclick: () => { set.clear(); onChange(); } }, 'Clear') : null);
  const btn = h('button', { class: `pt-chip ${set.size ? 'on' : ''}`, onclick: (e) => { e.stopPropagation(); const open = box.style.display === 'none'; for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; box.style.display = open ? '' : 'none'; } },
    ic, label, set.size ? ` · ${set.size}` : '');
  return h('div', { class: 'tb-wrap' }, btn, box);
}
// The filters, applied to the overview and the device list alike.
function ptFilter(d) {
  const f = ptUI.f;
  return d.devices.filter((x) => (!f.customers.size || f.customers.has(x.tenantId)) && (!f.types.size || f.types.has(x.type)) && (!f.avail.size || f.avail.has(x.online ? 'online' : 'offline')));
}
const ptCats = () => (ptUI.f.cats.size ? PT_OS_CATS.filter((c) => ptUI.f.cats.has(c)) : PT_OS_CATS);
const ptMissing = (x) => ptCats().reduce((n, c) => n + (x.counts[c] || 0), 0);
const ptCritical = (x) => ['security', 'critical'].filter((c) => ptCats().includes(c)).reduce((n, c) => n + (x.counts[c] || 0), 0);
const ptPatchable = (x) => !['unsupported'].includes(x.status);
const ptScanned = (x) => ptPatchable(x) && !['not_scanned', 'old_agent', 'error'].includes(x.status);
function ptPresetMatch(x) {
  return { critical: () => ptCritical(x) > 0, missing: () => ptMissing(x) > 0, reboot: () => x.rebootPending, apps: () => x.apps > 0, failed: () => (x.failed || []).length > 0 }[ptUI.preset]?.() ?? true;
}
function ptFilterBar(d, all, again) {
  const customers = [...new Map(d.devices.map((x) => [x.tenantId, x.customer])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const f = ptUI.f, any = f.customers.size + f.types.size + f.avail.size + f.cats.size;
  const I = (name) => icon(name, 'ico pt-ci');
  return h('div', { class: 'pt-filters' },
    all ? ptChip('Customers', I('customers'), customers, f.customers, again) : null,
    ptChip('Device types', I('devices'), Object.entries(PT_TYPES), f.types, again),
    ptChip('Availability', I('alerts'), [['online', 'Online'], ['offline', 'Offline']], f.avail, again),
    ptChip('Classifications', I('patch'), PT_OS_CATS.map((c) => [c, d.categories[c] || c]), f.cats, again),
    any ? h('button', { class: 'linkbtn', onclick: () => { for (const k of Object.keys(f)) f[k].clear(); again(); } }, 'Clear filters') : null);
}
function ptOverview(body, d, all, again) {
  const F = ptFilter(d), ids = new Set(F.map((x) => x.id));
  const win = F.filter(ptPatchable), scanned = win.filter(ptScanned);
  const upToDate = scanned.filter((x) => ptMissing(x) === 0);
  const pct = win.length ? Math.round((upToDate.length / win.length) * 100) : 0;
  const goDevices = (preset) => { ptUI.tab = 'devices'; ptUI.preset = preset; ptUI.status = ''; render(); };
  const cats = new Set(ptCats());
  const patches = (d.patches || []).filter((p) => cats.has(p.category)).map((p) => ({ ...p, here: p.nodes.filter((n) => ids.has(n)) })).filter((p) => p.here.length).sort((a, b) => b.here.length - a.here.length || a.title.localeCompare(b.title));
  const byType = (k) => { const l = F.filter((x) => x.type === k); const ok = l.filter((x) => ptScanned(x) && ptMissing(x) === 0).length, miss = l.filter((x) => ptScanned(x) && ptMissing(x) > 0).length; return [ok, miss, l.length - ok - miss]; };
  const tile = (n, l1, l2, preset, cls, onClick) => h('button', { class: `pt-tile ${cls || ''}`, onclick: onClick || (() => goDevices(preset)) },
    h('div', { class: 'pt-tn' }, n.toLocaleString()), h('div', { class: 'pt-tl' }, l1, h('br'), l2), h('span', { class: 'pt-go' }, '→'));
  const failedN = F.reduce((n, x) => n + (x.failed || []).length, 0);
  const crit = F.filter((x) => ptCritical(x) > 0).length;
  body.append(h('div', { class: 'pt-grid' },
    h('div', { class: 'card pt-card' }, h('h3', {}, 'OS patching status'),
      h('div', { class: 'row', style: 'justify-content:space-between;align-items:baseline' }, h('div', { class: 'pt-pct' }, `${pct}%`), h('span', { class: 'sub' }, `${upToDate.length} of ${win.length} Windows device${win.length === 1 ? '' : 's'} fully patched`)),
      h('div', { class: 'pt-bar' }, h('div', { style: `width:${pct}%` })),
      h('div', { class: 'pt-donuts' }, ['pc', 'server', 'mac', 'linux'].map((k) => ptDonut(k, ...byType(k)))),
      h('div', { class: 'pt-legend' }, h('span', {}, h('i', { style: 'background:#3aa76d' }), 'Up to date'), h('span', {}, h('i', { style: 'background:#f0a443' }), 'Missing patches'), h('span', {}, h('i', { style: 'background:#d1d5db' }), 'Not scanned / not patched here'))),
    h('div', { class: 'card pt-card' },
      h('div', { class: 'pt-tiles' },
        h('div', {}, h('h3', {}, 'Devices'), h('div', { class: 'pt-tgrid' },
          tile(crit, 'Devices missing', 'critical patches', 'critical', crit ? 'bad' : ''),
          tile(F.filter((x) => ptMissing(x) > 0).length, 'Devices missing', 'OS patches', 'missing'),
          tile(F.filter((x) => x.rebootPending).length, 'Devices', 'pending reboot', 'reboot'),
          tile(F.filter((x) => x.apps > 0).length, 'Devices missing', 'software updates', 'apps'))),
        h('div', {}, h('h3', {}, 'OS patches'), h('div', { class: 'pt-tgrid one' },
          tile(failedN, 'Failed', 'OS patches', 'failed', failedN ? 'bad' : ''),
          tile(patches.length, 'Available', 'OS patches', null, '', () => ptPatchesModal(patches, F, d, 'Available OS patches'))))))));
  // Top vulnerable devices / top missing OS patches
  const vuln = F.filter((x) => ptMissing(x) > 0).sort((a, b) => ptMissing(b) - ptMissing(a) || ptCritical(b) - ptCritical(a)).slice(0, 12);
  body.append(h('div', { class: 'pt-grid' },
    h('div', { class: 'card pt-card' }, h('div', { class: 'pt-head' }, h('h3', {}, 'Top vulnerable devices'), h('button', { class: 'linkbtn', onclick: () => goDevices('missing') }, 'See all devices ›')),
      vuln.length ? h('div', { class: 'pt-scroll' }, h('table', { class: 'pt-table' }, h('thead', {}, h('tr', {}, h('th', {}, 'Device name'), h('th', {}, 'Device type'), h('th', { style: 'text-align:right' }, 'Missing OS patches'))),
        h('tbody', {}, vuln.map((x) => h('tr', { class: 'click', onclick: () => patchDeviceModal(x) },
          h('td', {}, h('div', { class: 'name' }, h('span', { class: `pt-dot ${ptCritical(x) ? 'bad' : 'ok'}`, title: ptCritical(x) ? 'Missing security or critical patches' : 'No security or critical patches missing' }), x.name), all ? h('div', { class: 'sub', style: 'padding-left:16px' }, x.customer) : null),
          h('td', { class: 'sub' }, PT_TYPES[x.type] || x.os), h('td', { style: 'text-align:right' }, h('span', { class: 'pt-num' }, ptMissing(x))))))))
        : h('div', { class: 'empty' }, scanned.length ? 'No devices are missing patches. ✓' : 'No scanned devices yet.')),
    h('div', { class: 'card pt-card' }, h('div', { class: 'pt-head' }, h('h3', {}, 'Top missing OS patches'), patches.length ? h('button', { class: 'linkbtn', onclick: () => ptPatchesModal(patches, F, d, 'Available OS patches') }, 'See all OS patches ›') : null),
      patches.length ? h('div', { class: 'pt-scroll' }, ptPatchTable(patches.slice(0, 12), F, d)) : h('div', { class: 'empty' }, 'Nothing missing.'))));
}
function ptPatchTable(list, F, d) {
  return h('table', { class: 'pt-table' }, h('thead', {}, h('tr', {}, ['Patch name', 'Classification', 'OS type'].map((x) => h('th', {}, x)), h('th', { style: 'text-align:right' }, 'Devices'))),
    h('tbody', {}, list.map((p) => h('tr', { class: 'click', onclick: () => ptPatchDevices(p, F, d) },
      h('td', {}, p.title, p.kb ? h('a', { href: `https://support.microsoft.com/help/${p.kb.replace(/^KB/i, '')}`, target: '_blank', rel: 'noopener noreferrer', onclick: (e) => e.stopPropagation(), style: 'margin-left:6px' }, p.kb) : null),
      h('td', { class: 'sub' }, d.categories[p.category] || p.category), h('td', { class: 'sub' }, 'Windows'), h('td', { style: 'text-align:right' }, h('span', { class: 'pt-num' }, p.here.length))))));
}
function ptPatchesModal(list, F, d, title) {
  openModal(`${title} (${list.length})`, h('p', { class: 'muted small' }, 'Click a patch to see the devices missing it and install it on them.'), h('div', { style: 'max-height:60vh;overflow:auto' }, ptPatchTable(list, F, d)));
}
// One patch: the devices missing it, and install it on them.
function ptPatchDevices(p, F, d) {
  const err = h('div');
  const devs = F.filter((x) => p.here.includes(x.id));
  const picked = new Set(devs.map((x) => x.id));
  const reboot = h('select', { style: 'width:auto' }, Object.entries(REBOOT_LABEL).map(([k, l]) => h('option', { value: k, selected: k === 'if_needed' }, l)));
  openModal(p.title, err, h('p', { class: 'muted small' }, [d.categories[p.category], p.kb].filter(Boolean).join(' · ')),
    h('div', { class: 'tablewrap', style: 'max-height:45vh;overflow:auto' }, h('table', {}, h('tbody', {}, devs.map((x) => {
      const c = h('input', { type: 'checkbox', checked: true, onchange: (e) => { if (e.target.checked) picked.add(x.id); else picked.delete(x.id); } });
      return h('tr', {}, h('td', { class: 'bk-cb' }, c), h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${x.online ? 'on' : ''}` }), x.name), h('div', { class: 'sub' }, x.customer)), h('td', { class: 'sub' }, x.online ? 'Online' : `Offline · installs when it is back`));
    })))),
    h('div', { class: 'row', style: 'margin-top:12px;justify-content:flex-end' }, h('span', { class: 'sub' }, 'Restart'), reboot,
      h('button', { class: 'primary', onclick: action(async () => {
        const sel = devs.filter((x) => picked.has(x.id));
        if (!sel.length) throw new Error('tick at least one device');
        const started = [], skipped = [];
        for (const [tid, ds] of Object.entries(sel.reduce((m, x) => { (m[x.tenantId] ||= []).push(x.id); return m; }, {}))) {
          const r = await api('POST', `/api/t/${tid}/patches/install`, { nodeIds: ds, items: Object.fromEntries(ds.map((id) => [id, { os: [p.key], apps: [] }])), reboot: reboot.value });
          started.push(...r.started); skipped.push(...r.skipped);
        }
        toast(`${started.length ? `Installing on ${started.join(', ')}` : 'Nothing started'}${skipped.length ? ` · skipped: ${skipped.map((x) => `${x.name} (${x.reason})`).join(', ')}` : ''}`);
        closeModal(); render();
      }, err) }, `Install on ${devs.length === 1 ? 'this device' : 'these devices'}`)));
}
async function patchesPage(main, t, admin) {
  const all = isStaff() && t.isProvider;
  const d = all ? await api('GET', '/api/provider/patches') : await api('GET', `/api/t/${t.id}/patches`);
  const policies = all ? d.policies : [{ tenantId: t.id, customer: t.name, ...d.policy }];
  const devices = d.devices.filter((x) => x.status !== 'unsupported');
  const cnt = (f) => devices.filter(f).length;
  void cnt;
  if (!all && !isStaff()) main.append(header('Patches', `Windows and app updates on ${t.name}'s computers.`));
  if (all) main.append(header('Patch Management', 'Windows updates and third-party apps (winget) on every customer\'s Windows computers.'));
  const body = h('div');
  if (ptUI.tab === 'policies' && !isStaff()) ptUI.tab = 'overview';
  const tabs = h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, [['overview', 'Overview'], ['devices', 'Devices'], ...(isStaff() ? [['policies', 'Profiles']] : []), ['history', 'History']].map(([k, l]) =>
    h('button', { class: `bk-tab ${ptUI.tab === k ? 'on' : ''}`, onclick: () => { ptUI.tab = k; if (k !== 'devices') ptUI.preset = ''; render(); } }, l)));
  main.append(...[['overview', 'devices'].includes(ptUI.tab) ? ptFilterBar(d, all, () => render()) : null, tabs, body].filter(Boolean));
  if (ptUI.tab === 'overview') ptOverview(body, d, all, () => render());
  const groupByTenant = (list) => list.reduce((m, x) => { (m[x.tenantId] ||= []).push(x); return m; }, {});
  async function forSelected(list, fn) {
    const started = [], skipped = [];
    for (const [tid, ds] of Object.entries(groupByTenant(list))) {
      const r = await fn(tid, ds.map((x) => x.id));
      started.push(...r.started); skipped.push(...r.skipped);
    }
    toast(`${started.length ? `Started on ${started.join(', ')}` : 'Nothing started'}${skipped.length ? ` · skipped: ${skipped.map((x) => `${x.name} (${x.reason})`).join(', ')}` : ''}`);
    setTimeout(render, 1500);
  }

  if (ptUI.tab === 'devices') {
    const customers = [...new Map(d.devices.map((x) => [x.tenantId, x.customer])).entries()].sort((a, b) => a[1].localeCompare(b[1]));
    const q = h('input', { type: 'search', placeholder: 'Search devices', value: ptUI.q, style: 'max-width:240px' });
    void customers;
    const cust = null;
    const st = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Windows devices'), Object.entries(PATCH_STATUS).map(([k, [, l]]) => h('option', { value: k, selected: k === ptUI.status }, l)));
    const wrap = h('div', { class: 'tablewrap' });
    const bar = h('div', { class: 'bk-toolbar', style: 'border:1px solid var(--line);border-radius:10px 10px 0 0;border-bottom:0' });
    const presetChip = ptUI.preset ? h('span', { class: 'pt-preset' }, `Showing: ${PT_PRESET[ptUI.preset]}`, h('button', { class: 'linkbtn', title: 'Show all', onclick: () => { ptUI.preset = ''; render(); } }, '✕')) : null;
    body.append(h('div', { class: 'row', style: 'gap:8px;margin-bottom:10px' }, q, st, presetChip), bar, wrap);
    const draw = () => {
      ptUI.q = q.value; ptUI.customer = cust?.value || ''; ptUI.status = st.value;
      const s = q.value.trim().toLowerCase();
      const list = ptFilter(d).filter((x) => ptPresetMatch(x) && (ptUI.status ? x.status === ptUI.status : x.status !== 'unsupported')
        && (!s || [x.name, x.os, x.customer].join(' ').toLowerCase().includes(s)));
      const sel = list.filter((x) => ptUI.sel.has(x.id));
      const tb = (ic, label, fn, dis, title) => h('button', { class: 'bk-tool', disabled: dis, title, onclick: action(fn) }, icon(ic), label);
      bar.replaceChildren(
        tb('refresh', 'Scan now', () => forSelected(sel, (tid, ids) => api('POST', `/api/t/${tid}/patches/scan`, { nodeIds: ids })), !sel.length),
        tb('patch', 'Install updates…', () => installModal(sel), !sel.length),
        h('span', { class: 'bk-selcount' }, sel.length ? `${sel.length} selected` : 'Tick devices to scan or install'));
      const allBox = h('input', { type: 'checkbox', checked: list.length && list.every((x) => ptUI.sel.has(x.id)) });
      allBox.addEventListener('change', () => { for (const x of list) allBox.checked ? ptUI.sel.add(x.id) : ptUI.sel.delete(x.id); draw(); });
      const n = (v, cls) => (v ? h('span', { class: `chip ${cls}` }, String(v)) : h('span', { class: 'sub' }, '0'));
      wrap.replaceChildren(list.length ? h('table', { style: 'border-radius:0 0 10px 10px' },
        h('thead', {}, h('tr', {}, h('th', { class: 'bk-cb' }, allBox), ['Device', 'Status', 'Security', 'Critical', 'Other', 'Apps', 'Restart', 'Last scan', 'Last installed'].map((x) => h('th', {}, x)))),
        h('tbody', {}, list.map((x) => {
          const [cls, label] = PATCH_STATUS[x.status];
          const box = h('input', { type: 'checkbox', checked: ptUI.sel.has(x.id), disabled: x.status === 'unsupported', onclick: (e) => e.stopPropagation() });
          box.addEventListener('change', () => { box.checked ? ptUI.sel.add(x.id) : ptUI.sel.delete(x.id); draw(); });
          const other = x.counts.updates + x.counts.definitions + x.counts.drivers + x.counts.features + x.counts.other;
          return h('tr', { class: x.status === 'unsupported' ? '' : 'click', onclick: () => x.status !== 'unsupported' && patchDeviceModal(x) },
            h('td', { class: 'bk-cb' }, box),
            h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${x.online ? 'on' : ''}` }), x.name), h('div', { class: 'sub' }, [all && x.customer, x.os].filter(Boolean).join(' · '))),
            h('td', {}, h('span', { class: `bk-state ${cls}` }, label), x.job ? h('div', { class: 'sub' }, x.job.kind === 'scan' ? 'scanning…' : 'installing…') : x.osError && x.status !== 'unsupported' ? h('div', { class: 'sub bk-why', title: x.osError }, x.osError) : null),
            h('td', {}, n(x.counts.security, 'bad')), h('td', {}, n(x.counts.critical, 'bad')), h('td', {}, n(other, 'warn')),
            h('td', {}, x.appsSupported || x.apps ? n(x.apps, '') : h('span', { class: 'sub', title: x.appsError }, 'n/a')),
            h('td', {}, x.rebootPending ? h('span', { class: 'chip warn' }, 'pending') : h('span', { class: 'sub' }, '—')),
            h('td', { class: 'sub' }, x.scannedAt ? ago(x.scannedAt) : 'never'),
            h('td', { class: 'sub' }, x.lastInstallAt ? fmtWhen(x.lastInstallAt) : '—'));
        })))
        : h('div', { class: 'empty' }, d.devices.length ? 'No devices match.' : 'No devices yet.'));
    };
    q.addEventListener('input', draw); cust?.addEventListener('change', draw); st.addEventListener('change', draw);
    draw();
  }

  if (ptUI.tab === 'policies') await patchProfilesTab(body, d, all ? null : t);

  if (ptUI.tab === 'history') {
    body.append(h('div', { class: 'tablewrap' }, d.jobs.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['When', 'Device', 'What', 'Result', 'By'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.jobs.map((j) => h('tr', {},
        h('td', { class: 'sub' }, fmtWhen(j.finishedAt || j.createdAt)),
        h('td', {}, h('div', { class: 'name' }, j.machine), all ? h('div', { class: 'sub' }, d.devices.find((x) => x.id === j.nodeId)?.customer || '') : null),
        h('td', {}, j.kind === 'scan' ? 'Scan' : `${j.kind === 'auto' ? 'Automatic install' : 'Install'}: ${[...(j.request.titles?.os || []), ...(j.request.titles?.apps || j.request.apps || [])].length} item(s)`,
          j.kind !== 'scan' ? h('div', { class: 'sub' }, REBOOT_LABEL[j.request.reboot] || '') : null),
        h('td', {}, h('span', { class: `bk-state ${j.status === 'success' ? 'ok' : j.status === 'failed' ? 'bad' : j.status === 'partial' ? 'warn' : 'run'}` },
          { queued: 'Waiting', sent: 'Sent', running: 'Running', success: 'Done', partial: 'Partly done', failed: 'Failed' }[j.status] || j.status),
        j.message ? h('div', { class: 'sub bk-why', title: [j.message, ...(j.result.failed || []).map((f) => `${f.title}: ${f.error}`)].join('\n') }, j.message) : null),
        h('td', { class: 'sub' }, j.requestedBy))))) : h('div', { class: 'empty' }, 'Nothing yet.')));
  }
  if (devices.some((x) => x.job)) state.timer = setInterval(() => { if (!modal.open) render(); }, 10_000);
}

function installModal(list) {
  const err = h('div');
  const cats = Object.entries({ security: 'Security updates', critical: 'Critical updates', definitions: 'Definition updates (Defender)', updates: 'Other Windows updates', drivers: 'Drivers', features: 'Feature packs' });
  const boxes = Object.fromEntries(cats.map(([k]) => [k, h('input', { type: 'checkbox', checked: ['security', 'critical', 'definitions'].includes(k) })]));
  const apps = h('input', { type: 'checkbox' });
  const reboot = h('select', {}, Object.entries(REBOOT_LABEL).map(([k, l]) => h('option', { value: k, selected: k === 'if_needed' }, l)));
  const count = (k) => list.reduce((n, x) => n + (k === 'apps' ? x.apps : x.counts[k] || 0), 0);
  openModal(`Install updates on ${list.length} device${list.length === 1 ? '' : 's'}`, err,
    h('p', { class: 'muted small' }, 'Installs everything of the kinds you tick that each device is missing (from its last scan). To pick single updates, click a device instead.'),
    ...cats.map(([k, l]) => h('label', { class: 'check' }, boxes[k], h('span', {}, `${l} `, h('span', { class: 'sub' }, `(${count(k)})`)))),
    h('label', { class: 'check' }, apps, h('span', {}, 'Third-party apps (winget) ', h('span', { class: 'sub' }, `(${count('apps')})`))),
    h('div', { class: 'field', style: 'margin-top:10px' }, h('label', {}, 'Restart'), reboot, h('div', { class: 'hint' }, 'A restart shows a 5-minute warning on screen first.')),
    h('button', { class: 'primary', onclick: action(async () => {
      const categories = cats.map(([k]) => k).filter((k) => boxes[k].checked);
      if (!categories.length && !apps.checked) throw new Error('tick at least one kind of update');
      const started = [], skipped = [];
      for (const [tid, ds] of Object.entries(list.reduce((m, x) => { (m[x.tenantId] ||= []).push(x.id); return m; }, {}))) {
        const r = await api('POST', `/api/t/${tid}/patches/install`, { nodeIds: ds, categories, apps: apps.checked, reboot: reboot.value });
        started.push(...r.started); skipped.push(...r.skipped);
      }
      toast(`${started.length ? `Installing on ${started.join(', ')}` : 'Nothing to install'}${skipped.length ? ` · skipped: ${skipped.map((x) => `${x.name} (${x.reason})`).join(', ')}` : ''}`);
      closeModal(); render();
    }, err) }, 'Install'));
}

async function patchDeviceModal(x) {
  const d = await api('GET', `/api/t/${x.tenantId}/patches/devices/${x.id}`);
  const err = h('div');
  const picked = new Set();
  const order = ['security', 'critical', 'definitions', 'updates', 'drivers', 'features', 'other'];
  const os = d.items.filter((i) => i.kind === 'os').sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category));
  const apps = d.items.filter((i) => i.kind === 'app');
  const row = (i) => {
    const box = h('input', { type: 'checkbox', checked: ['security', 'critical'].includes(i.category) });
    if (box.checked) picked.add(`${i.kind}:${i.key}`);
    box.addEventListener('change', () => { box.checked ? picked.add(`${i.kind}:${i.key}`) : picked.delete(`${i.kind}:${i.key}`); });
    return h('tr', {}, h('td', { class: 'bk-cb' }, box),
      h('td', {}, h('div', {}, i.title), h('div', { class: 'sub' }, i.kind === 'app' ? `${i.key} · ${i.version} → ${i.available}` : [i.kb, i.size ? fmtBytes(i.size) : '', i.reboot ? 'needs restart' : '', i.releasedAt ? `released ${fmtDate(i.releasedAt).split(',')[0]}` : ''].filter(Boolean).join(' · '))),
      h('td', {}, i.kind === 'app' ? h('span', { class: 'chip' }, 'App') : h('span', { class: `chip ${['security', 'critical'].includes(i.category) ? 'bad' : ''}` }, d.categories[i.category] || i.category)),
      h('td', { class: 'sub' }, i.severity || ''));
  };
  const reboot = h('select', { style: 'width:auto' }, Object.entries(REBOOT_LABEL).map(([k, l]) => h('option', { value: k, selected: k === 'if_needed' }, l)));
  const dev = d.device;
  const rows = [...os, ...apps].map(row);
  const boxes = () => rows.map((r) => r.querySelector('input'));
  const all = h('input', { type: 'checkbox', title: 'Select all', onchange: () => { const on = all.checked; for (const b of boxes()) if (b.checked !== on) { b.checked = on; b.dispatchEvent(new Event('change')); } } });
  const syncAll = () => { const n = boxes().filter((b) => b.checked).length; all.checked = n > 0 && n === rows.length; all.indeterminate = n > 0 && n < rows.length; };
  for (const b of boxes()) b.addEventListener('change', syncAll);
  syncAll();
  openModal(`${dev.name}: updates`, err,
    h('p', { class: 'muted small' }, [dev.os, dev.scannedAt ? `scanned ${ago(dev.scannedAt)}` : 'not scanned yet', dev.rebootPending && 'restart pending', dev.lastInstallAt && `last install ${fmtWhen(dev.lastInstallAt)}`,
      dev.status !== 'unsupported' && (dev.profile ? `patch profile: ${dev.profile.name}` : 'no patch profile')].filter(Boolean).join(' · ')),
    dev.osError ? h('div', { class: 'err' }, dev.osError) : null,
    d.items.length ? h('div', { class: 'tablewrap', style: 'max-height:50vh;overflow:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { class: 'bk-cb' }, all), ['Update', 'Kind', 'Severity'].map((y) => h('th', {}, y)))),
      h('tbody', {}, rows))) : h('div', { class: 'empty' }, dev.scannedAt ? 'Nothing missing. ✓' : 'Not scanned yet.'),
    dev.appsError ? h('p', { class: 'sub' }, `Apps: ${dev.appsError}`) : null,
    h('div', { class: 'row', style: 'margin-top:14px;justify-content:space-between' },
      h('div', { class: 'row' }, h('button', { onclick: action(async () => { await api('POST', `/api/t/${x.tenantId}/patches/scan`, { nodeIds: [x.id] }); toast('Scan started'); closeModal(); render(); }) }, 'Scan now')),
      d.items.length ? h('div', { class: 'row' }, reboot, h('button', { class: 'primary', onclick: action(async () => {
        const sel = [...picked];
        if (!sel.length) throw new Error('tick at least one update');
        const pick = { os: sel.filter((k) => k.startsWith('os:')).map((k) => k.slice(3)), apps: sel.filter((k) => k.startsWith('app:')).map((k) => k.slice(4)) };
        const r = await api('POST', `/api/t/${x.tenantId}/patches/install`, { nodeIds: [x.id], items: { [x.id]: pick }, reboot: reboot.value });
        toast(r.started.length ? `Installing ${sel.length} update${sel.length === 1 ? '' : 's'} on ${dev.name}` : `Not started: ${r.skipped.map((y) => y.reason).join(', ')}`);
        closeModal(); render();
      }, err) }, 'Install selected')) : null),
    d.jobs.length ? h('div', { style: 'margin-top:14px' }, h('h3', {}, 'History'), h('div', { class: 'dlist' }, d.jobs.slice(0, 8).map((j) => h('div', { class: 'drow' },
      h('span', { class: `bk-state ${j.status === 'success' ? 'ok' : j.status === 'failed' ? 'bad' : ['partial', 'missed'].includes(j.status) ? 'warn' : 'run'}` }, j.kind === 'scan' ? 'Scan' : j.kind === 'auto' ? 'Automatic' : 'Install'),
      h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, j.message || j.status), h('div', { class: 'sub' }, `${j.requestedBy} · ${fmtWhen(j.createdAt)}`)))))) : null);
}

// ---------- Reports ----------
const rpUI = { tab: 'inventory', tenant: '', from: '', to: '', month: '', problems: false, rfrom: '', rto: '', ranges: null };
// ---------- Reports: a catalog of ready-made reports by category (like Atera's), each with PDF and CSV ----------
// [key, name, description, renderer]. Renderers: a built-in page, a preset of the report writer, or its own page.
const RP_DS = (dataset, extra) => ({ ...rbNew(dataset), ...extra });
const RP_CATS = () => [
  ['general', 'General', 'dashboard', [
    ['ticket_metrics', 'General Ticket Metrics', 'Tickets opened and resolved, first response and resolution times, by priority, source and customer.', { own: 'ticketMetrics' }],
    ['processes', 'Recent Processes', 'What Beacon did on computers (scripts, installs, uninstalls, cleanups) and how each went.', { spec: RP_DS('scripts', { range: { preset: 'last30' }, columns: ['created', 'customer', 'device', 'script', 'status', 'requested_by', 'message'], sort: [{ column: 'created', dir: 'desc' }] }) }],
  ]],
  ['monitoring', 'Monitoring', 'alerts', [
    ['glance', 'System at a Glance', 'Everything in numbers: devices online, alerts, tickets, patches, backups, agent versions.', { own: 'glance' }],
    ['health', 'Customer Health', 'Each computer\'s missing updates, restart needed and last backup.', { legacy: 'health' }],
    ['agents', 'Agent Health Report', 'Every agent: online or not, last seen, version, open alerts.', { spec: RP_DS('devices', { columns: ['customer', 'name', 'online', 'last_seen', 'agent', 'open_alerts', 'disabled'], sort: [{ column: 'last_seen', dir: 'asc' }] }) }],
    ['auditor', 'Auditor Report', 'Who changed what, and when (the audit log).', { spec: RP_DS('audit', { range: { preset: 'last30' }, columns: ['when', 'customer', 'actor', 'action', 'target'], sort: [{ column: 'when', dir: 'desc' }] }) }],
    ['mslicensing', 'Microsoft Licensing Report', 'Windows edition and activation, Office products and keys on each Windows computer.', { own: 'msLicensing' }],
    ['software', 'Software Inventory', 'Every program, on how many computers, which versions.', { own: 'software' }],
  ]],
  ['technicians', 'Technicians', 'customers', [
    ['tech_compare', 'Technician Comparison', 'Technicians side by side: tickets, resolution time, replies, hours and billing.', { own: 'techCompare' }],
    ['tech_performance', 'Technician Performance', 'Hours logged by each technician, month by month.', { spec: RP_DS('time', { mode: 'group', range: { preset: 'this_year' }, groupBy: [{ column: 'technician' }, { column: 'started', bucket: 'month' }], aggregates: [{ fn: 'sum', column: 'hours' }, { fn: 'sum', column: 'amount' }, { fn: 'count' }] }) }],
  ]],
  ['profitability', 'Profitability', 'reports', [
    ['timesheet', 'Timesheet', 'Every time entry: who, when, which ticket, billable and amount.', { spec: RP_DS('time', { range: { preset: 'this_month' }, columns: ['started', 'technician', 'customer', 'ticket', 'note', 'hours', 'billable', 'amount'], sort: [{ column: 'started', dir: 'asc' }] }) }],
    ['periodic', 'Customer Periodic', 'A month for one customer: devices, alerts, tickets, time and backups, to send them.', { legacy: 'summary' }],
  ]],
  ['presets', 'Presets', 'box', [
    ['cust_tickets', 'Customer Tickets Overview', 'Each customer\'s tickets: how many, how long they took, time spent.', { spec: RP_DS('tickets', { mode: 'group', range: { preset: 'last90' }, groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'count' }, { fn: 'avg', column: 'hours_to_resolve' }, { fn: 'sum', column: 'time' }], sort: [{ column: 'count', dir: 'desc' }], chart: 'bar' }) }],
    ['ticketing_summary', 'Ticketing Summary', 'Tickets and time for a date range, with totals.', { legacy: 'tickets' }],
    ['hardware', 'Hardware Inventory', 'Vendor, model, serial #, BIOS, processor and memory of each computer.', { own: 'hardware' }],
    ['tech_overview', 'Technician Overview', 'Each technician\'s tickets: how many, how long they took, time spent.', { spec: RP_DS('tickets', { mode: 'group', range: { preset: 'last90' }, groupBy: [{ column: 'technician' }], aggregates: [{ fn: 'count' }, { fn: 'avg', column: 'hours_to_resolve' }, { fn: 'sum', column: 'time' }], sort: [{ column: 'count', dir: 'desc' }], chart: 'bar' }) }],
    ['agents_hw', 'Agents HW Info', 'Each computer\'s processor cores, memory, disk space and uptime.', { legacy: 'inventory' }],
    ['assets', 'Assets Management', 'Assets with status, serial #, cost and warranty.', { spec: RP_DS('assets', { columns: ['customer', 'number', 'name', 'type', 'status', 'serial', 'total_cost', 'warranty'], sort: [{ column: 'customer', dir: 'asc' }] }) }],
  ]],
  ['other', 'More', 'doc', [
    ['sales', 'Sales', 'Computers and parts sold from Inventory.', { legacy: 'sales' }],
    ['custom', 'Custom reports', 'Build your own report from any data, save it and share it.', { legacy: 'custom' }],
  ]],
];
const rpFind = (key) => { for (const [, , , items] of RP_CATS()) { const x = items.find((i) => i[0] === key); if (x) return x; } return null; };

async function reportsPage(main, t) {
  if (!isStaff()) return legacyReport(main, t, rpUI.tab, null);
  if (state.routeArg) {
    const it = rpFind(state.routeArg);
    if (!it) return go(`#/t/${t.id}/reports`);
    const [key, name, desc, how] = it;
    main.append(h('div', { class: 'no-print rp-head' }, h('a', { href: `#/t/${t.id}/reports`, class: 'asset-back', title: 'All reports' }, '←'),
      h('div', {}, h('h1', {}, name), h('div', { class: 'sub' }, desc)), h('span', { style: 'flex:1' }), await rpStar(key)));
    if (how.legacy) return legacyReport(main, t, how.legacy, name);
    if (how.spec) return presetReport(main, t, name, how.spec);
    return RP_OWN[how.own](main, t, name);
  }
  main.append(header('Reports', 'Ready-made reports by category. Each one opens with its own filters and exports to PDF (and CSV). ☆ adds a report to Favorites.'));
  const fav = await rpFavorites();
  const card = (key, name, desc) => h('a', { class: 'rp-item', href: `#/t/${t.id}/reports/${key}` }, h('div', { class: 'rp-item-name' }, name,
    h('button', { class: `rp-star ${fav.includes(key) ? 'on' : ''}`, title: fav.includes(key) ? 'Remove from Favorites' : 'Add to Favorites', onclick: action(async (e) => { e.preventDefault(); e.stopPropagation(); await rpToggle(key); render(); }) }, fav.includes(key) ? '★' : '☆')),
    h('div', { class: 'sub' }, desc));
  const cats = RP_CATS();
  const favItems = fav.map(rpFind).filter(Boolean);
  main.append(h('div', { class: 'rp-cats' },
    h('div', { class: 'card rp-cat' }, h('h2', {}, '★ Favorites'), favItems.length ? h('div', { class: 'rp-items' }, favItems.map(([k, n, d]) => card(k, n, d))) : h('p', { class: 'muted small' }, 'Click ☆ on a report to keep it here.')),
    cats.map(([, label, , items]) => h('div', { class: 'card rp-cat' }, h('h2', {}, label), h('div', { class: 'rp-items' }, items.map(([k, n, d]) => card(k, n, d)))))));
}
let rpFavCache = null;
async function rpFavorites() { if (!rpFavCache) rpFavCache = (await api('GET', '/api/me/report-favorites').catch(() => ({ favorites: [] }))).favorites; return rpFavCache; }
async function rpToggle(key) { const f = await rpFavorites(); rpFavCache = (await api('PUT', '/api/me/report-favorites', { favorites: f.includes(key) ? f.filter((x) => x !== key) : [...f, key] })).favorites; }
async function rpStar(key) { const f = await rpFavorites(); return h('button', { class: 'no-print', onclick: action(async () => { await rpToggle(key); render(); }) }, f.includes(key) ? '★ In Favorites' : '☆ Add to Favorites'); }

// The customer picker and the date range most reports share.
async function rpBar(t, opts = {}) {
  const orgs = (await api('GET', '/api/provider/customers').catch(() => ({ customers: [] }))).customers;
  const all = [{ id: t.id, name: `${t.name} (your organization)` }, ...orgs];
  const cust = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'All customers'), all.map((c) => h('option', { value: c.id, selected: c.id === rpUI.tenant }, c.name)));
  cust.addEventListener('change', () => { rpUI.tenant = cust.value; render(); });
  const today = new Date(), iso = (x) => x.toISOString().slice(0, 10);
  if (!rpUI.rfrom) { rpUI.rfrom = iso(new Date(today.getTime() - 29 * 86400_000)); rpUI.rto = iso(today); }
  const from = h('input', { type: 'date', value: rpUI.rfrom, style: 'width:auto', onchange: (e) => { rpUI.rfrom = e.target.value; render(); } });
  const to = h('input', { type: 'date', value: rpUI.rto, style: 'width:auto', onchange: (e) => { rpUI.rto = e.target.value; render(); } });
  const bar = h('div', { class: 'row no-print', style: 'gap:8px;margin-bottom:12px;flex-wrap:wrap' }, cust, opts.dates ? [from, h('span', { class: 'sub' }, 'to'), to] : null);
  const custName = () => (rpUI.tenant ? all.find((c) => c.id === rpUI.tenant)?.name : 'All customers');
  const q = (extra = {}) => new URLSearchParams(Object.fromEntries(Object.entries({ tenant: rpUI.tenant, ...(opts.dates ? { from: rpUI.rfrom, to: rpUI.rto } : {}), ...extra }).filter(([, v]) => v !== '' && v != null))).toString();
  return { bar, q, custName, all, range: opts.dates ? rangeText(rpUI.rfrom, rpUI.rto) : '' };
}
const rpTable = (head, rows, numCols = []) => h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, head.map((x, i) => h('th', { class: numCols.includes(i) ? 'num' : '' }, x)))),
  h('tbody', {}, rows.map((r) => h('tr', {}, r.map((v, i) => h('td', { class: numCols.includes(i) ? 'num' : '' }, v === '' || v == null ? h('span', { class: 'sub' }, '—') : v)))))));
const rpStat = (n, l, cls) => h('div', { class: `stat ${cls || ''}` }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l));

// A preset of the report writer, with the customer and date range to change, and "Customize" to open it in Custom reports.
async function presetReport(main, t, name, spec0) {
  if (!rbUI.meta) rbUI.meta = await api('GET', '/api/report-builder/datasets');
  const b = await rpBar(t);
  const spec = { ...rbCopy(spec0), tenantId: rpUI.tenant || '' };
  const RANGES = [['all', 'All time'], ['today', 'Today'], ['last7', 'Last 7 days'], ['last30', 'Last 30 days'], ['last90', 'Last 90 days'], ['this_month', 'This month'], ['last_month', 'Last month'], ['this_quarter', 'This quarter'], ['last_quarter', 'Last quarter'], ['this_year', 'This year'], ['last_year', 'Last year']];
  rpUI.ranges = rpUI.ranges || {};
  if (rpUI.ranges[name]) spec.range = { preset: rpUI.ranges[name] };
  const rangeSel = h('select', { style: 'width:auto', onchange: (e) => { rpUI.ranges[name] = e.target.value; render(); } }, RANGES.map(([k, l]) => h('option', { value: k, selected: (spec.range?.preset || 'all') === k }, l)));
  const out = h('div');
  const run = { ...spec }; if (run.mode !== 'group') run.groupBy = []; else delete run.columns;
  const r = await api('POST', '/api/report-builder/run', { spec: run, tz: rbTz() });
  const csvBtn = h('button', { onclick: action(async () => {
    const res = await fetch('/api/report-builder/csv', { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify({ spec: run, tz: rbTz(), name }) });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'export failed');
    const url = URL.createObjectURL(await res.blob());
    const a = h('a', { href: url, download: `${name}.csv` }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }) }, '⬇ Export CSV');
  const customize = h('button', { title: 'Open this report in Custom reports to change columns, filters or grouping', onclick: () => { Object.assign(rbUI, { current: null, spec: rbCopy(spec), name, result: null }); go(`#/t/${t.id}/reports/custom`); } }, 'Customize…');
  b.bar.append(rangeSel, h('span', { class: 'sub' }, `${r.rows.length.toLocaleString()} row${r.rows.length === 1 ? '' : 's'}`), h('span', { style: 'flex:1' }), customize, csvBtn,
    reportPdfButton(out, name, [b.custName(), RANGES.find(([k]) => k === (spec.range?.preset || 'all'))?.[1]].join(' · ')));
  main.append(b.bar, out);
  const numIdx = r.columns.map((c, i) => [c, i]).filter(([c, i]) => i > 0 && ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type));
  if (spec.mode === 'group' && spec.chart && r.rows.length && numIdx.length) out.append(h('div', { class: 'card' }, rbChart(r, numIdx[0][1], spec.chart)));
  const num = (c) => ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type);
  out.append(r.rows.length ? rpTable(r.columns.map((c) => c.label), r.rows.map((row) => row.map((v, i) => {
    const c = r.columns[i];
    return c.type === 'text' && v && /^[a-z]+(_[a-z]+)*$/.test(v) && /status|priority|kind|source|severity|type/i.test(c.key) ? titleCase(v) : rbFormat(v, c.type);
  })), r.columns.map((c, i) => (num(c) ? i : -1)).filter((i) => i >= 0)) : h('div', { class: 'card empty' }, 'Nothing for these filters.'));
  if (r.truncated) out.append(h('p', { class: 'sub' }, 'Only the first rows are shown: pick one customer or a shorter date range.'));
}

// Reports with their own page.
const RP_OWN = {
  async glance(main, t, name) {
    const b = await rpBar(t);
    const d = await api('GET', `/api/reports/glance?${b.q()}`);
    const out = h('div');
    b.bar.append(h('span', { style: 'flex:1' }), reportPdfButton(out, name, b.custName()));
    main.append(b.bar, out);
    out.append(h('h3', {}, 'Devices'), h('div', { class: 'stats' }, rpStat(d.customers, 'Customers'), rpStat(d.devices, 'Managed devices'), rpStat(d.online, 'Online', 'ok'), rpStat(d.offline, 'Offline', d.offline ? 'warn' : ''), rpStat(d.windows, 'Windows')),
      h('h3', {}, 'Alerts and tickets'), h('div', { class: 'stats' }, rpStat(d.alerts.critical, 'Critical alerts', d.alerts.critical ? 'bad' : ''), rpStat(d.alerts.warning, 'Warnings', d.alerts.warning ? 'warn' : ''), rpStat(d.tickets.open, 'Open tickets'), rpStat(d.tickets.unassigned, 'Unassigned', d.tickets.unassigned ? 'warn' : ''), rpStat(`${d.tickets.new7} / ${d.tickets.resolved7}`, 'Opened / resolved, last 7 days')),
      h('h3', {}, 'Patches and backups'), h('div', { class: 'stats' }, rpStat(d.patches.devicesMissing, 'Devices missing updates', d.patches.devicesMissing ? 'warn' : ''), rpStat(d.patches.devicesMissingSecurity, 'Missing security updates', d.patches.devicesMissingSecurity ? 'bad' : ''), rpStat(d.patches.rebootPending, 'Restart pending'), rpStat(d.backups.ok, 'Backups OK', 'ok'), rpStat(d.backups.failed, 'Backups failing', d.backups.failed ? 'bad' : '')),
      h('h3', {}, 'Agent versions'), rpTable(['Version', 'Devices'], d.agents.map((a) => [a.v || 'unknown', String(a.c)]), [1]));
  },
  async ticketMetrics(main, t, name) {
    const b = await rpBar(t, { dates: true });
    const d = await api('GET', `/api/reports/ticket-metrics?${b.q()}`);
    const out = h('div');
    b.bar.append(h('span', { style: 'flex:1' }), reportPdfButton(out, name, [b.custName(), b.range].join(' · ')));
    main.append(b.bar, out);
    const hrs = (x) => (x == null ? '—' : x < 1 ? `${Math.round(x * 60)} min` : x < 48 ? `${x} h` : `${Math.round(x / 24 * 10) / 10} days`);
    out.append(h('div', { class: 'stats' }, rpStat(d.created, 'Opened'), rpStat(d.resolved, 'Resolved', 'ok'), rpStat(d.stillOpen, 'Opened and still open', d.stillOpen ? 'warn' : ''), rpStat(d.backlog, 'Open now (all)'),
      rpStat(hrs(d.firstResponse.avg), `Average first response (${d.firstResponse.answered} answered)`), rpStat(hrs(d.firstResponse.median), 'Median first response'), rpStat(hrs(d.resolution.avg), 'Average time to resolve'), rpStat(hrs(d.resolution.median), 'Median time to resolve')));
    const days = Object.entries(d.byDay).sort();
    if (days.length > 1) out.append(h('div', { class: 'card' }, h('h3', { style: 'margin-top:0' }, 'Tickets opened per day'), rbChart({ columns: [{ key: 'day', label: 'Day', type: 'day' }, { key: 'n', label: 'Tickets', type: 'number' }], rows: days }, 1, 'line')));
    const list = (title, rows) => h('div', { class: 'card' }, h('h3', { style: 'margin-top:0' }, title), rows.length ? rpTable(['', 'Tickets'], rows.map(([k, n]) => [titleCase(k), String(n)]), [1]) : h('p', { class: 'muted small' }, 'None.'));
    out.append(h('div', { class: 'grid2' }, list('By priority', d.byPriority), list('By source', d.bySource), list('By type', d.byType), list('By customer (top 15)', d.byCustomer)));
  },
  async techCompare(main, t, name) {
    const b = await rpBar(t, { dates: true });
    const d = await api('GET', `/api/reports/technicians?${b.q()}`);
    const out = h('div');
    b.bar.append(h('span', { style: 'flex:1' }), reportPdfButton(out, name, [b.custName(), b.range].join(' · ')));
    main.append(b.bar, out);
    out.append(rpTable(['Technician', 'Open now', 'Assigned (new)', 'Resolved', 'Avg hours to resolve', 'Replies', 'Hours logged', 'Billable hours', 'Billed'],
      d.technicians.map((x) => [h('div', {}, h('b', {}, x.name), h('div', { class: 'sub' }, x.email)), String(x.open), String(x.assigned), String(x.resolved), x.avgResolveHours == null ? '' : String(x.avgResolveHours), String(x.replies), x.hours.toFixed(2), x.billableHours.toFixed(2), fmtMoney(x.billed)]),
      [1, 2, 3, 4, 5, 6, 7, 8]));
  },
  async hardware(main, t, name) { return rpScanned(main, t, name, 'hardware', 'system', ['Customer', 'Device', 'Operating system', 'Vendor', 'Model', 'Serial #', 'BIOS', 'Processor', 'Memory', 'Disks', 'Details from'],
    (r) => [r.customer, h('a', { href: `#/t/${r.tenantId}/device/${r.id}` }, r.name), r.os, r.vendor, r.model, r.serial ? h('span', { class: 'mono' }, r.serial) : '', r.bios, r.cpu, r.memGB ? `${r.memGB} GB` : '', r.disks, r.scannedAt ? ago(r.scannedAt) : h('span', { class: 'chip warn' }, 'not read yet')]); },
  async msLicensing(main, t, name) { return rpScanned(main, t, name, 'mslicensing', 'system', ['Customer', 'Device', 'Windows', 'Edition', 'Activated', 'Channel', 'Windows key', 'Office', 'Office keys', 'Details from'],
    (r) => [r.customer, h('a', { href: `#/t/${r.tenantId}/device/${r.id}` }, r.name), r.windows, r.edition, r.activated == null ? '' : r.activated ? h('span', { class: 'chip ok' }, 'Yes') : h('span', { class: 'chip bad' }, 'No'), r.channel, r.windowsKey ? h('span', { class: 'mono' }, r.windowsKey) : '', r.office, r.officeKeys, r.scannedAt ? ago(r.scannedAt) : h('span', { class: 'chip warn' }, 'not read yet')],
    'Keys show their last 5 characters only.'); },
  async software(main, t, name) {
    const b = await rpBar(t);
    const d = await api('GET', `/api/reports/software?${b.q()}`);
    const out = h('div');
    const q = h('input', { type: 'search', placeholder: 'Search programs', style: 'max-width:240px' });
    b.bar.append(q, h('span', { class: 'sub' }, `${d.rows.length} programs · read on ${d.scanned} of ${d.total} computers`), h('span', { style: 'flex:1' }), rpScanBtn('software', b),
      h('a', { class: 'btn', href: `/api/reports/software?${b.q({ format: 'csv' })}` }, '⬇ Export CSV'), reportPdfButton(out, name, b.custName()));
    main.append(b.bar, out);
    const draw = () => { const w = q.value.trim().toLowerCase(); out.replaceChildren(rpTable(['Program', 'Publisher', 'Computers', 'Versions', 'Customers'],
      d.rows.filter((x) => !w || `${x.name} ${x.publisher}`.toLowerCase().includes(w)).slice(0, 1000).map((x) => [h('b', {}, x.name), x.publisher, String(x.devices), x.versions.join(', '), x.customers.join(', ')]), [2])); };
    q.addEventListener('input', draw); draw();
  },
};
function rpScanBtn(kind, b) {
  return h('button', { title: 'Reads it again on every online computer (takes a minute or two)', onclick: action(async () => {
    const r = await api('POST', '/api/reports/scan', { kind, tenantId: rpUI.tenant || undefined });
    toast(`Reading ${kind === 'software' ? 'software' : 'system details'} on ${r.queued} computer${r.queued === 1 ? '' : 's'}: reload this report in a minute or two`);
  }) }, '↻ Refresh from computers');
}
async function rpScanned(main, t, name, path, kind, head, row, note) {
  const b = await rpBar(t);
  const d = await api('GET', `/api/reports/${path}?${b.q()}`);
  const out = h('div');
  const missing = d.rows.filter((r) => !r.scannedAt).length;
  b.bar.append(h('span', { class: 'sub' }, `${d.rows.length} computers${missing ? ` · ${missing} not read yet` : ''}`), h('span', { style: 'flex:1' }), rpScanBtn(kind, b),
    h('a', { class: 'btn', href: `/api/reports/${path}?${b.q({ format: 'csv' })}` }, '⬇ Export CSV'), reportPdfButton(out, name, b.custName()));
  main.append(b.bar, out);
  if (note || missing) out.append(h('p', { class: 'muted small no-print' }, [note, missing ? 'Computers "not read yet" fill in after "Refresh from computers" (online ones), or when someone opens their Hardware tab.' : ''].filter(Boolean).join(' ')));
  out.append(d.rows.length ? rpTable(head, d.rows.map(row)) : h('div', { class: 'card empty' }, 'No computers.'));
}

// The reports that were tabs before: same pages, one per report.
async function legacyReport(main, t, tab, title) {
  rpUI.tab = tab || 'inventory';
  const orgs = (await api('GET', '/api/provider/customers').catch(() => ({ customers: [] }))).customers;
  const all = [{ id: t.id, name: `${t.name} (your organization)` }, ...orgs];
  const today = new Date(), iso = (x) => x.toISOString().slice(0, 10);
  if (!rpUI.from) { rpUI.from = iso(new Date(today.getFullYear(), today.getMonth(), 1)); rpUI.to = iso(today); rpUI.month = iso(today).slice(0, 7); }
  if (!title) main.append(h('div', { class: 'no-print' }, header('Reports', 'Device inventory, patch and backup status, tickets and time, and a monthly summary.')));
  if (rpUI.tab === 'custom') return customReportsTab(main, all);
  const cust = h('select', { style: 'width:auto' }, rpUI.tab !== 'summary' ? h('option', { value: '' }, 'All customers') : null, all.map((c) => h('option', { value: c.id, selected: c.id === rpUI.tenant }, c.name)));
  if (rpUI.tab === 'summary' && !rpUI.tenant) rpUI.tenant = orgs[0]?.id || t.id;
  cust.value = rpUI.tenant;
  cust.addEventListener('change', () => { rpUI.tenant = cust.value; render(); });
  const q = (extra = {}) => new URLSearchParams(Object.fromEntries(Object.entries({ tenant: rpUI.tenant, ...extra }).filter(([, v]) => v !== '' && v != null))).toString();
  const csvBtn = (path, extra) => h('a', { class: 'btn', href: `/api/reports/${path}?${q({ ...extra, format: 'csv' })}` }, '⬇ Export CSV');
  const bar = h('div', { class: 'row no-print', style: 'gap:8px;margin-bottom:12px' }, cust);
  const out = h('div');
  main.append(bar, out);
  const custName = () => (rpUI.tenant ? all.find((c) => c.id === rpUI.tenant)?.name : 'All customers');
  const pdfBtn = (name, range) => reportPdfButton(out, name, [custName(), range].filter(Boolean).join(' · '));
  const num = (v, cls) => (v ? h('span', { class: `chip ${cls}` }, String(v)) : h('span', { class: 'sub' }, '0'));

  if (rpUI.tab === 'inventory') {
    const d = await api('GET', `/api/reports/inventory?${q()}`);
    bar.append(h('span', { class: 'sub' }, `${d.rows.length} devices`), h('span', { style: 'flex:1' }), csvBtn('inventory'), pdfBtn('Device inventory'));
    out.append(h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Device', 'Customer', 'OS', 'Address', 'Agent', 'CPU', 'Memory', 'Disk (free)', 'Uptime', 'Last seen'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.rows.map((r) => h('tr', {},
        h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${r.online ? 'on' : ''}` }), r.name), r.hostname && r.hostname !== r.name ? h('div', { class: 'sub' }, r.hostname) : null),
        h('td', {}, r.customer), h('td', { class: 'sub' }, r.os || ''), h('td', { class: 'mono sub' }, r.ip),
        h('td', { class: 'sub' }, r.managed ? r.agentVersion || 'yes' : 'no agent'),
        h('td', { class: 'sub' }, r.cores ? `${r.cores} cores` : '—'), h('td', { class: 'sub' }, r.memGB ? `${r.memGB} GB` : '—'),
        h('td', { class: 'sub' }, r.diskGB ? `${r.diskGB} GB (${r.diskFreeGB} free)` : '—'), h('td', { class: 'sub' }, r.uptimeDays != null ? `${r.uptimeDays} d` : '—'),
        h('td', { class: 'sub' }, r.online ? 'Online' : r.lastSeen ? ago(r.lastSeen) : 'never')))))));
  }

  if (rpUI.tab === 'health') {
    const prob = h('input', { type: 'checkbox', checked: rpUI.problems });
    prob.addEventListener('change', () => { rpUI.problems = prob.checked; render(); });
    const d = await api('GET', `/api/reports/health?${q({ problems: rpUI.problems ? '1' : '' })}`);
    bar.append(h('label', { class: 'check', style: 'margin:0' }, prob, h('span', {}, 'Only devices that need attention')), h('span', { class: 'sub' }, `${d.rows.length} devices`), h('span', { style: 'flex:1' }), csvBtn('health', { problems: rpUI.problems ? '1' : '' }), pdfBtn('Patch & backup status', rpUI.problems ? 'only devices that need attention' : ''));
    const BK = { ok: ['ok', 'OK'], running: ['run', 'Backing up'], failure: ['bad', 'Failed'], canceled: ['', 'Canceled'], notProtected: ['warn', 'Not protected'], blocked: ['off', 'Off'] };
    out.append(h('div', { class: 'tablewrap' }, d.rows.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['Device', 'Customer', 'Patches', 'Security', 'Critical', 'Other', 'Apps', 'Restart', 'Backup', 'Last good backup'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.rows.map((r) => { const [pc, pl] = PATCH_STATUS[r.patch.status] || ['', r.patch.status]; const [bc, bl] = r.backup ? (r.backup.on ? BK[r.backup.state] || ['', r.backup.state] : BK.blocked) : ['off', 'n/a'];
        return h('tr', {},
          h('td', {}, h('div', { class: 'name' }, h('span', { class: `dot ${r.online ? 'on' : ''}` }), r.name), h('div', { class: 'sub' }, r.os || '')),
          h('td', {}, r.customer),
          h('td', {}, h('span', { class: `bk-state ${pc}` }, pl)), h('td', {}, num(r.patch.security, 'bad')), h('td', {}, num(r.patch.critical, 'bad')), h('td', {}, num(r.patch.other, 'warn')), h('td', {}, num(r.patch.apps, '')),
          h('td', {}, r.patch.rebootPending ? h('span', { class: 'chip warn' }, 'pending') : h('span', { class: 'sub' }, '—')),
          h('td', {}, h('span', { class: `bk-state ${bc}` }, bl), r.backup?.message && r.backup.state === 'failure' ? h('div', { class: 'sub bk-why', title: r.backup.message }, r.backup.message) : null),
          h('td', { class: 'sub' }, r.backup?.lastSuccessAt ? fmtWhen(r.backup.lastSuccessAt) : '—'));
      }))) : h('div', { class: 'empty' }, rpUI.problems ? 'Nothing needs attention. 🎉' : 'No devices.')));
  }

  if (rpUI.tab === 'sales') return salesReportTab(bar, out, q, pdfBtn);
  if (rpUI.tab === 'tickets') {
    const from = h('input', { type: 'date', value: rpUI.from, style: 'width:auto' }), to = h('input', { type: 'date', value: rpUI.to, style: 'width:auto' });
    for (const el of [from, to]) el.addEventListener('change', () => { rpUI.from = from.value; rpUI.to = to.value; render(); });
    const d = await api('GET', `/api/reports/tickets?${q({ from: rpUI.from, to: rpUI.to })}`);
    bar.append(h('span', { class: 'sub' }, 'From'), from, h('span', { class: 'sub' }, 'to'), to, h('span', { style: 'flex:1' }), csvBtn('tickets', { from: rpUI.from, to: rpUI.to }), pdfBtn('Tickets & time', rangeText(rpUI.from, rpUI.to)));
    const tt = d.totals;
    out.append(h('div', { class: 'stats' }, [['Tickets opened', tt.opened], ['Tickets resolved', tt.closed], ['Hours worked', tt.hours], ['Billable', `${tt.billableHours} h · ${tt.amount.toFixed(2)}`]]
      .map(([l, n]) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))),
    h('div', { class: 'grid2' },
      h('div', {}, h('h2', {}, 'By customer'), h('div', { class: 'tablewrap' }, d.customers.length ? h('table', {},
        h('thead', {}, h('tr', {}, ['Customer', 'Opened', 'Resolved', 'Open now', 'Hours', 'Billable', 'Amount'].map((x) => h('th', {}, x)))),
        h('tbody', {}, d.customers.map((c) => h('tr', {}, h('td', { class: 'name' }, c.customer), h('td', {}, c.opened), h('td', {}, c.closed), h('td', {}, c.openNow), h('td', {}, c.hours), h('td', {}, c.billableHours), h('td', {}, c.amount.toFixed(2))))))
        : h('div', { class: 'empty' }, 'Nothing in this period.'))),
      h('div', {}, h('h2', {}, 'By technician'), h('div', { class: 'tablewrap' }, d.technicians.length ? h('table', {},
        h('thead', {}, h('tr', {}, ['Technician', 'Entries', 'Hours', 'Billable', 'Amount'].map((x) => h('th', {}, x)))),
        h('tbody', {}, d.technicians.map((x) => h('tr', {}, h('td', { class: 'name' }, x.technician), h('td', {}, x.entries), h('td', {}, x.hours), h('td', {}, x.billableHours), h('td', {}, x.amount.toFixed(2))))))
        : h('div', { class: 'empty' }, 'No time logged in this period.')))),
    h('h2', { style: 'margin-top:18px' }, 'Time entries'),
    h('div', { class: 'tablewrap' }, d.entries.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['When', 'Customer', 'Ticket', 'Technician', 'Hours', 'Billable', 'Amount', 'Description'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.entries.map((e) => h('tr', {}, h('td', { class: 'sub' }, fmtWhen(e.at)), h('td', {}, e.customer), h('td', {}, `#${e.ticket} ${e.subject}`), h('td', {}, e.technician), h('td', {}, e.hours),
        h('td', {}, e.billable ? e.rate || 'yes' : h('span', { class: 'sub' }, 'no')), h('td', {}, e.amount.toFixed(2)), h('td', { class: 'te-note', title: e.note }, e.note)))))
      : h('div', { class: 'empty' }, 'No time logged in this period.')));
  }

  if (rpUI.tab === 'summary') {
    const month = h('input', { type: 'month', value: rpUI.month, style: 'width:auto' });
    month.addEventListener('change', () => { rpUI.month = month.value; render(); });
    const d = await api('GET', `/api/reports/summary?${q({ month: rpUI.month })}`);
    bar.append(month, h('span', { style: 'flex:1' }), h('button', { class: 'primary', onclick: () => savePdf(`${custName()} summary ${month.value || ''}`.trim()) }, '⬇ PDF'));
    const monthName = new Date(`${d.month}-15`).toLocaleDateString([], { month: 'long', year: 'numeric' });
    const sec = (title, ...kids) => h('section', { class: 'rp-sec' }, h('h2', {}, title), ...kids);
    const kv = (pairs) => h('div', { class: 'rp-kv' }, pairs.map(([l, v, cls]) => h('div', { class: `rp-k ${cls || ''}` }, h('div', { class: 'n' }, v), h('div', { class: 'l' }, l))));
    out.append(h('article', { class: 'rp-doc' },
      h('header', { class: 'rp-head' }, h('img', { src: '/logo-64.png', alt: '' }), h('div', {}, h('div', { class: 'rp-from' }, d.provider || 'SBS Beacon'), h('h1', {}, `${d.customer}`), h('div', { class: 'sub' }, `Monthly IT report · ${monthName}`))),
      kv([['Devices', `${d.devices.online} / ${d.devices.total} online`], ['Up to date (Windows)', `${d.health.patchedOk} / ${d.health.windows}`, d.health.missingSecurity ? 'warn' : ''],
        ['Backed up', `${d.health.backupOk} / ${d.health.backupDevices}`], ['Tickets resolved', `${d.tickets.resolved} of ${d.tickets.opened} opened`], ['Hours of support', d.time.hours]]),
      sec('Updates and security', h('p', {}, `${d.patches.updatesInstalled} update${d.patches.updatesInstalled === 1 ? '' : 's'} installed this month in ${d.patches.installs} install run${d.patches.installs === 1 ? '' : 's'}${d.patches.failed ? ` (${d.patches.failed} failed)` : ''}. `,
        d.health.missingSecurity ? `${d.health.missingSecurity} computer${d.health.missingSecurity === 1 ? ' is' : 's are'} still missing security updates.` : 'No computer is missing security updates.'),
      h('p', {}, `${d.alerts.opened} alert${d.alerts.opened === 1 ? '' : 's'} raised (${d.alerts.critical} critical).`)),
      sec('Backups', h('p', {}, `${d.backups.success || 0} successful backup${(d.backups.success || 0) === 1 ? '' : 's'}${d.backups.warning ? `, ${d.backups.warning} with skipped files` : ''}${d.backups.failed ? `, ${d.backups.failed} failed` : ''}.`)),
      sec('Computers', h('table', { class: 'rp-table' }, h('thead', {}, h('tr', {}, ['Device', 'Operating system', 'Updates', 'Backup', 'Last seen'].map((x) => h('th', {}, x)))),
        h('tbody', {}, d.health.rows.map((r) => h('tr', {}, h('td', {}, r.name), h('td', {}, r.os || ''), h('td', {}, (PATCH_STATUS[r.patch.status] || [, r.patch.status])[1]),
          h('td', {}, r.backup ? (r.backup.on ? r.backup.state === 'ok' ? 'OK' : r.backup.state === 'failure' ? 'Failed' : r.backup.plans ? 'Not yet' : 'No plan' : 'Off') : '—'),
          h('td', {}, r.online ? 'Online' : d.devices.list.find((x) => x.id === r.id)?.lastSeen ? fmtWhen(d.devices.list.find((x) => x.id === r.id).lastSeen) : '—')))))),
      sec('Support tickets', d.tickets.list.length ? h('table', { class: 'rp-table' }, h('thead', {}, h('tr', {}, ['#', 'Subject', 'Opened', 'Status'].map((x) => h('th', {}, x)))),
        h('tbody', {}, d.tickets.list.map((k) => h('tr', {}, h('td', {}, k.number), h('td', {}, k.subject), h('td', {}, fmtWhen(k.created_at)), h('td', {}, T_STATUS[k.status] || k.status)))))
        : h('p', {}, 'No tickets this month.')),
      d.bill && d.bill.lines.length ? sec('Charges this month', h('table', { class: 'rp-table' }, h('tbody', {}, d.bill.lines.map((l) => h('tr', {}, h('td', {}, l.label), h('td', {}, `${l.quantity} ${l.unit}${l.quantity === 1 ? '' : 's'} × ${l.price}`), h('td', { style: 'text-align:right' }, l.amount.toFixed(2)))),
        h('tr', {}, h('td', { colspan: 2 }, h('b', {}, 'Total')), h('td', { style: 'text-align:right' }, h('b', {}, d.bill.total.toFixed(2))))))) : null,
      h('footer', { class: 'rp-foot' }, `Prepared by ${d.provider || 'your IT provider'} on ${new Date(d.generatedAt).toLocaleDateString()}.`)));
  }
}

// ---------- billing ----------
const billState = { month: '' };
async function billingPage(main, t) {
  if (!isSysAdmin()) { main.append(header('Billing', ''), h('div', { class: 'empty' }, 'Only a System Administrator can open billing.')); return; }
  const now = new Date().toISOString().slice(0, 7);
  const month = billState.month || now;
  const d = await api('GET', `/api/billing?month=${month}`);
  const money = (n, max = 2) => new Intl.NumberFormat(undefined, { style: 'currency', currency: d.currency, maximumFractionDigits: max }).format(n);
  const months = Array.from({ length: 13 }, (_, i) => { const x = new Date(); x.setUTCDate(1); x.setUTCMonth(x.getUTCMonth() - i); return x.toISOString().slice(0, 7); });
  const sel = h('select', { style: 'width:auto', onchange: (e) => { billState.month = e.target.value; render(); } },
    months.map((m) => h('option', { value: m, selected: m === month }, new Date(`${m}-15`).toLocaleDateString(undefined, { month: 'long', year: 'numeric' }) + (m === now ? ' (so far)' : ''))));
  main.append(header('Billing', 'Each customer is billed for the service icons switched on for its devices, plus backup storage per GB. Each month is billed on its busiest day.',
    sel, h('a', { class: 'button', href: `/api/billing/export.csv?month=${month}` }, 'Export CSV'), h('button', { onclick: () => taxModal(d) }, 'Sales tax'), h('button', { class: 'primary', onclick: () => pricesModal(d) }, 'Prices')));
  main.append(h('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:12px' }, h('h2', { style: 'font-size:15px;margin:0 0 2px' }, 'Sales tax'),
    h('div', { class: 'sub' }, d.tax.rate ? `${d.tax.name}: ${d.tax.rate}% on computers and parts sold, products added to tickets${d.tax.services ? ', and services and labor' : ''}. Exempt customers and customers with their own rate: Special prices.` : 'Off (0%). ', d.tax.rate ? null : h('a', { href: '#', onclick: (e) => { e.preventDefault(); taxModal(d); } }, 'Set a rate'))));
  const unpriced = Object.keys(d.builtin).filter((k) => !d.prices[k]);
  if (unpriced.length === Object.keys(d.builtin).length && !d.addons.length) main.append(h('div', { class: 'secret' }, 'Set your prices first (Prices).'));
  main.append(h('div', { class: 'stats' },
    [[money(d.total), d.current ? 'This month so far' : 'Total'], [d.customers.filter((c) => c.total > 0).length, 'Customers billed'],
      [money(d.customers.length ? d.total / Math.max(1, d.customers.filter((c) => c.total > 0).length) : 0), 'Average per customer']]
      .map(([n, l]) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))));
  main.append(h('div', { class: 'tablewrap' }, d.customers.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Customer / item', 'Quantity', 'Price', 'Amount', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.customers.flatMap((c) => [
      h('tr', { class: 'billcust' }, h('td', {}, h('div', { class: 'name' }, c.name)), h('td', {}), h('td', {}), h('td', { class: 'name' }, money(c.total)),
        h('td', { style: 'text-align:right' }, c.taxExempt ? h('span', { class: 'chip', style: 'margin-right:6px' }, 'tax exempt') : null, h('button', { class: 'sm', onclick: () => customerPricesModal(d, c) }, 'Special prices'))),
      ...(c.lines.length ? c.lines.map((l) => h('tr', { class: 'billline' },
        h('td', {}, l.label, l.special && h('span', { class: 'chip accent', style: 'margin-left:6px' }, 'special price')),
        h('td', {}, l.item === 'tax' ? '' : `${l.quantity} ${l.unit}${l.quantity === 1 || l.unit === 'GB' ? '' : 's'}`),
        h('td', { class: 'sub' }, l.item === 'tax' ? '' : `${money(l.price, 4)} / ${l.unit}`),
        h('td', {}, money(l.amount)), h('td', {})))
        : [h('tr', { class: 'billline' }, h('td', { class: 'sub', colspan: 5 }, 'Nothing billable this month.'))]),
    ]))) : h('div', { class: 'empty' }, 'No customers yet.')));
}

function pricesModal(d) {
  const err = h('div');
  const inputs = Object.fromEntries(Object.entries(d.builtin).map(([k]) => [k, h('input', { type: 'number', min: 0, step: '0.01', value: d.prices[k] ?? 0, style: 'width:110px' })]));
  const addons = d.addons.map((a) => ({ ...a }));
  const list = h('div');
  const drawAddons = () => list.replaceChildren(...addons.map((a, i) => h('div', { class: 'row', style: 'margin-bottom:6px;flex-wrap:nowrap' },
    h('input', { type: 'text', value: a.name, placeholder: 'DriveStrike', oninput: (e) => { a.name = e.target.value; } }),
    h('input', { type: 'number', min: 0, step: '0.01', value: a.price, style: 'width:110px', oninput: (e) => { a.price = e.target.value; } }),
    h('span', { class: 'sub', style: 'white-space:nowrap' }, 'per device per month'),
    h('button', { class: 'ghost', title: 'Remove', onclick: () => { addons.splice(i, 1); drawAddons(); } }, '✕'))));
  drawAddons();
  const rates = (d.rates || []).map((r) => ({ ...r }));
  const rateList = h('div');
  const drawRates = () => rateList.replaceChildren(...rates.map((r, i) => h('div', { class: 'row', style: 'margin-bottom:6px;flex-wrap:nowrap' },
    h('input', { type: 'text', value: r.name, placeholder: 'Hourly Rate', oninput: (e) => { r.name = e.target.value; } }),
    h('input', { type: 'number', min: 0, step: '0.01', value: r.price, style: 'width:110px', oninput: (e) => { r.price = e.target.value; } }),
    h('span', { class: 'sub', style: 'white-space:nowrap' }, i === 0 ? 'per hour (default)' : 'per hour'),
    h('button', { class: 'ghost', title: 'Remove', disabled: rates.length === 1, onclick: () => { rates.splice(i, 1); drawRates(); } }, '✕'))));
  drawRates();
  openModal('Prices', err,
    h('p', { class: 'muted small' }, 'Your default monthly prices. Each device is billed for every service icon switched on for it. Give a customer different prices with "Special prices".'),
    h('table', {}, h('tbody', {}, Object.entries(d.builtin).map(([k, b]) => h('tr', {}, h('td', {}, b.label), h('td', {}, inputs[k]), h('td', { class: 'sub' }, `per ${b.unit} per month`,
      k === 'storage' ? ' (all of a customer\'s backups)' : ' (with this service\'s icon on)'))))),
    h('h3', { style: 'margin-top:16px' }, 'Your own add-ons'),
    h('p', { class: 'muted small' }, 'Services you provide outside SBS Beacon, like DriveStrike. Each add-on gets its own icon on every customer and device; switch it on where you provide it.'),
    list, h('button', { class: 'sm', onclick: () => { addons.push({ name: '', price: 0, unit: 'device' }); drawAddons(); } }, '+ Add-on'),
    h('h3', { style: 'margin-top:16px' }, 'Labor rates'),
    h('p', { class: 'muted small' }, 'For billable time on tickets ("Add time entry"). Each month\'s bill adds the hours per rate. The first rate is the default.'),
    rateList, h('button', { class: 'sm', onclick: () => { rates.push({ name: '', price: 0 }); drawRates(); } }, '+ Rate'),
    h('div', { class: 'row', style: 'margin-top:16px' }, h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', '/api/billing/prices', { prices: Object.fromEntries(Object.entries(inputs).map(([k, i]) => [k, +i.value || 0])), addons: addons.map((a) => ({ id: a.id, name: a.name, price: +a.price || 0, unit: 'device' })), rates: rates.map((r) => ({ id: r.id, name: r.name, price: +r.price || 0 })) });
      toast('Prices saved'); closeModal(); render();
    }, err) }, 'Save')));
}

function taxModal(d) {
  const err = h('div');
  const rate = h('input', { type: 'number', min: 0, max: 30, step: '0.001', value: d.tax.rate, style: 'width:120px' });
  const name = h('input', { type: 'text', value: d.tax.name });
  const services = h('input', { type: 'checkbox', checked: d.tax.services });
  openModal('Sales tax', err,
    h('div', { class: 'row', style: 'gap:14px' }, h('div', { class: 'field' }, h('label', {}, 'Rate (%)'), rate), h('div', { class: 'field', style: 'flex:1' }, h('label', {}, 'Name on the bill'), name)),
    h('p', { class: 'sub' }, 'Applies to computers and parts sold from Inventory, and to products added to tickets marked taxable. 0 turns it off.'),
    h('label', { class: 'check' }, services, h('span', {}, 'Tax services and labor too', h('div', { class: 'hint' }, 'Device services, contract fees and ticket labor. In Virginia most IT services are not taxed; check with your accountant.'))),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'),
      h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/billing/tax', { rate: rate.value || 0, name: name.value, services: services.checked }); closeModal(); toast('Sales tax saved'); render(); }, err) }, 'Save')));
}
async function customerPricesModal(d, c) {
  const err = h('div');
  const got = await api('GET', `/api/billing/customers/${c.id}`);
  const cur = got.overrides;
  const exempt = h('input', { type: 'checkbox', checked: got.tax.exempt });
  const ownRate = h('input', { type: 'number', min: 0, max: 30, step: '0.001', value: got.tax.rate ?? '', placeholder: `${d.tax.rate} (default)`, style: 'width:130px' });
  const price = (item, dflt) => h('input', { type: 'number', min: 0, step: '0.01', value: cur[item]?.price ?? '', placeholder: `${dflt} (default)`, style: 'width:130px' });
  const rows = [
    ...Object.entries(d.builtin).map(([k, b]) => ({ item: k, label: b.label, unit: b.unit, price: price(k, d.prices[k] ?? 0) })),
    ...d.addons.map((a) => ({ item: a.id, label: a.name, unit: 'device', price: price(a.id, a.price) })),
  ];
  openModal(`${c.name}: special prices`, err,
    h('p', { class: 'muted small' }, 'Leave a price empty to use your default. Quantities come from the devices\' service icons and backup storage.'),
    h('table', {}, h('thead', {}, h('tr', {}, ['Item', 'Price'].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map((r) => h('tr', {}, h('td', {}, r.label, h('div', { class: 'sub' }, `per ${r.unit}`)), h('td', {}, r.price))))),
    h('h3', { style: 'margin-top:16px' }, 'Sales tax'),
    h('label', { class: 'check' }, exempt, h('span', {}, 'Tax exempt', h('div', { class: 'hint' }, 'No sales tax on this customer\'s bill (keep their exemption certificate on file).'))),
    h('div', { class: 'row' }, 'Its own rate', ownRate, '%'),
    h('button', { class: 'primary', style: 'margin-top:14px', onclick: action(async () => {
      const overrides = Object.fromEntries(rows.map((r) => [r.item, { price: r.price.value === '' ? null : +r.price.value }]));
      await api('PUT', `/api/billing/customers/${c.id}`, { overrides });
      await api('PUT', `/api/billing/customers/${c.id}/tax`, { exempt: exempt.checked, rate: ownRate.value });
      toast('Saved'); closeModal(); render();
    }, err) }, 'Save'));
}

// ---------- tickets ----------
const T_STATUS = { open: 'Open', in_progress: 'In progress', scheduled: 'Scheduled', waiting: 'Waiting on Customer', on_hold: 'On Hold', resolved: 'Resolved', closed: 'Closed' };
const T_PRIO = { urgent: 'Critical', high: 'High', normal: 'Medium', low: 'Low' };
const T_TYPE = { incident: 'Incident', problem: 'Problem', request: 'Request', change: 'Change' };
const T_IMPACT = { none: 'No impact', minor: 'Minor', major: 'Major', site_down: 'Site down', server_issue: 'Server issue', crisis: 'Crisis' };
const T_SOURCE = { web: 'Technician', portal: 'Customer', alert: 'Monitoring alert', tray: 'Request support (tray)', email: 'Email' };
// Statuses come from Settings → Ticket statuses (System Administrators edit them).
const T_META = {};
const ST_CHIP = { blue: 'accent', amber: 'warn', green: 'ok', red: 'bad', gray: '', purple: 'st-purple', teal: 'st-teal' };
const stClass = (key) => `stc-${T_META[key]?.color || 'gray'}`;
async function loadTicketStatuses() {
  const d = await api('GET', '/api/tickets/statuses').catch(() => null);
  if (!d) return;
  for (const k of Object.keys(T_STATUS)) delete T_STATUS[k];
  for (const k of Object.keys(T_META)) delete T_META[k];
  for (const x of d.statuses) { T_STATUS[x.key] = x.label; T_META[x.key] = x; }
  const of = (bases) => d.statuses.filter((x) => bases.includes(x.base)).map((x) => x.key);
  ACTIVE_ST.splice(0, ACTIVE_ST.length, ...of(['open', 'in_progress', 'waiting']));
  T_VIEWS.splice(0, T_VIEWS.length,
    ['active', 'All Active Tickets', { statuses: ACTIVE_ST }],
    ['mine', 'My Tickets', { statuses: ACTIVE_ST, techs: ['me'] }],
  );
  if (!T_VIEWS.some(([k]) => k === tkUI.view)) tkUI.view = 'active';
}
const statusChip = (s) => h('span', { class: `chip ${ST_CHIP[T_META[s]?.color] ?? ''}` }, T_STATUS[s] || s);
// SLA: how long is left (wall clock to the due time), or met / breached / paused.
const fmtLeft = (ms) => { const m = Math.max(0, Math.round(ms / 60000)); if (m < 1) return '<1m'; if (m < 60) return `${m}m`; const hh = Math.floor(m / 60); if (hh < 48) return `${hh}h${m % 60 ? ` ${m % 60}m` : ''}`; return `${Math.floor(hh / 24)}d${hh % 24 ? ` ${hh % 24}h` : ''}`; };
const fmtMin = (m) => fmtLeft(m * 60000);
function slaChip(sla) {
  if (!sla || !sla.state) return h('span', { class: 'sub' }, '—');
  const what = sla.next === 'response' ? 'Response' : 'Resolution';
  const title = [`${sla.policy} (${sla.hours === '24x7' ? '24×7' : 'business hours'})`,
    sla.response ? `First response: ${fmtMin(sla.response.target)} target · ${sla.response.at ? `answered ${new Date(sla.response.at).toLocaleString()}` : `due ${new Date(sla.response.due).toLocaleString()}`} · ${sla.response.state.replace('_', ' ')}` : '',
    sla.resolution ? `Resolution: ${fmtMin(sla.resolution.target)} target · ${fmtMin(Math.max(0, sla.resolution.elapsed))} used · ${sla.resolution.state.replace('_', ' ')}` : ''].filter(Boolean).join('\n');
  const left = fmtLeft((sla.due || Date.now()) - Date.now());
  const [cls, label, sub] = {
    breached: ['bad', 'Breached', what.toLowerCase()], at_risk: ['warn', left, `to ${sla.next === 'response' ? 'respond' : 'resolve'}`], running: ['', left, `to ${sla.next === 'response' ? 'respond' : 'resolve'}`],
    paused: ['', 'Paused', `${fmtMin(Math.max(0, sla.resolution?.remaining || 0))} left`], met: ['ok', 'Met', ''],
  }[sla.state] || ['', sla.state, ''];
  return h('span', { class: 'sla-cell', title }, h('span', { class: `chip ${cls} sla-chip` }, label), sub ? h('span', { class: 'sub sla-sub' }, sub) : null);
}
function slaDetail(sla) {
  if (!sla) return h('span', { class: 'sub' }, 'No SLA');
  if (!sla.response && !sla.resolution) return h('span', { class: 'sub' }, `${sla.policy}: no target for this priority`);
  const row = (label, x) => {
    if (!x) return null;
    const st = { met: ['ok', 'Met'], breached: ['bad', 'Breached'], at_risk: ['warn', 'At risk'], running: ['', 'On track'], paused: ['', 'Paused'] }[x.state] || ['', x.state];
    const when = x.at ? `${label === 'Response' ? 'answered' : 'resolved'} ${new Date(x.at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`
      : x.paused ? `${fmtMin(Math.max(0, x.remaining))} left, paused while waiting on the customer`
        : x.due ? `due ${new Date(x.due).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} (${fmtLeft(x.due - Date.now())})` : x.state === 'breached' ? `over by ${fmtMin(Math.max(0, -(x.remaining ?? 0)))}` : '';
    return h('div', { class: 'sla-row' }, h('span', { class: `chip ${st[0]}` }, st[1]), h('b', {}, ` ${label}`), h('span', { class: 'sub' }, ` · ${fmtMin(x.target)} · ${when}`));
  };
  return h('div', {}, row('Response', sla.response), row('Resolution', sla.resolution), h('div', { class: 'sub' }, `${sla.policy} · ${sla.hours === '24x7' ? '24×7' : 'business hours'}`));
}
const prioChip = (p) => h('span', { class: `chip ${p === 'urgent' ? 'bad' : p === 'high' ? 'warn' : ''}` }, T_PRIO[p] || p);
// ---------- the ticket list (Atera-style) ----------
const ACTIVE_ST = ['open', 'in_progress', 'scheduled', 'waiting', 'on_hold'];
const T_VIEWS = [
  ['active', 'All Active Tickets', { statuses: ACTIVE_ST }],
  ['mine', 'My Tickets', { statuses: ACTIVE_ST, techs: ['me'] }],
];
const tkUI = { view: 'active', filters: null, q: '', sel: new Set(), showFilters: false };
const savedViews = () => { try { return JSON.parse(localStorage.getItem('ticketViews') || '[]'); } catch { return []; } };
// A customer's logo, or its initials when it has none.
// A customer's color (Edit customer / New customer); falls back to one picked from the name.
const CUSTOMER_COLORS = [['#1f6feb', 'Blue'], ['#0e7490', 'Teal'], ['#15803d', 'Green'], ['#65a30d', 'Lime'], ['#ca8a04', 'Gold'], ['#ea580c', 'Orange'], ['#dc2626', 'Red'], ['#db2777', 'Pink'], ['#7c3aed', 'Purple'], ['#475569', 'Slate']];
const tenantColor = (tid, name) => state.tenantColors?.[tid] || avatarColor(name);
function colorPicker(value) {
  let cur = value || '';
  const hex = h('input', { type: 'text', value: cur, placeholder: '#1f6feb', maxlength: 7, style: 'width:110px' });
  const wheel = h('input', { type: 'color', value: /^#[0-9a-f]{6}$/i.test(cur) ? cur : '#1f6feb', title: 'Pick any color', style: 'width:42px;height:34px;padding:2px;border-radius:8px' });
  const sw = h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' });
  const draw = () => sw.replaceChildren(
    h('button', { type: 'button', class: `swatch ${!cur ? 'on' : ''}`, title: 'Automatic (from the name)', onclick: () => set('') }, 'A'),
    ...CUSTOMER_COLORS.map(([c, l]) => h('button', { type: 'button', class: `swatch ${cur.toLowerCase() === c ? 'on' : ''}`, title: l, style: `background:${c}`, onclick: () => set(c) })));
  const set = (c) => { cur = c; hex.value = c; if (c) wheel.value = c; draw(); };
  hex.addEventListener('input', () => { cur = hex.value.trim(); if (/^#[0-9a-f]{6}$/i.test(cur)) wheel.value = cur; draw(); });
  wheel.addEventListener('input', () => set(wheel.value));
  draw();
  return { el: h('div', { class: 'row', style: 'gap:10px;align-items:center;flex-wrap:wrap' }, sw, wheel, hex), value: () => cur };
}
function orgBadge(tid, name, version, cls = 'tk-av') {
  const fallback = () => h('span', { class: cls, style: `background:${tenantColor(tid, name)}`, title: name }, initials(name));
  if (!version) return fallback();
  const img = h('img', { class: `${cls} logo`, src: `/api/t/${tid}/logo?v=${version}`, alt: name, title: name });
  img.addEventListener('error', () => img.replaceWith(fallback()));
  return img;
}
function logoModal(t) {
  const err = h('div');
  const input = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp,image/gif' });
  const preview = h('div', { class: 'logo-preview' }, orgBadge(t.id, t.name, t.logo, 'cf-avatar'));
  input.addEventListener('change', action(async () => {
    const f = input.files[0];
    if (!f) return;
    if (f.size > 512 * 1024) throw new Error('the logo can be up to 512 KB');
    const r = await api('PUT', `/api/t/${t.id}/logo`, { data: await readB64(f) });
    toast('Logo saved'); closeModal(); t.logo = r.logo; render();
  }, err));
  openModal(`${t.name}: logo`, err, preview,
    h('p', { class: 'muted small' }, 'A PNG, JPEG, WebP or GIF up to 512 KB. A square or wide logo on a white or clear background looks best. It shows in the ticket list, on the customer\'s page and in Customers.'),
    input,
    t.logo ? h('button', { class: 'sm', style: 'margin-top:10px', onclick: action(async () => { await api('DELETE', `/api/t/${t.id}/logo`); toast('Logo removed'); closeModal(); render(); }, err) }, 'Remove logo') : null);
}
const avatarColor = (s) => `hsl(${[...String(s)].reduce((a, c) => a + c.charCodeAt(0), 0) % 360} 55% 42%)`;
const initials = (s) => String(s || '?').replace(/\(.*?\)/g, '').trim().split(/\s+/).map((w) => w[0]).join('').slice(0, 2).toUpperCase();

async function ticketsPage(main, t) {
  const views = [...T_VIEWS, ...savedViews().map((v) => [v.id, v.name, v.filters, true])];
  const view = views.find((v) => v[0] === tkUI.view) || views[0];
  const f = tkUI.filters || structuredClone(view[2]);
  const needAll = !f.statuses || f.statuses.some((x) => !ACTIVE_ST.includes(x));
  const d = await api('GET', `/api/t/${t.id}/tickets?status=${needAll ? 'all' : 'active'}`);
  if (isPhone()) return phoneTickets(main, t, d);
  const me = state.me.user.id;
  const tech = d.tech;
  const changedView = !!tkUI.filters;
  // Header: Tickets | view ▾ | Save View ▾ ………… + Ticket
  const viewSel = h('select', { class: 'tk-view' }, h('optgroup', { label: 'Views' }, T_VIEWS.map(([k, l]) => h('option', { value: k, selected: k === view[0] }, l))),
    savedViews().length ? h('optgroup', { label: 'Saved views' }, savedViews().map((v) => h('option', { value: v.id, selected: v.id === view[0] }, v.name))) : null);
  viewSel.addEventListener('change', () => { tkUI.view = viewSel.value; tkUI.filters = null; tkUI.sel.clear(); render(); });
  const saveSel = h('select', { class: 'tk-save' }, h('option', { value: '' }, changedView ? 'Save View •' : 'Save View'), h('option', { value: 'new' }, 'Save as new view…'),
    view[3] ? h('option', { value: 'update' }, `Update "${view[1]}"`) : null, view[3] ? h('option', { value: 'delete' }, `Delete "${view[1]}"`) : null);
  saveSel.addEventListener('change', () => {
    const list = savedViews(), v = saveSel.value; saveSel.value = '';
    if (v === 'new') { const name = prompt('Name this view'); if (!name) return; const id = `sv_${Date.now()}`; list.push({ id, name: name.trim().slice(0, 40), filters: f }); localStorage.setItem('ticketViews', JSON.stringify(list)); tkUI.view = id; tkUI.filters = null; toast('View saved (on this browser)'); render(); }
    if (v === 'update') { const x = list.find((y) => y.id === view[0]); if (x) x.filters = f; localStorage.setItem('ticketViews', JSON.stringify(list)); tkUI.filters = null; toast('View updated'); render(); }
    if (v === 'delete') { localStorage.setItem('ticketViews', JSON.stringify(list.filter((y) => y.id !== view[0]))); tkUI.view = 'active'; tkUI.filters = null; render(); }
  });
  main.append(h('div', { class: 'tk-head' }, h('h1', {}, 'Tickets'), h('span', { class: 'tk-sep' }), tech ? viewSel : null, tech ? saveSel : null, h('span', { style: 'flex:1' }),
    h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/newticket`) }, '+ Ticket')));

  // Filters
  const nFilters = ['customers', 'statuses', 'priorities', 'techs', 'types', 'groups'].filter((k) => f[k]?.length).length + (f.read ? 1 : 0) + (f.overdue ? 1 : 0) + (f.sla ? 1 : 0);
  const search = h('input', { type: 'search', class: 'tk-search', placeholder: 'Search', value: tkUI.q });
  const fBtn = h('button', { class: `tk-filters ${nFilters ? 'on' : ''}`, onclick: () => { tkUI.showFilters = !tkUI.showFilters; drawFilters(); } }, '⏷ Filters', nFilters ? ` • ${nFilters}` : '');
  const panel = h('div', { class: 'tk-fpanel', style: 'display:none' });
  const setF = (k, v) => { tkUI.filters = { ...f, [k]: v }; render(); };
  function multi(label, key, opts) {
    const cur = new Set(f[key] || []);
    return h('div', { class: 'tk-fgroup' }, h('div', { class: 'tk-flabel' }, label), h('div', { class: 'tk-fopts' }, opts.map(([v, l]) => {
      const b = h('input', { type: 'checkbox', checked: cur.has(v) });
      b.addEventListener('change', () => { b.checked ? cur.add(v) : cur.delete(v); setF(key, [...cur]); });
      return h('label', { class: 'check', style: 'margin:0' }, b, h('span', {}, l));
    })));
  }
  function drawFilters() {
    panel.style.display = tkUI.showFilters ? '' : 'none';
    if (!tkUI.showFilters) return;
    panel.replaceChildren(...[
      multi('Status', 'statuses', Object.entries(T_STATUS)),
      multi('Priority', 'priorities', ['urgent', 'high', 'normal', 'low'].map((k) => [k, T_PRIO[k]])),
      tech && multi('Technician', 'techs', [['me', 'Me'], ['none', 'Unassigned'], ...d.technicians.filter((u) => u.id !== me).map((u) => [u.id, u.name || u.email])]),
      d.all && multi('Customer', 'customers', d.customers.map((c) => [c.id, c.name])),
      tech && multi('Type', 'types', Object.entries(T_TYPE)),
      tech && (() => { const g = [...new Set(d.tickets.map((x) => x.group).filter(Boolean))]; return g.length ? multi('Group', 'groups', g.map((x) => [x, x])) : null; })(),
      tech && h('div', { class: 'tk-fgroup' }, h('div', { class: 'tk-flabel' }, 'More'),
        h('div', { class: 'tk-fopts' }, ...[['', 'Read or unread'], ['unread', 'Unread only'], ['read', 'Read only']].map(([v, l]) => { const r = h('input', { type: 'radio', name: 'tkread', checked: (f.read || '') === v }); r.addEventListener('change', () => setF('read', v)); return h('label', { class: 'check', style: 'margin:0' }, r, h('span', {}, l)); }),
          (() => { const b = h('input', { type: 'checkbox', checked: !!f.overdue }); b.addEventListener('change', () => setF('overdue', b.checked)); return h('label', { class: 'check', style: 'margin:0' }, b, h('span', {}, 'Overdue only')); })(),
          (() => { const x = h('select', { style: 'width:auto' }, [['', 'Any SLA'], ['risk', 'SLA at risk or breached'], ['breached', 'SLA breached']].map(([v, l]) => h('option', { value: v, selected: (f.sla || '') === v }, l))); x.addEventListener('change', () => setF('sla', x.value || undefined)); return x; })())),
      h('div', { class: 'row', style: 'justify-content:flex-end;width:100%' }, h('button', { class: 'sm', onclick: () => { tkUI.filters = {}; render(); } }, 'Clear all'), h('button', { class: 'sm', onclick: () => { tkUI.filters = null; render(); } }, `Reset to "${view[1]}"`))].filter(Boolean));
  }
  main.append(h('div', { class: 'tk-bar' }, search, fBtn), panel);
  drawFilters();

  const match = (x) => {
    if (f.statuses?.length && !f.statuses.includes(x.status)) return false;
    if (f.priorities?.length && !f.priorities.includes(x.priority)) return false;
    if (f.customers?.length && !f.customers.includes(x.tenantId)) return false;
    if (f.types?.length && !f.types.includes(x.type)) return false;
    if (f.groups?.length && !f.groups.some((g) => (g === '@mine' ? (d.myGroups || []).includes(x.group) : g === x.group))) return false;
    if (f.techs?.length && !f.techs.some((k) => (k === 'me' ? x.assigneeId === me || (!x.assigneeId && !!x.group && (d.myGroups || []).includes(x.group)) : k === 'none' ? !x.assigneeId : x.assigneeId === k))) return false;
    if (f.read === 'unread' && !x.unread) return false;
    if (f.read === 'read' && x.unread) return false;
    if (f.overdue && !(x.dueAt && x.dueAt < Date.now() && !['resolved', 'closed'].includes(x.status))) return false;
    if (f.sla === 'breached' && x.sla?.state !== 'breached') return false;
    if (f.sla === 'risk' && !['at_risk', 'breached'].includes(x.sla?.state)) return false;
    const q = tkUI.q.trim().toLowerCase();
    return !q || [`#${x.number}`, x.subject, x.customer, x.machine, x.requester?.name, x.requester?.email, x.assignee].some((v) => v && String(v).toLowerCase().includes(q));
  };

  const bulk = h('div', { class: 'tk-bulk' });
  const wrap = h('div', { class: 'tk-tablewrap' });
  main.append(bulk, wrap);
  // body and msg are read when the change happens (a dropdown's new value), not when the row is drawn.
  const patch = (x, body, msg) => action(async () => { await api('PATCH', `/api/tickets/${x.id}`, typeof body === 'function' ? body() : body); toast(typeof msg === 'function' ? msg() : msg); render(); });
  const pickModal = (title, options, apply) => {
    const err = h('div'); const s2 = h('select', {}, options.map(([v, l]) => h('option', { value: v }, l)));
    openModal(title, err, s2, h('button', { class: 'primary', style: 'margin-top:12px', onclick: action(async () => { await apply(s2.value); closeModal(); render(); }, err) }, 'Apply'));
  };
  const forSel = async (list, fn) => { let ok = 0; const bad = []; for (const x of list) { try { await fn(x); ok++; } catch (e) { bad.push(`#${x.number}: ${e.message}`); } } toast(`${ok} ticket${ok === 1 ? '' : 's'} updated${bad.length ? ` · ${bad.join('; ')}` : ''}`); tkUI.sel.clear(); };

  function draw() {
    const list = d.tickets.filter(match);
    const sel = list.filter((x) => tkUI.sel.has(x.id));
    const b = (label, ic, fn, dis) => h('button', { class: 'tk-bbtn', disabled: dis, onclick: fn }, ic, ' ', label);
    bulk.replaceChildren(
      ...(tech ? [
        canEditCustomers() && b('Delete', '🗑', action(async () => { if (!confirm(`Delete ${sel.length} ticket${sel.length === 1 ? '' : 's'} and everything on ${sel.length === 1 ? 'it' : 'them'}? This cannot be undone.`)) return; await forSel(sel, (x) => api('DELETE', `/api/tickets/${x.id}`)); render(); }), !sel.length),
        b('Assign ticket', '👤', () => pickModal(`Assign ${sel.length} ticket(s)`, [['', 'Unassigned'], ...d.technicians.map((u) => [u.id, u.name || u.email])], (v) => forSel(sel, (x) => api('PATCH', `/api/tickets/${x.id}`, { assigneeId: v || null }))), !sel.length),
        b('Set status', '⇅', () => pickModal(`Set status of ${sel.length} ticket(s)`, Object.entries(T_STATUS), (v) => forSel(sel, (x) => api('PATCH', `/api/tickets/${x.id}`, { status: v }))), !sel.length),
        b('Set priority', '↕', () => pickModal(`Set priority of ${sel.length} ticket(s)`, ['urgent', 'high', 'normal', 'low'].map((k) => [k, T_PRIO[k]]), (v) => forSel(sel, (x) => api('PATCH', `/api/tickets/${x.id}`, { priority: v }))), !sel.length),
        b('Merge tickets', '⧉', () => pickModal(`Merge ${sel.length} tickets into…`, sel.slice().sort((a, c) => a.createdAt - c.createdAt).map((x) => [x.id, `#${x.number} ${x.subject}`]),
          async (into) => { const r = await api('POST', '/api/tickets/merge', { ids: sel.map((x) => x.id), into }); toast(`Merged into #${r.number}`); tkUI.sel.clear(); }), sel.length < 2 || new Set(sel.map((x) => x.tenantId)).size > 1),
      ] : []),
      h('span', { class: 'tk-count' }, `Displaying ${list.length} of ${d.tickets.length} tickets`));
    const allBox = h('input', { type: 'checkbox', checked: list.length > 0 && list.every((x) => tkUI.sel.has(x.id)) });
    allBox.addEventListener('change', () => { for (const x of list) allBox.checked ? tkUI.sel.add(x.id) : tkUI.sel.delete(x.id); draw(); });
    const stop = (e) => e.stopPropagation();
    wrap.replaceChildren(list.length ? h('table', { class: 'tk-table' },
      h('thead', {}, h('tr', {}, tech ? h('th', { class: 'tk-cb' }, allBox) : null, h('th', { class: 'tk-cust' }, 'Cust…'), h('th', {}, 'Details'), h('th', {}, 'Creation date'),
        tech ? h('th', {}, 'Assigned technician') : null, h('th', {}, 'Priority'), tech ? h('th', {}, 'SLA') : null, tech ? h('th', {}, 'Activity status') : null, h('th', {}, 'Status'))),
      h('tbody', {}, list.map((x) => {
        const box = h('input', { type: 'checkbox', checked: tkUI.sel.has(x.id), onclick: stop });
        box.addEventListener('change', () => { box.checked ? tkUI.sel.add(x.id) : tkUI.sel.delete(x.id); draw(); });
        // Assign to a technician or to a group (a group shows here while no technician has it).
        const techSel = h('select', { class: 'tk-inline', onclick: stop }, h('option', { value: '' }, 'Assign technician'),
          d.technicians.map((u) => h('option', { value: u.id, selected: u.id === x.assigneeId }, u.name || u.email)),
          (d.groups || []).length ? h('optgroup', { label: 'Groups' }, d.groups.map((g) => h('option', { value: `g:${g}`, selected: !x.assigneeId && x.group === g }, `👥 ${g}`))) : null);
        techSel.addEventListener('change', patch(x, () => (techSel.value.startsWith('g:') ? { assigneeId: null, group: techSel.value.slice(2) } : { assigneeId: techSel.value || null }),
          () => (techSel.value.startsWith('g:') ? `#${x.number} → ${techSel.value.slice(2)}` : techSel.value ? `#${x.number} assigned` : `#${x.number} unassigned`)));
        const prioSel = h('select', { class: 'tk-inline', onclick: stop, disabled: !tech }, ['urgent', 'high', 'normal', 'low'].map((k) => h('option', { value: k, selected: k === x.priority }, T_PRIO[k])));
        prioSel.addEventListener('change', patch(x, () => ({ priority: prioSel.value }), () => `#${x.number}: priority ${T_PRIO[prioSel.value]}`));
        const readSel = h('select', { class: `tk-inline tk-read ${x.unread ? 'unread' : ''}`, onclick: stop }, h('option', { value: 'read', selected: !x.unread }, '● Read'), h('option', { value: 'unread', selected: !!x.unread }, '● Unread'));
        readSel.addEventListener('change', action(async () => { await api('POST', `/api/tickets/${x.id}/read`, { read: readSel.value === 'read' }); x.unread = readSel.value === 'unread'; draw(); }));
        const stSel = h('select', { class: `tk-status ${stClass(x.status)}`, onclick: stop, disabled: !tech && (!d.canSetStatus || !['resolved', 'closed', 'open'].includes(x.status)) },
          Object.entries(T_STATUS).filter(([k]) => tech || ['open', 'resolved', 'closed', x.status].includes(k)).map(([k, l]) => h('option', { value: k, selected: k === x.status }, l)));
        stSel.addEventListener('change', patch(x, () => ({ status: stSel.value }), () => `#${x.number}: ${T_STATUS[stSel.value]}`));
        const who = x.requester?.name || x.requester?.email || '';
        return h('tr', { class: `tk-row ${x.unread ? 'is-unread' : ''} ${tkUI.sel.has(x.id) ? 'sel' : ''}`, onclick: () => { x.unread = false; ticketModal(x.id); } },
          tech ? h('td', { class: 'tk-cb' }, box) : null,
          h('td', { class: 'tk-cust' }, orgBadge(x.tenantId, x.customer || t.name, d.logos?.[x.tenantId])),
          h('td', { class: 'tk-details' },
            h('div', { class: 'tk-title' }, h('span', { class: 'tk-num' }, `#${x.number}`), h('b', {}, x.subject)),
            h('div', { class: 'tk-sub' }, [x.customer || t.name, who].filter(Boolean).join('  |  ')),
            h('div', { class: 'tk-meta' }, `Created ${ago(x.createdAt)} | Modified ${ago(x.updatedAt)}`)),
          h('td', { class: 'tk-date' }, new Date(x.createdAt).toLocaleDateString([], { month: 'short', day: 'numeric', year: 'numeric' })),
          tech ? h('td', {}, h('div', { class: 'tk-tech' }, x.assignee ? h('span', { class: 'tk-av sm', style: `background:${avatarColor(x.assignee)}` }, initials(x.assignee))
            : x.group ? h('span', { class: 'tk-av sm', style: 'background:#64748b', title: `Group: ${x.group}` }, '👥') : null, techSel)) : null,
          h('td', {}, prioSel),
          tech ? h('td', { class: 'tk-sla' }, slaChip(x.sla)) : null,
          tech ? h('td', {}, readSel) : null,
          h('td', {}, stSel));
      })))
      : h('div', { class: 'empty' }, d.tickets.length ? 'No tickets match this view.' : 'No tickets yet.'));
  }
  search.addEventListener('input', () => { tkUI.q = search.value; draw(); });
  draw();
  state.timer = setInterval(() => { if (!modal.open && !document.activeElement?.closest?.('.tk-table, .tk-fpanel, .tk-bar')) render(); }, 30_000);
}

// ---------- formatted text (the description editor) ----------
// The editor turns formatting into light markup (**bold**, *italic*, __underline__, ~~strike~~, [link](url),
// "- " and "1. " lists), which reads fine in emails too; mdView turns it back into formatting, building
// elements (never HTML strings), so nothing a customer types can run in the page.
function editorToMd(root) {
  const out = [];
  const inline = (n) => {
    if (n.nodeType === 3) return n.textContent.replace(/ /g, ' ');
    if (n.nodeType !== 1) return '';
    const tag = n.tagName.toLowerCase();
    if (tag === 'br') return '\n';
    // Pictures in an article: our own knowledge-base files, or ones pasted and not uploaded yet.
    if (tag === 'img') {
      const alt = (n.getAttribute('alt') || 'image').replace(/[\[\]\n]/g, '').slice(0, 80);
      if (n.dataset.kbf) return `\n![${alt}](/api/kb/files/${n.dataset.kbf}?inline=1)\n`;
      if (n.dataset.pending) return `\n![${alt}](pending:${n.dataset.pending})\n`;
      return '';
    }
    const inner = [...n.childNodes].map(inline).join('');
    if (!inner.trim()) return inner;
    const st = n.style || {};
    const wrap = (m) => { const lead = inner.match(/^\s*/)[0], tail = inner.match(/\s*$/)[0]; return `${lead}${m}${inner.trim()}${m}${tail}`; };
    if (tag === 'b' || tag === 'strong' || +st.fontWeight >= 600 || st.fontWeight === 'bold') return wrap('**');
    if (tag === 'i' || tag === 'em' || st.fontStyle === 'italic') return wrap('*');
    if (tag === 'u' || /underline/.test(st.textDecoration || '')) return wrap('__');
    if (tag === 's' || tag === 'strike' || tag === 'del' || /line-through/.test(st.textDecoration || '')) return wrap('~~');
    if (tag === 'a' && /^(https?:|mailto:)/i.test(n.getAttribute('href') || '')) return `[${inner.trim()}](${n.getAttribute('href')})`;
    if (tag === 'ul' || tag === 'ol') return '\n' + [...n.children].map((li, i) => `${tag === 'ol' ? `${i + 1}.` : '-'} ${[...li.childNodes].map(inline).join('').trim()}`).join('\n') + '\n';
    if (tag === 'h1' || tag === 'h2' || tag === 'h3') return `\n## ${inner.trim()}\n`;
    if (tag === 'h4' || tag === 'h5' || tag === 'h6') return `\n### ${inner.trim()}\n`;
    if (tag === 'div' || tag === 'p') return `\n${inner}`;
    return inner;
  };
  out.push([...root.childNodes].map(inline).join(''));
  return out.join('').replace(/\n{3,}/g, '\n\n').trim();
}
function mdView(text) {
  const box = h('div', { class: 'md' });
  const inlineMd = (str) => {
    const parts = [];
    const re = /\*\*(.+?)\*\*|__(.+?)__|~~(.+?)~~|\*(?!\s)(.+?)\*|\[([^\]]+)\]\(((?:https?:|mailto:)[^)\s]+)\)|(https?:\/\/[^\s<>()]+)/g;
    let last = 0, m;
    while ((m = re.exec(str))) {
      if (m.index > last) parts.push(str.slice(last, m.index));
      if (m[1] != null) parts.push(h('b', {}, ...inlineMd(m[1])));
      else if (m[2] != null) parts.push(h('u', {}, ...inlineMd(m[2])));
      else if (m[3] != null) parts.push(h('s', {}, ...inlineMd(m[3])));
      else if (m[4] != null) parts.push(h('i', {}, ...inlineMd(m[4])));
      else if (m[5] != null) parts.push(h('a', { href: m[6], target: '_blank', rel: 'noopener noreferrer' }, m[5]));
      else parts.push(h('a', { href: m[7], target: '_blank', rel: 'noopener noreferrer' }, m[7]));
      last = re.lastIndex;
    }
    if (last < str.length) parts.push(str.slice(last));
    return parts;
  };
  let list = null, kind = null;
  for (const line of String(text || '').split('\n')) {
    const li = /^\s*(-|\*|\d+\.)\s+(.*)$/.exec(line);
    if (li) {
      const k = /\d/.test(li[1]) ? 'ol' : 'ul';
      if (!list || kind !== k) { list = h(k, {}); kind = k; box.append(list); }
      list.append(h('li', {}, ...inlineMd(li[2])));
      continue;
    }
    list = null;
    const hd = /^(#{2,3})\s+(.+)$/.exec(line);
    if (hd) { box.append(h(hd[1].length === 2 ? 'h3' : 'h4', {}, ...inlineMd(hd[2]))); continue; }
    // A picture on its own line: only knowledge-base files (never an outside address).
    const im = /^\s*!\[([^\]]*)\]\(\/api\/kb\/files\/(kbf_[A-Za-z0-9_-]+)\?inline=1\)\s*$/.exec(line);
    if (im) { box.append(h('div', { class: 'md-img' }, h('a', { href: `/api/kb/files/${im[2]}?inline=1`, target: '_blank', rel: 'noopener', title: 'Open full size' }, h('img', { src: `/api/kb/files/${im[2]}?inline=1`, alt: im[1], 'data-kbf': im[2], loading: 'lazy' })))); continue; }
    box.append(line.trim() ? h('div', {}, ...inlineMd(line)) : h('div', { class: 'md-gap' }));
  }
  return box;
}
function richEditor(placeholder, opts = {}) {
  const ed = h('div', { class: 'rte-body', contenteditable: 'true', 'data-placeholder': placeholder, role: 'textbox', 'aria-multiline': 'true' });
  const cmd = (c, v) => (e) => { e.preventDefault(); ed.focus(); document.execCommand(c, false, v); sync(); };
  const btn = (label, title, fn, cls = '') => h('button', { type: 'button', class: `rte-btn ${cls}`, title, onmousedown: fn }, label);
  const sync = () => ed.classList.toggle('is-empty', !ed.textContent.trim() && !ed.querySelector('li'));
  ed.addEventListener('input', sync);
  const pending = []; // pictures pasted or dropped, uploaded when the article is saved
  const addImages = (files) => {
    for (const f of files) {
      if (!/^image\/(png|jpeg|gif|webp|bmp)$/.test(f.type)) continue;
      if (f.size > 25 * 1024 * 1024) { toast(`${f.name || 'That picture'} is over 25 MB`); continue; }
      const n = pending.push(f) - 1;
      const img = h('img', { src: URL.createObjectURL(f), alt: (f.name && f.name !== 'image.png' ? f.name.replace(/\.[^.]+$/, '') : 'screenshot').slice(0, 80), 'data-pending': String(n) });
      const sel = window.getSelection();
      if (sel.rangeCount && ed.contains(sel.getRangeAt(0).startContainer)) {
        const r = sel.getRangeAt(0); r.deleteContents();
        const block = h('div', {}, img); r.insertNode(block);
        r.setStartAfter(block); r.collapse(true); sel.removeAllRanges(); sel.addRange(r);
      } else ed.append(h('div', {}, img));
    }
    sync();
  };
  ed.addEventListener('paste', (e) => {
    const pics = opts.images ? [...(e.clipboardData?.files || [])].filter((f) => f.type.startsWith('image/')) : [];
    e.preventDefault();
    if (pics.length) { addImages(pics); return; }
    document.execCommand('insertText', false, e.clipboardData.getData('text/plain'));
  });
  if (opts.images) {
    ed.addEventListener('dragover', (e) => { if ([...(e.dataTransfer?.items || [])].some((i) => i.type.startsWith('image/'))) e.preventDefault(); });
    ed.addEventListener('drop', (e) => {
      const pics = [...(e.dataTransfer?.files || [])].filter((f) => f.type.startsWith('image/'));
      if (!pics.length) return;
      e.preventDefault();
      const r = document.caretRangeFromPoint?.(e.clientX, e.clientY);
      if (r) { const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); }
      addImages(pics);
    });
  }
  const bar = h('div', { class: 'rte-bar' },
    btn(h('b', {}, 'B'), 'Bold (Ctrl+B)', cmd('bold')), btn(h('i', {}, 'I'), 'Italic (Ctrl+I)', cmd('italic')),
    btn(h('u', {}, 'U'), 'Underline (Ctrl+U)', cmd('underline')), btn(h('s', {}, 'S'), 'Strikethrough', cmd('strikeThrough')),
    h('span', { class: 'rte-sep' }),
    btn('1.', 'Numbered list', cmd('insertOrderedList')), btn('•', 'Bulleted list', cmd('insertUnorderedList')),
    h('span', { class: 'rte-sep' }),
    btn('🔗', 'Link', (e) => { e.preventDefault(); const u = prompt('Link address (https://…)', 'https://'); if (u && /^(https?:|mailto:)/i.test(u)) cmd('createLink', u)(e); }),
    opts.headings ? [h('span', { class: 'rte-sep' }), btn('H', 'Heading', cmd('formatBlock', 'h3')), btn('h', 'Subheading', cmd('formatBlock', 'h4')), btn('¶', 'Normal text', cmd('formatBlock', 'div'))] : null,
    btn('Tx', 'Clear formatting', cmd('removeFormat')));
  if (opts.value) ed.append(...[...mdView(opts.value).childNodes].map((n) => (n.classList?.contains('md-gap') ? h('div', {}, h('br')) : n)));
  sync();
  const el = h('div', { class: 'rte' }, ed, bar);
  return { el, ed, value: () => editorToMd(ed), clear: () => { ed.replaceChildren(); sync(); },
    insert: (md) => { const nodes = [...mdView(md).childNodes].map((n) => (n.classList?.contains('md-gap') ? h('div', {}, h('br')) : n)); if (ed.textContent.trim()) ed.append(h('div', {}, h('br'))); ed.append(...nodes); sync(); ed.focus(); const r = document.createRange(); r.selectNodeContents(ed); r.collapse(false); const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); },
    // Pictures pasted into the text that are still in the article, by their placeholder number.
    pendingImages: () => [...ed.querySelectorAll('img[data-pending]')].map((i) => [+i.dataset.pending, pending[+i.dataset.pending]]).filter(([, f]) => f) };
}
// Files picked to attach (sent after the ticket is created).
function filePicker(maxMB = 10, label = '📎 Attach files') {
  const files = [];
  const list = h('div', { class: 'att-list' });
  const input = h('input', { type: 'file', multiple: true, style: 'display:none' });
  const draw = () => list.replaceChildren(...files.map((f, i) => h('span', { class: 'att' }, `📎 ${f.name} (${fmtBytes(f.size)})`,
    h('button', { type: 'button', class: 'att-x', title: 'Remove', onclick: () => { files.splice(i, 1); draw(); } }, '×'))));
  input.addEventListener('change', () => {
    for (const f of input.files) { if (f.size > maxMB * 1024 * 1024) toast(`${f.name} is over ${maxMB} MB`); else files.push(f); }
    input.value = ''; draw();
  });
  const link = h('button', { type: 'button', class: 'linkbtn', onclick: () => input.click() }, label);
  return { el: h('div', {}, link, input, list), files };
}
const readB64 = (f) => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(String(r.result).split(',')[1] || ''); r.onerror = () => rej(new Error(`could not read ${f.name}`)); r.readAsDataURL(f); });
async function uploadFiles(ticketId, files, internal = false) {
  const failed = [];
  for (const f of files) {
    try { await api('POST', `/api/tickets/${ticketId}/files`, { name: f.name, type: f.type, data: await readB64(f), internal }); } catch (e) { failed.push(`${f.name}: ${e.message}`); }
  }
  return failed;
}
const fmtDur = (sec) => [Math.floor(sec / 3600), Math.floor(sec / 60) % 60, sec % 60].map((x) => String(x).padStart(2, '0')).join(':');

// A searchable list (contacts): type to filter, click to pick.
function comboBox({ placeholder, items, label, sub, onPick }) {
  let picked = null, open = false;
  const input = h('input', { type: 'text', placeholder, autocomplete: 'off' });
  const menu = h('div', { class: 'combo-menu' });
  const wrap = h('div', { class: 'combo' }, input, h('span', { class: 'combo-caret' }, icon('chevdown')), menu);
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    const list = items().filter((x) => !q || label(x).toLowerCase().includes(q) || (sub(x) || '').toLowerCase().includes(q)).slice(0, 50);
    menu.replaceChildren(...(list.length ? list.map((x) => h('div', { class: `combo-item ${picked === x ? 'on' : ''}`, onmousedown: (e) => { e.preventDefault(); pick(x); } },
      h('div', {}, label(x)), sub(x) ? h('div', { class: 'sub' }, sub(x)) : null)) : [h('div', { class: 'combo-none' }, 'No matches')]));
    menu.style.display = open ? 'block' : 'none';
  };
  const pick = (x) => { picked = x; input.value = x ? label(x) : ''; open = false; draw(); onPick(x); };
  input.addEventListener('focus', () => { open = true; input.select(); draw(); });
  input.addEventListener('input', () => { open = true; if (picked) { picked = null; onPick(null); } draw(); });
  input.addEventListener('blur', () => { open = false; if (picked) input.value = label(picked); draw(); });
  draw();
  return { el: wrap, input, pick, value: () => picked, refresh: draw };
}

// ---------- New ticket (full page, like Atera's) ----------
async function newTicketPage(main, t) {
  const base = await api('GET', `/api/t/${t.id}/tickets?status=active`);
  const tech = base.tech, all = base.all;
  const started = Date.now();
  let form = null, contact = null;
  const errBox = h('div');
  const section = (ic, title, ...body) => h('section', { class: 'nt-sec' }, h('h3', { class: 'nt-h' }, icon(ic), title), ...body);
  const field = (label, control, { req, hint } = {}) => h('div', { class: 'field' }, h('label', {}, label, req ? h('span', { class: 'req' }, ' *') : null), control, hint || null);

  // Requester
  const customer = all ? h('select', {}, h('option', { value: '' }, 'Select customer'), base.customers.map((c) => h('option', { value: c.id }, c.name))) : null;
  const custId = () => (all ? customer.value : t.id);
  const contactBox = comboBox({
    placeholder: 'Search contacts by name or email', items: () => form?.contacts || [],
    label: (c) => c.name || c.email, sub: (c) => (c.name ? c.email : '') + (c.kind === 'login' ? ' · has a login' : ''),
    onPick: (c) => { contact = c; drawDevices(); check(); },
  });
  const device = h('select', { disabled: true }, h('option', { value: '' }, 'Select a related device to associate with this ticket'));
  const deviceHint = h('div', { class: 'hint nt-hint' }, 'ⓘ Select a contact to choose a device');
  function drawDevices() {
    const ds = form?.devices || [];
    const mine = contact ? ds.filter((d) => d.owner && d.owner.toLowerCase() === (contact.email || '').toLowerCase()) : [];
    const rest = ds.filter((d) => !mine.includes(d));
    device.replaceChildren(h('option', { value: '' }, ds.length ? 'Select a related device to associate with this ticket' : 'No devices for this customer'),
      mine.length ? h('optgroup', { label: `${contact.name || contact.email}'s devices` }, mine.map((d) => h('option', { value: d.id }, `${d.name}${d.os ? ` · ${d.os}` : ''}`))) : null,
      rest.length ? h('optgroup', { label: mine.length ? 'Other devices' : 'Devices' }, rest.map((d) => h('option', { value: d.id }, `${d.name}${d.os ? ` · ${d.os}` : ''}`))) : null);
    device.disabled = tech ? !contact : !ds.length;
    deviceHint.style.display = tech && !contact ? '' : 'none';
  }
  // Add contact (inline)
  const cName = h('input', { type: 'text', placeholder: 'Full name' }), cEmail = h('input', { type: 'email', placeholder: 'Email' }), cPhone = h('input', { type: 'tel', placeholder: 'Phone (optional)' });
  const addBox = h('div', { class: 'nt-add', style: 'display:none' }, h('div', { class: 'grid3' }, cName, cEmail, cPhone),
    h('div', { class: 'row', style: 'margin-top:8px' },
      h('button', { type: 'button', class: 'sm primary', onclick: action(async () => {
        if (!custId()) throw new Error('select the customer first');
        const c = await api('POST', `/api/t/${t.id}/contacts`, { tenantId: custId(), name: cName.value, email: cEmail.value, phone: cPhone.value });
        if (!form.contacts.some((x) => x.id === c.id)) form.contacts.unshift(c);
        contactBox.pick(c); addBox.style.display = 'none'; cName.value = cEmail.value = cPhone.value = '';
      }) }, 'Add'),
      h('button', { type: 'button', class: 'sm', onclick: () => { addBox.style.display = 'none'; } }, 'Cancel')));
  const addLink = h('button', { type: 'button', class: 'linkbtn', onclick: () => { addBox.style.display = ''; cName.focus(); } }, '+ Add contact');

  // Details
  const title = h('input', { type: 'text', placeholder: 'Add brief ticket summary', maxlength: 200 });
  const editor = richEditor('Enter ticket details here');
  // Ticket forms: a form's questions come first; the description becomes "anything else".
  const forms = (await api('GET', '/api/ticket-forms').catch(() => ({ forms: [] }))).forms.filter((f) => f.active);
  let tform = null, tfields = null;
  const formSel = forms.length ? h('select', {}, h('option', { value: '' }, 'No form (just describe it)'), forms.map((f) => h('option', { value: f.id }, f.name))) : null;
  const formBox = h('div');
  if (formSel) formSel.addEventListener('change', () => {
    tform = forms.find((f) => f.id === formSel.value) || null;
    tfields = tform ? ticketFormFields(tform) : null;
    formBox.replaceChildren(...(tfields ? [tfields.el] : []));
    if (tfields) for (const el of tfields.inputs) { el.addEventListener('input', check); el.addEventListener('change', check); }
    title.placeholder = tform ? `Leave empty for "${tform.subject || tform.name}"` : 'Add brief ticket summary';
    if (tform?.priority) prio.value = tform.priority;
    if (tech && tform?.type) type.value = tform.type;
    if (tech && tform?.group) { if (![...group.options].some((o) => o.value === tform.group)) group.append(h('option', { value: tform.group }, tform.group)); group.value = tform.group; }
    check();
  });
  const files = filePicker();

  // Time & scheduling
  const inWork = h('input', { type: 'checkbox', checked: true });
  const clock = h('span', { class: 'nt-clock' }, icon('clock'), h('span', {}, '00:00:00'));
  const tick = setInterval(() => { if (!clock.isConnected) return clearInterval(tick); clock.lastChild.textContent = fmtDur(Math.floor((Date.now() - started) / 1000)); }, 1000);
  const dueAt = h('input', { type: 'datetime-local' });
  const sched = h('div', { class: 'nt-sched', style: 'display:none' }, field('Due', dueAt, { hint: h('div', { class: 'hint' }, 'When this should be done by. Shown on the ticket and in the list.') }));
  const schedLink = h('button', { type: 'button', class: 'linkbtn nt-expand', onclick: () => { const open = sched.style.display === 'none'; sched.style.display = open ? '' : 'none'; schedLink.firstChild.textContent = open ? '⌄ ' : '› '; } }, h('span', {}, '› '), 'Schedule ticket');

  // Assignment & properties (technicians)
  const group = h('select', {});
  const drawGroups = (gs, sel = '') => group.replaceChildren(h('option', { value: '' }, 'Unassigned'), gs.map((g) => h('option', { value: g, selected: g === sel }, g)), h('option', { value: '__new' }, '+ New group…'));
  drawGroups([]);
  group.addEventListener('change', action(async () => {
    if (group.value !== '__new') return;
    const name = prompt('Name of the new group (for example Projects or On-site)');
    if (!name) { group.value = ''; return; }
    const r = await api('POST', '/api/tickets/groups', { name });
    drawGroups(r.groups, name.trim());
  }));
  const assignee = h('select', {}, h('option', { value: '' }, 'Unassigned'), (base.technicians || []).map((u) => h('option', { value: u.id, selected: u.id === state.me.user.id }, u.name || u.email)));
  const sel = (map, v) => h('select', {}, Object.entries(map).map(([k, l]) => h('option', { value: k, selected: k === v }, l)));
  const type = sel(T_TYPE, 'incident'), impact = sel(T_IMPACT, 'none');
  const prio = h('select', {}, ['low', 'normal', 'high', 'urgent'].map((k) => h('option', { value: k, selected: k === (tech ? 'low' : 'normal') }, T_PRIO[k])));

  // Required fields
  const missing = h('div', { class: 'nt-missing' });
  const create = h('button', { class: 'primary nt-create' }, 'Create');
  function check() {
    const need = [];
    if (all && !customer.value) need.push(['Customer', customer]);
    if (tech && !contact) need.push(['Contact', contactBox.input]);
    if (!title.value.trim() && !tform) need.push(['Ticket Title', title]);
    if (tfields) need.push(...tfields.missing());
    missing.replaceChildren(...(need.length ? [h('span', { class: 'nt-x' }, '⊘'), ` ${need.length} required field${need.length > 1 ? 's' : ''} missing: `,
      ...need.flatMap(([l, el], i) => [i ? ', ' : '', h('a', { href: '#', onclick: (e) => { e.preventDefault(); el.focus(); el.scrollIntoView({ block: 'center' }); } }, l)])] : []));
    create.disabled = need.length > 0;
  }
  title.addEventListener('input', check);

  async function loadForm() {
    contact = null; contactBox.pick(null); form = null; drawDevices();
    const cid = custId();
    contactBox.input.disabled = !cid; addLink.disabled = !cid;
    if (!cid) { check(); return; }
    form = await api('GET', `/api/t/${t.id}/ticket-form/${cid}`);
    if (!tech) { contact = form.contacts[0]; }
    drawGroups(form.groups || base.groups || []);
    drawDevices(); contactBox.refresh(); check();
  }
  if (customer) customer.addEventListener('change', action(loadForm));

  create.addEventListener('click', action(async () => {
    const work = inWork.checked ? Math.floor((Date.now() - started) / 1000) : 0;
    const k = await api('POST', `/api/t/${t.id}/tickets`, {
      tenantId: all ? customer.value : undefined, contactId: tech ? contact?.id : undefined, nodeId: device.value || null,
      subject: title.value, body: editor.value(), priority: prio.value, ...(tform ? { formId: tform.id, answers: tfields.answers() } : {}),
      ...(tech ? { assigneeId: assignee.value || null, type: type.value, impact: impact.value, group: group.value === '__new' ? '' : group.value, dueAt: dueAt.value ? new Date(dueAt.value).getTime() : null, workSeconds: work } : {}),
    });
    const failed = await uploadFiles(k.id, files.files);
    toast(`Ticket #${k.number} created${failed.length ? ` · not attached: ${failed.join('; ')}` : ''}`);
    go(`#/t/${t.id}/tickets`);
    setTimeout(() => ticketModal(k.id), 400);
  }, errBox));

  const left = h('div', { class: 'nt-col' },
    section('user', 'Requester',
      customer && field('Customer', customer),
      tech ? h('div', { class: 'grid2' },
        field('Contact', contactBox.el, { req: true }),
        field('Device', device, { hint: deviceHint }))
        : h('div', { class: 'grid2' }, field('From', h('input', { type: 'text', value: `${state.me.user.name || ''} <${state.me.user.email}>`, disabled: true })), field('Device', device)),
      tech && addLink, tech && addBox),
    section('ticket', 'Ticket details',
      formSel ? field('Form', formSel) : null, formBox,
      field('Ticket Title', title, { req: true }),
      field('Description', editor.el),
      files.el),
    tech && section('clock', 'Time and scheduling',
      h('div', { class: 'row', style: 'justify-content:space-between' }, h('label', { class: 'check', style: 'margin:0' }, inWork, h('span', {}, 'Include ticket creation in work time')), clock),
      schedLink, sched));
  const right = tech ? h('div', { class: 'nt-col' },
    section('users', 'Assignment', field('Group', group), field('Assign technician', assignee)),
    section('sliders', 'Ticket properties',
      h('div', { class: 'grid2' }, field('Type', type), field('Priority', prio)),
      h('div', { class: 'grid2' }, field('Impact', impact), h('div'))))
    : h('div', { class: 'nt-col' }, section('sliders', 'Ticket properties', field('Priority', prio)));

  main.append(
    h('div', { class: 'nt-crumb' }, h('a', { href: `#/t/${t.id}/tickets` }, 'Tickets')),
    h('h1', { class: 'nt-title' }, 'New ticket'),
    errBox,
    h('div', { class: 'nt-grid' }, left, right),
    h('div', { class: 'nt-foot' }, missing, h('div', { class: 'row' }, h('button', { onclick: () => go(`#/t/${t.id}/tickets`) }, 'Cancel'), create)));
  await loadForm();
  (all ? customer : tech ? contactBox.input : title).focus();
}

// Opening a ticket goes to its own page (Atera-style), in the organization being viewed.
function ticketModal(id) {
  if (modal.open) closeModal();
  const tid = state.tenant?.id || state.me.provider?.id || state.me.tenants[0]?.id;
  go(`#/t/${tid}/ticket/${id}`);
}
const tkInitials = (name) => (String(name || '?').replace(/\(.*?\)/g, '').replace(/[<@].*$/, '').trim().split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((x) => x[0]).join('') || '?').toUpperCase();
const avatar = (name, cls = '') => h('span', { class: `tkp-av ${cls}`, title: name || '' }, tkInitials(name));
const dayLabel = (t) => {
  const d = new Date(t), now = new Date(), y = new Date(now); y.setDate(now.getDate() - 1);
  const md = d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  return d.toDateString() === now.toDateString() ? `Today, ${md}` : d.toDateString() === y.toDateString() ? `Yesterday, ${md}` : d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' });
};
const tkpUI = { tab: 'conversation', newest: true };
// Work timer per ticket and technician, kept on the server (it follows you between computers and phones).
// t: { running, seconds } as the server sent it; got: when it arrived here.
const timerSecs = (t, got) => (t ? t.seconds + (t.running ? Math.floor((Date.now() - got) / 1000) : 0) : 0);
// A timer from before, kept in this browser: hand it to the server once.
async function adoptLocalTimer(id) {
  let v = null;
  try { v = JSON.parse(localStorage.getItem(`tktimer:${id}`)); } catch { /* none */ }
  if (!v) return null;
  const secs = v.acc + (v.start ? Math.floor((Date.now() - v.start) / 1000) : 0);
  const r = await api('PUT', `/api/tickets/${id}/timer`, { action: 'adopt', seconds: secs, running: !!v.start }).catch(() => null);
  try { localStorage.removeItem(`tktimer:${id}`); } catch { /* private mode */ }
  return r;
}

async function ticketPage(main, t) {
  const id = state.routeArg;
  if (!id) return go(`#/t/${t.id}/tickets`);
  let d;
  try { d = await api('GET', `/api/tickets/${id}`); } catch (e) { main.append(h('div', { class: 'err' }, e.message), h('a', { href: `#/t/${t.id}/tickets` }, '← Back to tickets')); return; }
  const err = h('div');
  const head = h('div', { class: 'tkp-head' }), tabsEl = h('div', { class: 'tkp-tabs' }), feed = h('div', { class: 'tkp-feed' }), side = h('aside', { class: 'tkp-side' });
  const closed = (k) => ['resolved', 'closed'].includes(k.status);
  let timerGot = Date.now();
  const loadItems = async () => { if (d.tech) d.items = (await api('GET', `/api/tickets/${id}/items`).catch(() => ({ items: [] }))).items; };
  async function refresh() { d = await api('GET', `/api/tickets/${id}`); await loadItems(); timerGot = Date.now(); draw(); }
  await loadItems();
  const cfBox = d.tech ? customFieldsCard('ticket', id, 'More details', { compact: true }) : null;
  if (d.tech) { const adopted = await adoptLocalTimer(id); if (adopted) { d.timer = adopted; timerGot = Date.now(); } }
  const timerDo = (act) => action(async () => {
    d.timer = await api('PUT', `/api/tickets/${id}/timer`, { action: act }); timerGot = Date.now(); draw(); refreshTimers();
    // Pausing: offer the punched time as a time entry right away (cancel keeps the timer paused).
    if (act === 'pause' && d.timer?.seconds > 0) timeEntryModal(id, d, null, d.timer.seconds, { fromPause: true });
  }, err);
  const update = (patch, msg) => action(async () => { await api('PATCH', `/api/tickets/${id}`, patch); if (msg) toast(msg); await refresh(); }, err);
  const nodes = d.tech ? await api('GET', `/api/t/${d.ticket.tenantId}/nodes`).catch(() => []) : [];

  // Reply box: built once, so a draft survives property changes.
  const reply = richEditor(d.tech ? 'Type your message here' : 'Add a reply');
  const replyFiles = filePicker();
  let internal = false;
  const modeBtns = h('div', { class: 'tkp-modes' });
  const drawModes = () => modeBtns.replaceChildren(...[
    h('button', { class: `tkp-mode ${!internal ? 'on' : ''}`, onclick: () => { internal = false; drawModes(); } }, 'Public reply'),
    d.tech ? h('button', { class: `tkp-mode ${internal ? 'on' : ''}`, onclick: () => { internal = true; drawModes(); } }, 'Internal note') : null].filter(Boolean));
  drawModes();
  const quickBtn = d.tech ? h('button', { class: 'sm', type: 'button', title: 'Insert a saved reply', onclick: (e) => { e.stopPropagation(); quickReplyMenu(quickBtn, (text) => reply.insert(fillQuick(text, d))); } }, 'Quick reply ▾') : null;
  const replyBox = h('div', { class: 'tkp-reply' }, modeBtns, reply.el,
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:8px' }, h('div', { class: 'row' }, replyFiles.el, quickBtn),
      h('div', { class: 'row' },
        h('button', { class: 'primary', onclick: action(async () => {
          const text = reply.value();
          if (text) await api('POST', `/api/tickets/${id}/comments`, { body: text, internal });
          else if (!replyFiles.files.length) throw new Error('write something first');
          const failed = await uploadFiles(id, replyFiles.files, internal);
          if (failed.length) toast(`Not attached: ${failed.join('; ')}`);
          reply.clear(); replyFiles.files.splice(0); replyFiles.el.querySelector('.att-list')?.replaceChildren();
          toast(internal ? 'Note added' : 'Reply sent'); await refresh();
        }, err) }, internal ? 'Add note' : 'Send'))));

  const timerTxt = h('span', { class: 'tkp-timer-t mono' });
  let tick = null;
  function draw() {
    const k = d.ticket;
    const comments = d.comments.filter((c) => c.via !== 'event');
    const events = d.comments.filter((c) => c.via === 'event');
    // ---- header
    const statusSel = h('select', { class: `tkp-status ${stClass(k.status)}`, disabled: !d.tech && !['resolved', 'closed', 'open'].includes(k.status) && false,
      onchange: (e) => update({ status: e.target.value })() },
    Object.entries(T_STATUS).filter(([v]) => d.tech || ['open', 'resolved', v === k.status ? v : 'closed'].includes(v)).map(([v, l]) => h('option', { value: v, selected: v === k.status }, l)));
    const menu = h('div', { class: 'tkp-menu', style: 'display:none' });
    const menuItem = (label, fn, cls = '') => h('button', { class: `tkp-mi ${cls}`, onclick: () => { menu.style.display = 'none'; fn(); } }, label);
    if (d.tech) menu.append(...[
      menuItem('Add time entry', () => timeEntryModal(id, d)),
      k.assigneeId !== state.me.user.id ? menuItem('Assign to me', () => update({ assigneeId: state.me.user.id, status: k.status === 'open' ? 'in_progress' : k.status }, 'Assigned to you')()) : null,
      menuItem('Rename ticket', () => { const v = prompt('Ticket subject', k.subject); if (v && v.trim() && v !== k.subject) update({ subject: v.trim() })(); }),
      state.me.provider ? menuItem('Move to another customer', () => moveModal()) : null,
      canEditCustomers() && menuItem('Delete ticket', action(async () => { if (!confirm(`Delete ticket #${k.number}? This cannot be undone.`)) return; await api('DELETE', `/api/tickets/${id}`); toast('Ticket deleted'); go(`#/t/${t.id}/tickets`); }, err), 'danger')].filter(Boolean));
    const manage = d.tech ? h('div', { class: 'tkp-manage' }, h('button', { onclick: (e) => { e.stopPropagation(); menu.style.display = menu.style.display === 'none' ? '' : 'none'; } }, '+ Manage ticket ⌄'), menu) : null;
    document.addEventListener('click', () => { menu.style.display = 'none'; }, { once: true });
    head.replaceChildren(
      h('div', { class: 'tkp-titlerow' },
        h('a', { class: 'tkp-back', href: `#/t/${t.id}/tickets`, title: 'Back to tickets' }, '←'),
        h('h1', {}, h('span', { class: 'tkp-num' }, `#${k.number}`), h('span', { class: 'tkp-bar' }, '|'), k.subject),
        h('span', { style: 'flex:1' }), manage,
        d.tech || (d.canSetStatus && ['resolved', 'closed', 'open'].includes(k.status)) ? statusSel : statusChip(k.status)),
      h('div', { class: 'tkp-meta' }, `Created: ${ago(k.createdAt)}`, h('span', {}, '•'), `Modified: ${ago(k.updatedAt || k.createdAt)}`, h('span', {}, '•'), T_SOURCE[k.source] || k.source));
    // ---- tabs
    tabsEl.replaceChildren(
      h('button', { class: `tkp-tab ${tkpUI.tab === 'conversation' ? 'on' : ''}`, onclick: () => { tkpUI.tab = 'conversation'; draw(); } }, '💬 Conversation ', h('span', { class: 'tkp-cnt' }, String(comments.length))),
      h('button', { class: `tkp-tab ${tkpUI.tab === 'activity' ? 'on' : ''}`, onclick: () => { tkpUI.tab = 'activity'; draw(); } }, '🕘 Ticket activity ', h('span', { class: 'tkp-cnt' }, String(events.length))),
      h('span', { style: 'flex:1' }),
      h('button', { class: 'tkp-pill', onclick: () => { tkpUI.newest = !tkpUI.newest; draw(); } }, tkpUI.newest ? '⇅ Newest' : '⇅ Oldest'));
    // ---- feed
    const list = (tkpUI.tab === 'conversation' ? comments : events).slice().sort((a, b) => (tkpUI.newest ? b.at - a.at : a.at - b.at));
    const out = []; let lastDay = '';
    for (const c of list) {
      const day = dayLabel(c.at);
      if (day !== lastDay) { out.push(h('div', { class: 'tkp-day' }, h('span', {}, day))); lastDay = day; }
      if (tkpUI.tab === 'activity') {
        out.push(h('div', { class: 'tkp-event' }, avatar(c.author, 'sm'), h('div', {}, h('b', {}, c.author), ' ', c.body.replace(/(status: )(\w+)/g, (_, a, b) => a + (T_STATUS[b] || b)).replace(/(priority: )(\w+)/g, (_, a, b) => a + (T_PRIO[b] || b)), h('div', { class: 'sub' }, new Date(c.at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })))));
        continue;
      }
      out.push(h('div', { class: `tkp-msg ${c.internal ? 'internal' : ''}` }, avatar(c.author),
        h('div', { class: 'tkp-bubble' },
          h('div', { class: 'tkp-bhead' }, h('b', {}, c.author), c.internal ? h('span', { class: 'chip warn', style: 'margin-left:8px' }, 'Internal note') : null,
            h('span', { style: 'flex:1' }), h('span', { class: 'sub', title: new Date(c.at).toLocaleString() }, `${c.via === 'email' ? '✉ ' : ''}${new Date(c.at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`)),
          h('div', { class: 'tkp-bbody' }, mdView(c.body)))));
    }
    if (!out.length) out.push(h('div', { class: 'empty' }, tkpUI.tab === 'activity' ? 'No changes yet.' : 'No messages yet.'));
    if (tkpUI.tab === 'conversation' && d.files.length) out.push(h('div', { class: 'att-list tkp-files' }, d.files.map((f) => h('a', { class: 'att', href: `/api/tickets/${id}/files/${f.id}`, download: f.name, title: `${f.by} · ${fmtDate(f.at)}` },
      `📎 ${f.name} (${fmtBytes(f.size)})`, f.internal ? h('span', { class: 'chip warn', style: 'margin-left:4px' }, 'internal') : null))));
    feed.replaceChildren(...out);
    // ---- side panel
    const prop = (ic, label, val) => h('div', { class: 'tkp-prop' }, h('span', { class: 'tkp-pl' }, ic, ' ', label), h('span', { class: 'tkp-pv' }, val));
    const sel = (value, opts, key) => h('select', { class: 'tkp-sel', onchange: (e) => update({ [key]: e.target.value || null })() }, opts.map(([v, l]) => h('option', { value: v, selected: v === (value || '') }, l)));
    const overdue = k.dueAt && k.dueAt < Date.now() && !closed(k);
    const due = (() => { const x = h('input', { type: 'datetime-local', class: 'tkp-sel', value: k.dueAt ? new Date(k.dueAt - new Date(k.dueAt).getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '' });
      x.addEventListener('change', () => update({ dueAt: x.value ? new Date(x.value).getTime() : null })()); return x; })();
    const tm = d.timer || { running: false, seconds: 0 };
    const tmSecs = timerSecs(tm, timerGot);
    const billable = d.time.filter((x) => x.billable).reduce((n, x) => n + x.seconds, 0);
    side.replaceChildren(...[
      d.tech ? h('div', { class: 'tkp-timer' }, avatar(state.me.user.name || state.me.user.email, 'sm'),
        h('div', { class: 'tkp-timerbox' }, h('span', { title: 'Work timer (kept in this browser)' }, '⏱'), timerTxt,
          h('button', { class: 'tkp-ib', title: tm.running ? 'Pause the timer' : 'Start the timer', onclick: timerDo(tm.running ? 'pause' : 'start') }, tm.running ? '⏸' : '▶'),
          h('button', { class: 'tkp-ib', title: 'Save the timer as a time entry (or add one)', onclick: () => timeEntryModal(id, d, null, timerSecs(d.timer, timerGot) || null) }, '+'),
          tmSecs ? h('button', { class: 'tkp-ib', title: 'Reset the timer', onclick: (e) => { if (confirm('Reset the timer to 0?')) timerDo('reset')(e); } }, '↺') : null)) : null,
      d.tech ? [h('div', { class: 'tkp-sub row tkp-te-head', style: 'justify-content:space-between' }, h('span', {}, `Time entries${d.time.length ? ` (${d.time.length})` : ''}`), h('button', { class: 'linkbtn', onclick: () => timeEntryModal(id, d) }, '+ Add')),
        h('div', { class: 'sub', style: 'margin-bottom:6px' }, `Total ${fmtDur(d.workSeconds || 0)} · billable ${fmtDur(billable)}`),
        h('div', { class: 'tkp-te-list' }, d.time.length ? d.time.map((x) => h('div', { class: 'tkp-te' },
          h('div', { style: 'flex:1;min-width:0' }, h('div', {}, h('b', { class: 'mono' }, fmtDur(x.seconds)), ' ', h('span', { class: 'sub' }, `${x.by} · ${fmtWhen(x.startAt)}`)),
            x.note ? h('div', { class: 'sub tkp-tenote', title: x.note }, x.note) : null,
            h('div', { class: 'sub' }, x.billable ? x.rate?.name || 'Billable' : 'Not billable')),
          h('button', { class: 'sm ghost', title: 'Edit', onclick: () => timeEntryModal(id, d, x) }, '✎'),
          h('button', { class: 'sm ghost', title: 'Delete', onclick: action(async () => { if (!confirm('Delete this time entry?')) return; await api('DELETE', `/api/tickets/${id}/time/${x.id}`); await refresh(); }, err) }, '✕'))) : h('div', { class: 'sub' }, 'No time logged yet — start the timer or add an entry.'))] : null,
      h('h2', { class: 'tkp-h' }, 'Overview'),
      h('div', { class: 'tkp-req' }, avatar(k.requester.name || k.requester.email, 'lg'),
        h('div', {}, k.requester.email ? h('a', { href: `mailto:${k.requester.email}` }, k.requester.name || k.requester.email) : h('b', {}, k.requester.name || '—'),
          h('div', {}, state.me.provider ? h('a', { href: `#/t/${k.tenantId}/overview` }, k.customer) : h('span', { class: 'sub' }, k.customer)))),
      h('div', { class: 'tkp-sub' }, 'Ticket properties'),
      d.tech ? [
        prop('👤', 'Assignee', sel(k.assigneeId, [['', 'Unassigned'], ...d.technicians.map((u) => [u.id, u.name || u.email])], 'assigneeId')),
        prop('👥', 'Group Assignee', sel(k.group, [['', 'Unassigned'], ...d.groups.map((g) => [g, g])], 'group')),
        prop('⏰', 'Due', h('div', {}, due, overdue ? h('div', { class: 'tkp-overdue' }, 'Overdue') : null)),
        prop('⏱', 'SLA', slaDetail(k.sla)),
        prop('〰', 'Activity status', h('span', {}, h('span', { class: `dot ${k.unread ? 'on' : ''}` }), k.unread ? ' Unread' : ' Read')),
        prop('📄', 'Type', sel(k.type, Object.entries(T_TYPE), 'type')),
        prop('◎', 'Impact', sel(k.impact, Object.entries(T_IMPACT), 'impact')),
        prop('⚑', 'Priority', sel(k.priority, Object.entries(T_PRIO), 'priority')),
      ] : [
        prop('👤', 'Assignee', k.assignee || 'Unassigned'),
        prop('⚑', 'Priority', T_PRIO[k.priority] || k.priority),
        k.dueAt ? prop('⏰', 'Due', fmtDate(k.dueAt)) : null,
      ],
      d.tech ? [h('div', { class: 'tkp-sub row', style: 'justify-content:space-between' }, h('span', {}, `Products & expenses${d.items?.length ? ` (${d.items.length})` : ''}`),
        h('button', { class: 'linkbtn', onclick: () => ticketItemModal(id, null, (items) => { d.items = items; draw(); }) }, '+ Add')),
        d.items?.length ? [h('div', { class: 'tkp-te-list' }, d.items.map((x) => h('div', { class: 'tkp-te' },
          h('div', { style: 'flex:1;min-width:0' }, h('div', {}, h('b', {}, `${x.quantity} × ${x.name}`)),
            h('div', { class: 'sub' }, `${fmtMoney(x.price)} each · ${fmtMoney(x.amount)}${x.billable ? '' : ' · not billed'}${x.taxable ? ' · taxable' : ''}`)),
          h('button', { class: 'sm ghost', title: 'Edit', onclick: () => ticketItemModal(id, x, (items) => { d.items = items; draw(); }) }, '✎'),
          h('button', { class: 'sm ghost', title: 'Remove', onclick: action(async () => { if (!confirm(`Remove ${x.name}?`)) return; d.items = (await api('DELETE', `/api/tickets/${id}/items/${x.id}`)).items; draw(); }, err) }, '✕')))),
          h('div', { class: 'sub', style: 'margin:4px 0 10px' }, `Billable total ${fmtMoney(d.items.filter((x) => x.billable).reduce((n, x) => n + x.amount, 0))}`)]
          : h('div', { class: 'sub', style: 'margin-bottom:10px' }, 'Parts, services or expenses for this job. Billable ones go on the customer\'s bill.')] : null,
      cfBox,
      h('div', { class: 'tkp-sub' }, 'Associated device'),
      k.nodeId || k.machine
        ? h('div', { class: 'tkp-dev' }, '🖥 ', k.nodeId ? h('a', { href: `#/t/${k.tenantId}/device/${k.nodeId}` }, k.machine) : k.machine,
          d.tech ? h('button', { class: 'sm ghost', title: 'Unlink', onclick: update({ nodeId: null }, 'Device unlinked') }, '✕') : null)
        : d.tech ? (() => {
          const pick = h('select', { class: 'tkp-sel', style: 'display:none' }, h('option', { value: '' }, 'Choose a device…'), nodes.map((n) => h('option', { value: n.id }, n.name)));
          pick.addEventListener('change', () => { if (pick.value) update({ nodeId: pick.value }, 'Device linked')(); });
          return h('div', {}, h('button', { class: 'sm', disabled: !nodes.length, title: nodes.length ? '' : 'This customer has no devices yet', onclick: (e) => { e.target.style.display = 'none'; pick.style.display = ''; pick.focus(); } }, '🖥 Link device'), pick);
        })() : h('div', { class: 'sub' }, 'None'),
      !d.tech && d.canSetStatus ? h('div', { style: 'margin-top:14px' }, closed(k) ? h('button', { onclick: update({ status: 'open' }) }, 'Reopen') : h('button', { onclick: update({ status: 'resolved' }) }, 'Mark as solved')) : null].flat(2).filter(Boolean));
    const showTimer = () => { timerTxt.textContent = fmtDur(timerSecs(d.timer, timerGot)); };
    showTimer();
    clearInterval(tick);
    if (tm.running) tick = setInterval(() => { if (!timerTxt.isConnected) { clearInterval(tick); return; } showTimer(); }, 1000);
  }
  function moveModal() {
    const e2 = h('div');
    const pick = h('select', {}, state.me.tenants.map((x) => h('option', { value: x.id, selected: x.id === d.ticket.tenantId }, x.name)));
    openModal('Move to another customer', e2, h('div', { class: 'field' }, h('label', {}, 'Customer'), pick),
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => { await api('PATCH', `/api/tickets/${id}`, { tenantId: pick.value }); closeModal(); toast('Ticket moved'); await refresh(); }, e2) }, 'Move')));
  }
  state.ticketRefresh = refresh;
  main.classList.add('tkp-main');
  main.append(h('div', { class: 'tkp' }, h('div', { class: 'tkp-left' }, head, tabsEl, err, feed, replyBox), side));
  draw();
}

// "Add time entry" (Atera-style): a duration, or a start and end; billable at a rate; for a technician.
const parseDur = (v) => { const m = /^\s*(\d{1,2}):([0-5]?\d)(?::([0-5]?\d))?\s*$/.exec(v); return m ? (+m[1]) * 3600 + (+m[2]) * 60 + (+(m[3] || 0)) : null; };
function timeEntryModal(ticketId, d, entry = null, presetSec = null, opts = {}) {
  const err = h('div');
  const clock = { h12: localStorage.getItem('clock24') !== '1' };
  const now = Date.now();
  let start = entry ? entry.startAt : now - (presetSec || 15 * 60) * 1000, end = entry ? entry.endAt : now;
  const dur = h('input', { type: 'text', value: fmtDur(Math.round((end - start) / 1000)), placeholder: '00:15:00' });
  const note = h('textarea', { rows: 2, maxlength: 4000, placeholder: 'Enter your description' }, entry?.note || '');
  const count = h('div', { class: 'te-count' }, `${note.value.length}/4000`);
  note.addEventListener('input', () => { count.textContent = `${note.value.length}/4000`; });
  const billable = h('input', { type: 'checkbox', checked: entry ? entry.billable : true });
  const rate = h('select', {}, d.rates.map((r) => h('option', { value: r.id, selected: entry?.rate ? r.id === entry.rate.id : false }, `${r.name} - ${r.price} $`)));
  if (entry?.rate && !d.rates.some((r) => r.id === entry.rate.id)) rate.prepend(h('option', { value: entry.rate.id, selected: true }, `${entry.rate.name} - ${entry.rate.price} $ (old rate)`));
  const rateField = h('div', { class: 'field' }, h('label', {}, 'Rate'), rate);
  billable.addEventListener('change', () => { rateField.style.display = billable.checked ? '' : 'none'; });
  if (!billable.checked) rateField.style.display = 'none';
  // Start / end, in a 12 h or 24 h clock
  const sd = h('input', { type: 'date' }), st = h('input', { type: 'text' }), ed = h('input', { type: 'date' }), et = h('input', { type: 'text' });
  const pad = (n) => String(n).padStart(2, '0');
  const dateStr = (t) => { const x = new Date(t); return `${x.getFullYear()}-${pad(x.getMonth() + 1)}-${pad(x.getDate())}`; };
  const timeStr = (t) => { const x = new Date(t); const hh = x.getHours(); return clock.h12 ? `${pad(hh % 12 || 12)}:${pad(x.getMinutes())}:${pad(x.getSeconds())} ${hh < 12 ? 'AM' : 'PM'}` : `${pad(hh)}:${pad(x.getMinutes())}:${pad(x.getSeconds())}`; };
  const parseAt = (dateEl, timeEl) => {
    const m = /^\s*(\d{1,2}):(\d{2})(?::(\d{2}))?\s*(am|pm)?\s*$/i.exec(timeEl.value);
    if (!dateEl.value || !m) return null;
    let hh = +m[1];
    if (m[4]) { if (hh < 1 || hh > 12) return null; hh = (hh % 12) + (/pm/i.test(m[4]) ? 12 : 0); } else if (hh > 23) return null;
    const [y, mo, dd] = dateEl.value.split('-').map(Number);
    return new Date(y, mo - 1, dd, hh, +m[2], +(m[3] || 0)).getTime();
  };
  const fill = () => { sd.value = dateStr(start); st.value = timeStr(start); ed.value = dateStr(end); et.value = timeStr(end); for (const x of [st, et]) x.placeholder = clock.h12 ? 'hh:mm:ss AM' : 'hh:mm:ss'; };
  fill();
  // Duration and start/end stay in step: a new duration moves the end; a new start or end changes the duration.
  dur.addEventListener('change', () => { const sec = parseDur(dur.value); if (sec) { end = start + sec * 1000; dur.value = fmtDur(sec); fill(); } });
  const onEdge = () => {
    const a = parseAt(sd, st), b = parseAt(ed, et);
    if (a == null || b == null) return;
    start = a; end = b;
    if (end > start) dur.value = fmtDur(Math.round((end - start) / 1000));
  };
  for (const x of [sd, st, ed, et]) x.addEventListener('change', onEdge);
  const clockSel = h('select', { class: 'te-clock' }, h('option', { value: '12', selected: clock.h12 }, '12h clock'), h('option', { value: '24', selected: !clock.h12 }, '24h clock'));
  clockSel.addEventListener('change', () => { onEdge(); clock.h12 = clockSel.value === '12'; try { localStorage.setItem('clock24', clock.h12 ? '0' : '1'); } catch { /* private mode */ } fill(); });
  const tech = h('select', {}, d.technicians.map((u) => h('option', { value: u.id, selected: u.id === (entry ? entry.userId : state.me.user.id) }, u.name || u.email)));
  const more = h('div', { class: 'te-more', style: entry ? '' : 'display:none' },
    h('div', { class: 'te-clockrow' }, clockSel),
    h('label', { class: 'te-l' }, 'Start date'), h('div', { class: 'te-dt' }, sd, h('div', {}, st, h('div', { class: 'hint' }, clock.h12 ? 'hh:mm:ss AM/PM' : 'hh:mm:ss'))),
    h('label', { class: 'te-l' }, 'End date'), h('div', { class: 'te-dt' }, ed, h('div', {}, et, h('div', { class: 'hint' }, clock.h12 ? 'hh:mm:ss AM/PM' : 'hh:mm:ss'))),
    h('div', { class: 'field', style: 'margin-top:12px' }, h('label', {}, 'Technician'), tech));
  const toggle = h('button', { type: 'button', class: 'linkbtn te-toggle', onclick: () => { const open = more.style.display === 'none'; more.style.display = open ? '' : 'none'; toggle.textContent = open ? '⌃ Show less' : '⌄ Show more'; } }, entry ? '⌃ Show less' : '⌄ Show more');
  const save = action(async () => {
    const sec = parseDur(dur.value);
    if (!sec) throw new Error('enter the duration as hh:mm:ss, for example 00:15:00');
    if (more.style.display !== 'none') { onEdge(); if (end <= start) throw new Error('the end must be after the start'); }
    const body = { seconds: sec, startAt: start, note: note.value, billable: billable.checked, rateId: billable.checked ? rate.value : undefined, userId: tech.value };
    if (entry) await api('PATCH', `/api/tickets/${ticketId}/time/${entry.id}`, body); else await api('POST', `/api/tickets/${ticketId}/time`, body);
    toast(entry ? 'Time entry saved' : 'Time entry added');
    if (presetSec) { await api('PUT', `/api/tickets/${ticketId}/timer`, { action: 'reset' }).catch(() => {}); refreshTimers(); } // the timer became this entry
    closeModal(); if (state.ticketRefresh) await state.ticketRefresh(); else ticketModal(ticketId);
  }, err);
  openModal(entry ? 'Edit time entry' : opts.fromPause ? 'Timer paused — add a time entry' : 'Add time entry', err,
    opts.fromPause ? h('div', { class: 'te-paused' }, `⏸ You worked ${fmtDur(presetSec)} on ticket #${d.ticket.number}. Describe what you did and save it — or choose “Not now” to keep the timer paused.`) : null,
    h('div', { class: 'field' }, h('label', {}, 'Duration ', h('span', { class: 'te-help', title: 'How long you worked. Changing it moves the end time; changing the start or end changes it.' }, '?')), dur, h('div', { class: 'hint' }, 'hh:mm:ss')),
    h('div', { class: 'field' }, h('label', {}, 'Description'), note, count),
    h('label', { class: 'check' }, billable, h('span', {}, 'Billable')),
    rateField,
    h('div', { class: 'te-sep' }, toggle),
    more,
    h('div', { class: 'row', style: 'justify-content:flex-end;margin-top:18px' },
      h('button', { onclick: () => closeModal() }, opts.fromPause ? 'Not now' : 'Cancel'),
      h('button', { class: 'primary', onclick: save }, entry ? 'Save' : 'Add time entry')));
  if (opts.fromPause) note.focus(); else { dur.focus(); dur.select(); }
}

// ---------- Automation: script library, schedules, run history (provider admins) ----------
const autoUI = { tab: 'scripts', q: '', status: '', batch: '', cat: '' };
const SHELL_LABEL = { powershell: 'PowerShell', cmd: 'Batch', bash: 'Bash' };
const RUN_STATUS = { queued: ['', 'Waiting'], sent: ['', 'Sent'], running: ['accent', 'Running…'], success: ['ok', 'Succeeded'], failed: ['bad', 'Failed'], timeout: ['bad', 'Time limit'], canceled: ['', 'Canceled'], missed: ['warn', 'Missed'] };
const runStatusChip = (st) => h('span', { class: `chip ${RUN_STATUS[st]?.[0] || ''}` }, RUN_STATUS[st]?.[1] || st);
const DOW = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const ALERT_RULE_LABEL = { disk: 'Disk filling up', service: 'A service stopped', cpu: 'High CPU', memory: 'High memory', temperature: 'High temperature', backup: 'A backup failed' };
const fmtAt = (at) => { const [hh, mm] = at.split(':').map(Number); return new Date(2000, 0, 1, hh, mm).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }); };
const fmtAutoSchedule = (s, tz) => {
  if (s.type === 'new_device') return 'When a new device first checks in';
  if (s.type === 'alert') return `When an alert opens: ${s.rules.map((r) => ALERT_RULE_LABEL[r] || r).join(', ')}${s.match ? ` with "${s.match}"` : ''}${s.resolve ? ' · then resolves it' : ''}`;
  if (s.type === 'hours') return `Every ${s.every} hour${s.every === 1 ? '' : 's'}`;
  const when = `${fmtAt(s.at)}${tz && tz !== Intl.DateTimeFormat().resolvedOptions().timeZone ? ` (${tz.replace(/_/g, ' ')})` : ''}`;
  if (s.type === 'daily') return `Daily at ${when}`;
  if (s.type === 'weekly') return `${s.days.map((d) => DOW[d]).join(', ')} at ${when}`;
  return `Monthly on the ${s.day === 'last' ? 'last day' : `${s.day}${[, 'st', 'nd', 'rd'][s.day % 10 > 3 || Math.floor(s.day / 10) === 1 ? 0 : s.day % 10] || 'th'}`} at ${when}`;
};
function fmtTargets(tg, d) {
  const T = d.types || {};
  const more = [tg.types?.length ? tg.types.map((x) => T[x] || x).join(', ') : '', tg.exclude?.length ? `except ${tg.exclude.length} device${tg.exclude.length === 1 ? '' : 's'}` : ''].filter(Boolean).map((x) => ` · ${x}`).join('');
  if (tg.all) return `All customers${more}`;
  const parts = [];
  if (tg.tenantIds?.length) parts.push(tg.tenantIds.length === 1 ? (d.tenants.find((x) => x.id === tg.tenantIds[0])?.name || '1 customer') : `${tg.tenantIds.length} customers`);
  if (tg.nodeIds?.length) parts.push(tg.nodeIds.length === 1 ? (d.devices.find((x) => x.id === tg.nodeIds[0])?.name || '1 device') : `${tg.nodeIds.length} devices`);
  return parts.length ? parts.join(' + ') + more : '—';
}

// Choose where a script runs: all customers, some customers, or some devices.
function targetPicker(d, cur = {}, shell = () => null) {
  let mode = cur.all ? 'all' : cur.nodeIds?.length && !cur.tenantIds?.length ? 'devices' : 'customers';
  const tset = new Set(cur.tenantIds || []), nset = new Set(cur.nodeIds || []);
  const tyset = new Set(cur.types || []), exset = new Set(cur.exclude || []);
  const TYPE_LABEL = d.types || { server: 'Windows servers', pc: 'Windows workstations', mac: 'Macs', linux: 'Linux' };
  let q = '';
  const box = h('div', { class: 'tp' });
  const summary = h('div', { class: 'sub', style: 'margin-top:6px' });
  const fits = (dev) => { const sh = shell(); return !sh || (sh === 'bash' ? !dev.windows : dev.windows); };
  const count = () => {
    const list = d.devices.filter((x) => !x.disabled && fits(x));
    const inType = (x) => !tyset.size || tyset.has(x.type);
    const n = mode === 'all' ? list.filter((x) => inType(x) && !exset.has(x.id)).length : mode === 'customers' ? list.filter((x) => tset.has(x.tenantId) && inType(x) && !exset.has(x.id)).length : list.filter((x) => nset.has(x.id)).length;
    summary.textContent = `Runs on ${n} device${n === 1 ? '' : 's'}${shell() ? ` (${shell() === 'bash' ? 'Linux and Mac' : 'Windows'} only)` : ''}. Customers you add later are included when you choose whole customers.`;
  };
  function draw() {
    const modes = h('div', { class: 'tkp-modes' }, [['customers', 'Customers'], ['devices', 'Devices'], ['all', 'All customers']].map(([k, l]) =>
      h('button', { type: 'button', class: `tkp-mode ${mode === k ? 'on' : ''}`, onclick: () => { mode = k; draw(); } }, l)));
    let list = null;
    if (mode === 'customers') {
      list = h('div', { class: 'tp-list' }, d.tenants.map((t) => {
        const n = d.devices.filter((x) => x.tenantId === t.id && !x.disabled && fits(x)).length;
        const c = h('input', { type: 'checkbox', checked: tset.has(t.id), onchange: (e) => { e.target.checked ? tset.add(t.id) : tset.delete(t.id); count(); } });
        return h('label', { class: 'tp-row' }, c, h('span', { style: 'flex:1' }, t.name, t.provider ? h('span', { class: 'sub' }, ' (your organization)') : null), h('span', { class: 'sub' }, `${n} device${n === 1 ? '' : 's'}`));
      }));
    } else if (mode === 'devices') {
      const search = h('input', { type: 'search', placeholder: 'Search devices or customers', value: q });
      const rows = h('div', { class: 'tp-list' });
      const fill = () => rows.replaceChildren(...d.devices.filter((x) => !x.disabled && (!q || `${x.name} ${x.customer}`.toLowerCase().includes(q.toLowerCase()))).map((x) => {
        const ok = fits(x);
        const c = h('input', { type: 'checkbox', checked: nset.has(x.id), disabled: !ok, onchange: (e) => { e.target.checked ? nset.add(x.id) : nset.delete(x.id); count(); } });
        return h('label', { class: `tp-row ${ok ? '' : 'off'}`, title: ok ? '' : 'This script type does not run on this device' }, c, osIcon(x.os), h('span', { style: 'flex:1;min-width:0' }, x.name, h('span', { class: 'sub' }, ` · ${x.customer}`)),
          h('span', { class: 'rc-status sub' }, h('span', { class: `rc-dot ${x.online ? 'on' : ''}` }), x.online ? 'Online' : 'Offline'));
      }));
      search.addEventListener('input', () => { q = search.value; fill(); });
      fill();
      list = h('div', {}, search, rows);
    } else list = h('div', { class: 'sub', style: 'padding:8px 2px' }, 'Every device with the agent, at every customer, including ones added later.');
    // For whole customers: only some device types, and never these devices.
    let more = null;
    if (mode !== 'devices') {
      const types = h('div', { class: 'row', style: 'flex-wrap:wrap;gap:4px 14px;margin-top:8px' }, h('span', { class: 'sub' }, 'Only:'), Object.entries(TYPE_LABEL).map(([k, l]) =>
        h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', checked: tyset.has(k), onchange: (e) => { e.target.checked ? tyset.add(k) : tyset.delete(k); count(); } }), h('span', {}, l))),
      h('span', { class: 'sub' }, '(none ticked: every type)'));
      const exq = h('input', { type: 'search', placeholder: 'Except these devices: search…' });
      const exList = h('div', { class: 'tp-list', style: 'max-height:120px' });
      const fillEx = () => exList.replaceChildren(...d.devices.filter((x) => !x.disabled && (exset.has(x.id) || (exq.value && `${x.name} ${x.customer}`.toLowerCase().includes(exq.value.toLowerCase())))).slice(0, 50).map((x) =>
        h('label', { class: 'tp-row' }, h('input', { type: 'checkbox', checked: exset.has(x.id), onchange: (e) => { e.target.checked ? exset.add(x.id) : exset.delete(x.id); count(); } }), h('span', { style: 'flex:1' }, x.name, h('span', { class: 'sub' }, ` · ${x.customer}`)))));
      exq.addEventListener('input', fillEx); fillEx();
      more = h('div', {}, types, h('div', { style: 'margin-top:8px' }, exq, exList));
    }
    box.replaceChildren(...[modes, list, more, summary].filter(Boolean));
    count();
  }
  draw();
  const extra = () => ({ types: [...tyset], exclude: [...exset] });
  return { el: box, redraw: draw, value: () => (mode === 'all' ? { all: true, ...extra() } : mode === 'customers' ? { tenantIds: [...tset], ...extra() } : { nodeIds: [...nset] }) };
}

function scriptModal(d, s) {
  const err = h('div');
  const name = h('input', { type: 'text', value: s?.name || '', placeholder: 'Clear temporary files' });
  const shell = h('select', {}, Object.entries(d.shells).map(([k, l]) => h('option', { value: k, selected: k === (s?.shell || 'powershell') }, l)));
  const desc = h('input', { type: 'text', value: s?.description || '', placeholder: 'What it does (optional)' });
  const timeout = h('input', { type: 'number', min: 1, max: 240, value: s?.timeout || 10, style: 'width:100px' });
  const cats = [...new Set(d.scripts.map((x) => x.category).filter(Boolean))].sort();
  const category = h('input', { type: 'text', value: s?.category || '', placeholder: 'Uncategorized', list: 'script-cats' });
  const defArgs = h('input', { type: 'text', value: s?.defaultArgs || '', placeholder: 'none', class: 'mono' });
  const body = h('textarea', { class: 'code-ed', rows: 18, spellcheck: 'false', placeholder: 'Get-Service Spooler' }, s?.body || '');
  body.addEventListener('keydown', (e) => { if (e.key === 'Tab') { e.preventDefault(); const a = body.selectionStart; body.setRangeText('  ', a, body.selectionEnd, 'end'); } });
  const save = (andRun) => action(async () => {
    const v = { name: name.value, shell: shell.value, description: desc.value, timeout: +timeout.value, body: body.value, category: category.value, defaultArgs: defArgs.value };
    const out = s ? await api('PATCH', `/api/automation/scripts/${s.id}`, v) : await api('POST', '/api/automation/scripts', v);
    toast('Script saved');
    if (andRun) { const fresh = await api('GET', '/api/automation'); runModal(fresh, out); } else { closeModal(); render(); }
  }, err);
  openModal(s ? `Edit ${s.name}` : 'New script', err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Type'), shell)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Description'), desc),
      h('div', { class: 'field' }, h('label', {}, 'Category'), category, h('datalist', { id: 'script-cats' }, cats.map((c) => h('option', { value: c }))))),
    h('div', { class: 'field' }, h('label', {}, 'Script'), body, h('div', { class: 'hint' }, 'Runs as SYSTEM on Windows (root on Linux and Mac), with no window. Exit code 0 means it succeeded. Output is kept for each run.')),
    h('div', { class: 'grid2' },
      h('div', { class: 'field' }, h('label', {}, 'Default arguments'), defArgs, h('div', { class: 'hint' }, 'Filled in when you run it; you can change them each time. PowerShell gets them as param() or $args, Batch as %1 %2, Bash as $1 $2. Put "two words" in quotes.')),
      h('div', { class: 'field' }, h('label', {}, 'Time limit'), h('div', { class: 'row' }, timeout, h('span', { class: 'sub' }, 'minutes; the script is stopped after that')))),
    h('div', { class: 'row', style: 'margin-top:12px' },
      h('button', { class: 'primary', onclick: save(false) }, 'Save'),
      h('button', { onclick: save(true) }, 'Save and run…'),
      s ? h('button', { class: 'danger', style: 'margin-left:auto', onclick: action(async () => { if (!confirm(`Delete the script "${s.name}"?`)) return; await api('DELETE', `/api/automation/scripts/${s.id}`); toast('Script deleted'); closeModal(); render(); }, err) }, 'Delete') : null));
  modal.classList.add('wide');
  modal.addEventListener('close', () => modal.classList.remove('wide'), { once: true });
}

// Run a library script (or a one-off one) now.
function runModal(d, s, preset) {
  const err = h('div');
  const shell = h('select', {}, Object.entries(d.shells).map(([k, l]) => h('option', { value: k }, l)));
  const body = h('textarea', { class: 'code-ed', rows: 10, spellcheck: 'false', placeholder: 'Type a script to run once' });
  const picker = targetPicker(d, preset || {}, () => (s ? s.shell : shell.value));
  shell.addEventListener('change', () => picker.redraw());
  const args = h('input', { type: 'text', class: 'mono', value: s?.defaultArgs || '', placeholder: 'none' });
  openModal(s ? `Run ${s.name}` : 'Run a one-off script', err,
    s ? h('div', { class: 'sub', style: 'margin:-6px 0 12px' }, `${SHELL_LABEL[s.shell]} · time limit ${s.timeout} min${s.description ? ` · ${s.description}` : ''}`)
      : [h('div', { class: 'field' }, h('label', {}, 'Type'), shell), h('div', { class: 'field' }, h('label', {}, 'Script'), body)],
    h('div', { class: 'field' }, h('label', {}, 'Arguments'), args, s?.description && /argument/i.test(s.description) ? h('div', { class: 'hint' }, s.description) : null),
    h('div', { class: 'field' }, h('label', {}, 'Where'), picker.el),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: action(async () => {
      const r = await api('POST', '/api/automation/run', s ? { scriptId: s.id, args: args.value, targets: picker.value() } : { shell: shell.value, body: body.value, args: args.value, targets: picker.value() });
      toast(`Running on ${r.runs} device${r.runs === 1 ? '' : 's'}${r.skipped.length ? ` · ${r.skipped.length} skipped` : ''}`);
      autoUI.tab = 'history'; autoUI.batch = r.batchId; autoUI.status = ''; autoUI.policy = '';
      // From a device: open its run so the output shows up as soon as it's back.
      if (preset?.nodeIds?.length === 1 && r.runs === 1) {
        const run = (await api('GET', `/api/automation/runs?batchId=${r.batchId}`))[0];
        if (run) { runOutputModal(run.id); return; }
      }
      closeModal();
      if (!location.hash.includes('/automation')) go(`#/t/${state.me.provider?.id || state.tenant?.id}/automation`); else render();
    }, err) }, 'Run now')));
}

function policyModal(d, p) {
  const err = h('div');
  const sc = p?.schedule || { type: 'daily', at: '02:00' };
  const name = h('input', { type: 'text', value: p?.name || '', placeholder: 'Weekly cleanup' });
  const script = h('select', {}, d.scripts.map((x) => h('option', { value: x.id, selected: x.id === p?.scriptId }, `${x.name} (${SHELL_LABEL[x.shell]})`)));
  const kind = h('select', { style: 'width:auto' }, [['daily', 'Daily'], ['weekly', 'Weekly'], ['monthly', 'Monthly'], ['hours', 'Every few hours'], ['new_device', 'When a new device first checks in'], ['alert', 'When an alert opens']].map(([k, l]) => h('option', { value: k, selected: sc.type === k }, l)));
  const at = h('input', { type: 'time', value: sc.at || '02:00', style: 'width:auto' });
  const every = h('input', { type: 'number', min: 1, max: 168, value: sc.every || 6, style: 'width:90px' });
  const days = DOW.map((l, i) => h('label', { class: 'check dow' }, h('input', { type: 'checkbox', value: i, checked: (sc.days || [1]).includes(i) }), h('span', {}, l)));
  const mday = h('select', { style: 'width:auto' }, [...Array.from({ length: 28 }, (_, i) => [String(i + 1), String(i + 1)]), ['last', 'Last day']].map(([v, l]) => h('option', { value: v, selected: String(sc.day || 1) === v }, l)));
  const myTz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const tz = h('select', { style: 'width:auto' }, [...new Set([p?.tz || myTz, myTz, 'America/New_York', 'America/Chicago', 'America/Denver', 'America/Phoenix', 'America/Los_Angeles', 'UTC'])].map((z) => h('option', { value: z, selected: z === (p?.tz || myTz) }, z.replace(/_/g, ' '))));
  const enabled = h('input', { type: 'checkbox', checked: p ? p.enabled : true });
  const args = h('input', { type: 'text', class: 'mono', value: p ? p.args : d.scripts[0]?.defaultArgs || '', placeholder: 'none' });
  const wDays = h('div', { class: 'row', style: 'gap:6px;margin-top:8px' }, days);
  const wDay = h('div', { class: 'row', style: 'margin-top:8px' }, h('span', { class: 'sub' }, 'Day of the month'), mday);
  const wAt = h('span', { class: 'row', style: 'gap:6px' }, h('span', { class: 'sub' }, 'at'), at, tz);
  const wEvery = h('span', { class: 'row', style: 'gap:6px' }, h('span', { class: 'sub' }, 'every'), every, h('span', { class: 'sub' }, 'hours'));
  const wNew = h('div', { class: 'hint', style: 'margin-top:8px' }, 'Runs once on each device that joins after you save this (for example, after installing the agent at a new customer). Use Run now for devices that are already there.');
  // When an alert opens
  const aRules = Object.entries(d.alertRules || ALERT_RULE_LABEL).map(([k, l]) => [k, h('input', { type: 'checkbox', checked: (sc.rules || []).includes(k) }), l]);
  const aMatch = h('input', { type: 'text', value: sc.match || '', placeholder: 'Optional: only alerts mentioning, e.g. Spooler or C:', style: 'max-width:340px' });
  const aCrit = h('input', { type: 'checkbox', checked: !!sc.critical });
  const aResolve = h('input', { type: 'checkbox', checked: !!sc.resolve });
  const aCool = h('input', { type: 'number', min: 0, max: 10080, value: sc.cooldown ?? 60, style: 'width:90px' });
  const wAlert = h('div', { style: 'margin-top:8px' },
    h('div', { class: 'row', style: 'flex-wrap:wrap;gap:4px 14px' }, aRules.map(([, b, l]) => h('label', { class: 'check', style: 'margin:0' }, b, h('span', {}, l)))),
    h('div', { class: 'row', style: 'gap:8px;margin-top:8px;flex-wrap:wrap' }, aMatch, h('label', { class: 'check', style: 'margin:0' }, aCrit, h('span', {}, 'Critical only'))),
    h('label', { class: 'check', style: 'margin-top:6px' }, aResolve, h('span', {}, 'Resolve the alert when the script succeeds')),
    h('div', { class: 'row', style: 'gap:6px;margin-top:6px' }, h('span', { class: 'sub' }, 'Not again on the same device for'), aCool, h('span', { class: 'sub' }, 'minutes')),
    h('div', { class: 'hint' }, 'Runs on the device with the alert. In Arguments, {service} is the stopped service\'s name, {disk} the disk (C:), {message} the alert text. Disk and service alerts also clear by themselves once fixed.'));
  const sync = () => { const k = kind.value; wDays.style.display = k === 'weekly' ? '' : 'none'; wDay.style.display = k === 'monthly' ? '' : 'none'; wAt.style.display = ['hours', 'new_device', 'alert'].includes(k) ? 'none' : ''; wEvery.style.display = k === 'hours' ? '' : 'none'; wNew.style.display = k === 'new_device' ? '' : 'none'; wAlert.style.display = k === 'alert' ? '' : 'none'; };
  kind.addEventListener('change', sync);
  const picker = targetPicker(d, p?.targets || {}, () => d.scripts.find((x) => x.id === script.value)?.shell);
  script.addEventListener('change', () => { picker.redraw(); args.value = d.scripts.find((x) => x.id === script.value)?.defaultArgs || ''; });
  const save = action(async () => {
    const k = kind.value;
    const schedule = k === 'alert' ? { type: 'alert', rules: aRules.filter(([, b]) => b.checked).map(([r]) => r), match: aMatch.value, critical: aCrit.checked, resolve: aResolve.checked, cooldown: aCool.value }
      : k === 'new_device' ? { type: 'new_device' } : k === 'hours' ? { type: 'hours', every: +every.value } : k === 'daily' ? { type: 'daily', at: at.value }
      : k === 'weekly' ? { type: 'weekly', at: at.value, days: days.map((l) => l.querySelector('input')).filter((x) => x.checked).map((x) => +x.value) }
        : { type: 'monthly', at: at.value, day: mday.value === 'last' ? 'last' : +mday.value };
    const v = { name: name.value, scriptId: script.value, args: args.value, schedule, tz: tz.value, targets: picker.value(), enabled: enabled.checked };
    if (p) await api('PATCH', `/api/automation/policies/${p.id}`, v); else await api('POST', '/api/automation/policies', v);
    toast('Automation saved'); closeModal(); render();
  }, err);
  if (!d.scripts.length) { openModal('New automation', h('p', {}, 'Add a script to the library first.')); return; }
  openModal(p ? `Edit ${p.name}` : 'New automation', err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), name),
    h('div', { class: 'field' }, h('label', {}, 'Script'), script),
    h('div', { class: 'field' }, h('label', {}, 'Arguments'), args),
    h('div', { class: 'field' }, h('label', {}, 'When'), h('div', { class: 'row', style: 'gap:10px' }, kind, wAt, wEvery), wDays, wDay, wNew, wAlert,
      h('div', { class: 'hint' }, 'Devices that are off then run it when they come back online (within a day).')),
    h('div', { class: 'field' }, h('label', {}, 'Where'), picker.el),
    h('label', { class: 'check' }, enabled, h('span', {}, 'Automation is on')),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: save }, 'Save'),
      p ? h('button', { class: 'danger', style: 'margin-left:auto', onclick: action(async () => { if (!confirm(`Delete the automation "${p.name}"?`)) return; await api('DELETE', `/api/automation/policies/${p.id}`); toast('Automation deleted'); closeModal(); render(); }, err) }, 'Delete') : null));
  sync();
}

// "Run script" on one or more devices: pick a script from the library (only ones that fit the device), or type a one-off.
// Devices → Actions: scripts and power.
// Every command for a device, from any list of devices (and the device page): pages open on the right tab.
function deviceActions(x) {
  const win = /windows/i.test(x.os || '');
  const tid = x.tenantId || x.tenant_id || state.tenant?.id;
  const open = (tab) => () => go(`#/t/${tid}/device/${x.id}/${tab}`);
  const btn = (label, sub, fn, cls = '') => h('button', { class: `sw-menu-btn ${cls}`, onclick: () => { closeModal(); fn(); } }, h('div', {}, label), sub ? h('div', { class: 'sub' }, sub) : null);
  const head = (t) => h('div', { class: 'sw-menu-head' }, t);
  openModal(x.name, h('div', { class: 'sw-menu sw-menu-2' },
    h('div', {}, head('Software'),
      btn('Software inventory', 'What is installed', open('software')),
      win ? btn('Install software…', 'From the software repository', () => installOnDevice(x)) : null,
      btn('Run a script…', 'From the script library, or a one-off', () => runScriptOn([x.id], x.name)()),
      win ? btn('Install Webroot…', 'Webroot SecureAnywhere with the customer\'s keycode', () => webrootModal(x)) : null,
      head('Tools'),
      btn('Service manager', 'Start, stop, restart services', open('services')),
      btn('Task manager', 'Running programs; end one', open('processes')),
      win ? btn('Command Prompt', null, open('cmd')) : null,
      btn(win ? 'PowerShell' : 'Terminal', null, open(win ? 'powershell' : 'bash'))),
    h('div', {}, head('Files and logs'),
      btn('File transfer', 'Browse, upload, download', open('files')),
      btn(win ? 'Event viewer' : 'Logs', null, open('events')),
      win ? btn('Registry editor', null, open('registry')) : null,
      head('Power'),
      btn('Restart…', null, () => powerModal(x, 'restart')),
      btn('Shut down…', 'It stays off until someone turns it on', () => powerModal(x, 'shutdown'), 'danger'),
      win ? btn('Restart in Safe Mode with Networking…', 'For the next start only', () => powerModal(x, 'safemode')) : null,
      btn('Cancel pending restart or shutdown', null, () => powerModal(x, 'cancel')),
      head('Remote access'),
      btn('Ask the user first', 'Before anyone takes control of this device', () => setRemoteMode(x, 'ask')),
      btn('Unattended', 'Connect without asking (e.g. a server)', () => setRemoteMode(x, 'unattended')),
      btn('Follow the customer\'s setting', null, () => setRemoteMode(x, null)),
      head('Management'),
      x.unmanaged ? btn('Manage again', 'Patches, monitoring, alerts and automations start again', () => setManaged(x, true))
        : btn('Stop managing…', 'Keep the agent (remote, VPN, files) but no patches, monitoring or automations', () => setManaged(x, false)))));
}
async function setRemoteMode(x, mode) {
  const r = await api('PUT', `/api/devices/${x.id}/remote-mode`, { mode });
  toast(`${x.name}: ${r.mode === 'ask' ? 'ask the user first' : 'unattended'}${r.own ? '' : ' (from its customer)'}`);
}
async function setManaged(x, on) {
  if (!on && !confirm(`Stop managing ${x.name}?\n\nThe agent stays on, so remote access, the VPN and these tools still work. But it gets no patches, no monitoring or alerts (its open alerts close), and no automations.`)) return;
  await api('PUT', `/api/devices/${x.id}/managed`, { managed: on });
  toast(on ? `${x.name} is managed again` : `${x.name} is no longer managed`); render();
}
async function webrootModal(x) {
  const w = await api('GET', `/api/devices/${x.id}/webroot`);
  const err = h('div');
  const key = h('input', { type: 'text', class: 'mono', placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX', maxlength: 24, style: 'text-transform:uppercase' });
  openModal(`Install Webroot · ${x.name}`, err,
    h('p', { class: 'sub' }, 'Downloads Webroot SecureAnywhere from Webroot and installs it silently with the customer\'s keycode. If it is already installed, nothing changes. The result shows in the device\'s Scripts.'),
    w.hasKey ? h('p', {}, `${w.customer}'s keycode: `, h('b', { class: 'mono' }, w.keycode), h('span', { class: 'sub' }, ' (enter a new one below to change it)')) : null,
    h('div', { class: 'field' }, h('label', {}, w.hasKey ? 'New keycode (optional)' : `${w.customer}'s Webroot keycode`), key, h('div', { class: 'hint' }, 'From the Webroot console (site keycode). Saved for this customer, so their other computers use it too.')),
    !x.online ? h('div', { class: 'secret' }, `${x.name} is offline: it installs when the computer comes back online (within a day).`) : null,
    h('div', { class: 'row', style: 'justify-content:flex-end;margin-top:12px' }, h('button', { onclick: closeModal }, 'Cancel'),
      h('button', { class: 'primary', onclick: action(async () => {
        await api('POST', `/api/devices/${x.id}/webroot`, key.value.trim() ? { keycode: key.value.trim() } : {});
        closeModal(); toast(`Installing Webroot on ${x.name}: the result shows in its Scripts`);
      }, err) }, 'Install Webroot')));
  key.focus();
}
function powerModal(x, act) {
  const win = /windows/i.test(x.os || '');
  const T = { restart: 'Restart', shutdown: 'Shut down', safemode: 'Restart in Safe Mode with Networking', cancel: 'Cancel pending restart or shutdown' }[act];
  const when = h('select', {}, [[0, `Now (in ${win ? 15 : 10} seconds)`], [60, 'In 1 minute'], [300, 'In 5 minutes'], [900, 'In 15 minutes'], [3600, 'In 1 hour']].map(([v, l]) => h('option', { value: v }, l)));
  const msg = h('input', { type: 'text', maxlength: 400, placeholder: act === 'shutdown' ? 'Your IT provider is shutting down this computer.' : 'Your IT provider is restarting this computer.' });
  const notes = {
    restart: 'Unsaved work in open apps is lost: Windows closes them.',
    shutdown: 'You can’t turn it back on from here. Someone has to press the power button (or use Wake-on-LAN).',
    safemode: 'Only the next start is in Safe Mode with Networking. The agent is set to start in Safe Mode, so the device should come back online: restart it from Actions when you’re done. If it doesn’t come online, any restart at the PC goes back to normal Windows. Remote screen and the VPN may not work in Safe Mode.',
    cancel: 'Stops a restart or shutdown that is counting down, including one started by Windows Update.',
  };
  const go = action(async () => {
    const r = await api('POST', '/api/automation/power', { action: act, nodeIds: [x.id], delay: +when.value, message: msg.value });
    closeModal();
    toast(r.skipped?.length ? `${T}: ${r.skipped[0].why}` : `${T}: sent to ${x.name}. The result shows in the device’s Scripts.`);
  });
  openModal(`${T} · ${x.name}`,
    !x.online ? h('div', { class: 'secret' }, `${x.name} is offline. This runs when it next comes online (within a day), which may be at a bad moment for whoever is using it.`) : null,
    h('p', { class: 'sub' }, notes[act]),
    act !== 'cancel' ? h('label', {}, 'When', when) : null,
    act !== 'cancel' && win ? h('label', {}, 'Message shown on the screen', msg) : null,
    h('div', { class: 'row', style: 'justify-content:flex-end;margin-top:12px' }, h('button', { onclick: closeModal }, 'Close'),
      h('button', { class: act === 'shutdown' ? 'danger' : 'primary', onclick: go }, act === 'cancel' ? 'Cancel it' : act === 'shutdown' ? `Shut down ${x.name}` : act === 'safemode' ? 'Restart in Safe Mode' : `Restart ${x.name}`)));
}
function runScriptOn(nodeIds, label) {
  return action(async () => {
    const d = await api('GET', '/api/automation');
    const devs = d.devices.filter((x) => nodeIds.includes(x.id));
    const fitsAll = (sh) => devs.every((x) => (sh === 'bash' ? !x.windows : x.windows));
    let q = '';
    const list = h('div', { class: 'tp-list', style: 'max-height:50vh' });
    const search = h('input', { type: 'search', placeholder: 'Search scripts' });
    const draw = () => list.replaceChildren(...d.scripts.filter((x) => fitsAll(x.shell) && (!q || `${x.name} ${x.description} ${x.category}`.toLowerCase().includes(q.toLowerCase()))).map((x) =>
      h('button', { type: 'button', class: 'pick-row', onclick: () => runModal(d, x, { nodeIds }) },
        h('div', { style: 'flex:1;min-width:0;text-align:left' }, h('div', { style: 'font-weight:600' }, x.name), x.description ? h('div', { class: 'sub' }, x.description) : null),
        h('span', { class: `chip shell-${x.shell}` }, SHELL_LABEL[x.shell]))));
    search.addEventListener('input', () => { q = search.value; draw(); });
    draw();
    const old = devs.filter((x) => !x.capable).length;
    openModal(`Run a script on ${label || `${nodeIds.length} devices`}`,
      old ? h('div', { class: 'secret' }, `The agent on ${old === 1 ? 'this device' : `${old} devices`} is older than ${d.minAgent}; the script runs once it updates itself (a few minutes).`) : null,
      search, list,
      h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { onclick: () => runModal(d, null, { nodeIds }) }, 'Type a one-off script instead')));
    setTimeout(() => search.focus(), 0);
  });
}
// The device window: run a script, and its latest runs.
function deviceScripts(n) {
  const box = h('div', { style: 'margin-bottom:14px' }, h('h3', {}, 'Scripts'), h('div', { class: 'sub' }, 'Loading…'));
  api('GET', `/api/automation/runs?nodeId=${encodeURIComponent(n.id)}`).then((runs) => {
    box.replaceChildren(h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:6px' }, h('h3', { style: 'margin:0' }, 'Scripts'),
      h('div', { class: 'row', style: 'gap:6px' }, /windows/i.test(n.os || '') ? h('button', { class: 'sm', onclick: () => installOnDevice(n) }, 'Install software…') : null, h('button', { class: 'sm primary', onclick: runScriptOn([n.id], n.name) }, 'Run script…'))),
    runs.length ? h('div', { class: 'dlist' }, runs.slice(0, 5).map((r) => h('a', { class: 'drow', href: '#', onclick: (e) => { e.preventDefault(); runOutputModal(r.id); } },
      runStatusChip(r.status), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, r.script), h('div', { class: 'sub' }, `by ${r.requestedBy}`)), h('span', { class: 'sub' }, ago(r.finishedAt || r.createdAt)))))
      : h('div', { class: 'sub' }, 'No scripts run on this device yet.'));
  }).catch(() => box.remove()); // not allowed to run scripts: no section
  return box;
}

async function runOutputModal(id) {
  const r = await api('GET', `/api/automation/runs/${id}`);
  const live = ['queued', 'sent', 'running'].includes(r.status);
  const dur = r.startedAt && r.finishedAt ? Math.max(0, Math.round((r.finishedAt - r.startedAt) / 1000)) : null;
  openModal(`${r.script} on ${r.machine}`,
    h('div', { class: 'row', style: 'margin:-6px 0 12px' }, runStatusChip(r.status), r.exitCode != null ? h('span', { class: 'chip' }, `exit code ${r.exitCode}`) : null,
      h('span', { class: 'sub' }, `${r.customer || ''} · ${fmtDate(r.startedAt || r.createdAt)}${dur != null ? ` · ${fmtDur(dur)}` : ''} · by ${r.requestedBy}`)),
    r.message ? h('div', { class: 'sub', style: 'margin-bottom:8px' }, r.message) : null,
    r.args ? h('div', { class: 'sub', style: 'margin-bottom:8px' }, 'Arguments: ', h('code', {}, r.args)) : null,
    h('div', { class: 'small', style: 'font-weight:600;margin-bottom:4px' }, 'Output'),
    h('pre', { class: 'run-out' }, r.output || (['queued', 'sent', 'running'].includes(r.status) ? 'Not finished yet.' : '(no output)')),
    h('details', { style: 'margin-top:10px' }, h('summary', { class: 'small' }, `Script (${SHELL_LABEL[r.shell]})`), h('pre', { class: 'run-out', style: 'max-height:240px' }, r.body)),
    h('div', { class: 'row', style: 'margin-top:12px' }, ['queued'].includes(r.status) ? h('button', { onclick: action(async () => { await api('POST', `/api/automation/runs/${r.id}/cancel`, {}); toast('Canceled'); closeModal(); render(); }) }, 'Cancel this run') : null,
      live ? h('span', { class: 'sub' }, 'Updates by itself until it finishes…') : null));
  modalBody.dataset.run = id;
  if (live) setTimeout(() => { if (modal.open && modalBody.dataset.run === id) runOutputModal(id).catch(() => {}); }, 3000);
  modal.classList.add('wide');
  modal.addEventListener('close', () => modal.classList.remove('wide'), { once: true });
}

async function automationPage(main) {
  let d;
  try { d = await api('GET', '/api/automation'); } catch (e) { main.append(header('Automation'), h('div', { class: 'err' }, e.message)); return; }
  main.append(header('Automation', 'Run scripts on your customers\' computers now or on a schedule: cleanups, fixes, checks and reports.',
    h('div', { class: 'row' }, h('button', { onclick: () => runModal(d, null) }, 'Run a one-off script'),
      autoUI.tab === 'ticketrules' ? null : autoUI.tab === 'policies' ? h('button', { class: 'primary', onclick: () => policyModal(d, null) }, '+ New automation') : h('button', { class: 'primary', onclick: () => scriptModal(d, null) }, '+ New script'))));
  const old = d.devices.filter((x) => !x.capable && !x.disabled).length;
  if (old) main.append(h('div', { class: 'secret' }, `${old} device${old === 1 ? ' has' : 's have'} an agent older than ${d.minAgent}. Agents update themselves within a few minutes; scripts for them wait until then.`));
  if (autoUI.tab === 'ticketrules') autoUI.tab = 'scripts'; // moved to Admin → Settings → Ticket automation rules
  const TABS = [['scripts', `Scripts (${d.scripts.length})`], ['policies', `Automations (${d.policies.length})`], ['history', 'Run history']];
  main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, TABS.map(([k, l]) => h('button', { class: `bk-tab ${autoUI.tab === k ? 'on' : ''}`, onclick: () => { autoUI.tab = k; if (k !== 'history') autoUI.batch = ''; render(); } }, l))));
  if (autoUI.tab === 'scripts') {
    const q = h('input', { type: 'search', placeholder: 'Search scripts', value: autoUI.q, style: 'max-width:320px' });
    const cats = [...new Set(d.scripts.map((x) => x.category || 'Uncategorized'))].sort();
    const cat = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'All categories'), cats.map((c) => h('option', { value: c, selected: autoUI.cat === c }, c)));
    const wrap = h('div', { class: 'tablewrap' });
    const draw = () => {
      const list = d.scripts.filter((x) => (!autoUI.q || `${x.name} ${x.description} ${x.category}`.toLowerCase().includes(autoUI.q.toLowerCase())) && (!autoUI.cat || (x.category || 'Uncategorized') === autoUI.cat));
      wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Script name', 'Category', 'Type', 'Time limit', 'Updated', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, list.map((x) => h('tr', {},
          h('td', {}, h('button', { class: 'bk-namelink', onclick: () => scriptModal(d, x) }, x.name), x.description ? h('div', { class: 'sub' }, x.description) : null),
          h('td', { class: 'sub' }, x.category || 'Uncategorized'),
          h('td', {}, h('span', { class: `chip shell-${x.shell}` }, SHELL_LABEL[x.shell])),
          h('td', { class: 'sub' }, `${x.timeout} min`),
          h('td', { class: 'sub' }, ago(x.updatedAt), x.createdBy ? ` · ${x.createdBy}` : ''),
          h('td', { style: 'text-align:right;white-space:nowrap' }, h('button', { class: 'sm primary', onclick: () => runModal(d, x) }, 'Run'), ' ', h('button', { class: 'sm', onclick: () => scriptModal(d, x) }, 'Edit'))))))
        : h('div', { class: 'empty' }, 'No scripts match.'));
    };
    q.addEventListener('input', () => { autoUI.q = q.value; draw(); });
    cat.addEventListener('change', () => { autoUI.cat = cat.value; draw(); });
    draw();
    main.append(h('div', { class: 'row', style: 'margin-bottom:10px' }, q, cat), wrap);
  } else if (autoUI.tab === 'policies') {
    main.append(h('div', { class: 'tablewrap' }, d.policies.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['Automation', 'Script', 'Where', 'When', 'Last run', 'Next run', 'On', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.policies.map((p) => h('tr', {},
        h('td', {}, h('button', { class: 'bk-namelink', onclick: () => policyModal(d, p) }, p.name)),
        h('td', {}, d.scripts.find((x) => x.id === p.scriptId)?.name || h('span', { class: 'sub' }, 'deleted')),
        h('td', {}, fmtTargets(p.targets, d)),
        h('td', {}, fmtAutoSchedule(p.schedule, p.tz)),
        h('td', { class: 'sub' }, p.lastRunAt ? h('button', { class: 'linkbtn', onclick: () => { autoUI.tab = 'history'; autoUI.batch = ''; autoUI.policy = p.id; render(); } }, ago(p.lastRunAt)) : 'never'),
        h('td', { class: 'sub' }, p.enabled && p.next ? fmtWhen(p.next) : '—'),
        h('td', {}, h('input', { type: 'checkbox', checked: p.enabled, title: p.enabled ? 'On' : 'Off', onchange: action(async (e) => { await api('PATCH', `/api/automation/policies/${p.id}`, { enabled: e.target.checked }); toast(e.target.checked ? 'Automation on' : 'Automation paused'); render(); }) })),
        h('td', { style: 'text-align:right;white-space:nowrap' }, h('button', { class: 'sm', title: 'Run it now on its devices', onclick: action(async () => { const r = await api('POST', `/api/automation/policies/${p.id}/run`, {}); toast(`Running on ${r.runs} device${r.runs === 1 ? '' : 's'}`); autoUI.tab = 'history'; autoUI.batch = r.batchId; render(); }) }, 'Run now'), ' ',
          h('button', { class: 'sm', onclick: () => policyModal(d, p) }, 'Edit'))))))
      : h('div', { class: 'empty' }, h('p', {}, 'No automations yet. An automation runs a script from the library on a schedule, for chosen customers or devices.'), h('button', { class: 'primary', onclick: () => policyModal(d, null) }, 'Create an automation'))));
  } else {
    const qs = new URLSearchParams();
    if (autoUI.batch) qs.set('batchId', autoUI.batch);
    if (autoUI.policy) qs.set('policyId', autoUI.policy);
    if (autoUI.status) qs.set('status', autoUI.status);
    const runs = await api('GET', `/api/automation/runs?${qs}`);
    const status = h('select', { style: 'width:auto', onchange: (e) => { autoUI.status = e.target.value; render(); } }, h('option', { value: '' }, 'All statuses'), Object.entries(RUN_STATUS).map(([k, [, l]]) => h('option', { value: k, selected: autoUI.status === k }, l)));
    const q = h('input', { type: 'search', placeholder: 'Search script, device, customer', value: autoUI.q, style: 'max-width:300px' });
    const wrap = h('div', { class: 'tablewrap' });
    const draw = () => {
      const list = runs.filter((r) => !autoUI.q || `${r.script} ${r.machine} ${r.customer}`.toLowerCase().includes(autoUI.q.toLowerCase()));
      wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['When', 'Script', 'Device', 'Status', 'Exit code', 'Took', 'By'].map((x) => h('th', {}, x)))),
        h('tbody', {}, list.map((r) => h('tr', { class: 'clickrow', onclick: () => runOutputModal(r.id) },
          h('td', { class: 'sub', style: 'white-space:nowrap' }, fmtWhen(r.startedAt || r.createdAt)),
          h('td', {}, r.script, h('div', { class: 'sub' }, SHELL_LABEL[r.shell])),
          h('td', {}, r.machine, h('div', { class: 'sub' }, r.customer || '')),
          h('td', {}, runStatusChip(r.status), r.message ? h('div', { class: 'sub', style: 'max-width:260px' }, r.message) : null),
          h('td', { class: 'mono' }, r.exitCode ?? '—'),
          h('td', { class: 'sub' }, r.startedAt && r.finishedAt ? fmtDur(Math.round((r.finishedAt - r.startedAt) / 1000)) : '—'),
          h('td', { class: 'sub' }, r.requestedBy)))))
        : h('div', { class: 'empty' }, 'No runs yet.'));
    };
    q.addEventListener('input', () => { autoUI.q = q.value; draw(); });
    draw();
    main.append(h('div', { class: 'row', style: 'margin-bottom:10px' }, q, status,
      autoUI.batch || autoUI.policy ? h('span', { class: 'chip accent' }, autoUI.batch ? 'This run only' : `Automation: ${d.policies.find((x) => x.id === autoUI.policy)?.name || ''}`,
        h('button', { class: 'ghost', style: 'padding:0 0 0 6px', title: 'Show all runs', onclick: () => { autoUI.batch = ''; autoUI.policy = ''; render(); } }, '✕')) : null), wrap);
    if (runs.some((r) => ['queued', 'sent', 'running'].includes(r.status))) state.timer = setInterval(() => { if (!modal.open) render(); }, 5000);
  }
}

// ---------- Help Desk: ad-hoc support sessions with a 9-digit code ----------
const HD_STATE = {
  waiting: ['', 'Waiting for the customer'], joined: ['warn', 'Code entered'], online: ['accent', 'Customer ready'], viewing: ['ok', 'Connected'], ended: ['', 'Ended'],
};
function openSupportViewer(id) {
  const url = `/screen.html#support=${encodeURIComponent(id)}`;
  if (!window.open(url, `support-${id}`)) location.href = url;
}
function supportCodeModal(s, supportUrl) {
  const text = `Go to ${supportUrl} and enter the code ${s.codeFormatted}`;
  openModal('Support session ready',
    h('p', { style: 'margin-top:0' }, `Read this to ${s.customerName || 'the customer'}, or send it to them:`),
    h('div', { class: 'hd-code' }, s.codeFormatted),
    h('div', { class: 'hd-url' }, 'Go to ', h('b', {}, supportUrl.replace(/^https?:\/\//, '')), ' and enter the code above.'),
    h('div', { class: 'row', style: 'justify-content:center;margin:14px 0 4px' },
      h('button', { onclick: () => { navigator.clipboard.writeText(text); toast('Copied'); } }, 'Copy instructions'),
      h('button', { class: 'primary', onclick: () => { closeModal(); openSupportViewer(s.id); } }, 'Open the viewer now')),
    h('p', { class: 'sub', style: 'text-align:center' }, 'The code works for an hour. The customer downloads SBS Quick Support (Windows), opens it and clicks Allow.'));
}
async function helpdeskPage(main, t) {
  let d;
  try { d = await api('GET', '/api/support/sessions'); } catch (e) { main.append(header('Help Desk'), h('div', { class: 'err' }, e.message)); return; }
  const newSession = () => {
    const err = h('div');
    const name = h('input', { type: 'text', placeholder: 'Who you are helping (optional)' });
    const cust = h('select', {}, h('option', { value: '' }, '— none —'), state.me.tenants.filter((x) => x.id !== state.me.provider?.id).map((x) => h('option', { value: x.id }, x.name)));
    const note = h('input', { type: 'text', placeholder: 'What it is about (optional)' });
    openModal('New support session', err,
      h('div', { class: 'field' }, h('label', {}, 'Customer name'), name),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Customer (organization)'), cust), h('div', { class: 'field' }, h('label', {}, 'Note'), note)),
      h('div', { class: 'row', style: 'margin-top:8px' }, h('button', { class: 'primary', onclick: action(async () => {
        const s = await api('POST', '/api/support/sessions', { customerName: name.value, tenantId: cust.value || null, note: note.value });
        closeModal(); await render();
        supportCodeModal(s, d.supportUrl || `${location.origin}/support`);
      }, err) }, 'Create session')));
    setTimeout(() => name.focus(), 0);
  };
  main.append(header('Help Desk', `Help anyone, even without the agent: create a session, give them the 9-digit code, and they share their screen from ${(d.supportUrl || `${location.origin}/support`).replace(/^https?:\/\//, '')}.`,
    h('button', { class: 'primary', onclick: newSession }, '+ New support session')));
  const active = d.sessions.filter((x) => x.state !== 'ended'), past = d.sessions.filter((x) => x.state === 'ended');
  const row = (x) => {
    const [cls, lab] = HD_STATE[x.state] || ['', x.state];
    const who = [x.client.user, x.client.host].filter(Boolean).join(' on ');
    return h('tr', {},
      h('td', {}, h('span', { class: 'hd-codecell mono' }, x.codeFormatted)),
      h('td', {}, x.customerName || who || h('span', { class: 'sub' }, '—'), x.customer ? h('div', { class: 'sub' }, x.customer) : null, x.note ? h('div', { class: 'sub' }, x.note) : null),
      h('td', {}, h('span', { class: `chip ${cls}` }, lab), x.state !== 'ended' && who ? h('div', { class: 'sub' }, who) : x.endReason ? h('div', { class: 'sub' }, x.endReason) : null),
      h('td', { class: 'sub' }, x.createdBy, h('div', {}, ago(x.createdAt))),
      h('td', { style: 'text-align:right;white-space:nowrap' }, x.state !== 'ended' ? [
        h('button', { class: 'sm', title: 'Show the code and instructions again', onclick: () => supportCodeModal(x, d.supportUrl || `${location.origin}/support`) }, 'Code'), ' ',
        h('button', { class: 'sm primary', onclick: () => openSupportViewer(x.id) }, x.state === 'viewing' ? 'Open viewer' : 'Connect'), ' ',
        h('button', { class: 'sm danger', onclick: action(async () => { if (!confirm(`End support session ${x.codeFormatted}?`)) return; await api('POST', `/api/support/sessions/${x.id}/end`, {}); toast('Session ended'); render(); }) }, 'End')] : null));
  };
  const table = (list, empty) => h('div', { class: 'tablewrap', style: 'margin-bottom:22px' }, list.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Code', 'Customer', 'Status', 'Started by', ''].map((x) => h('th', {}, x)))), h('tbody', {}, list.map(row))) : h('div', { class: 'empty' }, empty));
  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Active sessions'), table(active, h('div', {}, h('p', {}, 'No active support sessions.'), h('button', { class: 'primary', onclick: newSession }, 'Start a support session'))));
  if (past.length) main.append(h('h2', { style: 'margin:0 0 10px' }, 'Ended in the last 7 days'), table(past, ''));
  if (active.length) state.timer = setInterval(() => { if (!modal.open) render(); }, 5000);
}

// ---------- network discovery ----------
const NET_TYPES = {
  windows: 'Windows PC', mac: 'Mac', linux: 'Linux / Unix', server: 'Server or VM', printer: 'Printer', network: 'Switch / router', firewall: 'Firewall',
  wifi: 'Wi-Fi access point', nas: 'NAS / storage', camera: 'Camera', phone: 'VoIP phone', mobile: 'Phone or tablet', tv: 'TV / media', iot: 'Smart device', unknown: 'Unknown',
};
const PORT_NAMES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 135: 'RPC', 139: 'NetBIOS', 443: 'HTTPS', 445: 'SMB', 515: 'LPD', 548: 'AFP', 554: 'RTSP', 631: 'IPP', 3389: 'RDP', 5000: '5000', 5001: '5001', 5900: 'VNC', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 9100: 'Printing' };
const portChip = (p) => h('span', { class: 'chip', title: `TCP ${p}` }, PORT_NAMES[p] || p);
const scanRunning = (sc) => sc.lastScan && ['queued', 'running'].includes(sc.lastScan.status);
const netState = { site: '', type: '', q: '', only: '', view: 'list' };

async function networkPage(main, t, admin) {
  if (!admin) { main.append(header('Network'), h('div', { class: 'empty' }, 'Only admins can see the network inventory.')); return; }
  const d = await api('GET', `/api/t/${t.id}/network`);
  main.append(header('Network', 'Find every device on each site\'s LAN: computers, printers, switches, cameras and anything new that shows up.',
    h('button', { class: 'primary', onclick: () => scannerModal(t, null, d) }, '+ Add scanner')));
  if (!d.vendorsLoaded) main.append(h('p', { class: 'muted small', style: 'margin:-6px 0 12px' }, 'Device makers are not shown yet: the server has not downloaded the manufacturer list (the hosting installer does this).'));

  // Sites (one scanner each)
  if (!d.scanners.length) {
    main.append(h('div', { class: 'tablewrap' }, h('div', { class: 'empty' },
      h('p', {}, 'No scanner yet. Pick a computer that is always on at the customer\'s site (a server or front-desk PC with the SBS Beacon agent). It scans the LAN it is connected to.'),
      h('button', { class: 'primary', onclick: () => scannerModal(t, null, d) }, 'Add a scanner'))));
    return;
  }
  main.append(h('h2', { style: 'margin:0 0 10px' }, 'Scanners'), h('div', { class: 'tablewrap', style: 'margin-bottom:22px' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Site', 'Scanner', 'Subnets', 'Devices', 'Last scan', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.scanners.map((sc) => {
      const last = sc.lastScan;
      const subnets = sc.subnets.length ? sc.subnets : sc.autoSubnets;
      return h('tr', {},
        h('td', {}, h('span', { class: 'net-site' }, h('span', { class: `dot ${sc.online ? 'on' : ''}`, title: sc.online ? 'Online' : 'Offline' }), h('b', {}, sc.site || sc.machine))),
        h('td', {}, sc.machine, h('div', { class: 'sub' }, sc.online ? 'Online' : 'Offline')),
        h('td', { class: 'mono small' }, subnets.join(', ') || h('span', { class: 'sub' }, 'no subnet yet'), !sc.subnets.length && subnets.length ? h('span', { class: 'sub' }, ' (automatic)') : null),
        h('td', {}, String(d.devices.filter((x) => x.scannerId === sc.nodeId).length)),
        h('td', {}, !last ? h('span', { class: 'sub' }, 'Not scanned yet')
          : scanRunning(sc) ? h('b', {}, 'Scanning… (a minute or two)')
            : last.status === 'failed' ? h('span', { style: 'color:var(--bad)' }, `Failed: ${last.message}`)
              : [h('div', {}, ago(last.at)), h('div', { class: 'sub' }, `${last.found} found${last.newCount ? `, ${last.newCount} new` : ''}`)]),
        h('td', { style: 'text-align:right;white-space:nowrap' },
          h('button', { class: 'primary sm', disabled: !sc.available || scanRunning(sc), title: sc.available ? '' : sc.online ? 'Update this machine\'s agent to scan' : 'The scanner is offline',
            onclick: action(async () => { await api('POST', `/api/t/${t.id}/network/scanners/${sc.nodeId}/scan`); toast('Scan started'); render(); }) }, scanRunning(sc) ? 'Scanning…' : 'Scan now'),
          ' ', h('button', { class: 'sm', onclick: () => scannerModal(t, sc, d) }, 'Settings')));
    })))));

  // Device inventory
  const sites = d.scanners.length > 1;
  const newCount = d.devices.filter((x) => !x.known).length;
  const down = d.devices.filter((x) => x.status === 'down').length;
  const table = h('div', { class: 'tablewrap' });
  const draw = () => {
    const q = netState.q.toLowerCase();
    const list = d.devices.filter((x) => (!netState.site || x.scannerId === netState.site) && (!netState.type || x.type === netState.type)
      && (netState.only !== 'new' || !x.known) && (netState.only !== 'watched' || x.monitor) && (netState.only !== 'noagent' || (!x.agent && ['windows', 'mac', 'linux', 'server'].includes(x.type)))
      && (!q || [x.name, x.ip, x.mac, x.vendor, x.hostname, x.netbios, x.label, x.snmp?.model].some((v) => v && String(v).toLowerCase().includes(q))));
    table.replaceChildren(list.length ? h('table', {},
      h('thead', {}, h('tr', {}, ['Device', 'IP address', 'Maker', 'Type', 'Open ports', 'Status', 'Last seen'].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((x) => h('tr', { class: 'click', onclick: () => deviceModal(t, x, d) },
        h('td', {}, h('div', { class: 'name' }, x.name, !x.known && h('span', { class: 'chip warn', style: 'margin-left:8px' }, 'new')),
          h('div', { class: 'sub' }, [x.label && (x.netbios || x.hostname), x.snmp?.model, sites && x.site].filter(Boolean).join(' · '))),
        h('td', { class: 'mono' }, x.ip),
        h('td', {}, h('div', {}, x.vendor || '—'), x.mac && h('div', { class: 'sub mono' }, x.mac)),
        h('td', {}, NET_TYPES[x.type] || x.type),
        h('td', {}, x.ports.length ? x.ports.slice(0, 5).map(portChip) : h('span', { class: 'sub' }, '—'), x.ports.length > 5 && h('span', { class: 'sub' }, ` +${x.ports.length - 5}`)),
        h('td', {}, x.agent ? h('span', { class: 'chip ok', title: `SBS Beacon machine ${x.agent.name}` }, 'Agent') : x.push && x.push.status !== 'failed' ? h('span', { class: 'chip accent' }, x.push.status === 'installed' ? 'Agent installed' : 'Installing…') : null,
          x.monitor && (x.status === 'up' ? h('span', { class: 'chip ok' }, `Up${x.latencyMs != null ? ` · ${x.latencyMs} ms` : ''}`) : x.status === 'down' ? h('span', { class: 'chip bad' }, `Down ${ago(x.statusSince)}`) : h('span', { class: 'chip' }, 'Watching'))),
        h('td', { class: 'sub', title: fmtDate(x.lastSeen) }, x.inLastScan || (x.monitor && x.status === 'up') ? ago(x.lastSeen) : h('span', { title: 'Not found in the latest scan' }, `${ago(x.lastSeen)} · missing`))))))
      : h('div', { class: 'empty' }, d.devices.length ? 'No devices match.' : 'No devices yet. Click Scan now.'));
  };
  const search = h('input', { type: 'search', placeholder: 'Search name, IP, MAC, maker…', value: netState.q, style: 'flex:1;min-width:200px', oninput: (e) => { netState.q = e.target.value; draw(); } });
  const sel = (key, opts) => h('select', { style: 'width:auto', onchange: (e) => { netState[key] = e.target.value; draw(); } }, opts.map(([v, l]) => h('option', { value: v, selected: netState[key] === v }, l)));
  const viewSw = h('div', { class: 'rb-mode', style: 'margin:0' }, [['list', 'List'], ['map', 'Topology map']].map(([k, l]) => h('button', { class: netState.view === k ? 'on' : '', onclick: () => { netState.view = k; render(); } }, l)));
  if (netState.view === 'map') {
    main.append(h('div', { class: 'row', style: 'justify-content:space-between;margin:0 0 10px' }, h('div', { class: 'row' }, h('h2', { style: 'margin:0' }, 'Topology'), viewSw)));
    await topologyView(main, t, d);
    if (d.scanners.some(scanRunning)) state.timer = setInterval(() => { if (!modal.open) render(); }, 5000);
    return;
  }
  main.append(h('div', { class: 'row', style: 'justify-content:space-between;margin:0 0 10px' }, h('div', { class: 'row' }, h('h2', { style: 'margin:0' }, 'Devices'), viewSw),
    newCount > 0 && h('div', { class: 'row', style: 'flex-wrap:nowrap' }, h('span', { class: 'sub' }, `${newCount} new since the first scan`),
      h('button', { class: 'sm', onclick: action(async () => { for (const sc of d.scanners) await api('POST', `/api/t/${t.id}/network/scanners/${sc.nodeId}/known`); toast('All devices marked as known'); render(); }) }, 'Mark all as known'))),
  h('div', { class: 'row', style: 'margin-bottom:10px' }, search,
    sites && sel('site', [['', 'All sites'], ...d.scanners.map((sc) => [sc.nodeId, sc.site || sc.machine])]),
    sel('type', [['', 'All types'], ...Object.entries(NET_TYPES).filter(([k]) => d.devices.some((x) => x.type === k))]),
    sel('only', [['', 'All devices'], ['new', `New (${newCount})`], ['watched', `Watched${down ? ` (${down} down)` : ''}`], ['noagent', 'Computers without the agent']])),
  table);
  draw();
  state.timer = setInterval(() => { if (!modal.open) render(); }, d.scanners.some(scanRunning) ? 3000 : 20_000);
}

function scannerModal(t, sc, d) {
  const err = h('div');
  const taken = new Set(d.scanners.map((x) => x.nodeId));
  const machine = h('select', { disabled: !!sc }, (sc ? d.machines.filter((m) => m.id === sc.nodeId) : d.machines.filter((m) => !taken.has(m.id)))
    .map((m) => h('option', { value: m.id }, `${m.name}${m.windows ? ' (Windows)' : ''}${m.online ? '' : ' (offline)'}`)));
  const site = h('input', { type: 'text', value: sc?.site || '', placeholder: 'Main office' });
  const subnets = h('textarea', { rows: 2, placeholder: sc?.autoSubnets.length ? `automatic: ${sc.autoSubnets.join(', ')}` : 'automatic: the LAN the scanner is on' }, (sc?.subnets || []).join('\n'));
  const comm = h('textarea', { rows: 2, autocomplete: 'off', placeholder: sc ? `${sc.communities} saved; leave blank to keep` : 'public' });
  const alertNew = h('input', { type: 'checkbox', checked: sc ? sc.alertNew : true });
  const save = action(async () => {
    const body = { site: site.value, subnets: subnets.value, alertNew: alertNew.checked };
    if (comm.value.trim() || !sc) body.communities = comm.value.trim() || 'public';
    await api('PUT', `/api/t/${t.id}/network/scanners/${sc ? sc.nodeId : machine.value}`, body);
    toast('Scanner saved'); closeModal(); render();
  }, err);
  if (!sc && !machine.options.length) return openModal('Add a scanner', h('p', {}, 'Every machine with the agent is already a scanner, or there are none yet. Add a machine first (Add device).'));
  openModal(sc ? `${sc.site || sc.machine}: scanner settings` : 'Add a scanner', err,
    h('div', { class: 'field' }, h('label', {}, 'Scanner machine'), machine,
      h('div', { class: 'hint' }, 'A computer at the site that is usually on. To install the agent on other PCs from the Network page, choose a Windows machine.')),
    h('div', { class: 'field' }, h('label', {}, 'Site name'), site),
    h('div', { class: 'field' }, h('label', {}, 'Subnets to scan'), subnets, h('div', { class: 'hint' }, 'Leave blank to scan the network the scanner is connected to. Or list subnets, one per line (each /20 or smaller, 4096 addresses in total).')),
    h('div', { class: 'field' }, h('label', {}, 'SNMP community strings'), comm,
      h('div', { class: 'hint' }, 'Read-only SNMP v2c communities, one per line. Printers, switches and firewalls that answer report their model, serial number, ports and toner. Stored encrypted.')),
    h('label', { class: 'check' }, alertNew, h('span', {}, 'Alert when a scan finds devices that were not there before')),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: save }, 'Save'),
      sc && h('button', { class: 'danger', onclick: action(async () => {
        if (!confirm(`Remove the scanner for ${sc.site || sc.machine}? Its device list, labels and notes are deleted too.`)) return;
        await api('DELETE', `/api/t/${t.id}/network/scanners/${sc.nodeId}`); toast('Scanner removed'); closeModal(); render();
      }, err) }, 'Remove scanner')));
}

function deviceModal(t, x, d) {
  const err = h('div');
  const sc = d.scanners.find((s) => s.nodeId === x.scannerId);
  const s = x.snmp;
  const label = h('input', { type: 'text', value: x.label, placeholder: x.netbios || x.hostname || x.snmp?.sysName || 'e.g. Reception printer' });
  const type = h('select', {}, h('option', { value: '' }, `Automatic (${NET_TYPES[x.typeGuess]})`), Object.entries(NET_TYPES).map(([k, v]) => h('option', { value: k, selected: x.typeSet && x.type === k }, v)));
  const notes = h('textarea', { rows: 2, placeholder: 'Location, owner, warranty…' }, x.notes);
  const known = h('input', { type: 'checkbox', checked: x.known });
  const watch = h('input', { type: 'checkbox', checked: x.monitor });
  const kv = (k, v) => v || v === 0 ? [h('dt', {}, k), h('dd', {}, v)] : null;
  const save = action(async () => {
    await api('PATCH', `/api/t/${t.id}/network/devices/${x.id}`, { label: label.value, type: type.value, notes: notes.value, known: known.checked, monitor: watch.checked });
    toast('Saved'); closeModal(); render();
  }, err);

  // Remote desktop: a machine with the agent, or a LAN address behind an approved site route.
  const rdProto = x.ports.includes(3389) ? 'rdp' : x.ports.includes(5900) ? 'vnc' : x.ports.includes(22) ? 'ssh' : null;
  let rd = null;
  if (x.agent) {
    rd = h('p', { class: 'small' }, 'This device runs the SBS Beacon agent as ', h('b', {}, x.agent.name), '. ', h('a', { href: `#/t/${t.id}/remote` }, 'Open Remote desktop'), ' to connect or share its screen.');
  } else if (x.rdAddress && rdProto) {
    rd = h('div', { class: 'row' }, h('span', { class: 'small' }, `${rdProto.toUpperCase()} is open on this device.`),
      h('button', { class: 'sm', onclick: action(async () => {
        await api('POST', `/api/t/${t.id}/rd/targets`, { address: x.ip, name: x.name, protocol: rdProto, port: RD_PORTS[rdProto] });
        toast('Added to Remote desktop'); closeModal(); go(`#/t/${t.id}/remote`);
      }, err) }, 'Add to Remote desktop'));
  } else if (rdProto) {
    rd = h('p', { class: 'small muted' }, `${rdProto.toUpperCase()} is open, but this LAN is not reachable for remote desktop yet. Install the agent on this computer, or share the subnet through a Linux site gateway (Sites & routes).`);
  }

  // Push the agent (Windows PCs, through a Windows scanner).
  let push = null;
  const pcLike = !x.agent && (x.type === 'windows' || x.ports.includes(445) || x.ports.includes(135));
  if (pcLike) {
    const user = h('input', { type: 'text', autocomplete: 'off', placeholder: 'Administrator' });
    const pw = h('input', { type: 'password', autocomplete: 'new-password' });
    const dom = h('input', { type: 'text', autocomplete: 'off', placeholder: x.workgroup && x.workgroup !== 'WORKGROUP' ? x.workgroup : 'optional' });
    const status = x.push && h('div', { class: x.push.status === 'failed' ? 'err' : 'secret', style: 'margin:0 0 10px' },
      { queued: 'Waiting for the scanner…', running: 'Connecting to the PC…', started: 'The installer is running on the PC. It appears under Machines in a few minutes.', installed: 'Installed: the PC registered with SBS Beacon.', failed: `Install failed: ${x.push.message}` }[x.push.status]);
    push = sc?.windows ? h('details', { open: !!x.push && x.push.status !== 'installed' },
      h('summary', {}, h('b', {}, 'Install the SBS Beacon agent on this PC')),
      h('div', { style: 'margin-top:10px' }, status,
        h('p', { class: 'small muted' }, `${sc.machine} connects to the PC with an administrator account (Windows remote management, WMI or WinRM), installs Node.js, WireGuard and the agent, and registers it with a one-time key. The password is used once and not stored.`),
        h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Admin username'), user), h('div', { class: 'field' }, h('label', {}, 'Domain'), dom)),
        h('div', { class: 'field' }, h('label', {}, 'Password'), pw),
        h('button', { onclick: action(async () => {
          await api('POST', `/api/t/${t.id}/network/devices/${x.id}/push`, { username: user.value, password: pw.value, domain: dom.value });
          pw.value = ''; toast('Install started'); closeModal(); render();
        }, err) }, 'Install agent')))
      : h('p', { class: 'small muted' }, 'To install the agent on this PC from here, make a Windows machine this site\'s scanner. Or install it on the PC itself: Add device → Windows.');
  }

  openModal(x.name, err,
    h('dl', { class: 'kv' },
      kv('IP address', h('span', { class: 'mono' }, x.ip)),
      kv('MAC address', x.mac && h('span', { class: 'mono' }, x.mac)),
      kv('Maker', x.vendor),
      kv('Host name', x.hostname),
      kv('Windows name', x.netbios && `${x.netbios}${x.workgroup ? ` (${x.workgroup})` : ''}`),
      kv('Open ports', x.ports.length ? h('span', {}, x.ports.map(portChip)) : null),
      kv('Site', x.site),
      kv('First seen', fmtDate(x.firstSeen)),
      kv('Last seen', fmtDate(x.lastSeen)),
      x.monitor && kv('Status', x.status === 'up' ? `Up since ${fmtDate(x.statusSince)}` : x.status === 'down' ? `Down since ${fmtDate(x.statusSince)}` : 'Checking…')),
    s && h('div', {}, h('h3', {}, 'SNMP'),
      h('dl', { class: 'kv' },
        kv('Model', s.model), kv('Serial number', s.serial && h('span', { class: 'mono' }, s.serial)), kv('Name', s.sysName), kv('Location', s.sysLocation),
        kv('Contact', s.sysContact), kv('Uptime', s.uptimeS != null && fmtUptime(s.uptimeS)), kv('Description', s.sysDescr && h('span', { class: 'small' }, s.sysDescr))),
      s.supplies.length > 0 && h('div', { style: 'margin:8px 0' }, s.supplies.map((u) => h('div', { class: 'row', style: 'flex-wrap:nowrap;margin-bottom:4px' },
        h('span', { class: 'small', style: 'width:220px' }, u.name), u.percent == null ? h('span', { class: 'sub' }, 'level unknown') : usage(u.percent, null, null)))),
      s.interfaces.length > 0 && h('details', {}, h('summary', { class: 'small' }, `${s.interfaces.length} network interfaces (${s.interfaces.filter((i) => i.up).length} up)`),
        h('table', { style: 'margin-top:6px' }, h('tbody', {}, s.interfaces.map((i) => h('tr', {},
          h('td', {}, h('span', { class: `dot ${i.up ? 'on' : ''}` }), i.name), h('td', { class: 'sub' }, i.speedMbps ? (i.speedMbps >= 1000 ? `${i.speedMbps / 1000} Gb/s` : `${i.speedMbps} Mb/s`) : ''), h('td', { class: 'sub mono' }, i.mac || ''))))))),
    ...[rd && h('div', { style: 'margin:12px 0' }, h('h3', {}, 'Remote desktop'), rd), push && h('div', { style: 'margin:12px 0' }, push)].filter(Boolean),
    h('h3', { style: 'margin-top:14px' }, 'Details'),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), label), h('div', { class: 'field' }, h('label', {}, 'Type'), type)),
    h('div', { class: 'field' }, h('label', {}, 'Notes'), notes),
    h('label', { class: 'check' }, watch, h('span', {}, 'Watch this device: check it every minute and alert when it stops responding')),
    h('label', { class: 'check' }, known, h('span', {}, 'Known device (not new)')),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: save }, 'Save'),
      h('button', { class: 'danger', onclick: action(async () => {
        if (!confirm(`Remove ${x.name} from the inventory? It comes back as a new device if a later scan finds it.`)) return;
        await api('DELETE', `/api/t/${t.id}/network/devices/${x.id}`); toast('Removed'); closeModal(); render();
      }, err) }, 'Remove')));
}

function openRemote(t, target) {
  const url = `/rd.html#t=${encodeURIComponent(t.id)}&id=${encodeURIComponent(target.id)}`;
  if (!window.open(url, `rd-${target.id}`)) location.href = url; // pop-up blocked → same tab
}

function openScreen(t, n) {
  const url = `/screen.html#t=${encodeURIComponent(t.id)}&id=${encodeURIComponent(n.id)}`;
  if (!window.open(url, `screen-${n.id}`)) location.href = url;
}

// ---------- Remote (RemotePC-style computer list) ----------
const OS_ICON = {
  windows: () => [svg('path', { d: 'M3 5.5l7.5-1v7H3zM11.5 4.4L21 3v8.5h-9.5zM3 12.5h7.5v7L3 18.5zM11.5 12.5H21V21l-9.5-1.3z', fill: 'currentColor', stroke: 'none' })],
  apple: () => [svg('path', { d: 'M16.5 12.6c0-2.3 1.9-3.4 2-3.5-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.1-2.8.9-3.5.9-.7 0-1.8-.8-3-.8-1.6 0-3 .9-3.8 2.3-1.6 2.8-.4 6.9 1.2 9.1.8 1.1 1.7 2.3 2.9 2.3 1.2 0 1.6-.7 3-.7s1.8.7 3 .7c1.3 0 2.1-1.1 2.8-2.2.9-1.3 1.3-2.5 1.3-2.6-.1 0-2.5-.9-2.5-3.7zM14.2 5.8c.6-.8 1.1-1.8 1-2.8-.9 0-2 .6-2.7 1.4-.6.7-1.1 1.7-1 2.7 1 .1 2-.5 2.7-1.3z', fill: 'currentColor', stroke: 'none' })],
  linux: () => [svg('rect', { x: 3, y: 4, width: 18, height: 13, rx: 2 }), svg('path', { d: 'M7 9l3 2-3 2M12 14h5M8 20h8' })],
};
const osKind = (os) => (/windows/i.test(os || '') ? 'windows' : /darwin|mac/i.test(os || '') ? 'apple' : 'linux');
const osIcon = (os) => h('span', { class: `rc-os ${osKind(os)}`, title: os || '' }, svg('svg', { viewBox: '0 0 24 24', class: 'ico' }, ...OS_ICON[osKind(os)]()));
const rpUIr = { sel: new Set(), open: {}, showSettings: false, sort: 'name' };

// Remote session log: screen sharing and RDP/VNC/SSH, who/what/when/how long.
const SESS_TYPE = { screen: 'Screen sharing', helpdesk: 'Help Desk', rdp: 'RDP', vnc: 'VNC', ssh: 'SSH', desktop: 'Remote desktop' };
const SESS_STATUS = { live: ['ok', 'In progress'], ended: ['', 'Completed'], connecting: ['accent', 'Connecting…'], not_connected: ['warn', 'Not connected'] };
async function sessionLog(main, t) {
  const all = isStaff() && t.isProvider;
  const qs = () => new URLSearchParams({ tenantId: t.id, ...(all ? { all: '1' } : {}), days: String(remoteUI.days), ...(remoteUI.type ? { type: remoteUI.type } : {}), ...(remoteUI.q ? { q: remoteUI.q } : {}) });
  const d = await api('GET', `/api/remote/sessions?${qs()}`);
  const type = h('select', { style: 'width:auto', onchange: (e) => { remoteUI.type = e.target.value; render(); } }, h('option', { value: '' }, 'All types'),
    Object.entries({ screen: 'Screen sharing', helpdesk: 'Help Desk', rdp: 'RDP', vnc: 'VNC', ssh: 'SSH' }).map(([k, l]) => h('option', { value: k, selected: remoteUI.type === k }, l)));
  const days = h('select', { style: 'width:auto', onchange: (e) => { remoteUI.days = +e.target.value; render(); } }, [[1, 'Last 24 hours'], [7, 'Last 7 days'], [30, 'Last 30 days'], [90, 'Last 90 days'], [365, 'Last year']].map(([v, l]) => h('option', { value: v, selected: remoteUI.days === v }, l)));
  const q = h('input', { type: 'search', placeholder: all ? 'Search computer, customer, technician, IP' : 'Search computer, technician, IP', value: remoteUI.q, style: 'max-width:320px' });
  let timer = null;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { remoteUI.q = q.value; render(); }, 400); });
  const csv = h('a', { class: 'btn', href: `/api/remote/sessions?${qs()}&format=csv`, download: '' }, '⬇ Export CSV');
  const total = d.sessions.filter((x) => x.connectedAt).reduce((n, x) => n + x.seconds, 0);
  main.append(h('div', { class: 'row', style: 'margin-bottom:10px' }, q, type, days, h('span', { style: 'flex:1' }),
    h('span', { class: 'sub' }, `${d.sessions.length} session${d.sessions.length === 1 ? '' : 's'} · ${fmtDur(total)} connected`), csv));
  main.append(h('div', { class: 'tablewrap' }, d.sessions.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Started', 'Computer', 'Type', 'Technician', 'From', 'Duration', 'Result'].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.sessions.map((x) => {
      const [cls, lab] = SESS_STATUS[x.status] || ['', x.status];
      return h('tr', {},
        h('td', { style: 'white-space:nowrap' }, fmtWhen(x.requestedAt), h('div', { class: 'sub' }, new Date(x.requestedAt).toLocaleDateString())),
        h('td', {}, x.machine, all ? h('div', { class: 'sub' }, x.customer) : null),
        h('td', {}, h('span', { class: `chip ${x.type === 'screen' ? 'shell-powershell' : ''}` }, SESS_TYPE[x.type] || x.type)),
        h('td', {}, x.user),
        h('td', { class: 'mono sub' }, x.clientIp || '—'),
        h('td', { class: 'mono' }, x.connectedAt ? fmtDur(x.seconds) : '—'),
        h('td', {}, h('span', { class: `chip ${cls}` }, lab), x.endReason && x.status !== 'live' ? h('div', { class: 'sub', style: 'max-width:240px' }, x.endReason[0].toUpperCase() + x.endReason.slice(1)) : null));
    })))
    : h('div', { class: 'empty' }, 'No remote sessions in this period.')));
  if (d.sessions.some((x) => ['live', 'connecting'].includes(x.status))) state.timer = setInterval(() => { if (!modal.open) render(); }, 10_000);
}

const remoteUI = { view: 'computers', type: '', days: 30, q: '' };
async function remotePage(main, t, admin) {
  if (featureOff(main, t, 'remote')) return;
  if (admin) {
    main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, [['computers', 'Computers'], ['log', 'Session log']].map(([k, l]) =>
      h('button', { class: `bk-tab ${remoteUI.view === k ? 'on' : ''}`, onclick: () => { remoteUI.view = k; render(); } }, l))));
    if (remoteUI.view === 'log') return sessionLog(main, t);
  }
  const all = isStaff() && t.isProvider;
  const orgs = all ? [{ id: t.id, name: t.name }, ...(await api('GET', '/api/provider/customers')).customers.map((c) => ({ id: c.id, name: c.name }))] : [{ id: t.id, name: t.name }];
  const data = await Promise.all(orgs.map(async (o) => {
    const [sc, rd] = await Promise.all([api('GET', `/api/t/${o.id}/screen`).catch(() => ({ machines: [] })), api('GET', `/api/t/${o.id}/rd`).catch(() => ({ targets: [], gateway: null }))]);
    return { org: o, sc, rd };
  }));
  // One row per computer: its screen sharing (agent) and any RDP/VNC/SSH entries for it.
  const rows = [];
  for (const { org, sc, rd } of data) {
    const used = new Set();
    for (const m of sc.machines) {
      const extra = rd.targets.filter((x) => x.nodeId === m.id);
      extra.forEach((x) => used.add(x.id));
      rows.push({ key: `${org.id}:${m.id}`, org, rd, name: m.name, os: m.os, online: m.online, screen: m, targets: extra,
        accessedAt: Math.max(m.accessedAt || 0, ...extra.map((x) => x.accessedAt || 0)) || null });
    }
    for (const x of rd.targets) if (!used.has(x.id)) rows.push({ key: `${org.id}:rd:${x.id}`, org, rd, name: x.name, os: x.os, online: x.online, screen: null, targets: [x], accessedAt: x.accessedAt || null });
  }
  const here = data.find((x) => x.org.id === t.id);
  main.append(h('div', { class: 'rc-head' }, h('h1', {}, 'Computers'), h('span', { style: 'flex:1' }), h('span', { class: 'rc-used' }, `Computers used: ${rows.length}`)));
  const toolbar = h('div', { class: 'rc-toolbar' });
  const settings = h('div', { class: 'rc-settings', style: rpUIr.showSettings ? '' : 'display:none' });
  const table = h('div', { class: 'rc-tablewrap' });
  main.append(toolbar, settings, table);
  const ctx = (o) => (o.id === t.id ? t : { id: o.id, name: o.name });
  const connectFor = (r) => {
    const opts = [];
    if (r.screen) opts.push({ label: 'Screen sharing', icon: 'remote', ok: r.screen.available,
      why: r.screen.disabled ? 'This device is disabled' : r.screen.remote === false ? 'Remote is switched off for this device' : !r.screen.online ? 'Offline' : 'Waiting for its agent (update the agent if this stays)',
      fix: r.screen.remote === false && !r.screen.disabled ? async () => {
        if (!confirm(`Switch on Remote for ${r.name}? Remote is a billed service.`)) return;
        await api('PUT', `/api/t/${r.org.id}/nodes/${r.screen.id}/features`, { remote: true });
        toast(`Remote is on for ${r.name}. Connect will be ready in a few seconds.`);
        render(); setTimeout(() => { if (location.hash.endsWith('/remote')) render(); }, 6000);
      } : null,
      go: () => openScreen(ctx(r.org), r.screen) });
    for (const x of r.targets) opts.push({ label: x.protocol.toUpperCase(), icon: 'devices', ok: !!r.rd.gateway?.online, why: r.rd.gateway ? 'The remote desktop gateway is offline' : 'No remote desktop gateway yet (Settings)', go: () => openRemote(ctx(r.org), x) });
    return opts;
  };
  async function nodesOf(o) { return api('GET', `/api/t/${o.id}/nodes`); }

  function draw() {
    const sel = rows.filter((r) => rpUIr.sel.has(r.key));
    const tb = (ic, label, fn, dis, title) => h('button', { class: 'rc-tool', disabled: dis, title, onclick: action(fn) }, icon(ic), label);
    const removable = sel.filter((r) => !r.screen);
    toolbar.replaceChildren(
      tb('add', 'Add Computer', async () => { const o = sel[0]?.org || { id: t.id, name: t.name }; rdTargetModal(ctx(o), null, await nodesOf(o), admin); }, false,
        'Add an RDP, VNC or SSH computer (PCs with the agent are listed by themselves)'),
      tb('trash', 'Remove Computer', async () => {
        if (!confirm(`Remove ${removable.length} computer${removable.length === 1 ? '' : 's'} from remote access?`)) return;
        for (const r of removable) for (const x of r.targets) await api('DELETE', `/api/t/${r.org.id}/rd/targets/${x.id}`);
        rpUIr.sel.clear(); toast('Removed'); render();
      }, !removable.length || !admin, 'Removes added RDP/VNC/SSH computers. PCs with the agent stay: switch off their Remote icon instead.'),
      admin ? tb('admin', 'Settings', () => { rpUIr.showSettings = !rpUIr.showSettings; settings.style.display = rpUIr.showSettings ? '' : 'none'; }, false, 'Asking before connecting, and the RDP gateway') : null,
      h('span', { class: 'rc-selcount' }, sel.length ? `${sel.length} selected` : ''));
    const cols = h('tr', {}, h('th', { class: 'rc-cb' }, (() => { const b = h('input', { type: 'checkbox', checked: rows.length && rows.every((r) => rpUIr.sel.has(r.key)) }); b.addEventListener('change', () => { for (const r of rows) b.checked ? rpUIr.sel.add(r.key) : rpUIr.sel.delete(r.key); draw(); }); return b; })()),
      h('th', { class: 'rc-sort', onclick: () => { rpUIr.sort = 'name'; draw(); } }, 'Computer name', rpUIr.sort === 'name' ? ' ↑' : ''), h('th', {}),
      h('th', {}, 'Status'), h('th', { class: 'rc-sort', onclick: () => { rpUIr.sort = 'accessed'; draw(); } }, 'Accessed date', rpUIr.sort === 'accessed' ? ' ↓' : ''));
    const sorter = (a, b) => (rpUIr.sort === 'accessed' ? (b.accessedAt || 0) - (a.accessedAt || 0) : 0) || a.name.localeCompare(b.name);
    const row = (r) => {
      const box = h('input', { type: 'checkbox', checked: rpUIr.sel.has(r.key) });
      box.addEventListener('change', () => { box.checked ? rpUIr.sel.add(r.key) : rpUIr.sel.delete(r.key); draw(); });
      const opts = connectFor(r), first = opts.find((o) => o.ok) || opts[0];
      return h('tr', { class: `rc-row ${rpUIr.sel.has(r.key) ? 'sel' : ''}` },
        h('td', { class: 'rc-cb' }, box),
        h('td', {}, h('div', { class: 'rc-name' }, osIcon(r.os), h('div', {}, h('span', {}, r.name, all ? h('span', { class: 'rc-org' }, ` (${r.org.name})`) : null),
          first && !first.ok ? h('div', { class: 'rc-why' }, first.why) : null))),
        h('td', { class: 'rc-connect' },
          first && !first.ok && first.fix ? h('button', { class: 'rc-btn', title: first.why, onclick: action(first.fix) }, 'Turn on Remote')
            : first ? h('button', { class: 'rc-btn', disabled: !first.ok, title: first.ok ? `Connect: ${first.label}` : first.why, onclick: first.go }, 'Connect') : null,
          ...opts.filter((o) => o !== first).map((o) => h('button', { class: 'rc-ibtn', disabled: !o.ok, title: o.ok ? `Connect with ${o.label}` : `${o.label}: ${o.why}`, onclick: o.go }, icon(o.icon), h('span', {}, o.label === 'Screen sharing' ? 'Screen' : o.label)))),
        h('td', {}, r.online === null ? h('span', { class: 'sub' }, 'LAN') : h('span', { class: 'rc-status' }, h('span', { class: `rc-dot ${r.online ? 'on' : ''}` }), r.online ? 'Online' : 'Offline')),
        h('td', { class: 'rc-acc' }, r.accessedAt ? ago(r.accessedAt) : h('span', { class: 'sub' }, '—'),
          ...r.targets.filter((x) => admin || x.mine).map((x) => h('button', { class: 'rc-edit', title: `Edit ${x.protocol.toUpperCase()} settings`, onclick: action(async () => rdTargetModal(ctx(r.org), x, await nodesOf(r.org), admin)) }, 'Edit', r.targets.length > 1 ? ` ${x.protocol.toUpperCase()}` : ''))));
    };
    const group = (id, title, list, defOpen) => {
      const open = rpUIr.open[id] ?? defOpen;
      const out = [h('tr', { class: 'rc-group', onclick: () => { rpUIr.open[id] = !open; draw(); } }, h('td', { colspan: 5 }, h('span', { class: `rc-chev ${open ? 'open' : ''}` }, '›'), title, h('span', { class: 'rc-count' }, String(list.length))))];
      if (open) out.push(...(list.length ? list.slice().sort(sorter).map(row) : [h('tr', {}, h('td', { colspan: 5, class: 'sub', style: 'padding-left:40px' }, 'No computers'))]));
      return out;
    };
    const recent = rows.filter((r) => r.accessedAt && Date.now() - r.accessedAt < 30 * 86400_000).sort((a, b) => b.accessedAt - a.accessedAt).slice(0, 10);
    const body = [];
    if (recent.length) body.push(...group('recent', 'Recently Accessed', recent, true));
    if (all) for (const { org } of data) { const list = rows.filter((r) => r.org.id === org.id); if (list.length) body.push(...group(org.id, org.name + (org.id === t.id ? ' (your organization)' : ''), list, !recent.length && data.length <= 3)); }
    else body.push(...group('all', t.name, rows, true));
    table.replaceChildren(rows.length ? h('table', { class: 'rc-table' }, h('thead', {}, cols), h('tbody', {}, body))
      : h('div', { class: 'empty' }, h('p', {}, 'No computers yet. Install the agent on a Windows PC (Download installer), or add an RDP, VNC or SSH computer.')));
  }
  draw();

  // Settings: asking before connecting (screen sharing) and the RDP/VNC/SSH gateway, for this organization.
  if (admin) {
    const err = h('div');
    const sc = here.sc, gw = here.rd.gateway;
    const nodes = await nodesOf(t);
    const pick = h('select', {}, h('option', { value: '' }, '— none —'),
      nodes.filter((n) => n.managed).map((n) => h('option', { value: n.id, selected: gw && gw.nodeId === n.id }, `${n.name} (${n.ip})${n.online ? '' : ' — offline'}`)));
    const status = !gw ? h('span', { class: 'chip warn' }, 'not set up') : gw.disabled ? h('span', { class: 'chip bad' }, `${gw.name} is disabled`)
      : gw.online ? h('span', { class: 'chip ok' }, `${gw.name} online`) : h('span', { class: 'chip warn' }, `${gw.name} offline`);
    settings.append(err,
      h('div', { class: 'grid2' },
        h('div', {}, h('h3', {}, 'Screen sharing'), h('p', { class: 'muted small' }, `When someone connects to a ${t.name} computer:`),
          h('select', { onchange: action(async (e) => { await api('PUT', `/api/t/${t.id}/screen/settings`, { mode: e.target.value }); toast('Saved'); }, err) },
            h('option', { value: 'ask', selected: sc.mode === 'ask' }, 'Ask the person at the computer'),
            h('option', { value: 'unattended', selected: sc.mode === 'unattended' }, 'Connect without asking (unattended)')),
          h('p', { class: 'muted small' }, 'The person always sees a red "being shared" bar with a Stop button.')),
        h('div', {}, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h3', { style: 'margin:0' }, 'RDP, VNC and SSH gateway'), status),
          h('p', { class: 'muted small' }, 'A Linux machine in this organization that runs guacd and reaches the RDP, VNC and SSH computers.'),
          h('div', { class: 'row' }, h('div', { style: 'flex:1;min-width:200px' }, pick),
            h('button', { onclick: action(async () => { await api('PUT', `/api/t/${t.id}/rd/gateway`, { nodeId: pick.value || null }); toast('Gateway saved'); render(); }, err) }, 'Save')),
          h('details', { style: 'margin-top:10px' }, h('summary', { class: 'small' }, 'How to set up a gateway machine'),
            h('p', { class: 'small' }, '1. On a Linux machine in this network, start guacd:'),
            codeBlock('sudo docker run -d --name guacd --restart unless-stopped -p 127.0.0.1:4822:4822 guacamole/guacd:1.5.5'),
            h('p', { class: 'small' }, '2. Run the agent with the gateway option and install it as a service:'),
            codeBlock(`sudo meshgate-agent up --server ${location.origin} --rd-gateway\nsudo meshgate-agent install-service --server ${location.origin} --rd-gateway`),
            h('p', { class: 'small' }, '3. Choose that machine above and click Save.')))));
  }
}

function rdTargetModal(t, x, nodes, admin) {
  const err = h('div');
  const o = x?.options || {};
  const mineOnly = (n) => admin || (n.userId === state.me.user.id && !n.tags.length);
  const source = h('select', { disabled: !!x },
    h('option', { value: 'node', selected: !x || !!x.nodeId }, 'A machine in this network'),
    admin && h('option', { value: 'lan', selected: x && !x.nodeId }, 'A computer on a LAN behind a site gateway'));
  const node = h('select', { disabled: !!x }, nodes.filter(mineOnly).map((n) => h('option', { value: n.id, selected: x?.nodeId === n.id }, `${n.name} (${n.ip})`)));
  const address = h('input', { type: 'text', value: x && !x.nodeId ? x.address : '', placeholder: '192.168.10.25', disabled: !!x });
  const name = h('input', { type: 'text', value: x?.name || '', placeholder: 'defaults to the machine name' });
  const protocol = h('select', {}, ['rdp', 'vnc', 'ssh'].map((p) => h('option', { value: p, selected: (x?.protocol || 'rdp') === p }, { rdp: 'RDP (Windows, xrdp)', vnc: 'VNC (macOS Screen Sharing, Linux)', ssh: 'SSH (terminal)' }[p])));
  const port = h('input', { type: 'number', value: x?.port || '', placeholder: String(RD_PORTS[x?.protocol || 'rdp']) });
  const username = h('input', { type: 'text', value: x?.username || '', autocomplete: 'off' });
  const domain = h('input', { type: 'text', value: x?.domain || '' });
  const secret = h('textarea', { rows: 1, autocomplete: 'off', placeholder: x?.hasSecret ? 'saved — leave blank to keep' : 'optional — otherwise the computer asks when you connect' });
  const clear = h('input', { type: 'checkbox' });
  const security = h('select', {}, ['any', 'nla', 'tls', 'rdp', 'vmconnect'].map((v) => h('option', { value: v, selected: (o.security || 'any') === v }, v)));
  const ignoreCert = h('input', { type: 'checkbox', checked: o.ignoreCert !== false });
  const audio = h('input', { type: 'checkbox', checked: o.enableAudio !== false });
  const readOnly = h('input', { type: 'checkbox', checked: !!o.readOnly });
  const allow = h('input', { type: 'text', value: (x?.allow || []).join(', '), placeholder: 'group:support, sam@acme.com, autogroup:member' });
  const rdpOnly = [h('div', { class: 'field' }, h('label', {}, 'Domain'), domain), h('div', { class: 'field' }, h('label', {}, 'RDP security'), security), h('label', { class: 'check' }, ignoreCert, h('span', {}, 'Accept self-signed certificates'))];
  const nodeField = h('div', { class: 'field' }, h('label', {}, 'Machine'), node, !admin && h('div', { class: 'hint' }, 'You can enable remote desktop on your own machines. Admins can also share organization machines.'));
  const lanField = h('div', { class: 'field' }, h('label', {}, 'LAN address'), address, h('div', { class: 'hint' }, 'Must be inside a site route you have approved. The gateway reaches it through that site.'));
  const sync = () => {
    nodeField.style.display = source.value === 'node' ? '' : 'none';
    lanField.style.display = source.value === 'lan' ? '' : 'none';
    rdpOnly.forEach((el) => { el.style.display = protocol.value === 'rdp' ? '' : 'none'; });
    port.placeholder = String(RD_PORTS[protocol.value]);
  };
  source.addEventListener('change', sync); protocol.addEventListener('change', sync);
  const save = action(async () => {
    const body = {
      name: name.value.trim() || undefined, protocol: protocol.value, port: port.value ? +port.value : undefined,
      username: username.value, domain: domain.value, secret: secret.value || undefined, clearSecret: clear.checked,
      options: { security: security.value, ignoreCert: ignoreCert.checked, enableAudio: audio.checked, readOnly: readOnly.checked },
    };
    if (admin) body.allow = allow.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (x) await api('PATCH', `/api/t/${t.id}/rd/targets/${x.id}`, body);
    else {
      if (source.value === 'node') body.nodeId = node.value; else body.address = address.value.trim();
      await api('POST', `/api/t/${t.id}/rd/targets`, body);
    }
    toast('Saved'); closeModal(); render();
  }, err);
  openModal(x ? `Edit ${x.name}` : 'Add computer', err,
    h('div', { class: 'field' }, h('label', {}, 'Computer'), source), nodeField, lanField,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Protocol'), protocol), h('div', { class: 'field' }, h('label', {}, 'Port'), port)),
    h('div', { class: 'field' }, h('label', {}, 'Display name'), name),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Username'), username), rdpOnly[0]),
    h('div', { class: 'field' }, h('label', {}, 'Password or SSH private key'), secret,
      h('div', { class: 'hint' }, 'Stored encrypted on the server and never sent to browsers.'),
      x?.hasSecret && h('label', { class: 'check', style: 'margin-top:6px' }, clear, h('span', {}, 'Remove the saved password'))),
    h('details', {}, h('summary', { class: 'small' }, 'More options'), h('div', { style: 'margin-top:12px' },
      rdpOnly[1], rdpOnly[2],
      h('label', { class: 'check' }, audio, h('span', {}, 'Play the computer’s sound')),
      h('label', { class: 'check' }, readOnly, h('span', {}, 'View only (no keyboard or mouse)')))),
    admin && h('div', { class: 'field section' }, h('label', {}, 'Who else can connect'), allow,
      h('div', { class: 'hint' }, 'Emails, groups from the access policy (group:name), or autogroup:member for everyone. Admins, and the person who owns the machine, can always connect.')),
    h('div', { class: 'row', style: 'margin-top:12px' },
      h('button', { class: 'primary', onclick: save }, 'Save'),
      x && h('button', { class: 'danger', onclick: action(async () => {
        if (!confirm(`Stop offering ${x.name} for remote desktop?`)) return;
        await api('DELETE', `/api/t/${t.id}/rd/targets/${x.id}`); toast('Removed'); closeModal(); render();
      }, err) }, 'Remove')));
  sync();
}

// ---------- customers (provider dashboard) ----------
// A phone number as a link that calls it ("tel:"), keeping an extension ("x123" / "ext. 123").
function phoneLink(num) {
  const raw = String(num || '').trim();
  if (!raw) return null;
  const [main, ext] = raw.split(/\s*(?:x|ext\.?|extension)\s*/i);
  let digits = main.replace(/[^\d+]/g, '');
  if (/^\d{10}$/.test(digits)) digits = `+1${digits}`; // US numbers without a country code
  if (digits.replace('+', '').length < 3) return h('span', {}, raw);
  return h('a', { href: `tel:${digits}${ext ? `,${ext.replace(/\D/g, '')}` : ''}`, class: 'tel', title: `Call ${raw}`, onclick: (e) => e.stopPropagation() }, '📞 ', raw);
}
const safeUrl = (u) => { const v = String(u || '').trim(); if (!v) return null; const url = /^https?:\/\//i.test(v) ? v : `https://${v}`; try { return new URL(url).protocol.startsWith('http') ? url : null; } catch { return null; } };
const cxOpen = new Set();
async function customerDetails(c, provId) {
  const [p, form] = await Promise.all([api('GET', `/api/t/${c.id}/profile`).catch(() => null), api('GET', `/api/t/${provId}/ticket-form/${c.id}`).catch(() => null)]);
  const contacts = (form?.contacts || []).filter((x) => x.kind !== 'requester' || x.phone).slice(0, 12);
  const addr = p && [p.address, [p.city, p.state].filter(Boolean).join(', ') + (p.zip ? ` ${p.zip}` : ''), p.country].map((x) => (x || '').trim()).filter(Boolean);
  const kv = (label, ...v) => (v.some((x) => x) ? h('div', { class: 'cx-kv' }, h('div', { class: 'cx-l' }, label), h('div', {}, ...v)) : null);
  const site = safeUrl(p?.website);
  return h('div', { class: 'cx-grid' },
    h('div', {},
      kv('Address', addr?.length ? h('div', {}, addr.map((l) => h('div', {}, l))) : null,
        addr?.length ? h('a', { href: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(addr.join(', '))}`, target: '_blank', rel: 'noopener noreferrer', class: 'small', onclick: (e) => e.stopPropagation() }, '🗺 Map') : null),
      kv('Phone', phoneLink(p?.phone)),
      kv('Fax', p?.fax ? h('span', {}, p.fax) : null),
      kv('Website', site ? h('a', { href: site, target: '_blank', rel: 'noopener noreferrer', onclick: (e) => e.stopPropagation() }, p.website) : null),
      kv('Email domain', p?.domain ? h('span', { class: 'mono' }, p.domain) : null),
      kv('Business number', p?.businessNumber ? h('span', {}, p.businessNumber) : null),
      !p || ![p.address, p.city, p.phone, p.fax, p.website, p.domain, p.businessNumber].some(Boolean) ? h('p', { class: 'muted small' }, 'No details yet.') : null),
    h('div', {}, h('div', { class: 'cx-l' }, 'Contacts'),
      contacts.length ? h('div', { class: 'cx-contacts' }, contacts.map((x) => h('div', { class: 'cx-contact' },
        h('div', { class: 'name' }, x.name || x.email, x.kind === 'login' ? h('span', { class: 'chip', style: 'margin-left:6px' }, 'login') : null),
        x.email ? h('a', { href: `mailto:${x.email}`, class: 'small', onclick: (e) => e.stopPropagation() }, x.email) : null,
        x.phone ? h('div', { class: 'small' }, phoneLink(x.phone)) : null)))
        : h('p', { class: 'muted small' }, 'No contacts yet.')),
    h('div', {}, h('div', { class: 'cx-l' }, 'Notes'), p?.notes ? h('div', { class: 'cx-notes' }, mdView(p.notes)) : h('p', { class: 'muted small' }, 'No notes.'),
      h('div', { class: 'row', style: 'margin-top:12px' },
        canEditCustomers() ? h('button', { class: 'sm', onclick: (e) => { e.stopPropagation(); profileModal(c, p); } }, '✎ Edit details') : null,
        h('button', { class: 'sm', onclick: (e) => { e.stopPropagation(); go(`#/t/${c.id}/overview`); } }, 'Open customer'))));
}
function profileModal(c, p = {}) {
  const err = h('div'), f = {};
  const color = colorPicker(p.color);
  const field = (k, label, wide) => { f[k] = h(k === 'notes' ? 'textarea' : 'input', { type: k === 'phone' || k === 'fax' ? 'tel' : 'text', value: p[k] || '', rows: 4 }); if (k === 'notes') f[k].value = p[k] || ''; return h('div', { class: 'field', style: wide ? 'grid-column:1/-1' : '' }, h('label', {}, label), f[k]); };
  openModal(`${c.name}: company profile`, err,
    c.canManageLogo ? h('div', { class: 'row', style: 'gap:14px;align-items:center;margin-bottom:14px' }, orgBadge(c.id, c.name, c.logo, 'cf-avatar'),
      h('div', {}, h('b', {}, c.name), h('div', {}, h('button', { class: 'sm', style: 'margin-top:6px', onclick: () => logoModal(c) }, c.logo ? 'Change logo' : 'Add a logo')))) : null,
    h('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:0 14px' },
      field('address', 'Address', true), field('city', 'City'), field('state', 'State'), field('zip', 'ZIP'), field('country', 'Country'),
      field('phone', 'Phone'), field('fax', 'Fax'), field('website', 'Website'), field('domain', 'Email domain'), field('businessNumber', 'Business number'), field('publicIp', 'Public IP address(es)'), field('notes', 'Notes', true)),
    h('div', { class: 'field' }, h('label', {}, 'Color'), color.el, h('div', { class: 'hint' }, 'Shown on this customer\'s badge in lists, tickets and the customer page. "A" picks one from the name.')),
    h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', `/api/t/${c.id}/profile`, { ...Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value])), color: color.value() });
      state.tenantColors = await api('GET', '/api/tenant-colors').catch(() => state.tenantColors);
      toast('Saved'); closeModal(); render();
    }, err) }, 'Save'));
}

// ---------- a customer's Attachments: their files, in folders ----------
const filesUI = { q: '', kind: '', folder: {} }; // folder: the open folder per customer
const FILE_KINDS = { image: 'Pictures', pdf: 'PDFs', doc: 'Word & text', sheet: 'Spreadsheets', other: 'Other' };
const fileKind = (f) => (f.image || /\.(png|jpe?g|gif|webp|bmp)$/i.test(f.name) ? 'image' : /\.pdf$/i.test(f.name) ? 'pdf' : /\.(docx?|odt|rtf|txt|md)$/i.test(f.name) ? 'doc' : /\.(xlsx?|csv|ods)$/i.test(f.name) ? 'sheet' : 'other');
async function customerFilesPage(main, t) {
  const d = await api('GET', `/api/t/${t.id}/files`);
  const byId = new Map(d.folders.map((f) => [f.id, f]));
  let cur = byId.has(filesUI.folder[t.id]) ? filesUI.folder[t.id] : null;
  const path = (id) => { const out = []; for (let x = byId.get(id); x; x = byId.get(x.parentId)) out.unshift(x); return out; };
  const open = (id) => { filesUI.folder[t.id] = id; render(); };
  const err = h('div');
  const pick = h('input', { type: 'file', multiple: true, style: 'display:none' });
  const upload = async (files) => {
    const failed = [];
    let n = 0;
    for (const f of files) {
      if (f.size > 25 * 1024 * 1024) { failed.push(`${f.name} is over 25 MB`); continue; }
      try { await api('POST', `/api/t/${t.id}/files`, { name: f.name, type: f.type, data: await readB64(f), folderId: cur }); n++; } catch (e) { failed.push(`${f.name}: ${e.message}`); }
    }
    toast([n ? `Uploaded ${n} file${n === 1 ? '' : 's'}${cur ? ` to ${byId.get(cur).name}` : ''}` : '', failed.join('; ')].filter(Boolean).join(' · ') || 'Nothing uploaded');
    render();
  };
  const newFolder = action(async () => {
    const name = prompt(cur ? `New folder inside ${byId.get(cur).name}:` : 'New folder name (e.g. Server Room Photos):');
    if (!name?.trim()) return;
    await api('POST', `/api/t/${t.id}/files/folders`, { name, parentId: cur }); toast('Folder made'); render();
  }, err);
  pick.addEventListener('change', () => { const f = [...pick.files]; pick.value = ''; upload(f); });
  main.append(header('Files & photos', `SBS's own documents for ${t.name}: photos, floor plans, diagrams, PDFs, Word and Excel files, up to 25 MB each, in folders (e.g. "Server room photos"). Only SBS sees them. Drag files onto this page or use Upload.`,
    pick, h('button', { onclick: newFolder }, '+ New folder'), h('button', { class: 'primary', onclick: () => pick.click() }, cur ? `⬆ Upload to ${byId.get(cur).name}` : '⬆ Upload files')), err);
  // Drop anywhere on the page: into the open folder.
  main.addEventListener('dragover', (e) => { if ([...(e.dataTransfer?.types || [])].includes('Files')) { e.preventDefault(); main.classList.add('fl-drop'); } });
  main.addEventListener('dragleave', (e) => { if (e.target === main) main.classList.remove('fl-drop'); });
  main.addEventListener('drop', (e) => { if (!e.dataTransfer?.files?.length) return; e.preventDefault(); main.classList.remove('fl-drop'); upload([...e.dataTransfer.files]); });

  const q = h('input', { type: 'search', placeholder: 'Search every folder: names and notes', value: filesUI.q, style: 'max-width:300px' });
  const kind = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'All kinds'), Object.entries(FILE_KINDS).map(([k, l]) => h('option', { value: k, selected: filesUI.kind === k }, l)));
  const ownBox = h('div');
  main.append(h('div', { class: 'row', style: 'gap:8px;margin-bottom:12px' }, q, kind), ownBox);
  const url = (f, inline) => `/api/t/${t.id}/files/${f.id}${inline ? '?inline=1' : ''}`;
  const match = (f) => (!filesUI.kind || fileKind(f) === filesUI.kind) && (!filesUI.q || `${f.name} ${f.note || ''}`.toLowerCase().includes(filesUI.q.toLowerCase()));
  const count = (id) => d.files.filter((f) => f.folderId === id).length + d.folders.filter((x) => x.parentId === id).length;
  const draw = () => {
    filesUI.q = q.value; filesUI.kind = kind.value;
    const searching = !!(filesUI.q || filesUI.kind);
    const own = d.files.filter((f) => (searching || f.folderId === cur) && match(f)), pics = own.filter((f) => f.image), rest = own.filter((f) => !f.image);
    const subs = searching ? [] : d.folders.filter((x) => x.parentId === cur);
    const where = (f) => (searching && f.folderId ? h('div', { class: 'sub' }, '📁 ', path(f.folderId).map((x) => x.name).join(' › ')) : null);
    const act = (f) => h('span', { class: 'fl-acts' },
      h('a', { class: 'button sm', href: url(f), download: f.name, title: 'Download' }, '⬇'),
      h('button', { class: 'sm', title: 'Rename, add a note or move to a folder', onclick: () => fileEditModal(t, f, d.folders) }, '✎'),
      h('button', { class: 'sm danger', title: 'Delete', onclick: action(async () => { if (!confirm(`Delete ${f.name}?`)) return; await api('DELETE', `/api/t/${t.id}/files/${f.id}`); toast('Deleted'); render(); }, err) }, '🗑'));
    const crumbs = h('div', { class: 'fl-crumbs' }, h('a', { href: '#', onclick: (e) => { e.preventDefault(); open(null); } }, `All files (${d.files.length})`),
      ...path(cur).flatMap((x) => [h('span', { class: 'sub' }, ' › '), x.id === cur ? h('b', {}, x.name) : h('a', { href: '#', onclick: (e) => { e.preventDefault(); open(x.id); } }, x.name)]),
      cur ? h('span', { class: 'fl-folder-acts' },
        h('button', { class: 'sm', onclick: action(async () => { const n = prompt('Rename the folder:', byId.get(cur).name); if (!n?.trim()) return; await api('PATCH', `/api/t/${t.id}/files/folders/${cur}`, { name: n }); toast('Renamed'); render(); }, err) }, 'Rename folder'),
        h('button', { class: 'sm danger', onclick: action(async () => { if (!confirm(`Delete the folder ${byId.get(cur).name}? (Only an empty folder can be deleted.)`)) return; const up = byId.get(cur).parentId; await api('DELETE', `/api/t/${t.id}/files/folders/${cur}`); toast('Folder deleted'); open(up); }, err) }, 'Delete folder')) : null);
    const empty = !own.length && !subs.length;
    ownBox.replaceChildren(h('div', { class: 'card' },
      searching ? h('h3', { style: 'margin:0 0 12px' }, `Found ${own.length}`) : crumbs,
      subs.length ? h('div', { class: 'fl-folders' }, subs.map((x) => h('button', { class: 'fl-folder', onclick: () => open(x.id), title: `Open ${x.name}` }, h('span', { class: 'fl-folder-ico' }, '📁'), h('span', {}, h('b', {}, x.name), h('div', { class: 'sub' }, `${count(x.id)} item${count(x.id) === 1 ? '' : 's'}`))))) : null,
      empty ? (searching ? h('div', { class: 'sub' }, 'Nothing matches.')
        : h('div', { class: 'fl-empty', onclick: () => pick.click() }, h('div', { style: 'font-size:28px' }, '📁'), h('b', {}, cur ? `${byId.get(cur).name} is empty` : 'No files yet'), h('div', { class: 'sub' }, 'Drag files here or click to upload: pictures, PDFs, Word and Excel files.'))) : null,
      pics.length ? h('div', { class: 'fl-grid' }, pics.map((f) => h('figure', { class: 'fl-pic' },
        h('a', { href: url(f, true), target: '_blank', rel: 'noopener', title: 'Open full size' }, h('img', { src: url(f, true), alt: f.name, loading: 'lazy' })),
        h('figcaption', {}, h('div', { class: 'name', title: f.name }, f.name), f.note ? h('div', { class: 'sub' }, f.note) : null, where(f), h('div', { class: 'row', style: 'justify-content:space-between' }, h('span', { class: 'sub' }, `${fmtBytes(f.size)} · ${ago(f.at)}`), act(f)))))) : null,
      rest.length ? h('table', { class: 'fl-table' }, h('tbody', {}, rest.map((f) => h('tr', {},
        h('td', { style: 'width:30px;font-size:20px' }, kbFileIcon(f.name)),
        h('td', {}, h('a', { href: url(f), download: f.name, class: 'name' }, f.name), f.note ? h('div', { class: 'sub' }, f.note) : null, where(f)),
        h('td', { class: 'sub' }, fmtBytes(f.size)), h('td', { class: 'sub' }, `${f.by} · ${ago(f.at)}`), h('td', { style: 'text-align:right;white-space:nowrap' }, act(f)))))) : null));
  };
  let timer;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(draw, 200); });
  kind.addEventListener('change', draw);
  draw();
}
function fileEditModal(t, f, folders = []) {
  const err = h('div');
  const name = h('input', { type: 'text', value: f.name, maxlength: 200 });
  const note = h('input', { type: 'text', value: f.note || '', maxlength: 300, placeholder: 'e.g. Signed service agreement 2026' });
  const byId = new Map(folders.map((x) => [x.id, x]));
  const label = (x) => { const p = []; for (let y = x; y; y = byId.get(y.parentId)) p.unshift(y.name); return p.join(' › '); };
  const where = h('select', {}, h('option', { value: '' }, 'All files (no folder)'), folders.map((x) => [label(x), x]).sort((a, b) => a[0].localeCompare(b[0])).map(([l, x]) => h('option', { value: x.id, selected: f.folderId === x.id }, `📁 ${l}`)));
  openModal('Edit attachment', err, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Note'), note),
    folders.length ? h('div', { class: 'field' }, h('label', {}, 'Folder'), where) : null,
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
      await api('PATCH', `/api/t/${t.id}/files/${f.id}`, { name: name.value, note: note.value, ...(folders.length ? { folderId: where.value || null } : {}) }); closeModal(); toast('Saved'); render();
    }, err) }, 'Save')));
}

async function customersPage(main, t) {
  const d = await api('GET', '/api/provider/customers');
  if (isPhone()) return phoneCustomers(main, t, d);
  main.append(header('Customers', `Organizations managed by ${t.name}. Click a customer to open its dashboard.`,
    h('a', { class: 'btn', href: `#/t/${t.id}/overview` }, `${t.name} (your organization)`),
    h('button', { class: 'primary', onclick: () => go('#/new-org') }, '+ New customer')));
  // Totals across all customers.
  // Totals across all customers: customers, managed devices, then each service (devices and customers using it).
  const cs = d.customers, sum = (k) => cs.reduce((n, c) => n + (c[k] || 0), 0);
  const tile = (n, label, ico, sub, title, cls = '') => h('div', { class: `stat dev-stat ${cls}`, title: title || '' }, h('div', { class: 'dev-stat-top' }, ico ? h('span', { class: 'svci on dev-stat-ico' }, ico) : null, h('div', { class: 'n' }, String(n))), h('div', { class: 'l' }, label), sub ? h('div', { class: 'sub' }, sub) : null);
  const withAlerts = cs.filter((c) => c.critical || c.warning).length;
  main.append(h('div', { class: 'stats dev-stats' },
    tile(cs.length, cs.length === 1 ? 'Customer' : 'Customers', null, withAlerts ? `${withAlerts} with alerts` : 'no alerts', '', cs.some((c) => c.critical) ? 'bad' : cs.some((c) => c.warning) ? 'warn' : ''),
    tile(sum('machines'), 'Managed devices', null, `${sum('online')} online`),
    ...(d.services || []).map((sv) => {
      const on = cs.reduce((n, c) => n + (c.services?.[sv.key]?.on || 0), 0);
      const total = cs.reduce((n, c) => n + (c.services?.[sv.key]?.total || 0), 0);
      const users = cs.filter((c) => c.services?.[sv.key]?.on).length;
      return tile(on, sv.label, serviceIcon(sv), `${users} customer${users === 1 ? '' : 's'}${total ? ` · ${Math.round((100 * on) / total)}% of devices` : ''}`, `${on} of ${total} devices at ${users} customer${users === 1 ? '' : 's'} have ${sv.label}`);
    })));
  main.append(h('div', { class: 'tablewrap', style: 'margin-bottom:22px' }, d.customers.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['', 'Customer', 'Services', 'Machines', 'Alerts', 'Tickets', 'Added', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.customers.flatMap((c) => {
      const open = cxOpen.has(c.id);
      const detail = h('tr', { class: 'cx-row', style: open ? '' : 'display:none' }, h('td', { colspan: 8 }, h('div', { class: 'sub' }, 'Loading…')));
      const load = () => customerDetails(c, t.id).then((el) => detail.firstChild.replaceChildren(el)).catch((e) => detail.firstChild.replaceChildren(h('div', { class: 'err' }, e.message)));
      if (open) load();
      const chev = h('button', { class: `cx-toggle ${open ? 'open' : ''}`, title: open ? 'Hide details' : 'Show details', 'aria-expanded': String(open), onclick: (e) => {
        e.stopPropagation();
        const now = !cxOpen.has(c.id);
        now ? cxOpen.add(c.id) : cxOpen.delete(c.id);
        chev.classList.toggle('open', now); chev.setAttribute('aria-expanded', String(now));
        detail.style.display = now ? '' : 'none';
        if (now) load();
      } }, icon('chevdown'));
      return [h('tr', { class: `click ${open ? 'cx-on' : ''}`, onclick: () => go(`#/t/${c.id}/overview`) },
      h('td', { class: 'cx-cell' }, chev),
      h('td', {}, h('div', { class: 'row', style: 'gap:10px;flex-wrap:nowrap' }, orgBadge(c.id, c.name, c.logo), h('div', {}, h('div', { class: 'name' }, c.name), h('div', { class: 'sub mono' }, c.slug)))),
      h('td', {}, customerPills(c, true, () => render(), d.services)),
      h('td', {}, `${c.online} online of ${c.machines}`),
      h('td', {}, c.critical ? sevChip('critical') : null, c.critical ? ` ${c.critical}` : '', c.warning ? h('span', { style: 'margin-left:6px' }, sevChip('warning'), ` ${c.warning}`) : null, !c.critical && !c.warning ? h('span', { class: 'chip ok' }, 'healthy') : null),
      h('td', {}, c.openTickets ? h('a', { href: `#/t/${c.id}/tickets`, onclick: (e) => e.stopPropagation() }, `${c.openTickets} open`) : h('span', { class: 'sub' }, '—')),
      h('td', { class: 'sub' }, fmtDate(c.createdAt)),
      h('td', { style: 'text-align:right' }, h('button', { class: 'sm', title: `Windows installer (.msi) for ${c.name}`, onclick: (e) => { e.stopPropagation(); action(() => downloadInstaller(c.id))(); } }, 'Download installer'))), detail];
    })))
    : h('div', { class: 'empty' }, h('p', {}, 'No customers yet.'), h('button', { class: 'primary', onclick: () => go('#/new-org') }, 'Add your first customer'))));
  state.timer = setInterval(() => { if (!modal.open) render(); }, 30_000);
}

// ---------- users ----------
async function usersPage(main, t, admin) {
  if (!t.isProvider) return contactsPage(main, t, admin); // a customer's people are its Contacts
  const members = await api('GET', `/api/t/${t.id}/members`);
  const err = h('div'), res = h('div');
  const email = h('input', { type: 'email', placeholder: 'person@company.com', required: true });
  const pname = h('input', { type: 'text', placeholder: 'Full name', required: true, autocomplete: 'off' });
  const phone = h('input', { type: 'tel', placeholder: '804-555-0100', autocomplete: 'off' });
  if (!isSysAdmin()) admin = false; // the team is managed by System Administrators
  const role = h('select', {}, ['admin', 'owner'].map((r) => h('option', { value: r }, roleName(r, true))));
  main.append(header('Team', 'Your staff. System Administrators can do everything; Technicians run every customer but not settings, billing or the team.'));
  const mailIt = h('input', { type: 'checkbox', checked: localStorage.getItem('mailTempPw') !== '0' });
  mailIt.addEventListener('change', () => { try { localStorage.setItem('mailTempPw', mailIt.checked ? '1' : '0'); } catch { /* private mode */ } });
  const tempPwNote = (who, r, reset) => h('div', { class: 'secret' },
    r.emailed ? `${reset ? 'Password reset' : 'Account created'}. We emailed ${who} the temporary password and a sign-in link. In case they need it again (shown once): `
      : `${reset ? 'Password reset' : 'Account created'}. Send ${who} this temporary password (shown once)${mailIt.checked ? ' — email is not set up (Settings → Ticket email), so it was not emailed' : ''}: `,
    h('code', {}, r.tempPassword), ' — they’ll choose their own when they sign in.');
  if (admin) {
    main.append(h('div', { class: 'card' }, h('h2', {}, 'Add a person'), err,
      h('form', { class: 'row', onsubmit: action(async () => {
        const r = await api('POST', `/api/t/${t.id}/members`, { name: pname.value, phone: phone.value, email: email.value, role: role.value, sendEmail: mailIt.checked });
        res.replaceChildren(r.tempPassword ? tempPwNote(email.value, r, false) : h('div', { class: 'okbox' }, `${email.value} added. They already had an account, so they sign in with their own password.`));
        email.value = ''; pname.value = ''; phone.value = '';
        const list = await api('GET', `/api/t/${t.id}/members`); table.replaceChildren(rows(list));
      }, err) },
      h('div', { class: 'field', style: 'flex:1;min-width:180px;margin:0' }, h('label', {}, 'Name'), pname),
      h('div', { class: 'field', style: 'flex:1;min-width:150px;margin:0' }, h('label', {}, 'Phone'), phone),
      h('div', { class: 'field', style: 'flex:1.3;min-width:220px;margin:0' }, h('label', {}, 'Email'), email),
      h('div', { class: 'field', style: 'margin:0' }, h('label', {}, 'Role'), role),
      h('button', { class: 'primary', type: 'submit', style: 'align-self:flex-end' }, 'Add')),
      h('label', { class: 'check', style: 'margin-top:8px' }, mailIt, h('span', {}, 'Email new people and password resets their temporary password')), res));
  }
  const roleHelp = ROLE_HELP.provider;
  const rows = (list) => h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'Machines', 'Joined', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, list.map((m) => h('tr', {},
      h('td', {}, h('div', { class: 'name' }, m.name), h('div', { class: 'sub' }, [m.email, m.phone].filter(Boolean).join(' · '))),
      h('td', {}, admin && m.id !== state.me.user.id
        ? h('select', { style: 'width:auto', onchange: action(async (e) => { await api('PATCH', `/api/t/${t.id}/members/${m.id}`, { role: e.target.value }); toast('Role updated'); }) },
          [...(m.role === 'member' ? ['member'] : []), 'admin', 'owner'].map((r) => h('option', { value: r, selected: m.role === r }, roleName(r, true))))
        : h('span', { class: 'chip' }, roleName(m.role, true)), h('div', { class: 'sub' }, roleHelp[m.role])),
      h('td', {}, m.machines),
      h('td', { class: 'sub' }, fmtDate(m.joinedAt)),
      h('td', { style: 'white-space:nowrap' }, admin ? h('button', { class: 'sm', style: 'margin-right:6px', onclick: () => personModal(t, m) }, 'Edit') : null,
        admin && m.id !== state.me.user.id ? h('button', { class: 'sm', style: 'margin-right:6px', onclick: action(async () => {
        if (!confirm(`Reset the password for ${m.email}? They will be signed out and need the new temporary password to sign in.`)) return;
        const r = await api('POST', `/api/t/${t.id}/members/${m.id}/reset-password`, { sendEmail: mailIt.checked });
        res.replaceChildren(tempPwNote(m.email, r, true));
        res.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, err) }, 'Reset password') : null,
      (admin || m.id === state.me.user.id) && h('button', { class: 'sm danger', onclick: action(async () => {
        if (!confirm(m.id === state.me.user.id ? 'Leave this organization?' : `Remove ${m.email}? Their machines will be disabled.`)) return;
        await api('DELETE', `/api/t/${t.id}/members/${m.id}`); toast('Removed');
        if (m.id === state.me.user.id) { await loadMe(); localStorage.removeItem('tenant'); go('#/'); } else render();
      }) }, m.id === state.me.user.id ? 'Leave' : 'Remove'))))));
  const table = h('div', { class: 'tablewrap' }, rows(members));
  main.append(table);
}

// Team → Edit: name, email, phone.
function personModal(t, m) {
  const err = h('div');
  const name = h('input', { type: 'text', value: m.name || '' });
  const email = h('input', { type: 'email', value: m.email });
  const phone = h('input', { type: 'tel', value: m.phone || '' });
  openModal(`Edit ${m.name || m.email}`, err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), name),
    h('div', { class: 'field' }, h('label', {}, 'Email'), email, h('div', { class: 'hint' }, 'They sign in with this address.')),
    h('div', { class: 'field' }, h('label', {}, 'Phone'), phone),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'),
      h('button', { class: 'primary', onclick: action(async () => {
        await api('PATCH', `/api/t/${t.id}/members/${m.id}`, { name: name.value, email: email.value, phone: phone.value });
        closeModal(); toast('Saved'); if (m.id === state.me.user.id) await loadMe(); render();
      }, err) }, 'Save')));
  name.focus();
}

// ---------- audit ----------
async function auditPage(main, t) {
  const rows = await api('GET', `/api/t/${t.id}/audit`);
  main.append(header('Audit log', 'The most recent 100 changes in this organization.'));
  main.append(h('div', { class: 'tablewrap' }, rows.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['When', 'Who', 'Action', 'Target', 'Details'].map((x) => h('th', {}, x)))),
    h('tbody', {}, rows.map((r) => h('tr', {},
      h('td', { class: 'sub', style: 'white-space:nowrap' }, fmtDate(r.at)),
      h('td', {}, r.actor),
      h('td', {}, h('span', { class: 'chip' }, r.action)),
      h('td', { class: 'mono' }, r.target),
      h('td', { class: 'mono sub', style: 'max-width:360px;word-break:break-all' }, r.detail))))) : h('div', { class: 'empty' }, 'Nothing yet.')));
}

// ---------- settings ----------
async function settingsPage(main, t, admin) {
  if (t.isProvider && !isSysAdmin()) { main.append(header('Settings', ''), h('div', { class: 'empty' }, 'Only a System Administrator can open the provider settings.')); return; }
  main.append(header('Settings'));
  // Services: switch each one for all of this organization's devices (each device also has its own icons).
  const feats = await api('GET', `/api/t/${t.id}/features`).catch(() => null);
  if (feats) {
    const c = { id: t.id, name: t.name, services: feats.counts };
    main.append(h('div', { class: 'card', style: 'margin-bottom:22px' }, h('h2', {}, 'Services'),
      h('p', { class: 'muted small' }, feats.canChange ? `Click an icon to switch that service on or off for all of ${t.name}'s devices. The number is how many have it now; each device also has its own icons (Devices).`
        : `The services ${t.managedBy || 'your provider'} provides for ${t.name}: the number is how many of your devices have each.`),
      customerPills(c, feats.canChange, () => render(), feats.services)));
  }
  const e1 = h('div'), e2 = h('div'), e3 = h('div');
  const name = h('input', { type: 'text', value: t.name, disabled: !admin });
  const cur = h('input', { type: 'password', autocomplete: 'current-password' });
  const pw = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
  const confirmSlug = h('input', { type: 'text', placeholder: t.slug });
  main.append(h('div', { class: 'grid2' },
    h('div', { class: 'card' }, h('h2', {}, 'Organization'), e1,
      h('div', { class: 'field' }, h('label', {}, 'Name'), name),
      h('div', { class: 'field' }, h('label', {}, 'Address range'), h('div', { class: 'mono' }, t.cidr), h('div', { class: 'hint' }, 'Every machine gets a stable address from this range. Organizations are isolated from each other, so ranges may overlap between them.')),
      h('div', { class: 'field' }, h('label', {}, 'Organization ID'), h('div', { class: 'mono' }, t.id)),
      admin && h('button', { class: 'primary', onclick: action(async () => { await api('PATCH', `/api/t/${t.id}`, { name: name.value }); await loadMe(); toast('Saved'); render(); }, e1) }, 'Save')),
    h('div', { class: 'card' }, h('h2', {}, 'Your password'), e2,
      h('div', { class: 'field' }, h('label', {}, 'Current password'), cur),
      h('div', { class: 'field' }, h('label', {}, 'New password'), pw, h('div', { class: 'hint' }, 'At least 10 characters.')),
      h('button', { class: 'primary', onclick: action(async () => { await api('POST', '/api/me/password', { current: cur.value, password: pw.value }); cur.value = pw.value = ''; await loadMe(); toast('Password changed'); render(); }, e2) }, 'Change password'))));
  if (isSysAdmin()) await backupStorageCard(main);
  const staff = state.me.user.superadmin || state.me.provider?.staff;
  if (staff && t.isProvider) await ticketEmailCard(main);
  if (staff && t.isProvider && isSysAdmin()) { await ticketStatusesCard(main); await autoTicketsCard(main); await memberRightsCard(main); }
  if (t.isProvider && isSysAdmin()) { await commanderCard(main); await portalCard(main); }
  if (staff && !t.isProvider) await emailDomainsCard(main, t);
  if (!t.isProvider) await customerProfileCard(main, t, admin && t.canEdit !== false);
  if (state.me.user.superadmin) {
    const e4 = h('div');
    const prov = state.me.provider;
    main.append(h('div', { class: 'card' }, h('h2', {}, 'Provider (managed service provider)'), e4,
      t.isProvider
        ? [h('p', {}, h('span', { class: 'chip ok' }, 'This is the provider'), ' Its System Administrators and Technicians manage every other organization as a customer. Public sign-up is off: new organizations are added here as customers.'),
          h('button', { onclick: action(async () => { if (!confirm('Stop being the provider? Provider staff lose access to customers, and customers become independent organizations.')) return; await api('PUT', '/api/platform/provider', { tenantId: null }); await loadMe(); toast('Provider turned off'); render(); }, e4) }, 'Turn off')]
        : [h('p', { class: 'muted' }, prov ? `${prov.name} is the provider. This organization is one of its customers.` : 'Make this organization the provider: its admins and owners will manage every other organization as a customer, and public sign-up turns off.'),
          !prov && h('button', { class: 'primary', onclick: action(async () => { await api('PUT', '/api/platform/provider', { tenantId: t.id }); await loadMe(); toast(`${t.name} is now the provider`); go(`#/t/${t.id}/customers`); }, e4) }, `Make ${t.name} the provider`)]));
  }
  if (t.role === 'owner' && !t.isProvider && (!state.me.provider || isSysAdmin())) {
    main.append(h('div', { class: 'card', style: 'border-color:#fecaca' }, h('h2', { style: 'color:var(--bad)' }, 'Delete organization'), e3,
      h('p', { class: 'muted' }, 'Removes every machine, key, rule and membership. Connected machines lose access within seconds. This cannot be undone.'),
      h('div', { class: 'row' }, h('div', { style: 'flex:1;max-width:300px' }, confirmSlug),
        h('button', { class: 'danger', onclick: action(async () => {
          await api('DELETE', `/api/t/${t.id}`, { confirm: confirmSlug.value }); localStorage.removeItem('tenant'); await loadMe(); toast('Organization deleted'); go('#/');
        }, e3) }, 'Delete permanently')),
      h('p', { class: 'hint muted small', style: 'margin-top:6px' }, `Type ${t.slug} to confirm.`)));
  }
}

async function newOrgPage(main) {
  const ncColor = colorPicker('');
  const err = h('div');
  const asCustomer = !!state.me.provider;
  const name = h('input', { type: 'text', required: true, placeholder: asCustomer ? 'e.g. Trinity Steel Erection' : 'Organization name', maxlength: 100 });
  const cidr = h('input', { type: 'text', value: '100.64.0.0/10' });
  const prof = {}, contact = {};
  const field = (store, k, label, opts = {}) => {
    store[k] = h(k === 'notes' ? 'textarea' : 'input', { type: opts.type || 'text', rows: 4, placeholder: opts.ph || '' });
    return h('div', { class: 'field', style: opts.wide ? 'grid-column:1/-1' : '' }, h('label', {}, label), store[k]);
  };
  const grid = (...kids) => h('div', { style: 'display:grid;grid-template-columns:1fr 1fr;gap:0 14px' }, ...kids);
  main.append(header(asCustomer ? 'New customer' : 'New organization', asCustomer
    ? `A new customer of ${state.me.provider.name}: its own devices, users, tickets and network. Everything but the name can be filled in later (customer page → photo → company profile).`
    : 'A separate private network — use one per company or customer.'));
  const advanced = h('details', { style: 'margin:6px 0 14px' }, h('summary', { class: 'sub', style: 'cursor:pointer' }, 'Network address range (advanced)'),
    h('div', { class: 'field', style: 'margin-top:8px' }, cidr, h('div', { class: 'hint' }, 'Choose a range that doesn’t clash with the LANs this organization will connect. Can’t be changed later.')));
  main.append(h('div', { class: 'card', style: 'max-width:760px' }, err,
    h('form', { onsubmit: action(async () => {
      const t = await api('POST', '/api/tenants', { name: name.value, cidr: cidr.value });
      const val = (o) => Object.fromEntries(Object.entries(o).map(([k, el]) => [k, el.value.trim()]));
      const p = { ...val(prof), ...(ncColor.value() ? { color: ncColor.value() } : {}) }, c = val(contact);
      const notes = [];
      if (Object.values(p).some(Boolean)) await api('PUT', `/api/t/${t.id}/profile`, p).catch((e) => notes.push(`company details: ${e.message}`));
      if (c.name || c.email) await api('POST', `/api/t/${t.id}/contacts`, { ...c, name: c.name || c.email, primary: true }).catch((e) => notes.push(`main contact: ${e.message}`));
      await loadMe();
      toast(notes.length ? `${t.name} created, but couldn't save the ${notes.join('; ')}` : `${t.name} created`);
      go(asCustomer ? `#/t/${t.id}/overview` : `#/t/${t.id}/machines`);
    }, err) },
    h('div', { class: 'field' }, h('label', {}, asCustomer ? 'Customer name' : 'Name'), name),
    asCustomer ? h('div', {},
      h('h3', { style: 'margin:18px 0 8px' }, 'Company details'),
      grid(field(prof, 'address', 'Address', { wide: true }), field(prof, 'city', 'City'), field(prof, 'state', 'State'), field(prof, 'zip', 'ZIP'), field(prof, 'country', 'Country', { ph: 'USA' }),
        field(prof, 'phone', 'Phone', { type: 'tel' }), field(prof, 'fax', 'Fax', { type: 'tel' }), field(prof, 'website', 'Website', { ph: 'example.com' }), field(prof, 'domain', 'Email domain', { ph: 'example.com' }),
        field(prof, 'businessNumber', 'Business number'), field(prof, 'publicIp', 'Public IP address(es)', { ph: 'e.g. 203.0.113.10' }), field(prof, 'notes', 'Notes', { wide: true })),
      h('div', { class: 'field' }, h('label', {}, 'Color'), ncColor.el),
      h('h3', { style: 'margin:18px 0 8px' }, 'Main contact'),
      grid(field(contact, 'name', 'Name'), field(contact, 'title', 'Title', { ph: 'e.g. Office manager' }), field(contact, 'email', 'Email', { type: 'email' }), field(contact, 'phone', 'Phone', { type: 'tel' }), field(contact, 'mobile', 'Mobile', { type: 'tel' })),
      h('div', { class: 'hint' }, 'Saved as the customer’s primary contact (no sign-in is made; invite users from the customer’s Users tab).')) : null,
    advanced,
    h('div', { class: 'row' }, h('button', { class: 'primary', type: 'submit' }, asCustomer ? 'Create customer' : 'Create organization'), asCustomer ? h('button', { type: 'button', onclick: () => history.back() }, 'Cancel') : null))));
  name.focus();
}

// ---------- the three kinds (knowledge base articles, software) ----------
const KINDS = { sbs: ['SBS only', 'warn', 'Your technicians only'], customer: ['Customer only', 'accent', 'One customer (and your technicians)'], everyone: ['Everyone', 'ok', 'Every customer (and your technicians)'] };
function kindChip(kind, customer) {
  const [l, cls] = KINDS[kind] || ['', ''];
  return h('span', { class: `chip ${cls}` }, kind === 'customer' && customer ? `Customer only · ${customer}` : kind === 'sbs' && customer ? `SBS only · ${customer}` : l);
}
// The chooser: three cards, and a customer box (required for Customer only, optional for SBS only).
function kindChooser(kind0, tenant0, opts = {}) {
  let kind = kind0 || 'sbs';
  const cust = h('select', {}, h('option', { value: '' }, opts.sbsCustomerLabel || '— none —'), kbCustomers().map((c) => h('option', { value: c.id, selected: tenant0 === c.id }, c.name)));
  const custField = h('div', { class: 'field', style: 'margin-top:10px' });
  const cards = h('div', { class: 'kind-cards' });
  const draw = () => {
    cards.replaceChildren(...Object.entries(KINDS).map(([k, [l, , hint]]) => h('label', { class: `kind-card ${kind === k ? 'on' : ''}` },
      h('input', { type: 'radio', name: 'kind', checked: kind === k, onchange: () => { kind = k; draw(); } }),
      h('div', {}, h('b', {}, l), h('div', { class: 'sub' }, (opts.hints || {})[k] || hint)))));
    custField.replaceChildren(...(kind === 'everyone' || (kind === 'sbs' && opts.sbsNoCustomer) ? [] : [h('label', {}, kind === 'customer' ? 'Which customer' : (opts.sbsLabel || 'About a customer (optional)')), cust]));
    if (kind === 'customer' && !cust.value) cust.querySelector('option[value=""]').textContent = 'Choose a customer…';
    else cust.querySelector('option[value=""]').textContent = opts.sbsCustomerLabel || '— none —';
  };
  draw();
  return { el: h('div', {}, cards, custField), kind: () => kind, tenantId: () => (kind === 'everyone' ? null : cust.value || null) };
}

// ---------- knowledge base ----------
// Global articles (every customer) and per-customer ones; internal (technicians) or shared with the customer.
const kbUI = { q: '', scope: 'all', cat: '', onlyThis: false, kind: '' };
const kbCustomers = () => state.me.tenants.filter((x) => x.id !== state.me.provider?.id).sort((a, b) => a.name.localeCompare(b.name));
function kbMainPage(main, t) { return kbPage(main, t, { base: `#/t/${t.id}/kb`, main: true }); }
function kbCustomerPage(main, t) { return kbPage(main, t, { base: `#/t/${t.id}/knowledge`, main: false, tenant: t, staff: isStaff() }); }
async function kbPage(main, t, ctx) {
  const arg = state.routeArg;
  if (arg === 'new') return kbEditor(main, ctx, null);
  if (arg) return kbArticle(main, ctx, arg);
  const params = new URLSearchParams();
  if (ctx.main) params.set('scope', kbUI.scope);
  else if (ctx.staff) { params.set('scope', ctx.tenant.id); if (!kbUI.onlyThis) params.set('include', 'global'); }
  if (kbUI.q) params.set('q', kbUI.q);
  if (kbUI.cat) params.set('category', kbUI.cat);
  if (kbUI.kind && (ctx.main || ctx.staff)) params.set('kind', kbUI.kind);
  const d = await api('GET', `/api/kb?${params}`);
  const sub = ctx.main ? 'How-tos, fixes and documentation. Each article is SBS only, for one customer, or for everyone.'
    : ctx.staff ? `${ctx.tenant.name}’s articles, plus the global ones.` : 'Guides and answers from your IT team.';
  main.append(header(ctx.main ? 'Knowledge Base' : 'Knowledge', sub, d.canWrite ? h('button', { class: 'primary', onclick: () => go(`${ctx.base}/new`) }, '+ New article') : null));
  const q = h('input', { type: 'search', placeholder: 'Search titles, text, tags and file names', value: kbUI.q, style: 'max-width:340px' });
  let timer;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { kbUI.q = q.value.trim(); render(); }, 300); });
  const cats = [...new Set([...d.categories, kbUI.cat].filter(Boolean))];
  const cat = h('select', { style: 'width:auto', onchange: (e) => { kbUI.cat = e.target.value; render(); } }, h('option', { value: '' }, 'All categories'), cats.map((c) => h('option', { value: c, selected: kbUI.cat === c }, c)));
  const kindSel = (ctx.main || ctx.staff) && h('select', { style: 'width:auto', onchange: (e) => { kbUI.kind = e.target.value; render(); } },
    h('option', { value: '' }, 'All kinds'), Object.entries(KINDS).map(([k, [l]]) => h('option', { value: k, selected: kbUI.kind === k }, l)));
  const scope = ctx.main && h('select', { style: 'width:auto', onchange: (e) => { kbUI.scope = e.target.value; render(); } },
    h('option', { value: 'all', selected: kbUI.scope === 'all' }, 'All customers'), h('option', { value: 'global', selected: kbUI.scope === 'global' }, 'Not about a customer'),
    kbCustomers().map((c) => h('option', { value: c.id, selected: kbUI.scope === c.id }, c.name)));
  const only = !ctx.main && ctx.staff && h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: kbUI.onlyThis, onchange: (e) => { kbUI.onlyThis = e.target.checked; render(); } }), ` Only ${ctx.tenant.name}`);
  main.append(h('div', { class: 'row kb-filters' }, q, kindSel, scope, cat, only));
  if (kbUI.q) setTimeout(() => { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 0);
  if (!d.articles.length) {
    main.append(h('div', { class: 'card empty' }, kbUI.q || kbUI.cat ? 'No articles match.' : d.canWrite ? 'No articles yet. Write the first one with “+ New article”.' : 'No articles have been shared with you yet.'));
    return;
  }
  main.append(h('div', { class: 'card kb-list' }, d.articles.map((a) => h('a', { class: 'kb-row', href: `${ctx.base}/${a.id}` },
    h('div', { class: 'kb-icon' }, icon('kb')),
    h('div', { class: 'kb-main' },
      h('div', { class: 'kb-title' }, a.title),
      a.snippet ? h('div', { class: 'kb-snip' }, a.snippet) : null,
      h('div', { class: 'kb-meta' }, kbChips(a, ctx), a.tags.map((x) => h('span', { class: 'chip tag' }, x)), a.files ? h('span', { class: 'sub' }, `📎 ${a.files}`) : null)),
    h('div', { class: 'kb-when sub' }, h('div', { class: 'kb-views', title: 'Times read' }, `👁 ${a.views.toLocaleString()} read${a.views === 1 ? '' : 's'}`), `Updated ${ago(a.updatedAt)}`, h('div', {}, a.updatedBy))))));
}
function kbChips(a, ctx) {
  return [
    isStaff() ? kindChip(a.kind, ctx.main ? a.customer : '') : null,
    a.category ? h('span', { class: 'chip' }, a.category) : null,
  ];
}
async function kbArticle(main, ctx, id) {
  const a = await api('GET', `/api/kb/${id}`);
  const fileUrl = (f, inline) => `/api/kb/files/${f.id}${inline ? '?inline=1' : ''}`;
  const inText = (f) => a.body.includes(`/api/kb/files/${f.id}?inline=1`);
  const images = a.files.filter((f) => f.image && !inText(f)), others = a.files.filter((f) => !f.image);
  const delFile = (f) => action(async () => { if (!confirm(`Remove ${f.name}?`)) return; await api('DELETE', `/api/kb/files/${f.id}`); render(); });
  const upload = h('input', { type: 'file', multiple: true, style: 'display:none' });
  upload.addEventListener('change', action(async () => {
    const files = [...upload.files]; upload.value = '';
    const failed = await kbUpload(a.id, files);
    if (failed.length) toast(failed.join('; '));
    render();
  }));
  main.append(
    h('div', { class: 'cf-crumb' }, h('a', { href: ctx.base }, ctx.main ? 'Knowledge Base' : 'Knowledge'), ' › ', a.title),
    header(a.title, null, a.canWrite ? [
      h('button', { onclick: () => kbEditor(main, ctx, a) }, 'Edit'),
      h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete “${a.title}” and its attachments?`)) return; await api('DELETE', `/api/kb/${a.id}`); toast('Article deleted'); go(ctx.base); }) }, 'Delete')] : null),
    h('div', { class: 'kb-meta', style: 'margin:-8px 0 14px' }, kbChips(a, { main: true }), a.tags.map((x) => h('span', { class: 'chip tag' }, x)),
      h('span', { class: 'sub' }, `Written by ${a.createdBy} ${fmtDate(a.createdAt)}`, a.updatedAt !== a.createdAt ? ` · updated by ${a.updatedBy} ${ago(a.updatedAt)}` : ''),
      h('span', { class: 'kb-views', title: 'How many times it has been read (each person counts once per 30 minutes)' }, `👁 ${a.views.toLocaleString()} read${a.views === 1 ? '' : 's'}`)),
    h('div', { class: 'card kb-body' }, a.body ? mdView(a.body) : h('div', { class: 'sub' }, 'No text — see the attachments.')),
    (images.length + others.length || a.canWrite) ? h('div', { class: 'card' },
      h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:10px' }, h('h3', { style: 'margin:0' }, `Attachments${images.length + others.length ? ` (${images.length + others.length})` : ''}`),
        a.canWrite ? [upload, h('button', { class: 'sm', onclick: () => upload.click() }, '📎 Add files')] : null),
      images.length ? h('div', { class: 'kb-images' }, images.map((f) => h('figure', { class: 'kb-img' },
        h('a', { href: fileUrl(f, true), target: '_blank', rel: 'noopener', title: 'Open full size' }, h('img', { src: fileUrl(f, true), alt: f.name, loading: 'lazy' })),
        h('figcaption', {}, h('a', { href: fileUrl(f), download: f.name }, f.name), h('span', { class: 'sub' }, ` ${fmtBytes(f.size)}`),
          a.canWrite ? h('button', { class: 'att-x', title: 'Remove', onclick: delFile(f) }, '×') : null)))) : null,
      others.length ? h('div', { class: 'att-list' }, others.map((f) => h('span', { class: 'att' },
        h('a', { href: fileUrl(f), download: f.name, style: 'color:inherit;text-decoration:none' }, `${kbFileIcon(f.name)} ${f.name}`), h('span', { class: 'sub' }, fmtBytes(f.size)),
        a.canWrite ? h('button', { class: 'att-x', title: 'Remove', onclick: delFile(f) }, '×') : h('span', { style: 'width:6px' })))) : null,
      !(images.length + others.length) ? h('div', { class: 'sub' }, 'PDFs, spreadsheets and other files up to 25 MB each. Pictures can go straight into the article text: paste or drag them in while editing.') : null) : null);
}
const kbFileIcon = (name) => (/\.pdf$/i.test(name) ? '📕' : /\.(xlsx?|csv|ods)$/i.test(name) ? '📊' : /\.(docx?|odt|rtf|txt|md)$/i.test(name) ? '📄' : /\.(zip|7z|rar|gz)$/i.test(name) ? '🗜️' : /\.(ps1|bat|cmd|sh|reg)$/i.test(name) ? '⌨️' : '📎');
async function kbUpload(id, files) {
  const failed = [];
  for (const f of files) {
    if (f.size > 25 * 1024 * 1024) { failed.push(`${f.name} is over 25 MB`); continue; }
    try { await api('POST', `/api/kb/${id}/files`, { name: f.name, type: f.type, data: await readB64(f) }); } catch (e) { failed.push(`${f.name}: ${e.message}`); }
  }
  return failed;
}
async function kbEditor(main, ctx, a) {
  const cats = (await api('GET', '/api/kb').catch(() => ({ categories: [] }))).categories;
  const err = h('div');
  const title = h('input', { type: 'text', value: a?.title || '', placeholder: 'e.g. Connect to the office VPN', maxlength: 200 });
  const defScope = a ? a.tenantId || '' : ctx.main ? (kbUI.scope !== 'all' && kbUI.scope !== 'global' ? kbUI.scope : '') : ctx.tenant.id;
  const who = kindChooser(a ? a.kind : ctx.main ? 'sbs' : 'customer', defScope, { hints: { sbs: 'Your technicians only', customer: 'One customer\'s users (and your technicians)', everyone: 'Every customer\'s users (and your technicians)' } });
  const category = h('input', { type: 'text', value: a?.category || '', list: 'kb-cats', placeholder: 'e.g. Networking', maxlength: 60 });
  const tags = h('input', { type: 'text', value: a?.tags.join(', ') || '', placeholder: 'comma separated, e.g. vpn, fortinet' });
  const ed = richEditor('Write the article: steps, settings, links… Paste or drag screenshots straight in.', { headings: true, images: true, value: a?.body || '' });
  const picker = filePicker(25, '📎 Attach pictures, PDFs, spreadsheets…');
  const save = action(async () => {
    const body = { title: title.value, kind: who.kind(), tenantId: who.tenantId(), category: category.value, tags: tags.value, body: ed.value() };
    const out = a ? await api('PATCH', `/api/kb/${a.id}`, body) : await api('POST', '/api/kb', body);
    // Pictures pasted into the text: upload each, then point the article at it.
    const pics = ed.pendingImages();
    if (pics.length) {
      let text = body.body;
      for (const [n, f] of pics) {
        const r = await api('POST', `/api/kb/${out.id}/files`, { name: f.name && f.name !== 'image.png' ? f.name : `screenshot-${n + 1}.png`, type: f.type, data: await readB64(f) });
        text = text.split(`](pending:${n})`).join(`](/api/kb/files/${r.id}?inline=1)`);
        for (const img of ed.ed.querySelectorAll(`img[data-pending="${n}"]`)) { img.removeAttribute('data-pending'); img.dataset.kbf = r.id; }
      }
      text = text.replace(/\n?!\[[^\]]*\]\(pending:\d+\)\n?/g, '\n');
      await api('PATCH', `/api/kb/${out.id}`, { body: text });
    }
    const failed = await kbUpload(out.id, picker.files);
    if (failed.length) toast(`Saved, but some files were not attached: ${failed.join('; ')}`); else toast('Article saved');
    if (a && state.routeArg === a.id) render(); else go(`${ctx.base}/${out.id}`);
  }, err);
  main.replaceChildren(
    h('div', { class: 'cf-crumb' }, h('a', { href: ctx.base }, ctx.main ? 'Knowledge Base' : 'Knowledge'), ' › ', a ? a.title : 'New article'),
    header(a ? 'Edit article' : 'New article', null, h('button', { onclick: () => (a ? render() : go(ctx.base)) }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save')),
    h('div', { class: 'card' }, err,
      h('div', { class: 'field' }, h('label', {}, 'Title'), title),
      h('div', { class: 'field' }, h('label', {}, 'Who can read it'), who.el),
      h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Category'), category, h('datalist', { id: 'kb-cats' }, cats.map((c) => h('option', { value: c })))), h('div', { class: 'field' }, h('label', {}, 'Tags'), tags)),
      h('div', { class: 'field' }, h('label', {}, 'Article'), ed.el),
      a?.files.length ? h('div', { class: 'sub', style: 'margin-bottom:6px' }, `${a.files.length} file(s) already attached — manage them on the article page.`) : null,
      picker.el,
      h('div', { class: 'row', style: 'margin-top:14px' }, h('button', { class: 'primary', onclick: save }, 'Save article'))));
  setTimeout(() => (a ? ed.ed : title).focus(), 0);
}

// ---------- password vault ----------
// Technicians only. Unlock with your own password; secrets come from the server one at a time and every reveal is logged.
const vaultUI = { q: '', scope: 'all', folder: '', flag: '', onlyThis: false, show: {} };
const VAULT_KINDS = { login: ['Login', '🔑'], server: ['Server / device', '🖥️'], wifi: ['Wi-Fi', '📶'], license: ['License key', '🎫'], note: ['Secure note', '📝'] };
const STRENGTH = [['Very weak', 'bad'], ['Weak', 'bad'], ['Fair', 'warn'], ['Good', 'ok'], ['Strong', 'ok']];
function vaultMainPage(main, t) { return vaultPage(main, t, { main: true }); }
function vaultCustomerPage(main, t) { return vaultPage(main, t, { main: false, tenant: t }); }

async function vaultPage(main, t, ctx) {
  const st = await api('GET', '/api/vault/status');
  if (!st.unlocked) return vaultUnlock(main, ctx);
  const params = new URLSearchParams();
  if (ctx.main) params.set('scope', vaultUI.scope);
  else { params.set('scope', ctx.tenant.id); if (!vaultUI.onlyThis) params.set('include', 'global'); }
  for (const k of ['q', 'folder', 'flag']) if (vaultUI[k]) params.set(k, vaultUI[k]);
  const d = await api('GET', `/api/vault?${params}`);
  const defScope = ctx.main ? (!['all', 'global'].includes(vaultUI.scope) ? vaultUI.scope : '') : ctx.tenant.id;
  main.append(header(ctx.main ? 'Password Vault' : 'Passwords',
    ctx.main ? 'Encrypted credentials for every customer and for SBS. Every view and copy is logged.' : `${ctx.tenant.name}’s credentials, plus the global ones. Technicians only.`,
    h('button', { onclick: () => vaultLogModal(ctx) }, 'Access log'),
    h('button', { onclick: () => vaultImportModal(defScope) }, 'Import'),
    st.canExport ? h('button', { onclick: () => vaultExportModal(ctx) }, 'Export') : null,
    h('button', { title: 'Lock the vault now', onclick: action(async () => { await api('POST', '/api/vault/lock'); render(); }) }, '🔒 Lock'),
    h('button', { class: 'primary', onclick: () => vaultEditModal(null, defScope, d.folders) }, '+ Add item')));
  const q = h('input', { type: 'search', placeholder: 'Search names, usernames, addresses, folders', value: vaultUI.q, style: 'max-width:320px' });
  let timer;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { vaultUI.q = q.value.trim(); render(); }, 300); });
  const sel = (key, opts) => h('select', { style: 'width:auto', onchange: (e) => { vaultUI[key] = e.target.value; render(); } }, opts.map(([v, l]) => h('option', { value: v, selected: vaultUI[key] === v }, l)));
  main.append(h('div', { class: 'row kb-filters' }, q,
    ctx.main ? sel('scope', [['all', 'Global and all customers'], ['global', 'Global only'], ...kbCustomers().map((c) => [c.id, c.name])]) : null,
    sel('folder', [['', 'All folders'], ...[...new Set([...d.folders, vaultUI.folder].filter(Boolean))].map((f) => [f, f])]),
    sel('flag', [['', 'All items'], ['weak', 'Weak passwords'], ['reused', 'Reused passwords'], ['old', 'Not changed in a year']]),
    !ctx.main ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: vaultUI.onlyThis, onchange: (e) => { vaultUI.onlyThis = e.target.checked; render(); } }), ` Only ${ctx.tenant.name}`) : null));
  if (vaultUI.q) setTimeout(() => { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 0);
  if (!d.items.length) {
    main.append(h('div', { class: 'card empty' }, vaultUI.q || vaultUI.folder || vaultUI.flag ? 'Nothing matches.' : 'The vault is empty. Add an item, or import a LastPass export (CSV).'));
    return;
  }
  main.append(h('div', { class: 'tablewrap' }, h('table', { class: 'vault-table' },
    h('thead', {}, h('tr', {}, ['Name', ctx.main ? 'Customer' : null, 'Username', 'Password', '2FA', 'Folder', ''].filter((x) => x !== null).map((x) => h('th', {}, x)))),
    h('tbody', {}, d.items.map((it) => vaultRow(it, ctx, d.folders))))));
}

function vaultUnlock(main, ctx) {
  const err = h('div');
  const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your SBS Beacon password' });
  const go2 = action(async () => { await api('POST', '/api/vault/unlock', { password: pw.value }); render(); }, err);
  pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') go2(); });
  main.append(header(ctx.main ? 'Password Vault' : 'Passwords'),
    h('div', { class: 'card vault-lock' },
      h('div', { class: 'vault-lock-ico' }, '🔒'),
      h('h2', {}, 'The vault is locked'),
      h('p', { class: 'sub' }, `Enter your password (${state.me.user.email}) to unlock it. It locks again after 30 minutes without use.`),
      err, h('div', { class: 'row', style: 'justify-content:center' }, pw, h('button', { class: 'primary', onclick: go2 }, 'Unlock'))));
  setTimeout(() => pw.focus(), 0);
}

async function vaultSecret(it, field, why = 'reveal') { return api('POST', `/api/vault/${it.id}/secret`, { field, why }); }
async function vaultCopy(text, what) {
  try { await navigator.clipboard.writeText(text); toast(`${what} copied`); } catch { toast('Could not copy — your browser blocked the clipboard'); }
}
const copyBtn = (title, fn) => h('button', { class: 'vbtn', title, onclick: action(fn) }, '⧉');
function hostOf(url) { try { return new URL(/^\w+:\/\//.test(url) ? url : `https://${url}`).host; } catch { return url; } }
function safeHref(url) { if (!url) return null; const u = /^\w+:\/\//.test(url) ? url : `https://${url}`; return /^(https?|ftp|ssh|rdp):/i.test(u) ? u : null; }

function vaultRow(it, ctx, folders) {
  const [kindLabel, kindIco] = VAULT_KINDS[it.kind] || VAULT_KINDS.login;
  const pwCell = h('span', { class: 'mono vault-pw' }, it.hasPassword ? '••••••••••' : h('span', { class: 'sub' }, '—'));
  let shown = false;
  const eye = it.hasPassword ? h('button', { class: 'vbtn', title: 'Show password', onclick: action(async () => {
    if (shown) { pwCell.textContent = '••••••••••'; shown = false; eye.textContent = '👁'; return; }
    const { value } = await vaultSecret(it, 'password');
    pwCell.textContent = value; shown = true; eye.textContent = '🙈';
    setTimeout(() => { if (shown) { pwCell.textContent = '••••••••••'; shown = false; eye.textContent = '👁'; } }, 30_000);
  }) }, '👁') : null;
  const codeCell = h('span');
  if (it.hasTotp) codeCell.append(h('button', { class: 'sm', title: 'Show the current one-time code', onclick: action(() => vaultShowCode(it, codeCell)) }, 'Code'));
  const health = [
    it.strength != null && it.strength <= 1 ? h('span', { class: 'chip bad', title: 'Weak password' }, 'weak') : null,
    it.reused ? h('span', { class: 'chip warn', title: 'The same password is used on another item' }, 'reused') : null,
    it.old ? h('span', { class: 'chip warn', title: 'Not changed in over a year' }, 'old') : null,
  ];
  const href = safeHref(it.url);
  return h('tr', {},
    h('td', {}, h('div', { class: 'vault-name' }, h('span', { class: 'vault-kind', title: kindLabel }, kindIco),
      h('div', {}, h('a', { href: '#', class: 'name', onclick: (e) => { e.preventDefault(); vaultViewModal(it, ctx, folders); } }, it.name),
        it.url ? h('div', { class: 'sub' }, href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, hostOf(it.url)) : it.url) : null,
        h('div', {}, !ctx.main && !it.tenantId ? h('span', { class: 'chip' }, 'Global') : null, health)))),
    ctx.main ? h('td', {}, it.tenantId ? it.customer : h('span', { class: 'chip' }, 'Global')) : null,
    h('td', {}, it.username ? h('span', { class: 'vault-user' }, h('span', { class: 'mono' }, it.username), copyBtn('Copy username', () => vaultCopy(it.username, 'Username'))) : h('span', { class: 'sub' }, '—')),
    h('td', {}, h('span', { class: 'vault-user' }, pwCell, eye, it.hasPassword ? copyBtn('Copy password', async () => vaultCopy((await vaultSecret(it, 'password', 'copy')).value, 'Password')) : null)),
    h('td', {}, codeCell),
    h('td', { class: 'sub' }, it.folder || '—'),
    h('td', { style: 'text-align:right;white-space:nowrap' }, h('button', { class: 'sm', onclick: () => vaultViewModal(it, ctx, folders) }, 'Open'), ' ', h('button', { class: 'sm', onclick: () => vaultEditModal(it, null, folders) }, 'Edit')));
}

async function vaultShowCode(it, cell) {
  const c = await vaultSecret(it, 'totp');
  const code = h('b', { class: 'mono vault-code', title: 'Click to copy', onclick: () => vaultCopy(c.code, 'Code') }, `${c.code.slice(0, Math.ceil(c.code.length / 2))} ${c.code.slice(Math.ceil(c.code.length / 2))}`);
  const left = h('span', { class: 'sub' });
  cell.replaceChildren(code, ' ', left);
  let r = c.remaining;
  const tick = () => { left.textContent = `${r}s`; };
  tick();
  const iv = setInterval(() => { if (!cell.isConnected) return clearInterval(iv); r--; if (r <= 0) { clearInterval(iv); vaultShowCode(it, cell).catch(() => cell.replaceChildren()); } else tick(); }, 1000);
}

// One item: every field, with reveal / copy, its password history and who looked at it.
async function vaultViewModal(it, ctx, folders) {
  const [kindLabel] = VAULT_KINDS[it.kind] || VAULT_KINDS.login;
  const secretRow = (label, field, multiline) => {
    const box = h(multiline ? 'pre' : 'span', { class: `mono ${multiline ? 'vault-notes' : ''}` }, '••••••••');
    let open = false;
    return h('div', { class: 'vault-field' }, h('label', {}, label), h('div', { class: 'vault-user' }, box,
      h('button', { class: 'vbtn', title: 'Show', onclick: action(async (e) => { if (open) { box.textContent = '••••••••'; open = false; return; } box.textContent = (await vaultSecret(it, field)).value; open = true; }) }, '👁'),
      copyBtn(`Copy ${label.toLowerCase()}`, async () => vaultCopy((await vaultSecret(it, field, 'copy')).value, label))));
  };
  const plainRow = (label, v, copy) => v ? h('div', { class: 'vault-field' }, h('label', {}, label), h('div', { class: 'vault-user' }, h('span', { class: 'mono' }, v), copy ? copyBtn(`Copy ${label.toLowerCase()}`, () => vaultCopy(v, label)) : null)) : null;
  const codeCell = h('span');
  const hist = h('div');
  const logBox = h('div');
  const href = safeHref(it.url);
  openModal(it.name,
    h('div', { class: 'kb-meta', style: 'margin-bottom:12px' }, h('span', { class: 'chip' }, kindLabel), it.tenantId ? h('span', { class: 'chip accent' }, it.customer) : h('span', { class: 'chip' }, 'Global'),
      it.folder ? h('span', { class: 'chip' }, it.folder) : null, it.tags.map((x) => h('span', { class: 'chip tag' }, x)),
      it.strength != null ? h('span', { class: `chip ${STRENGTH[it.strength][1]}` }, `${STRENGTH[it.strength][0]} password`) : null,
      it.reused ? h('span', { class: 'chip warn' }, 'reused') : null, it.old ? h('span', { class: 'chip warn' }, 'not changed in a year') : null),
    it.url ? h('div', { class: 'vault-field' }, h('label', {}, 'Address'), h('div', { class: 'vault-user' }, href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, it.url) : h('span', { class: 'mono' }, it.url), copyBtn('Copy address', () => vaultCopy(it.url, 'Address')))) : null,
    plainRow('Username', it.username, true),
    it.hasPassword ? secretRow('Password', 'password') : null,
    it.hasTotp ? h('div', { class: 'vault-field' }, h('label', {}, 'One-time code'), codeCell) : null,
    it.hasNotes ? secretRow('Notes', 'notes', true) : null,
    h('div', { class: 'sub', style: 'margin-top:10px' }, `Added by ${it.createdBy} ${fmtDate(it.createdAt)} · updated by ${it.updatedBy} ${ago(it.updatedAt)}`, it.hasPassword ? ` · password changed ${ago(it.pwChangedAt)}` : ''),
    hist, logBox,
    h('div', { class: 'row', style: 'margin-top:14px' },
      h('button', { class: 'primary', onclick: () => vaultEditModal(it, null, folders) }, 'Edit'),
      h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete “${it.name}” from the vault? This can’t be undone.`)) return; await api('DELETE', `/api/vault/${it.id}`); closeModal(); toast('Deleted'); render(); }) }, 'Delete')));
  if (it.hasTotp) codeCell.append(h('button', { class: 'sm', onclick: action(() => vaultShowCode(it, codeCell)) }, 'Show code'));
  if (it.history) {
    const { history } = await api('GET', `/api/vault/${it.id}/history`);
    hist.append(h('h3', { style: 'margin-top:16px' }, 'Previous passwords'), h('div', { class: 'vault-hist' }, history.map((x) => {
      const box = h('span', { class: 'mono' }, '••••••••');
      return h('div', { class: 'vault-user' }, h('span', { class: 'sub', style: 'min-width:190px' }, `Replaced ${fmtDate(x.at)} by ${x.by}`), box,
        h('button', { class: 'vbtn', title: 'Show', onclick: action(async () => { box.textContent = (await api('POST', `/api/vault/${it.id}/history/${x.id}`)).value; }) }, '👁'));
    })));
  }
  const { log } = await api('GET', `/api/vault/log?item=${it.id}`);
  logBox.append(h('h3', { style: 'margin-top:16px' }, 'Recent activity'), h('div', { class: 'vault-hist' }, log.slice(0, 8).map((l) => h('div', { class: 'sub' }, `${fmtDate(l.at)} · ${l.actor} · ${vaultAction(l)}`))));
}
const vaultAction = (l) => ({ reveal: `viewed ${l.field}`, copy: `copied ${l.field}`, change: `changed ${l.field}`, edit: 'edited', create: 'added', delete: 'deleted', import: 'imported', unlock: 'unlocked the vault', unlock_failed: 'wrong vault password', export: 'exported', export_failed: 'export: wrong password' }[l.action] || l.action);

function genPassword({ length = 20, upper = true, lower = true, digits = true, symbols = true, simple = true }) {
  const sets = [lower && 'abcdefghijkmnpqrstuvwxyz' + (simple ? '' : 'lo'), upper && 'ABCDEFGHJKLMNPQRSTUVWXYZ' + (simple ? '' : 'IO'), digits && '23456789' + (simple ? '' : '01'), symbols && '!@#$%^&*-_=+?'].filter(Boolean);
  if (!sets.length) return '';
  const all = sets.join(''), rnd = (n) => { const a = new Uint32Array(1); for (;;) { crypto.getRandomValues(a); if (a[0] < Math.floor(2 ** 32 / n) * n) return a[0] % n; } };
  const out = sets.map((s) => s[rnd(s.length)]); // at least one of each kind
  while (out.length < length) out.push(all[rnd(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = rnd(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}
function pwScore(pw) { // same rules as the server, for the meter while typing
  if (!pw) return null;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  let s = pw.length >= 16 ? 3 : pw.length >= 12 ? 2 : pw.length >= 9 ? 1 : 0;
  if (classes >= 3) s++;
  if (classes <= 1 && pw.length < 20) s--;
  if (/^(password|passw0rd|letmein|welcome|admin|qwerty|abc123|iloveyou|monkey|dragon|123456|111111|changeme|summer|winter|spring|fall)/i.test(pw) || /^(.)\1+$/.test(pw) || /^\d+$/.test(pw)) s = 0;
  return Math.max(0, Math.min(4, s));
}

function vaultEditModal(it, defScope, folders = []) {
  const err = h('div');
  const dirty = new Set();
  const track = (el, key) => { el.addEventListener('input', () => dirty.add(key)); return el; };
  const kind = h('select', {}, Object.entries(VAULT_KINDS).map(([k, [l, i]]) => h('option', { value: k, selected: (it?.kind || 'login') === k }, `${i} ${l}`)));
  const name = h('input', { type: 'text', value: it?.name || '', placeholder: 'e.g. Acme firewall admin', maxlength: 200 });
  const scopeSel = h('select', {}, h('option', { value: '' }, 'Global (SBS)'), kbCustomers().map((c) => h('option', { value: c.id, selected: (it ? it.tenantId || '' : defScope) === c.id }, c.name)));
  const folder = h('input', { type: 'text', value: it?.folder || '', list: 'vault-folders', placeholder: 'e.g. Network', maxlength: 80 });
  const url = h('input', { type: 'text', value: it?.url || '', placeholder: 'https://… or an IP address' });
  const username = h('input', { type: 'text', value: it?.username || '', autocomplete: 'off' });
  const pw = track(h('input', { type: 'password', autocomplete: 'new-password', placeholder: it?.hasPassword ? '(unchanged — type to replace)' : '' }), 'password');
  const meter = h('div', { class: 'pw-meter' }, h('i'), h('span', { class: 'sub' }));
  const drawMeter = () => { const s = pwScore(pw.value); meter.firstChild.style.width = s == null ? '0' : `${(s + 1) * 32}px`; meter.firstChild.className = s == null ? '' : STRENGTH[s][1]; meter.lastChild.textContent = s == null ? '' : STRENGTH[s][0]; };
  pw.addEventListener('input', drawMeter);
  const eye = h('button', { type: 'button', class: 'vbtn', title: 'Show / hide', onclick: () => { pw.type = pw.type === 'password' ? 'text' : 'password'; } }, '👁');
  const loadBtn = (label, field, el) => it && it[{ password: 'hasPassword', notes: 'hasNotes', totpKey: 'hasTotp' }[field]]
    ? h('button', { type: 'button', class: 'linkbtn', onclick: action(async () => { el.value = (await vaultSecret(it, field)).value; if (el.type === 'password') el.type = 'text'; dirty.add(field === 'totpKey' ? 'totp' : field); drawMeter(); }) }, label) : null;
  const gen = { length: 20, upper: true, lower: true, digits: true, symbols: true, simple: true };
  const genBox = h('div', { class: 'vault-gen', style: 'display:none' });
  const drawGen = () => {
    const len = h('input', { type: 'range', min: 8, max: 64, value: gen.length });
    const lenLab = h('b', {}, String(gen.length));
    len.addEventListener('input', () => { gen.length = +len.value; lenLab.textContent = len.value; make(); });
    const cb = (k, l) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: gen[k], onchange: (e) => { gen[k] = e.target.checked; make(); } }), ` ${l}`);
    genBox.replaceChildren(h('div', { class: 'row' }, 'Length ', len, lenLab), h('div', { class: 'row' }, cb('upper', 'A–Z'), cb('lower', 'a–z'), cb('digits', '0–9'), cb('symbols', '!@#$'), cb('simple', 'No look-alikes (0/O, 1/l)')));
  };
  const make = () => { pw.value = genPassword(gen); pw.type = 'text'; dirty.add('password'); drawMeter(); };
  const genBtn = h('button', { type: 'button', class: 'sm', onclick: () => { if (genBox.style.display === 'none') { drawGen(); genBox.style.display = ''; } make(); } }, '⚄ Generate');
  const totpIn = track(h('input', { type: 'text', autocomplete: 'off', placeholder: it?.hasTotp ? '(unchanged — paste a new key to replace)' : 'Key or otpauth:// link from the site’s 2FA setup' }), 'totp');
  const notes = track(h('textarea', { rows: 4, placeholder: it?.hasNotes ? '(unchanged — type to replace)' : 'Serial numbers, recovery codes, PINs… (encrypted)' }), 'notes');
  const tags = h('input', { type: 'text', value: it?.tags.join(', ') || '', placeholder: 'comma separated' });
  const save = action(async () => {
    const body = { kind: kind.value, name: name.value, tenantId: scopeSel.value || null, folder: folder.value, url: url.value, username: username.value, tags: tags.value };
    if (dirty.has('password')) body.password = pw.value;
    if (dirty.has('totp')) body.totp = totpIn.value;
    if (dirty.has('notes')) body.notes = notes.value;
    if (it) await api('PATCH', `/api/vault/${it.id}`, body); else await api('POST', '/api/vault', body);
    closeModal(); toast('Saved'); render();
  }, err);
  openModal(it ? `Edit ${it.name}` : 'Add to the vault', err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Type'), kind)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Vault'), scopeSel), h('div', { class: 'field' }, h('label', {}, 'Folder'), folder, h('datalist', { id: 'vault-folders' }, folders.map((f) => h('option', { value: f }))))),
    h('div', { class: 'field' }, h('label', {}, 'Address (URL or IP)'), url),
    h('div', { class: 'field' }, h('label', {}, 'Username'), username),
    h('div', { class: 'field' }, h('label', {}, 'Password ', loadBtn('show current', 'password', pw)), h('div', { class: 'row', style: 'flex-wrap:nowrap' }, pw, eye, genBtn), meter, genBox),
    h('div', { class: 'field' }, h('label', {}, 'One-time code (2FA) key ', loadBtn('show current', 'totpKey', totpIn)), totpIn),
    h('div', { class: 'field' }, h('label', {}, 'Secure notes ', loadBtn('show current', 'notes', notes)), notes),
    h('div', { class: 'field' }, h('label', {}, 'Tags'), tags),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Save'), h('button', { onclick: closeModal }, 'Cancel'),
      it ? h('button', { class: 'danger', style: 'margin-left:auto', onclick: action(async () => { if (!confirm(`Delete “${it.name}” from the vault? This can’t be undone.`)) return; await api('DELETE', `/api/vault/${it.id}`); closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : null));
  setTimeout(() => name.focus(), 0);
}

async function vaultLogModal(ctx) {
  const scope = ctx.main ? vaultUI.scope : ctx.tenant.id;
  const { log } = await api('GET', `/api/vault/log?scope=${encodeURIComponent(scope)}`);
  openModal('Vault access log',
    h('p', { class: 'sub' }, 'Every unlock, view, copy, change and delete. Kept even after an item is deleted.'),
    log.length ? h('div', { class: 'tablewrap', style: 'max-height:60vh;overflow:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, ['When', 'Who', 'What', 'Item', 'From'].map((x) => h('th', {}, x)))),
      h('tbody', {}, log.map((l) => h('tr', {}, h('td', { class: 'sub', style: 'white-space:nowrap' }, fmtDate(l.at)), h('td', {}, l.actor),
        h('td', {}, /_failed$/.test(l.action) ? h('span', { class: 'chip bad' }, vaultAction(l)) : l.action === 'export' ? h('span', { class: 'chip warn' }, vaultAction(l)) : vaultAction(l)),
        h('td', {}, l.item || '—', l.customer ? h('div', { class: 'sub' }, l.customer) : null), h('td', { class: 'sub mono' }, l.ip)))))) : h('div', { class: 'empty' }, 'Nothing yet.'));
  modal.classList.add('wide');
  modal.addEventListener('close', () => modal.classList.remove('wide'), { once: true });
}

// LastPass: Account settings → Advanced → Export → LastPass CSV file. Parsed here; only the rows are sent.
function parseCsv(text) {
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((x) => x !== ''));
}
function vaultImportModal(defScope) {
  const err = h('div');
  const file = h('input', { type: 'file', accept: '.csv,text/csv' });
  const scopeSel = h('select', {}, h('option', { value: '' }, 'Global (SBS)'), kbCustomers().map((c) => h('option', { value: c.id, selected: defScope === c.id }, c.name)));
  const info = h('div', { class: 'sub' });
  let items = [];
  file.addEventListener('change', action(async () => {
    items = [];
    const f = file.files[0];
    if (!f) return;
    const rows = parseCsv(await f.text());
    const head = (rows.shift() || []).map((x) => x.trim().toLowerCase());
    const col = (...names) => names.map((n) => head.indexOf(n)).find((i) => i >= 0);
    const c = { url: col('url', 'website', 'login_uri'), username: col('username', 'login_username', 'user name', 'login'), password: col('password', 'login_password'), totp: col('totp', 'login_totp', 'otpauth'),
      notes: col('extra', 'notes', 'note'), name: col('name', 'title'), folder: col('grouping', 'folder', 'group'), kind: col('type') };
    if (c.name == null && c.url == null) { info.textContent = 'That file has no name or url column — is it a LastPass CSV export?'; return; }
    const get = (r, k) => (c[k] == null ? '' : r[c[k]] || '');
    items = rows.map((r) => ({ url: get(r, 'url'), username: get(r, 'username'), password: get(r, 'password'), totp: get(r, 'totp'), notes: get(r, 'notes'), name: get(r, 'name'), folder: get(r, 'folder'), kind: get(r, 'kind') }));
    info.textContent = `${items.length} item${items.length === 1 ? '' : 's'} found. Folders: ${[...new Set(items.map((x) => x.folder).filter(Boolean))].slice(0, 8).join(', ') || 'none'}.`;
  }, err));
  openModal('Import passwords', err,
    h('p', {}, 'In LastPass: ', h('b', {}, 'Account Options → Advanced → Export → LastPass CSV File'), '. Other managers’ CSV exports with url, username, password and name columns work too.'),
    h('div', { class: 'field' }, h('label', {}, 'CSV file'), file, info),
    h('div', { class: 'field' }, h('label', {}, 'Import into'), scopeSel),
    h('div', { class: 'secret' }, 'Delete the CSV file after importing — it holds every password in plain text.'),
    h('div', { class: 'row', style: 'margin-top:10px' }, h('button', { class: 'primary', onclick: action(async () => {
      if (!items.length) throw new Error('choose a CSV file first');
      const r = await api('POST', '/api/vault/import', { tenantId: scopeSel.value || null, items });
      closeModal(); toast(`Imported ${r.added} item${r.added === 1 ? '' : 's'}${r.skipped.length ? ` (${r.skipped.length} with problems)` : ''}`);
      if (r.skipped.length) setTimeout(() => alertList('Some items need a look', r.skipped), 50);
      render();
    }, err) }, 'Import')));
}
function vaultExportModal(ctx) {
  const err = h('div');
  const scopeSel = h('select', {}, ctx.main ? [h('option', { value: 'all', selected: vaultUI.scope === 'all' }, 'Everything (global and every customer)'), h('option', { value: 'global', selected: vaultUI.scope === 'global' }, 'Global only')] : null,
    kbCustomers().map((c) => h('option', { value: c.id, selected: (ctx.main ? vaultUI.scope : ctx.tenant.id) === c.id }, c.name)));
  const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your SBS Beacon password' });
  const run = action(async () => {
    const res = await fetch('/api/vault/export', { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify({ scope: scopeSel.value, password: pw.value }) });
    if (res.status === 423) { closeModal(); render(); return; }
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `export failed (${res.status})`);
    const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || 'vault.csv';
    const url = URL.createObjectURL(await res.blob());
    const a = h('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    closeModal(); toast('Exported — keep that file somewhere safe');
  }, err);
  pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
  openModal('Export passwords', err,
    h('div', { class: 'secret' }, h('b', {}, 'The file holds every password, note and 2FA key in plain text. '), 'Store it encrypted (or delete it when you’re done). The export is recorded in the access log and audit log.'),
    h('div', { class: 'field', style: 'margin-top:10px' }, h('label', {}, 'What to export'), scopeSel),
    h('div', { class: 'field' }, h('label', {}, 'Confirm with your password'), pw),
    h('p', { class: 'sub' }, 'LastPass CSV format (plus customer and type columns), so it imports into LastPass, Bitwarden, 1Password or back into this vault.'),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: run }, 'Export CSV'), h('button', { onclick: closeModal }, 'Cancel')));
  setTimeout(() => pw.focus(), 0);
}
function alertList(title, lines) { openModal(title, h('ul', {}, lines.slice(0, 100).map((l) => h('li', {}, l)))); }

// ---------- assets & inventory ----------
// One page for everything (the provider's menu) and each customer's Assets tab. The provider's own assets are its stock.
const assetUI = { q: '', scope: 'all', type: '', status: '', folder: '', warranty: '', group: '', sel: new Set() };
const ASSET_STATUS = { in_stock: ['In stock', 'ok'], ordered: ['Ordered', 'accent'], in_use: ['In use', 'accent'], assigned: ['Assigned', 'accent'], in_repair: ['In repair', 'warn'], retired: ['Retired', ''], disposed: ['Disposed', ''] };
const assetOrgs = () => { const prov = state.me.provider?.id; const all = state.me.tenants.slice().sort((a, b) => a.name.localeCompare(b.name)); return [...all.filter((x) => x.id === prov), ...all.filter((x) => x.id !== prov)]; };
const fmtMoney = (n) => (n == null ? '' : new Intl.NumberFormat(undefined, { style: 'currency', currency: 'USD' }).format(n));
const fmtDay = (d) => (d ? new Date(`${d}T12:00:00`).toLocaleDateString() : '');
function warrantyCell(d) {
  if (!d) return h('span', { class: 'sub' }, '—');
  const today = new Date().toISOString().slice(0, 10), soon = new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
  if (d < today) return h('span', { class: 'chip bad', title: 'Warranty expired' }, fmtDay(d));
  if (d <= soon) return h('span', { class: 'chip warn', title: 'Warranty ends within 30 days' }, fmtDay(d));
  return fmtDay(d);
}

async function assetsPage(main, t) {
  const isMain = t.id === state.me.provider?.id;
  const base = `#/t/${t.id}/assets`;
  if (state.routeArg) return assetDetail(main, t, state.routeArg, base, isMain);
  const params = new URLSearchParams({ scope: isMain ? assetUI.scope : t.id });
  for (const k of ['q', 'type', 'status', 'folder', 'warranty']) if (assetUI[k]) params.set(k, assetUI[k]);
  const d = await api('GET', `/api/assets?${params}`);
  const ids = new Set(d.items.map((a) => a.id));
  for (const id of [...assetUI.sel]) if (!ids.has(id)) assetUI.sel.delete(id);
  main.append(header(isMain ? 'Assets' : 'Assets', isMain ? 'Hardware, cables, licenses and stock for every customer. Your own organization’s assets are your inventory.' : `${t.name}’s hardware and other assets.`,
    h('button', { onclick: () => assetSettingsModal(d) }, 'Types & fields'),
    h('button', { onclick: () => assetImportModal(isMain ? (assetUI.scope !== 'all' ? assetUI.scope : d.providerId) : t.id, d) }, 'Import'),
    h('a', { class: 'button', href: `/api/assets/export.csv?${params}` }, 'Export CSV'),
    h('button', { class: 'primary', onclick: () => go(`${base}/new`) }, '+ New asset')));
  const tot = d.totals;
  const stat = (n, l, cls, onclick) => h('div', { class: `stat ${cls || ''}`, style: onclick ? 'cursor:pointer' : '', onclick }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l));
  main.append(h('div', { class: 'stats assets-stats' },
    stat(tot.assets, 'Assets'),
    stat(tot.inStock, 'Items in stock', '', () => { assetUI.status = 'in_stock'; render(); }),
    stat(fmtMoney(tot.stockCost), 'Stock at purchase price'),
    stat(fmtMoney(tot.stockPrice), 'Stock at sold price'),
    stat(tot.warrantySoon, 'Warranties ending in 30 days', tot.warrantySoon ? 'warn' : '', () => { assetUI.warranty = 'soon'; render(); })));
  const q = h('input', { type: 'search', placeholder: 'Search name, serial, asset #, contact…', value: assetUI.q, style: 'max-width:280px' });
  let timer;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { assetUI.q = q.value.trim(); render(); }, 300); });
  const sel = (key, opts) => h('select', { style: 'width:auto', onchange: (e) => { assetUI[key] = e.target.value; render(); } }, opts.map(([v, l]) => h('option', { value: v, selected: assetUI[key] === v }, l)));
  main.append(h('div', { class: 'row kb-filters' }, q,
    isMain ? sel('scope', [['all', 'All customers'], ...assetOrgs().map((o) => [o.id, o.id === d.providerId ? `${o.name} (your stock)` : o.name])]) : null,
    sel('type', [['', 'All types'], ...d.types.map((x) => [x, x])]),
    sel('status', [['', 'Any status'], ...d.statuses.map((x) => [x.id, x.label])]),
    sel('folder', [['', 'All folders'], ...[...new Set([...d.folders, assetUI.folder].filter(Boolean))].map((x) => [x, x])]),
    sel('warranty', [['', 'Any warranty'], ['soon', 'Ending in 30 days'], ['expired', 'Expired']]),
    h('span', { class: 'grp' }, h('span', { class: 'sub' }, 'Group by'), sel('group', [['', 'None'], ['type', 'Asset type'], ['status', 'Status'], ['folder', 'Folder'], ...(isMain ? [['customer', 'Customer']] : [])]))));
  if (assetUI.q) setTimeout(() => { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 0);

  // Bulk actions on the selected assets.
  const bulk = async (body, what) => { const r = await api('POST', '/api/assets/bulk', { ids: [...assetUI.sel], ...body }); toast(`${r.updated} asset${r.updated === 1 ? '' : 's'} ${what}`); assetUI.sel.clear(); render(); };
  const n = assetUI.sel.size;
  main.append(h('div', { class: `row asset-bulk ${n ? 'on' : ''}` },
    h('b', {}, n ? `${n} selected` : 'Select assets to change several at once'),
    n ? [
      h('select', { style: 'width:auto', onchange: action(async (e) => { if (e.target.value) await bulk({ set: { status: e.target.value } }, 'updated'); }) }, h('option', { value: '' }, 'Set status…'), d.statuses.map((x) => h('option', { value: x.id }, x.label))),
      h('button', { class: 'sm', onclick: action(async () => { const f = prompt('Move to folder (leave empty to clear):', ''); if (f !== null) await bulk({ set: { folder: f } }, 'moved'); }) }, 'Move to folder'),
      h('select', { style: 'width:auto', onchange: action(async (e) => { if (e.target.value && confirm('Move the selected assets to this customer? Linked devices are cleared.')) await bulk({ set: { tenantId: e.target.value } }, 'moved'); else e.target.value = ''; }) },
        h('option', { value: '' }, 'Move to customer…'), assetOrgs().map((o) => h('option', { value: o.id }, o.name))),
      h('button', { class: 'sm danger', onclick: action(async () => { if (confirm(`Delete ${n} asset${n === 1 ? '' : 's'}? This can’t be undone.`)) await bulk({ delete: true }, 'deleted'); }) }, 'Delete'),
      h('button', { class: 'linkbtn', onclick: () => { assetUI.sel.clear(); render(); } }, 'Clear')] : null,
    h('span', { class: 'sub', style: 'margin-left:auto' }, `Showing ${d.items.length} of ${tot.assets}`)));

  if (!d.items.length) { main.append(h('div', { class: 'card empty' }, tot.assets ? 'No assets match.' : 'No assets yet. Add one, or import a CSV (for example your Atera asset export).')); return; }
  const cols = ['Name', 'Asset type', 'Status', 'Qty', 'Purchase price', 'Sold price', 'Purchase date', 'Warranty', isMain ? 'Customer' : null, 'Linked device'].filter(Boolean);
  // A price cell: each, and the line total underneath when there is more than one.
  const priceCell = (v, qty) => (v == null || v === '' ? h('span', { class: 'sub' }, '—')
    : h('div', { class: 'asset-money' }, fmtMoney(+v), qty > 1 ? h('div', { class: 'sub' }, `${qty} × = ${fmtMoney(+v * qty)}`) : null));
  const allBox = h('input', { type: 'checkbox', checked: d.items.every((a) => assetUI.sel.has(a.id)), onchange: (e) => { for (const a of d.items) e.target.checked ? assetUI.sel.add(a.id) : assetUI.sel.delete(a.id); render(); } });
  const row = (a) => {
    const st = h('select', { class: `asset-status ${ASSET_STATUS[a.status]?.[1] || ''}`, onchange: action(async (e) => { await api('PATCH', `/api/assets/${a.id}`, { status: e.target.value }); toast('Status changed'); render(); }) },
      d.statuses.map((x) => h('option', { value: x.id, selected: a.status === x.id }, x.label)));
    return h('tr', { class: assetUI.sel.has(a.id) ? 'selrow' : '' },
      h('td', {}, h('input', { type: 'checkbox', checked: assetUI.sel.has(a.id), onchange: (e) => { e.target.checked ? assetUI.sel.add(a.id) : assetUI.sel.delete(a.id); render(); } })),
      h('td', {}, h('a', { class: 'name', href: `${base}/${a.id}` }, a.name), h('div', { class: 'sub' }, `#${a.number}${a.serial ? ` · SN ${a.serial}` : ''}`)),
      h('td', {}, a.type), h('td', {}, st), h('td', {}, String(a.quantity)),
      h('td', {}, priceCell(a.cost, a.quantity)), h('td', {}, priceCell(a.price, a.quantity)),
      h('td', {}, a.purchaseDate ? fmtDay(a.purchaseDate) : h('span', { class: 'sub' }, '—')), h('td', {}, warrantyCell(a.warrantyDate)),
      isMain ? h('td', {}, h('a', { href: `#/t/${a.tenantId}/assets` }, a.customer), a.isProvider ? h('div', { class: 'sub' }, 'your stock') : null) : null,
      h('td', {}, a.nodeId ? h('a', { href: `#/t/${a.tenantId}/device/${a.nodeId}` }, a.nodeName) : h('span', { class: 'sub' }, '—')));
  };
  const key = { type: (a) => a.type, status: (a) => ASSET_STATUS[a.status]?.[0] || a.status, folder: (a) => a.folder || '(no folder)', customer: (a) => a.customer }[assetUI.group];
  let body;
  if (key) {
    const groups = new Map();
    for (const a of d.items) { const k = key(a); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(a); }
    body = [...groups.entries()].sort(([x], [y]) => x.localeCompare(y)).flatMap(([k, list]) => [
      h('tr', { class: 'asset-group' }, h('td', { colspan: cols.length + 1 }, k, h('span', { class: 'sub' }, ` · ${list.length}`))), ...list.map(row)]);
  } else body = d.items.map(row);
  main.append(h('div', { class: 'tablewrap' }, h('table', { class: 'asset-table' }, h('thead', {}, h('tr', {}, h('th', { style: 'width:28px' }, allBox), cols.map((c) => h('th', {}, c)))), h('tbody', {}, body))));
}

async function assetDetail(main, t, id, base, isMain) {
  const isNew = id === 'new';
  const [a, list] = await Promise.all([isNew ? null : api('GET', `/api/assets/${id}`), api('GET', `/api/assets?scope=${encodeURIComponent(t.id)}&meta=1`)]);
  const types = list.types, fieldsDef = list.fields, statuses = list.statuses;
  const tenantId0 = a ? a.tenantId : isMain ? (assetUI.scope !== 'all' ? assetUI.scope : list.providerId) : t.id;
  const err = h('div');
  const input = (v, attrs = {}) => h('input', { type: 'text', value: v ?? '', ...attrs });
  const f = {
    name: input(a?.name, { placeholder: 'e.g. (1) - CAT6 - 12\' - Cable', maxlength: 200 }),
    type: h('select', {}, [...new Set([...types, a?.type].filter(Boolean))].map((x) => h('option', { value: x, selected: (a?.type || 'Misc') === x }, x))),
    serial: input(a?.serial, { placeholder: 'Enter a serial number' }),
    status: h('select', {}, statuses.map((x) => h('option', { value: x.id, selected: (a?.status || 'in_stock') === x.id }, x.label))),
    tenantId: h('select', {}, assetOrgs().map((o) => h('option', { value: o.id, selected: tenantId0 === o.id }, o.id === list.providerId ? `${o.name} (your stock)` : o.name))),
    contact: input(a?.contactName, { list: 'asset-contacts', placeholder: 'Select or type a contact', autocomplete: 'off' }),
    folder: input(a?.folder, { list: 'asset-folders', placeholder: 'Select or type a folder' }),
    quantity: input(a?.quantity ?? 1, { type: 'number', min: 0, step: 1 }),
    purchaseDate: input(a?.purchaseDate, { type: 'date' }),
    warrantyDate: input(a?.warrantyDate, { type: 'date' }),
    cost: input(a?.cost ?? '', { type: 'number', step: '0.01', min: 0, placeholder: '0.00' }),
    price: input(a?.price ?? '', { type: 'number', step: '0.01', min: 0, placeholder: '0.00' }),
    node: h('select', {}, h('option', { value: '' }, '— none —')),
    description: h('textarea', { rows: 3, placeholder: 'Enter any additional text' }, a?.description || ''),
  };
  const contactsList = h('datalist', { id: 'asset-contacts' }), foldersList = h('datalist', { id: 'asset-folders' });
  let contacts = [];
  const loadOptions = async (tid, keepNode) => {
    const o = await api('GET', `/api/assets/options/${tid}`);
    contacts = o.contacts;
    contactsList.replaceChildren(...o.contacts.map((c) => h('option', { value: c.name }, c.email)));
    foldersList.replaceChildren(...o.folders.map((x) => h('option', { value: x })));
    f.node.replaceChildren(h('option', { value: '' }, '— none —'), ...o.nodes.map((n) => h('option', { value: n.id, selected: keepNode === n.id }, n.name)));
  };
  f.tenantId.addEventListener('change', () => loadOptions(f.tenantId.value, null).catch((e) => toast(e.message)));
  await loadOptions(tenantId0, a?.nodeId);
  const custom = Object.fromEntries(fieldsDef.map((fd) => [fd.id, input(a?.custom?.[fd.id] ?? '', fd.type === 'date' ? { type: 'date' } : fd.type === 'number' || fd.type === 'money' ? { type: 'number', step: fd.type === 'money' ? '0.01' : 'any' } : {})]));
  const field = (label, el, req) => h('div', { class: 'field' }, h('label', {}, label, req ? h('span', { class: 'req' }, ' *') : null), el);
  const save = action(async () => {
    const c = contacts.find((x) => x.name === f.contact.value.trim());
    const body = { name: f.name.value, type: f.type.value, serial: f.serial.value, status: f.status.value, tenantId: f.tenantId.value, contactName: f.contact.value, contactEmail: c ? c.email : (a && a.contactName === f.contact.value ? a.contactEmail : ''),
      folder: f.folder.value, quantity: Number(f.quantity.value || 0), purchaseDate: f.purchaseDate.value, warrantyDate: f.warrantyDate.value, cost: f.cost.value, price: f.price.value, nodeId: f.node.value || null, description: f.description.value,
      custom: Object.fromEntries(Object.entries(custom).map(([k, el]) => [k, el.value])) };
    const out = isNew ? await api('POST', '/api/assets', body) : await api('PATCH', `/api/assets/${a.id}`, body);
    toast('Saved');
    if (isNew) go(`${base}/${out.id}`); else render();
  }, err);
  main.append(
    h('div', { class: 'asset-head' }, h('a', { href: base, class: 'asset-back', title: 'Back to assets' }, '←'),
      h('div', {}, h('h1', {}, isNew ? 'New asset' : a.name), !isNew ? h('div', { class: 'sub' }, `Asset #${a.number} · Created ${ago(a.createdAt)} by ${a.createdBy} | Last modified ${ago(a.updatedAt)} by ${a.updatedBy}`) : null),
      h('div', { class: 'row', style: 'margin-left:auto' },
        !isNew ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete ${a.name}?`)) return; await api('DELETE', `/api/assets/${a.id}`); toast('Deleted'); go(base); }) }, 'Delete') : null,
        h('button', { onclick: () => go(base) }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save'))),
    err,
    h('div', { class: 'card asset-form' },
      h('h3', {}, 'System fields'),
      h('div', { class: 'grid2' }, field('Name', f.name, true), field('Asset type', f.type, true)),
      field('Serial number', f.serial),
      h('div', { class: 'grid2' }, field('Status', f.status), field('Customer', f.tenantId, true)),
      h('div', { class: 'grid2' }, field('Contact', h('div', {}, f.contact, contactsList)), field('Folder', h('div', {}, f.folder, foldersList))),
      h('div', { class: 'grid3' }, field('Quantity', f.quantity), field('Purchase price (each)', f.cost), field('Sold price (each)', f.price)),
      h('div', { class: 'grid2' }, field('Purchase date', f.purchaseDate), field('Warranty expiration', f.warrantyDate)),
      field('Linked device', f.node),
      field('Description', f.description)),
    h('div', { class: 'card asset-form' },
      h('div', { class: 'row', style: 'justify-content:space-between' }, h('h3', {}, 'Custom fields'), h('button', { class: 'linkbtn', onclick: () => assetSettingsModal(list) }, 'Manage fields')),
      fieldsDef.length ? h('div', { class: 'grid2' }, fieldsDef.map((fd) => field(fd.name, custom[fd.id]))) : h('div', { class: 'sub' }, 'No custom fields yet. Add your own (PO number, location, license key…) with “Manage fields”.')),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Save asset')));
  if (isNew) setTimeout(() => f.name.focus(), 0);
}

function assetSettingsModal(d) {
  const err = h('div');
  const typesBox = h('textarea', { rows: 8 }, d.types.join('\n'));
  const rows = h('div', { class: 'asset-fields' });
  const addRow = (fd = { name: '', type: 'text' }) => {
    const name = h('input', { type: 'text', value: fd.name, placeholder: 'Field name' });
    const type = h('select', { style: 'width:auto' }, [['text', 'Text'], ['number', 'Number'], ['money', 'Amount ($)'], ['date', 'Date']].map(([v, l]) => h('option', { value: v, selected: fd.type === v }, l)));
    const r = h('div', { class: 'row' }, name, type, h('button', { type: 'button', class: 'att-x', title: 'Remove (its values are deleted)', onclick: () => r.remove() }, '×'));
    r.get = () => ({ id: fd.id, name: name.value, type: type.value });
    rows.append(r);
  };
  d.fields.forEach(addRow);
  openModal('Asset types and custom fields', err,
    h('div', { class: 'grid2' },
      h('div', { class: 'field' }, h('label', {}, 'Asset types (one per line)'), typesBox),
      h('div', { class: 'field' }, h('label', {}, 'Custom fields'), rows, h('button', { type: 'button', class: 'linkbtn', onclick: () => addRow() }, '+ Add field'),
        h('div', { class: 'hint' }, 'Shown on every asset. Removing a field deletes what was entered in it.'))),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', '/api/assets/settings', { types: typesBox.value.split('\n'), fields: [...rows.children].map((r) => r.get()) });
      closeModal(); toast('Saved'); render();
    }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
}

// CSV with a header row; column names as Atera exports them (Name, Asset type, Status, Customer, Serial number…).
function assetImportModal(defTenant, d) {
  const err = h('div');
  const file = h('input', { type: 'file', accept: '.csv,text/csv' });
  const tenant = h('select', {}, assetOrgs().map((o) => h('option', { value: o.id, selected: defTenant === o.id }, o.id === d.providerId ? `${o.name} (your stock)` : o.name)));
  const info = h('div', { class: 'sub' });
  let rows = [];
  file.addEventListener('change', action(async () => {
    rows = [];
    const f0 = file.files[0];
    if (!f0) return;
    const table = parseCsv(await f0.text());
    const head = (table.shift() || []).map((x) => x.trim());
    const low = head.map((x) => x.toLowerCase());
    const col = (...names) => names.map((nm) => low.indexOf(nm)).find((i) => i >= 0);
    const map = { name: col('name', 'asset name', 'title'), type: col('asset type', 'type'), status: col('status'), serial: col('serial number', 'serial'), quantity: col('quantity', 'qty'),
      cost: col('purchase price', 'cost'), price: col('sold price', 'sell for', 'sell price', 'price'), customer: col('customer', 'customer name'), contactName: col('contact', 'contact name'), contactEmail: col('contact email'),
      folder: col('folder'), purchaseDate: col('purchase date'), warrantyDate: col('warranty expiration', 'warranty expiration date', 'warranty'), description: col('description', 'notes') };
    if (map.name == null) { info.textContent = 'The file needs a “Name” column.'; return; }
    const used = new Set(Object.values(map).filter((x) => x != null).concat(col('asset #', 'linked device')).filter((x) => x != null));
    const customCols = head.map((hd, i) => [hd, i]).filter(([, i]) => !used.has(i));
    rows = table.map((r) => {
      const o = Object.fromEntries(Object.entries(map).filter(([, i]) => i != null).map(([k, i]) => [k, (r[i] || '').trim()]));
      o.custom = Object.fromEntries(customCols.map(([hd, i]) => [hd, (r[i] || '').trim()]).filter(([, v]) => v));
      return o;
    }).filter((o) => o.name);
    const known = new Set(d.fields.map((x) => x.name.toLowerCase()));
    const extra = customCols.map(([hd]) => hd).filter((hd) => !known.has(hd.toLowerCase()));
    info.replaceChildren(`${rows.length} asset${rows.length === 1 ? '' : 's'} found.`, map.customer != null ? ' Rows are matched to customers by name; rows with no customer go to the one chosen below.' : '',
      extra.length ? h('div', {}, `Columns not imported (add them as custom fields first to keep them): ${extra.join(', ')}`) : null);
  }, err));
  openModal('Import assets', err,
    h('p', {}, 'A CSV file with a header row: Name, Asset type, Status, Serial number, Customer, Contact, Folder, Purchase date, Warranty expiration, Description, Quantity, Purchase price (or Cost), Sold price (or Sell for) — plus any custom field by its name. Atera’s asset export works as is.'),
    h('div', { class: 'field' }, h('label', {}, 'CSV file'), file, info),
    h('div', { class: 'field' }, h('label', {}, 'Customer for rows without one'), tenant),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      if (!rows.length) throw new Error('choose a CSV file first');
      const r = await api('POST', '/api/assets/import', { tenantId: tenant.value, rows });
      closeModal(); toast(`Imported ${r.added} asset${r.added === 1 ? '' : 's'}`);
      if (r.problems.length) setTimeout(() => alertList(`${r.problems.length} row${r.problems.length === 1 ? '' : 's'} not imported`, r.problems), 50);
      render();
    }, err) }, 'Import'), h('button', { onclick: closeModal }, 'Cancel')));
}

// ---------- custom report writer (Reports → Custom reports) ----------
// Pick what to report on, the columns (or how to group and total), filters, date range and sort; run, chart, save, export.
const rbUI = { meta: null, saved: [], current: null, spec: null, name: '', result: null, dirty: false };
const RB_OPS = {
  is: 'is', is_not: 'is not', contains: 'contains', not_contains: 'doesn’t contain', starts: 'starts with', in: 'is one of', empty: 'is empty', not_empty: 'is not empty',
  eq: '=', ne: '≠', gt: '>', gte: '≥', lt: '<', lte: '≤', between: 'between',
  last_days: 'in the last … days', next_days: 'in the next … days', older_days: 'more than … days ago', after: 'after', before: 'before', true: 'is yes', false: 'is no',
};
const RB_NOVALUE = new Set(['empty', 'not_empty', 'true', 'false']);
const RB_RANGES = [['all', 'Any time'], ['today', 'Today'], ['yesterday', 'Yesterday'], ['last7', 'Last 7 days'], ['last30', 'Last 30 days'], ['last90', 'Last 90 days'], ['this_month', 'This month'], ['last_month', 'Last month'],
  ['this_quarter', 'This quarter'], ['last_quarter', 'Last quarter'], ['this_year', 'This year'], ['last_year', 'Last year'], ['custom', 'Custom dates']];
const RB_AGG = { count: 'Count of rows', count_distinct: 'Count of different', sum: 'Total of', avg: 'Average of', min: 'Lowest', max: 'Highest' };
const RB_BUCKET = { day: 'by day', week: 'by week', month: 'by month', quarter: 'by quarter', year: 'by year', weekday: 'by weekday', hour: 'by hour of day' };
const RB_TEMPLATES = [
  ['Open tickets by customer', { dataset: 'tickets', mode: 'group', filters: [{ column: 'status', op: 'in', value: 'open,in_progress,waiting' }], groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'count' }], sort: [{ column: 'count', dir: 'desc' }], chart: 'bar' }],
  ['Tickets opened per week', { dataset: 'tickets', mode: 'group', range: { preset: 'last90' }, groupBy: [{ column: 'created', bucket: 'week' }], aggregates: [{ fn: 'count' }], chart: 'line' }],
  ['Billable hours by technician — last month', { dataset: 'time', mode: 'group', range: { preset: 'last_month' }, filters: [{ column: 'billable', op: 'true' }], groupBy: [{ column: 'technician' }], aggregates: [{ fn: 'sum', column: 'hours' }, { fn: 'sum', column: 'amount' }], sort: [{ column: 'sum_hours', dir: 'desc' }], chart: 'bar' }],
  ['Billable time by customer — this month', { dataset: 'time', mode: 'group', range: { preset: 'this_month' }, filters: [{ column: 'billable', op: 'true' }], groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'sum', column: 'hours' }, { fn: 'sum', column: 'amount' }], sort: [{ column: 'sum_amount', dir: 'desc' }], chart: 'bar' }],
  ['Devices low on disk space', { dataset: 'devices', mode: 'list', columns: ['customer', 'name', 'os', 'disk_pct', 'disk_free', 'last_seen'], filters: [{ column: 'disk_pct', op: 'gte', value: '85' }], sort: [{ column: 'disk_pct', dir: 'desc' }] }],
  ['Devices missing security updates', { dataset: 'devices', mode: 'list', columns: ['customer', 'name', 'os', 'missing_security', 'missing', 'reboot', 'patch_scan'], filters: [{ column: 'missing_security', op: 'gt', value: '0' }], sort: [{ column: 'missing_security', dir: 'desc' }] }],
  ['Devices offline for 7+ days', { dataset: 'devices', mode: 'list', columns: ['customer', 'name', 'os', 'owner', 'last_seen'], filters: [{ column: 'last_seen', op: 'older_days', value: '7' }], sort: [{ column: 'last_seen', dir: 'asc' }] }],
  ['Failed backups — last 7 days', { dataset: 'backups', mode: 'list', range: { preset: 'last7' }, columns: ['customer', 'device', 'plan', 'created', 'message'], filters: [{ column: 'status', op: 'is', value: 'failed' }], sort: [{ column: 'created', dir: 'desc' }] }],
  ['Alerts per customer — last 30 days', { dataset: 'alerts', mode: 'group', range: { preset: 'last30' }, groupBy: [{ column: 'customer' }], aggregates: [{ fn: 'count' }, { fn: 'avg', column: 'minutes_open' }], sort: [{ column: 'count', dir: 'desc' }], chart: 'bar' }],
  ['Remote sessions by technician — this month', { dataset: 'sessions', mode: 'group', range: { preset: 'this_month' }, groupBy: [{ column: 'technician' }], aggregates: [{ fn: 'count' }, { fn: 'sum', column: 'duration' }], sort: [{ column: 'count', dir: 'desc' }], chart: 'bar' }],
  ['Warranties ending in the next 90 days', { dataset: 'assets', mode: 'list', columns: ['customer', 'name', 'type', 'serial', 'warranty'], filters: [{ column: 'warranty', op: 'next_days', value: '90' }], sort: [{ column: 'warranty', dir: 'asc' }] }],
  ['Stock value by asset type', { dataset: 'assets', mode: 'group', filters: [{ column: 'status', op: 'is', value: 'in_stock' }], groupBy: [{ column: 'type' }], aggregates: [{ fn: 'sum', column: 'quantity' }, { fn: 'sum', column: 'total_cost' }, { fn: 'sum', column: 'total_price' }], sort: [{ column: 'sum_total_cost', dir: 'desc' }], chart: 'bar' }],
];
const rbNew = (dataset = 'tickets') => ({ dataset, mode: 'list', tenantId: '', range: { preset: 'all' }, columns: [], filters: [], groupBy: [], aggregates: [{ fn: 'count' }], sort: [], chart: '' });
const rbTz = () => -new Date().getTimezoneOffset();
const rbCopy = (x) => JSON.parse(JSON.stringify(x));
const titleCase = (v) => String(v).replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

function rbFormat(v, type) {
  if (v == null || v === '') return '';
  switch (type) {
    case 'datetime': return fmtDate(v);
    case 'day': return fmtDay(v);
    case 'bool': return v ? 'Yes' : 'No';
    case 'money': return fmtMoney(v);
    case 'percent': return `${Math.round(v * 10) / 10}%`;
    case 'bytes': return fmtBytes(v);
    case 'duration': { const s = Math.round(v); const hh = Math.floor(s / 3600), mm = Math.floor(s / 60) % 60; return hh ? `${hh}h ${String(mm).padStart(2, '0')}m` : mm ? `${mm}m` : `${s}s`; }
    case 'number': return typeof v === 'number' ? v.toLocaleString() : String(v);
    case 'bucket_month': { const [y, m] = String(v).split('-'); return new Date(+y, +m - 1, 1).toLocaleDateString(undefined, { month: 'short', year: 'numeric' }); }
    case 'bucket_day': case 'bucket_week': return (type === 'bucket_week' ? 'Week of ' : '') + fmtDay(v);
    case 'bucket_weekday': return ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][+v] || v;
    case 'bucket_hour': return `${String(v).padStart(2, '0')}:00`;
    default: return String(v);
  }
}

async function customReportsTab(main, orgs) {
  if (!rbUI.meta) rbUI.meta = await api('GET', '/api/report-builder/datasets');
  rbUI.saved = (await api('GET', '/api/report-builder/reports')).reports;
  if (!rbUI.spec) rbUI.spec = rbNew();
  const meta = rbUI.meta;
  const wrap = h('div', { class: 'rb' });
  main.append(wrap);
  const draw = () => wrap.replaceChildren(rbSidebar(), h('div', { class: 'rb-main' }, rbBuilder(meta, orgs, draw), rbResults()));
  draw();
  if (!rbUI.result && rbUI.current) rbRun(draw);
}

function rbSidebar() {
  const item = (label, active, onclick, sub) => h('button', { class: `rb-item ${active ? 'on' : ''}`, onclick }, h('span', {}, label), sub ? h('span', { class: 'sub' }, sub) : null);
  return h('aside', { class: 'rb-side no-print' },
    h('button', { class: 'primary', style: 'width:100%;margin-bottom:12px', onclick: () => { Object.assign(rbUI, { current: null, spec: rbNew(), name: '', result: null }); render(); } }, '+ New report'),
    h('h3', {}, 'Saved reports'),
    rbUI.saved.length ? rbUI.saved.map((r) => item(r.name, rbUI.current === r.id, () => { Object.assign(rbUI, { current: r.id, spec: rbCopy(r.spec), name: r.name, result: null }); render(); }, `by ${r.updatedBy.split('@')[0]}`))
      : h('div', { class: 'sub', style: 'margin-bottom:8px' }, 'None yet — build one, or start from a template.'),
    h('h3', { style: 'margin-top:16px' }, 'Templates'),
    RB_TEMPLATES.map(([name, spec]) => item(name, false, () => { Object.assign(rbUI, { current: null, spec: { ...rbNew(spec.dataset), ...rbCopy(spec) }, name, result: null }); render(); setTimeout(() => document.querySelector('.rb-run')?.click(), 0); })));
}

function rbBuilder(meta, orgs, draw) {
  const spec = rbUI.spec;
  const ds = meta.datasets.find((d) => d.id === spec.dataset) || meta.datasets[0];
  const colsOf = (pred = () => true) => ds.columns.filter(pred);
  const colOpt = (sel, pred, extra) => [extra, ...colsOf(pred).map((c) => h('option', { value: c.key, selected: sel === c.key }, c.label))];
  const isNum = (c) => ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type);
  const isDate = (c) => ['datetime', 'day'].includes(c.type);
  const col = (k) => ds.columns.find((c) => c.key === k);
  const set = (fn) => { fn(); rbUI.result = null; draw(); };
  const section = (title, ...kids) => h('div', { class: 'rb-sec' }, h('div', { class: 'rb-sec-t' }, title), ...kids);

  // 1. What, whose, when
  const dsSel = h('select', { onchange: (e) => set(() => { const keep = { tenantId: spec.tenantId }; rbUI.spec = { ...rbNew(e.target.value), ...keep }; }) },
    meta.datasets.map((d) => h('option', { value: d.id, selected: d.id === ds.id }, d.label)));
  const custSel = h('select', { onchange: (e) => set(() => { spec.tenantId = e.target.value; }) }, h('option', { value: '' }, 'All customers'), orgs.map((o) => h('option', { value: o.id, selected: spec.tenantId === o.id }, o.name)));
  const range = spec.range || (spec.range = { preset: 'all' });
  const dateCols = colsOf(isDate);
  const rangeRow = h('div', { class: 'row', style: 'flex-wrap:wrap;gap:6px' },
    h('select', { style: 'width:auto', onchange: (e) => set(() => { range.preset = e.target.value; }) }, RB_RANGES.map(([v, l]) => h('option', { value: v, selected: (range.preset || 'all') === v }, l))),
    range.preset && range.preset !== 'all' && dateCols.length > 1 ? [h('span', { class: 'sub' }, 'by'), h('select', { style: 'width:auto', onchange: (e) => set(() => { range.column = e.target.value; }) },
      dateCols.map((c) => h('option', { value: c.key, selected: (range.column || ds.date) === c.key }, c.label)))] : null,
    range.preset === 'custom' ? [h('input', { type: 'date', value: range.from || '', style: 'width:auto', onchange: (e) => set(() => { range.from = e.target.value; }) }), h('span', { class: 'sub' }, 'to'),
      h('input', { type: 'date', value: range.to || '', style: 'width:auto', onchange: (e) => set(() => { range.to = e.target.value; }) })] : null);

  // 2. Columns, or grouping + totals
  const mode = spec.mode || 'list';
  const modeSel = h('div', { class: 'rb-mode' },
    h('button', { class: mode === 'list' ? 'on' : '', onclick: () => set(() => { spec.mode = 'list'; }) }, 'List rows'),
    h('button', { class: mode === 'group' ? 'on' : '', onclick: () => set(() => { spec.mode = 'group'; if (!spec.groupBy.length) spec.groupBy = [{ column: colsOf((c) => c.type === 'text')[0]?.key }]; }) }, 'Group and total'));
  let shape;
  if (mode === 'list') {
    const chosen = spec.columns.length ? spec.columns : [];
    const move = (i, d) => set(() => { const a = spec.columns; [a[i], a[i + d]] = [a[i + d], a[i]]; });
    shape = h('div', {},
      h('div', { class: 'rb-chips' }, chosen.map((k, i) => h('span', { class: 'rb-chip' },
        i ? h('button', { class: 'rb-x', title: 'Move left', onclick: () => move(i, -1) }, '‹') : null, col(k)?.label || k,
        i < chosen.length - 1 ? h('button', { class: 'rb-x', title: 'Move right', onclick: () => move(i, 1) }, '›') : null,
        h('button', { class: 'rb-x', title: 'Remove', onclick: () => set(() => spec.columns.splice(i, 1)) }, '×'))),
        h('select', { class: 'rb-add', onchange: (e) => set(() => { if (e.target.value === '__all') spec.columns = ds.columns.map((c) => c.key); else if (e.target.value) spec.columns.push(e.target.value); }) },
          h('option', { value: '' }, chosen.length ? '+ Add column' : '+ Choose columns (or run for the main ones)'), h('option', { value: '__all' }, 'All columns'), colOpt('', (c) => !chosen.includes(c.key)))));
  } else {
    shape = h('div', { class: 'rb-grid' },
      h('div', {}, h('label', {}, 'Group by'), spec.groupBy.map((g, i) => h('div', { class: 'row rb-line' },
        h('select', { onchange: (e) => set(() => { g.column = e.target.value; delete g.bucket; if (isDate(col(g.column))) g.bucket = 'month'; }) }, colOpt(g.column, (c) => !['bool'].includes(c.type) || true)),
        isDate(col(g.column) || {}) ? h('select', { style: 'width:auto', onchange: (e) => set(() => { g.bucket = e.target.value; }) }, Object.entries(RB_BUCKET).map(([k, l]) => h('option', { value: k, selected: g.bucket === k }, l))) : null,
        h('button', { class: 'rb-x', title: 'Remove', onclick: () => set(() => spec.groupBy.splice(i, 1)) }, '×'))),
        spec.groupBy.length < 3 ? h('button', { class: 'linkbtn', onclick: () => set(() => spec.groupBy.push({ column: colsOf((c) => c.type === 'text')[0]?.key })) }, '+ then by') : null),
      h('div', {}, h('label', {}, 'Show'), spec.aggregates.map((a, i) => h('div', { class: 'row rb-line' },
        h('select', { style: 'width:auto', onchange: (e) => set(() => { a.fn = e.target.value; if (a.fn === 'count') delete a.column; else if (!a.column || (['sum', 'avg'].includes(a.fn) && !isNum(col(a.column) || {}))) a.column = colsOf(a.fn === 'count_distinct' ? () => true : isNum)[0]?.key; }) },
          Object.entries(RB_AGG).map(([k, l]) => h('option', { value: k, selected: a.fn === k }, l))),
        a.fn !== 'count' ? h('select', { onchange: (e) => set(() => { a.column = e.target.value; }) }, colOpt(a.column, a.fn === 'count_distinct' ? () => true : ['sum', 'avg'].includes(a.fn) ? isNum : (c) => isNum(c) || isDate(c))) : null,
        spec.aggregates.length > 1 ? h('button', { class: 'rb-x', title: 'Remove', onclick: () => set(() => spec.aggregates.splice(i, 1)) }, '×') : null)),
        h('button', { class: 'linkbtn', onclick: () => set(() => spec.aggregates.push({ fn: 'sum', column: colsOf(isNum)[0]?.key || undefined, ...(colsOf(isNum).length ? {} : { fn: 'count' }) })) }, '+ another total')));
  }

  // 3. Filters
  const filters = h('div', {}, spec.filters.map((f, i) => {
    const c = col(f.column) || ds.columns[0];
    const ops = meta.ops[c.type] || meta.ops.text;
    const valIn = (v, onv, extra = {}) => {
      if (c.values && ['is', 'is_not'].includes(f.op)) return h('select', { style: 'width:auto', onchange: (e) => onv(e.target.value) }, h('option', { value: '' }, '—'), c.values.map((x) => h('option', { value: x, selected: v === x }, titleCase(x))));
      const type = ['after', 'before', 'between'].includes(f.op) && isDate(c) ? 'date' : isNum(c) || ['last_days', 'next_days', 'older_days'].includes(f.op) ? 'number' : 'text';
      const ph = ['last_days', 'next_days', 'older_days'].includes(f.op) ? 'days' : c.type === 'duration' ? 'minutes' : c.type === 'bytes' ? 'GB' : c.type === 'percent' ? '%' : f.op === 'in' ? (c.values ? c.values.join(', ') : 'a, b, c') : '';
      return h('input', { type, value: v ?? '', placeholder: ph, style: type === 'text' ? '' : 'width:140px', onchange: (e) => onv(e.target.value), ...extra });
    };
    let value = null;
    if (f.op === 'between') {
      const v = Array.isArray(f.value) ? f.value : ['', ''];
      value = [valIn(v[0], (x) => set(() => { f.value = [x, v[1]]; })), h('span', { class: 'sub' }, 'and'), valIn(v[1], (x) => set(() => { f.value = [v[0], x]; }))];
    } else if (!RB_NOVALUE.has(f.op)) value = valIn(f.value, (x) => set(() => { f.value = x; }));
    return h('div', { class: 'row rb-line' },
      h('select', { style: 'max-width:220px', onchange: (e) => set(() => { f.column = e.target.value; const nc = col(f.column); const nops = meta.ops[nc.type] || meta.ops.text; if (!nops.includes(f.op)) f.op = nops[0]; f.value = ''; }) }, colOpt(f.column)),
      h('select', { style: 'width:auto', onchange: (e) => set(() => { f.op = e.target.value; f.value = f.op === 'between' ? ['', ''] : ''; }) }, ops.map((o) => h('option', { value: o, selected: f.op === o }, RB_OPS[o] || o))),
      value, h('button', { class: 'rb-x', title: 'Remove', onclick: () => set(() => spec.filters.splice(i, 1)) }, '×'));
  }), h('button', { class: 'linkbtn', onclick: () => set(() => { const c = ds.columns[0]; spec.filters.push({ column: c.key, op: (meta.ops[c.type] || meta.ops.text)[0], value: '' }); }) }, '+ Add filter'));

  // 4. Sort and chart
  const outCols = mode === 'group'
    ? [...spec.groupBy.map((g) => ({ key: g.bucket ? `${g.column}__${g.bucket}` : g.column, label: `${col(g.column)?.label || g.column}${g.bucket ? ` (${g.bucket})` : ''}` })),
      ...spec.aggregates.map((a) => (a.fn === 'count' ? { key: 'count', label: 'Count' } : { key: a.fn === 'count_distinct' ? `count_distinct_${a.column}` : `${a.fn}_${a.column}`, label: a.fn === 'sum' && /^total /i.test(col(a.column)?.label || '') ? col(a.column).label : `${RB_AGG[a.fn]} ${(col(a.column)?.label || '').toLowerCase()}` }))]
    : (spec.columns.length ? spec.columns : ds.columns.slice(0, 6).map((c) => c.key)).map((k) => ({ key: k, label: col(k)?.label || k }));
  const sort = spec.sort[0] || {};
  const sortRow = h('div', { class: 'row', style: 'gap:6px;flex-wrap:wrap' },
    h('select', { style: 'width:auto', onchange: (e) => set(() => { spec.sort = e.target.value ? [{ column: e.target.value, dir: sort.dir || 'asc' }] : []; }) },
      h('option', { value: '' }, 'Default order'), outCols.map((c) => h('option', { value: c.key, selected: sort.column === c.key }, c.label))),
    sort.column ? h('select', { style: 'width:auto', onchange: (e) => set(() => { spec.sort[0].dir = e.target.value; }) }, h('option', { value: 'asc', selected: sort.dir !== 'desc' }, 'A → Z / low → high'), h('option', { value: 'desc', selected: sort.dir === 'desc' }, 'Z → A / high → low')) : null,
    mode === 'group' ? [h('span', { class: 'sub', style: 'margin-left:12px' }, 'Chart'), h('select', { style: 'width:auto', onchange: (e) => set(() => { spec.chart = e.target.value; }) },
      [['', 'None'], ['bar', 'Bars'], ['line', 'Line']].map(([v, l]) => h('option', { value: v, selected: (spec.chart || '') === v }, l)))] : null);

  const run = h('button', { class: 'primary rb-run', onclick: () => rbRun(draw) }, '▶ Run report');
  const name = h('input', { type: 'text', value: rbUI.name, placeholder: 'Report name', style: 'max-width:300px', oninput: (e) => { rbUI.name = e.target.value; } });
  const saveAs = async (asNew) => {
    if (!rbUI.name.trim()) { name.focus(); throw new Error('give the report a name to save it'); }
    const body = { name: rbUI.name, spec: rbUI.spec };
    const r = rbUI.current && !asNew ? await api('PUT', `/api/report-builder/reports/${rbUI.current}`, body) : await api('POST', '/api/report-builder/reports', body);
    rbUI.current = r.id; toast('Report saved'); render();
  };
  return h('div', { class: 'card rb-builder no-print' },
    h('div', { class: 'row rb-top' }, name,
      h('button', { onclick: action(() => saveAs(false)) }, rbUI.current ? 'Save' : 'Save report'),
      rbUI.current ? h('button', { onclick: action(() => saveAs(true)) }, 'Save as new') : null,
      rbUI.current ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the saved report “${rbUI.name}”?`)) return; await api('DELETE', `/api/report-builder/reports/${rbUI.current}`); Object.assign(rbUI, { current: null, result: null }); toast('Deleted'); render(); }) }, 'Delete') : null,
      h('span', { style: 'flex:1' }), run),
    h('div', { class: 'rb-grid' },
      section('Report on', dsSel, h('div', { class: 'sub', style: 'margin-top:4px' }, ds.desc)),
      section('Customer', custSel),
      section('Date range', rangeRow)),
    section('Show', modeSel, shape),
    section('Only rows where', filters),
    section('Sort', sortRow));
}

async function rbRun(draw) {
  try {
    rbUI.result = { loading: true };
    draw();
    const spec = { ...rbUI.spec };
    if (spec.mode !== 'group') { spec.groupBy = []; } else delete spec.columns;
    rbUI.result = await api('POST', '/api/report-builder/run', { spec, tz: rbTz() });
  } catch (e) { rbUI.result = { error: e.message }; }
  draw();
}

function rbResults() {
  const r = rbUI.result;
  if (!r) return h('div', { class: 'card empty no-print' }, 'Choose what to report on and press Run.');
  if (r.loading) return h('div', { class: 'card empty' }, 'Running…');
  if (r.error) return h('div', { class: 'err' }, r.error);
  const spec = rbUI.spec;
  const title = rbUI.name || 'Report';
  const exportCsv = action(async () => {
    const spec2 = { ...spec }; if (spec2.mode !== 'group') spec2.groupBy = []; else delete spec2.columns;
    const res = await fetch('/api/report-builder/csv', { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify({ spec: spec2, tz: rbTz(), name: title }) });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'export failed');
    const url = URL.createObjectURL(await res.blob());
    const a = h('a', { href: url, download: `${title.replace(/[^\w -]+/g, '').trim() || 'report'}.csv` }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  });
  const numIdx = r.columns.map((c, i) => [c, i]).filter(([c, i]) => i > 0 && ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type));
  const chart = spec.mode === 'group' && spec.chart && r.rows.length && numIdx.length ? rbChart(r, numIdx[0][1], spec.chart) : null;
  // Totals row for list reports with numbers, and grouped reports.
  const sums = r.columns.map((c, i) => (['number', 'money', 'duration', 'bytes'].includes(c.type) && !/#|code|severity|latency|cores|percent|%|hours to/i.test(c.label) && i > 0 ? r.rows.reduce((s, row) => s + (Number(row[i]) || 0), 0) : null));
  const showSums = r.rows.length > 1 && sums.some((x) => x != null) && !r.columns[0].type.startsWith('bucket') || (spec.mode === 'group' && r.rows.length > 1 && sums.some((x) => x != null));
  return h('div', { class: 'card rb-out' },
    h('div', { class: 'row', style: 'margin-bottom:10px' }, h('h2', { style: 'margin:0' }, title),
      h('span', { class: 'sub' }, `${r.rows.length.toLocaleString()} row${r.rows.length === 1 ? '' : 's'}${r.truncated ? ` (first ${r.rows.length.toLocaleString()} — narrow the filters to see the rest)` : ''} · ${r.ms} ms`),
      h('span', { style: 'flex:1' }),
      h('button', { class: 'sm no-print', onclick: exportCsv }, '⬇ Export CSV'), h('button', { class: 'sm no-print', title: 'Opens the print dialog: choose "Save as PDF"', onclick: () => savePdf(title || 'Custom report') }, '⬇ PDF')),
    h('div', { class: 'sub print-only' }, `${new Date().toLocaleString()} · ${rbUI.meta.datasets.find((d) => d.id === spec.dataset)?.label}`),
    chart,
    r.rows.length ? h('div', { class: 'tablewrap rb-table' }, h('table', {},
      h('thead', {}, h('tr', {}, r.columns.map((c) => h('th', { class: ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type) ? 'num' : '', title: 'Sort by this column', style: 'cursor:pointer',
        onclick: () => { const cur = spec.sort[0]; spec.sort = [{ column: c.key, dir: cur?.column === c.key && cur.dir !== 'desc' ? 'desc' : 'asc' }]; document.querySelector('.rb-run')?.click(); } },
      c.label, spec.sort[0]?.column === c.key ? (spec.sort[0].dir === 'desc' ? ' ↓' : ' ↑') : '')))),
      h('tbody', {}, r.rows.map((row) => h('tr', {}, row.map((v, i) => {
        const c = r.columns[i];
        const shown = c.type === 'text' && v && /^[a-z]+(_[a-z]+)*$/.test(v) && /status|priority|kind|source|severity|type/i.test(c.key) ? titleCase(v) : rbFormat(v, c.type);
        return h('td', { class: ['number', 'money', 'percent', 'duration', 'bytes'].includes(c.type) ? 'num' : '' }, shown === '' ? h('span', { class: 'sub' }, '—') : shown);
      })))),
      showSums ? h('tfoot', {}, h('tr', {}, r.columns.map((c, i) => h('td', { class: sums[i] != null ? 'num' : '' }, i === 0 ? 'Total' : sums[i] != null ? rbFormat(Math.round(sums[i] * 100) / 100, c.type) : '')))) : null))
      : h('div', { class: 'empty' }, 'No rows match.'));
}

// One series: bars (categories) or a line (over time). Hover a bar or point for its value.
function rbChart(r, vi, kind) {
  const rows = r.rows.slice(0, kind === 'line' ? 400 : 40);
  const vals = rows.map((x) => Number(x[vi]) || 0), max = Math.max(...vals, 0) || 1;
  const lab = (x) => rbFormat(x[0], r.columns[0].type) || '(blank)';
  const vc = r.columns[vi];
  if (kind === 'bar') {
    const H = 22, W = 760, L = 180;
    return h('div', { class: 'rb-chart' }, h('div', { class: 'sub', style: 'margin-bottom:6px' }, vc.label), svg('svg', { viewBox: `0 0 ${W + 120} ${rows.length * (H + 6)}`, width: '100%', role: 'img', 'aria-label': `${vc.label} by ${r.columns[0].label}` },
      ...rows.flatMap((x, i) => {
        const w = Math.max(2, (vals[i] / max) * W * 0.78), y = i * (H + 6);
        return [svg('text', { x: L - 8, y: y + 15, 'text-anchor': 'end', class: 'rb-ax' }, lab(x).slice(0, 28)),
          svg('rect', { x: L, y, width: w, height: H, rx: 4, class: 'rb-bar' }, svg('title', {}, `${lab(x)}: ${rbFormat(vals[i], vc.type)}`)),
          svg('text', { x: L + w + 6, y: y + 15, class: 'rb-val' }, rbFormat(vals[i], vc.type))];
      })));
  }
  const W = 880, Ht = 220, P = 36, n = rows.length;
  const X = (i) => P + (n === 1 ? (W - 2 * P) / 2 : (i * (W - 2 * P)) / (n - 1)), Y = (v) => Ht - 24 - (v / max) * (Ht - 44);
  const ticks = [0, 0.5, 1].map((f) => max * f);
  return h('div', { class: 'rb-chart' }, h('div', { class: 'sub', style: 'margin-bottom:6px' }, vc.label), svg('svg', { viewBox: `0 0 ${W} ${Ht}`, width: '100%', role: 'img', 'aria-label': `${vc.label} over ${r.columns[0].label}` },
    ...ticks.map((t) => svg('line', { x1: P, x2: W - P, y1: Y(t), y2: Y(t), class: 'rb-gl' })),
    ...ticks.map((t) => svg('text', { x: P - 6, y: Y(t) + 4, 'text-anchor': 'end', class: 'rb-ax' }, rbFormat(Math.round(t * 10) / 10, vc.type))),
    svg('path', { d: rows.map((x, i) => `${i ? 'L' : 'M'}${X(i)},${Y(vals[i])}`).join(''), class: 'rb-line' }),
    ...rows.map((x, i) => svg('circle', { cx: X(i), cy: Y(vals[i]), r: 4, class: 'rb-dot' }, svg('title', {}, `${lab(x)}: ${rbFormat(vals[i], vc.type)}`))),
    ...rows.map((x, i) => (n <= 12 || i % Math.ceil(n / 12) === 0 ? svg('text', { x: X(i), y: Ht - 6, 'text-anchor': 'middle', class: 'rb-ax' }, lab(x)) : null)).filter(Boolean)));
}

// ---------- software repository ----------
// Installers for every customer (global) or one customer; install on Windows devices through the agent.
const swUI = { q: '', scope: 'all', cat: '', onlyThis: false, kind: '', tab: 'programs' };
const SW_KIND = { msi: 'MSI', exe: 'EXE', msix: 'MSIX', ps1: 'PowerShell', zip: 'ZIP', winget: 'winget' };
const SW_ARGS_HINT = {
  msi: 'MSI: /qn /norestart installs silently (add PROPERTY=value options here).',
  exe: 'EXE: every vendor differs — common ones are /S, /silent, /verysilent, /quiet, /s /v"/qn". Check the vendor’s documentation.',
  msix: 'MSIX: installed for every user on the computer; no options needed.',
  ps1: 'PowerShell: arguments passed to the script, e.g. -Mode Full.',
  zip: 'ZIP: the command below runs inside the unzipped folder.',
  winget: 'winget: optional — replaces the installer’s silent options (--override).',
};

function softwarePage(main, t) {
  const isMain = t.id === state.me.provider?.id;
  return softwareList(main, t, isMain);
}
async function softwareList(main, t, isMain) {
  const params = new URLSearchParams(isMain ? { scope: swUI.scope } : { scope: t.id, ...(swUI.onlyThis ? {} : { include: 'global' }) });
  const d = await api('GET', `/api/software?${params}`);
  const defScope = isMain ? (!['all', 'global'].includes(swUI.scope) ? swUI.scope : '') : t.id;
  main.append(header('Software', isMain ? `Installers for every customer or for one. Install them on Windows computers with the agent — silently, as SYSTEM. ${d.storage.files} file${d.storage.files === 1 ? '' : 's'}, ${fmtBytes(d.storage.bytes)} stored.` : `${t.name}’s software, plus the global repository.`,
    swUI.tab === 'bundles' ? h('button', { class: 'primary', onclick: () => bundleModal(null, d, defScope) }, '+ New bundle') : h('button', { class: 'primary', onclick: () => softwareModal(null, defScope, d) }, '+ Add software')));
  main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:12px' }, [['programs', 'Programs'], ['bundles', 'Bundles']].map(([k, l]) => h('button', { class: `bk-tab ${swUI.tab === k ? 'on' : ''}`, onclick: () => { swUI.tab = k; render(); } }, l))));
  if (swUI.tab === 'bundles') return bundleList(main, t, isMain, d);
  const q = h('input', { type: 'search', placeholder: 'Search name, vendor, winget ID…', value: swUI.q, style: 'max-width:300px' });
  q.addEventListener('input', () => { swUI.q = q.value; draw(); });
  const sel = (key, opts) => h('select', { style: 'width:auto', onchange: (e) => { swUI[key] = e.target.value; render(); } }, opts.map(([v, l]) => h('option', { value: v, selected: swUI[key] === v }, l)));
  main.append(h('div', { class: 'row kb-filters' }, q,
    h('select', { style: 'width:auto', onchange: (e) => { swUI.kind = e.target.value; draw(); } }, h('option', { value: '' }, 'All kinds'), Object.entries(KINDS).map(([k, [l]]) => h('option', { value: k, selected: swUI.kind === k }, l))),
    isMain ? sel('scope', [['all', 'All customers'], ...assetOrgs().map((o) => [o.id, o.name])]) : null,
    h('select', { style: 'width:auto', onchange: (e) => { swUI.cat = e.target.value; draw(); } }, h('option', { value: '' }, 'All categories'), d.categories.map((c) => h('option', { value: c, selected: swUI.cat === c }, c))),
    !isMain ? h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: swUI.onlyThis, onchange: (e) => { swUI.onlyThis = e.target.checked; render(); } }), ` Only ${t.name}`) : null));
  const box = h('div');
  main.append(box);
  function draw() {
    const words = swUI.q.toLowerCase().split(/\s+/).filter(Boolean);
    const list = d.packages.filter((p) => (!swUI.kind || p.useBy === swUI.kind) && (!swUI.cat || p.category === swUI.cat) && words.every((w) => `${p.name} ${p.vendor} ${p.version} ${p.wingetId} ${p.fileName} ${p.category} ${p.customer}`.toLowerCase().includes(w)));
    if (!list.length) { box.replaceChildren(h('div', { class: 'card empty' }, d.packages.length ? 'Nothing matches.' : 'The repository is empty. Add an installer (MSI, EXE, MSIX, PowerShell or ZIP), a download link, or a winget package.')); return; }
    box.replaceChildren(h('div', { class: 'tablewrap' }, h('table', { class: 'sw-table' },
      h('thead', {}, h('tr', {}, ['Software', 'Who can use it', 'Installer', 'Installs', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((p) => h('tr', {},
        h('td', {}, h('div', { class: 'sw-name' }, h('span', { class: 'sw-ico' }, p.source === 'winget' ? '📦' : p.kind === 'ps1' ? '📜' : p.kind === 'zip' ? '🗜️' : '💿'),
          h('div', {}, h('a', { href: '#', class: 'name', onclick: (e) => { e.preventDefault(); softwareModal(p, null, d); } }, p.name, p.version ? h('span', { class: 'sub' }, ` ${p.version}`) : null),
            h('div', { class: 'sub' }, [p.vendor, p.category].filter(Boolean).join(' · ') || ' '), !p.ready ? h('span', { class: 'chip warn' }, 'no file uploaded yet') : null))),
        h('td', {}, kindChip(p.useBy, p.useBy === 'customer' ? p.customer : '')),
        h('td', {}, h('span', { class: 'chip' }, SW_KIND[p.kind] || '—'), h('div', { class: 'sub' },
          p.source === 'upload' ? (p.fileName ? `${p.fileName} · ${fmtBytes(p.size)}` : '') : p.source === 'url' ? `from ${hostOf(p.url)}` : p.wingetId)),
        h('td', {}, p.installs.runs ? h('a', { href: '#', onclick: (e) => { e.preventDefault(); softwareHistory(p); } },
          p.installs.ok ? h('span', { class: 'chip ok' }, `${p.installs.ok} ok`) : null, p.installs.failed ? h('span', { class: 'chip bad' }, `${p.installs.failed} failed`) : null,
          p.installs.pending ? h('span', { class: 'chip accent' }, `${p.installs.pending} pending`) : null, h('div', { class: 'sub' }, `last ${ago(p.installs.last)}`)) : h('span', { class: 'sub' }, 'Not installed yet')),
        h('td', { style: 'text-align:right;white-space:nowrap' },
          h('button', { class: 'sm primary', disabled: !p.ready, title: p.ready ? 'Install on devices' : 'Upload the installer first', onclick: () => softwareDeploy(p, 'install') }, 'Install…'), ' ',
          h('button', { class: 'sm', onclick: () => softwareMenu(p, d) }, '⋯'))))))));
  }
  draw();
}

function softwareMenu(p, d) {
  const btn = (label, fn, cls = '') => h('button', { class: `sw-menu-btn ${cls}`, onclick: () => { closeModal(); fn(); } }, label);
  openModal(p.name,
    h('div', { class: 'sw-menu' },
      btn('Edit details and install options', () => softwareModal(p, null, d)),
      btn('Install history', () => softwareHistory(p)),
      p.canUninstall ? btn('Uninstall from devices…', () => softwareDeploy(p, 'uninstall')) : null,
      p.source === 'upload' && p.ready ? h('a', { class: 'sw-menu-btn', href: `/api/software/${p.id}/file` }, `Download ${p.fileName}`) : null,
      btn('Delete from the repository', action(async () => { if (!confirm(`Delete ${p.name} from the repository?${p.source === 'upload' ? ' The uploaded file is deleted too.' : ''} Installed copies stay on the computers.`)) return; await api('DELETE', `/api/software/${p.id}`); toast('Deleted'); render(); }), 'danger')));
}

function softwareModal(p, defScope, d) {
  const err = h('div');
  let source = p?.source || 'upload';
  const v = (k, dflt = '') => (p ? p[k] ?? dflt : dflt);
  const name = h('input', { type: 'text', value: v('name'), placeholder: 'e.g. Adobe Acrobat Reader', maxlength: 120 });
  const version = h('input', { type: 'text', value: v('version'), placeholder: 'e.g. 24.002' });
  const vendor = h('input', { type: 'text', value: v('vendor'), placeholder: 'e.g. Adobe' });
  const category = h('input', { type: 'text', value: v('category'), list: 'sw-cats', placeholder: 'e.g. Productivity' });
  const who = kindChooser(p ? p.useBy : defScope ? (defScope === state.me.provider?.id ? 'sbs' : 'customer') : 'everyone', p ? p.tenantId : defScope,
    { sbsNoCustomer: true, hints: { sbs: 'Only your own (SBS) computers', customer: 'One customer\'s computers', everyone: 'Every customer\'s computers' } });
  const desc = h('input', { type: 'text', value: v('description'), placeholder: 'Notes for technicians (optional)' });
  const file = h('input', { type: 'file', accept: '.msi,.exe,.msix,.msixbundle,.appx,.appxbundle,.ps1,.zip' });
  const url = h('input', { type: 'text', value: v('url'), placeholder: 'https://vendor.com/downloads/setup.msi' });
  const urlKind = h('select', {}, Object.entries(SW_KIND).filter(([k]) => k !== 'winget').map(([k, l]) => h('option', { value: k, selected: v('kind') === k }, l)));
  const sha = h('input', { type: 'text', value: source === 'url' ? v('sha256') : '', placeholder: 'optional — checked before installing', maxlength: 64 });
  const winget = h('input', { type: 'text', value: v('wingetId'), placeholder: 'e.g. Google.Chrome, 7zip.7zip, Adobe.Acrobat.Reader.64-bit' });
  const args = h('input', { type: 'text', value: p ? p.installArgs : '' });
  const argsHint = h('div', { class: 'hint' });
  const cmd = h('input', { type: 'text', value: v('installCmd'), placeholder: 'e.g. setup.exe /quiet  or  install.cmd' });
  const uninstall = h('input', { type: 'text', value: v('uninstallCmd'), placeholder: 'e.g. msiexec /x {PRODUCT-CODE} /qn  (optional)' });
  const timeout = h('input', { type: 'number', min: 1, max: 240, value: v('timeout', 30), style: 'width:100px' });
  const progress = h('div', { class: 'sw-progress', style: 'display:none' }, h('i'), h('span', { class: 'sub' }));
  const kindNow = () => (source === 'winget' ? 'winget' : source === 'url' ? urlKind.value : (file.files[0] && ({ msi: 'msi', exe: 'exe', ps1: 'ps1', zip: 'zip' }[file.files[0].name.split('.').pop().toLowerCase()] || 'msix')) || p?.kind || '');
  const srcBody = h('div');
  const cmdField = h('div', { class: 'field' }, h('label', {}, 'Command to run inside the ZIP'), cmd);
  const syncKind = () => {
    const k = kindNow();
    argsHint.textContent = SW_ARGS_HINT[k] || 'Silent install options for the installer.';
    if (!p && !args.dataset.touched) args.value = { msi: '/qn /norestart' }[k] || '';
    cmdField.style.display = k === 'zip' ? '' : 'none';
    uninstall.placeholder = source === 'winget' ? 'not needed — winget uninstalls by ID' : 'e.g. msiexec /x {PRODUCT-CODE} /qn  (optional)';
  };
  args.addEventListener('input', () => { args.dataset.touched = '1'; });
  file.addEventListener('change', () => { syncKind(); if (!name.value && file.files[0]) name.value = file.files[0].name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' '); });
  urlKind.addEventListener('change', syncKind);
  url.addEventListener('change', () => { const m = /\.(msi|exe|msix|ps1|zip)(\?|$)/i.exec(url.value); if (m) { urlKind.value = m[1].toLowerCase(); syncKind(); } });
  const tabs = h('div', { class: 'rb-mode' });
  const drawSource = () => {
    tabs.replaceChildren(...[['upload', 'Upload a file'], ['url', 'Download link'], ['winget', 'winget package']].map(([k, l]) =>
      h('button', { type: 'button', class: source === k ? 'on' : '', disabled: !!p && p.source !== k, onclick: () => { source = k; drawSource(); } }, l)));
    srcBody.replaceChildren(...(source === 'upload' ? [h('div', { class: 'field' }, h('label', {}, p?.fileName ? `Installer — now ${p.fileName} (${fmtBytes(p.size)}); choose a file to replace it` : 'Installer file (MSI, EXE, MSIX, PowerShell or ZIP — up to 4 GB)'), file, progress)]
      : source === 'url' ? [h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Download link'), url), h('div', { class: 'field' }, h('label', {}, 'Installer type'), urlKind)),
        h('div', { class: 'field' }, h('label', {}, 'SHA-256 checksum'), sha, h('div', { class: 'hint' }, 'Each computer downloads straight from the vendor. Leave the checksum empty for links that always serve the latest version.'))]
        : [h('div', { class: 'field' }, h('label', {}, 'winget package ID'), winget, h('div', { class: 'hint' }, 'Find IDs at winget.run or with “winget search” on a PC. Installs the latest version unless you fill in Version.'))]));
    syncKind();
  };
  drawSource();
  const save = action(async () => {
    const body = { name: name.value, version: version.value, vendor: vendor.value, category: category.value, useBy: who.kind(), tenantId: who.tenantId(), description: desc.value,
      installArgs: args.value, installCmd: cmd.value, uninstallCmd: uninstall.value, timeout: Number(timeout.value) || 30 };
    if (!p) body.source = source;
    if (source === 'url') Object.assign(body, { url: url.value, kind: urlKind.value, sha256: sha.value });
    if (source === 'winget') body.wingetId = winget.value;
    if (source === 'upload' && !p && !file.files[0]) throw new Error('choose the installer file');
    const out = p ? await api('PATCH', `/api/software/${p.id}`, body) : await api('POST', '/api/software', body);
    if (source === 'upload' && file.files[0]) {
      try { await softwareUpload(out.id, file.files[0], progress); } catch (e) { render(); throw new Error(`Saved, but the upload failed: ${e.message}`); }
    }
    closeModal(); toast('Saved'); render();
  }, err);
  openModal(p ? `Edit ${p.name}` : 'Add software', err,
    tabs, srcBody,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Version'), version)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Vendor'), vendor), h('div', { class: 'field' }, h('label', {}, 'Category'), category, h('datalist', { id: 'sw-cats' }, (d?.categories || []).map((c) => h('option', { value: c }))))),
    h('div', { class: 'field' }, h('label', {}, 'Who can use it'), who.el),
    h('div', { class: 'field' }, h('label', {}, 'Notes'), desc),
    h('div', { class: 'field' }, h('label', {}, 'Silent install options'), args, argsHint),
    cmdField,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Uninstall command'), uninstall), h('div', { class: 'field' }, h('label', {}, 'Time limit (minutes)'), timeout)),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
  setTimeout(() => name.focus(), 0);
}

// Streams the file up (no base64), with a progress bar.
function softwareUpload(id, f, progress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('PUT', `/api/software/${id}/file?name=${encodeURIComponent(f.name)}`);
    x.setRequestHeader('x-meshgate', '1');
    x.setRequestHeader('content-type', 'application/octet-stream');
    progress.style.display = '';
    x.upload.onprogress = (e) => { if (e.lengthComputable) { progress.firstChild.style.width = `${(e.loaded / e.total) * 100}%`; progress.lastChild.textContent = `Uploading ${fmtBytes(e.loaded)} of ${fmtBytes(e.total)}…`; } };
    x.onload = () => { let data = {}; try { data = JSON.parse(x.responseText); } catch { /* */ } if (x.status >= 200 && x.status < 300) resolve(data); else reject(new Error(data.error || `upload failed (${x.status})`)); };
    x.onerror = () => reject(new Error('the connection dropped during the upload'));
    x.send(f);
  });
}

async function softwareDeploy(p, action_ = 'install') {
  const d = await api('GET', '/api/automation');
  // A customer's software only goes to that customer.
  const scoped = p.tenantId ? { ...d, tenants: d.tenants.filter((x) => x.id === p.tenantId), devices: d.devices.filter((x) => x.tenantId === p.tenantId) } : d;
  const err = h('div');
  const picker = targetPicker(scoped, p.tenantId ? { tenantIds: [p.tenantId] } : {}, () => 'powershell');
  openModal(`${action_ === 'install' ? 'Install' : 'Uninstall'} ${p.name}${p.version ? ` ${p.version}` : ''}`, err,
    h('p', { class: 'sub' }, action_ === 'install'
      ? `Installs silently as SYSTEM on Windows computers with the agent (${SW_KIND[p.kind]}${p.installArgs ? `, options: ${p.installArgs}` : ''}). Computers that are offline install when they next connect.`
      : `Runs ${p.source === 'winget' ? `winget uninstall ${p.wingetId}` : p.uninstallCmd} on the computers you choose.`),
    picker.el,
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: action_ === 'install' ? 'primary' : 'danger', onclick: action(async () => {
      const r = await api('POST', `/api/software/${p.id}/deploy`, { targets: picker.value(), action: action_ });
      closeModal();
      toast(`${action_ === 'install' ? 'Installing' : 'Uninstalling'} on ${r.runs} computer${r.runs === 1 ? '' : 's'}${r.skipped?.length ? ` (${r.skipped.length} skipped)` : ''}`);
      softwareHistory(p);
    }, err) }, action_ === 'install' ? 'Install' : 'Uninstall'), h('button', { onclick: closeModal }, 'Cancel')));
  modal.classList.add('wide');
  const onClose = () => { if (modal.open) return; modal.removeEventListener('close', onClose); modal.classList.remove('wide'); };
  modal.addEventListener('close', onClose);
}

async function softwareHistory(p) {
  const body = h('div');
  openModal(`${p.name} — install history`, body);
  modal.classList.add('wide');
  // A modal closed just before this one fires its close event late: only react once this one is really closed.
  const onClose = () => { if (modal.open) return; modal.removeEventListener('close', onClose); modal.classList.remove('wide'); render(); };
  modal.addEventListener('close', onClose);
  const load = async () => {
    if (!body.isConnected) return;
    const { runs } = await api('GET', `/api/software/${p.id}/installs`);
    body.replaceChildren(runs.length ? h('div', { class: 'tablewrap', style: 'max-height:60vh;overflow:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Computer', 'Customer', 'Action', 'Result', 'When', 'By', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, runs.map((r) => h('tr', {}, h('td', {}, r.device), h('td', { class: 'sub' }, r.customer), h('td', {}, r.action === 'install' ? 'Install' : 'Uninstall'),
        h('td', {}, runStatusChip(r.status), r.exitCode != null && r.exitCode !== 0 ? h('span', { class: 'sub' }, ` code ${r.exitCode}`) : null, r.message ? h('div', { class: 'sub' }, r.message) : null),
        h('td', { class: 'sub' }, ago(r.finishedAt || r.at)), h('td', { class: 'sub' }, r.by),
        h('td', {}, h('button', { class: 'sm', onclick: () => runOutputModal(r.id) }, 'Output'))))))) : h('div', { class: 'empty' }, 'Not installed anywhere yet.'));
    if (runs.some((r) => ['queued', 'sent', 'running'].includes(r.status))) setTimeout(() => load().catch(() => {}), 4000);
  };
  await load();
}

// From a device: pick a package (its customer's or global) and install it there.
async function installOnDevice(n) {
  const d = await api('GET', `/api/software/for-node/${n.id}`);
  const err = h('div');
  let q = '';
  const list = h('div', { class: 'tp-list', style: 'max-height:50vh' });
  const fill = () => list.replaceChildren(...(d.packages.filter((p) => !q || `${p.name} ${p.vendor} ${p.category}`.toLowerCase().includes(q.toLowerCase())).map((p) =>
    h('div', { class: 'tp-row' }, h('span', { style: 'flex:1;min-width:0' }, h('b', {}, p.name), p.version ? h('span', { class: 'sub' }, ` ${p.version}`) : null,
      h('div', { class: 'sub' }, `${SW_KIND[p.kind]}${p.tenantId ? ` · ${p.customer}` : ' · Global'}${p.vendor ? ` · ${p.vendor}` : ''}`)),
    h('button', { class: 'sm primary', onclick: action(async () => {
      const r = await api('POST', `/api/software/${p.id}/deploy`, { targets: { nodeIds: [n.id] } });
      closeModal(); toast(`Installing ${p.name} on ${n.name}${r.runs ? '' : ' (queued)'}`); softwareHistory(p);
    }, err) }, 'Install')))));
  const search = h('input', { type: 'search', placeholder: 'Search the repository' });
  search.addEventListener('input', () => { q = search.value; fill(); });
  fill();
  openModal(`Install software on ${n.name}`, err, d.packages.length ? [search, list] : h('div', { class: 'empty' }, 'The repository has nothing for this computer yet. Add software from the Software page.'));
}

// ---------- IT documentation (IT Glue-style) ----------
// Templates with fields; documents per customer; links to devices, assets, passwords, contacts, articles and other documents.
const docUI = { tab: 'all', q: '', tenant: '', type: '', ctype: '', cq: '', archived: false };
const DOC_TARGET = { device: ['Device', '🖥️'], asset: ['Asset', '📦'], password: ['Password', '🔑'], contact: ['Contact', '👤'], article: ['Article', '📖'], doc: ['Document', '📄'] };
const DOC_FTYPE = { text: 'Text', textarea: 'Long text', number: 'Number', date: 'Date', select: 'Choice list', checkbox: 'Yes / no', url: 'Web address', email: 'Email', phone: 'Phone', secret: 'Secret (encrypted)', link: 'Link to…' };
let docTypesCache = null;
const docTypes = async (fresh) => { if (fresh || !docTypesCache) docTypesCache = await api('GET', '/api/docs/types'); return docTypesCache; };
const docHref = (tid, id) => `#/t/${tid}/docs/${id}`;
function expiryChip(dateStr) {
  if (!dateStr) return null;
  const today = new Date().toISOString().slice(0, 10), soon = new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);
  return h('span', { class: `chip ${dateStr < today ? 'bad' : dateStr <= soon ? 'warn' : ''}`, title: dateStr < today ? 'Expired' : dateStr <= soon ? 'Within 30 days' : '' }, fmtDay(dateStr));
}
function linkHref(target, tid, id) {
  return { device: `#/t/${tid}/device/${id}`, asset: `#/t/${tid}/assets/${id}`, password: `#/t/${tid}/passwords`, contact: `#/t/${tid}/contacts`, article: `#/t/${tid}/knowledge/${id}`, doc: docHref(tid, id) }[target];
}

async function docsPage(main, t) {
  const isMain = t.id === state.me.provider?.id;
  const arg = state.routeArg;
  if (arg && arg.startsWith('new-')) return docEditor(main, t, null, arg.slice(4));
  if (arg) return docView(main, t, arg);
  return isMain ? docsMain(main, t) : docsCustomer(main, t);
}

// Everything, across customers; and the expirations list.
async function docsMain(main, t) {
  const [{ types }] = await Promise.all([docTypes(true)]);
  main.append(header('IT Documentation', 'Structured documentation for every customer: internet, firewalls, Wi-Fi, Microsoft 365, Active Directory, servers, apps and vendors — linked to devices, assets and passwords.',
    h('button', { onclick: () => docTemplatesModal() }, 'Templates')));
  main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, [['all', 'All documents'], ['exp', 'Expirations']].map(([k, l]) => h('button', { class: `bk-tab ${docUI.tab === k ? 'on' : ''}`, onclick: () => { docUI.tab = k; render(); } }, l))));
  if (docUI.tab === 'exp') return docExpirations(main, null);
  const q = h('input', { type: 'search', placeholder: 'Search every document…', value: docUI.q, style: 'max-width:300px' });
  let timer; q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { docUI.q = q.value.trim(); render(); }, 300); });
  const custs = kbCustomers();
  main.append(h('div', { class: 'row kb-filters' }, q,
    h('select', { style: 'width:auto', onchange: (e) => { docUI.tenant = e.target.value; render(); } }, h('option', { value: '' }, 'All customers'), custs.map((c) => h('option', { value: c.id, selected: docUI.tenant === c.id }, c.name))),
    h('select', { style: 'width:auto', onchange: (e) => { docUI.type = e.target.value; render(); } }, h('option', { value: '' }, 'All templates'), types.map((x) => h('option', { value: x.id, selected: docUI.type === x.id }, `${x.icon} ${x.name}`))),
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: docUI.archived, onchange: (e) => { docUI.archived = e.target.checked; render(); } }), ' Archived')));
  if (docUI.q) setTimeout(() => { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 0);
  const params = new URLSearchParams({ ...(docUI.q ? { q: docUI.q } : {}), ...(docUI.tenant ? { tenantId: docUI.tenant } : {}), ...(docUI.type ? { typeId: docUI.type } : {}), ...(docUI.archived ? { archived: '1' } : {}) });
  const { docs } = await api('GET', `/api/docs?${params}`);
  if (!docs.length) { main.append(h('div', { class: 'card empty' }, docUI.q || docUI.tenant || docUI.type ? 'Nothing matches.' : 'No documentation yet. Open a customer and use its Documentation tab to start — Internet, firewall, Wi-Fi, Microsoft 365…')); return; }
  main.append(docTable(docs, true));
}
function docTable(docs, showCustomer) {
  return h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Document', 'Template', showCustomer ? 'Customer' : null, 'Expires', 'Updated'].filter(Boolean).map((x) => h('th', {}, x)))),
    h('tbody', {}, docs.map((d) => h('tr', { class: 'click', onclick: () => go(docHref(d.tenantId, d.id)) },
      h('td', {}, h('div', { class: 'name' }, d.icon, ' ', d.name, d.archived ? h('span', { class: 'chip', style: 'margin-left:6px' }, 'archived') : null), d.summary ? h('div', { class: 'sub' }, d.summary) : null),
      h('td', { class: 'sub' }, d.type), showCustomer ? h('td', {}, d.customer) : null,
      h('td', {}, expiryChip(d.expires) || h('span', { class: 'sub' }, '—')), h('td', { class: 'sub' }, ago(d.updatedAt), h('div', {}, d.updatedBy)))))));
}
async function docExpirations(main, tid) {
  const days = docUI.days || 90;
  const r = await api('GET', `/api/docs/expirations?days=${days}${tid ? `&tenantId=${tid}` : ''}`);
  main.append(h('div', { class: 'row', style: 'margin-bottom:10px' }, h('span', { class: 'sub' }, 'Renewals, contracts, licenses, domains, SSL certificates and asset warranties in the next'),
    h('select', { style: 'width:auto', onchange: (e) => { docUI.days = +e.target.value; render(); } }, [30, 60, 90, 180, 365].map((n) => h('option', { value: n, selected: n === days }, `${n} days`))),
    h('span', { class: 'sub' }, '(and up to 30 days overdue).')));
  if (!r.items.length) { main.append(h('div', { class: 'card empty' }, 'Nothing expires in that time.')); return; }
  main.append(h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Date', 'What', 'Item', tid ? null : 'Customer'].filter(Boolean).map((x) => h('th', {}, x)))),
    h('tbody', {}, r.items.map((x) => h('tr', { class: 'click', onclick: () => go(x.kind === 'doc' ? docHref(x.tenantId, x.id) : `#/t/${x.tenantId}/assets/${x.id}`) },
      h('td', {}, expiryChip(x.date)), h('td', {}, x.what), h('td', {}, h('span', { class: 'name' }, x.icon, ' ', x.name), h('div', { class: 'sub' }, x.type)), tid ? null : h('td', {}, x.customer)))))));
}

// A customer's documentation: templates down the side (IT Glue's sidebar), overview or one template's documents.
async function docsCustomer(main, t) {
  const [{ types }, ov] = await Promise.all([docTypes(true), api('GET', `/api/docs/overview/${t.id}`)]);
  const cats = [...new Set(types.map((x) => x.category))];
  const side = h('aside', { class: 'doc-side' },
    h('button', { class: `rb-item ${!docUI.ctype ? 'on' : ''}`, onclick: () => { docUI.ctype = ''; render(); } }, h('span', {}, '🏠 Overview')),
    h('button', { class: `rb-item ${docUI.ctype === 'exp' ? 'on' : ''}`, onclick: () => { docUI.ctype = 'exp'; render(); } }, h('span', {}, '⏰ Expirations')),
    h('button', { class: `rb-item ${docUI.ctype === 'files' ? 'on' : ''}`, onclick: () => { docUI.ctype = 'files'; render(); } }, h('span', {}, '📁 Files & photos'), ov.files ? h('span', { class: 'count' }, String(ov.files)) : null),
    cats.map((c) => [h('h3', {}, c), types.filter((x) => x.category === c).map((x) => h('button', { class: `rb-item doc-type ${docUI.ctype === x.id ? 'on' : ''}`, onclick: () => { docUI.ctype = x.id; render(); } },
      h('span', {}, `${x.icon} ${x.name}`), ov.counts[x.id] ? h('span', { class: 'count' }, String(ov.counts[x.id])) : null))]),
    h('div', { class: 'doc-side-links' }, h('h3', {}, 'Also for this customer'),
      h('a', { href: `#/t/${t.id}/passwords` }, '🔑 Passwords'), h('a', { href: `#/t/${t.id}/assets` }, '📦 Assets'), h('a', { href: `#/t/${t.id}/knowledge` }, '📖 Knowledge'), h('a', { href: `#/t/${t.id}/machines` }, '🖥️ Devices')),
    h('button', { class: 'linkbtn', style: 'margin-top:10px', onclick: () => docTemplatesModal() }, 'Manage templates'));
  const body = h('div', { class: 'doc-main' });
  main.append(h('div', { class: 'doc-layout' }, side, body));
  if (docUI.ctype === 'exp') { body.append(header('Expirations')); return docExpirations(body, t.id); }
  if (docUI.ctype === 'files') return customerFilesPage(body, t);
  const type = types.find((x) => x.id === docUI.ctype);
  if (!type) {
    body.append(header('Documentation', `${t.name}’s IT documentation.`, h('button', { onclick: () => { docUI.ctype = 'files'; render(); } }, `📁 Files & photos${ov.files ? ` (${ov.files})` : ''}`)));
    body.append(h('div', { class: 'doc-cards' }, cats.map((c) => h('div', { class: 'card doc-card' }, h('h3', {}, c),
      types.filter((x) => x.category === c).map((x) => h('div', { class: 'doc-card-row' },
        h('a', { href: '#', onclick: (e) => { e.preventDefault(); docUI.ctype = x.id; render(); } }, `${x.icon} ${x.name}`),
        ov.counts[x.id] ? h('b', {}, String(ov.counts[x.id])) : h('a', { href: `#/t/${t.id}/docs/new-${x.id}`, class: 'sub' }, '+ add')))))));
    if (ov.recent.length) body.append(h('h2', { style: 'margin:18px 0 8px' }, 'Recently updated'), docTable(ov.recent, false));
    return;
  }
  body.append(header(`${type.icon} ${type.name}`, null, h('button', { class: 'primary', onclick: () => go(`#/t/${t.id}/docs/new-${type.id}`) }, `+ New ${type.name}`)));
  const q = h('input', { type: 'search', placeholder: `Search ${type.name}…`, value: docUI.cq, style: 'max-width:300px' });
  let timer; q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { docUI.cq = q.value.trim(); render(); }, 300); });
  body.append(h('div', { class: 'row kb-filters' }, q, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: docUI.archived, onchange: (e) => { docUI.archived = e.target.checked; render(); } }), ' Archived')));
  if (docUI.cq) setTimeout(() => { q.focus(); q.setSelectionRange(q.value.length, q.value.length); }, 0);
  const { docs } = await api('GET', `/api/docs?tenantId=${t.id}&typeId=${type.id}${docUI.cq ? `&q=${encodeURIComponent(docUI.cq)}` : ''}${docUI.archived ? '&archived=1' : ''}`);
  body.append(docs.length ? docTable(docs, false) : h('div', { class: 'card empty' }, docUI.cq ? 'Nothing matches.' : `No ${type.name} documented yet.`));
}

// Ask for the vault password, then retry (secrets in documents need the vault unlocked, like passwords do).
function vaultUnlockPrompt(retry) {
  const err = h('div');
  const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your SBS Beacon password' });
  const go2 = action(async () => { await api('POST', '/api/vault/unlock', { password: pw.value }); closeModal(); await retry(); }, err);
  pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') go2(); });
  openModal('Unlock the password vault', err, h('p', { class: 'sub' }, 'Secrets in documentation are protected like vault passwords. Unlocking keeps the vault open for 30 minutes.'),
    h('div', { class: 'row' }, pw, h('button', { class: 'primary', onclick: go2 }, 'Unlock')));
  setTimeout(() => pw.focus(), 0);
}
async function docSecret(d, field, why) {
  const res = await fetch(`/api/docs/item/${d.id}/secret`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify({ field, why }) });
  const data = await res.json().catch(() => ({}));
  if (res.status === 423) return new Promise((resolve) => vaultUnlockPrompt(async () => resolve(await docSecret(d, field, why))));
  if (!res.ok) throw new Error(data.error || 'failed');
  return data.value;
}

async function docView(main, t, id) {
  const d = await api('GET', `/api/docs/item/${id}`);
  const tid = d.tenantId;
  const linkChip = (target, x) => h('a', { class: 'doc-link', href: linkHref(target, tid, x.id) }, DOC_TARGET[target][1], ' ', x.name, x.sub ? h('span', { class: 'sub' }, ` · ${x.sub}`) : null);
  const value = (f) => {
    const v = d.data[f.key];
    switch (f.type) {
      case 'secret': {
        if (!d.secretsSet.includes(f.key)) return null;
        const box = h('span', { class: 'mono' }, '••••••••');
        let shown = false;
        return h('span', { class: 'vault-user' }, box,
          h('button', { class: 'vbtn', title: 'Show', onclick: action(async () => { if (shown) { box.textContent = '••••••••'; shown = false; return; } box.textContent = await docSecret(d, f.key, 'reveal'); shown = true; }) }, '👁'),
          h('button', { class: 'vbtn', title: 'Copy', onclick: action(async () => vaultCopy(await docSecret(d, f.key, 'copy'), f.label)) }, '⧉'));
      }
      case 'link': return d.links[f.key]?.length ? h('div', { class: 'doc-links' }, d.links[f.key].map((x) => linkChip(f.target, x))) : null;
      case 'checkbox': return v === undefined ? null : v ? '✓ Yes' : 'No';
      case 'date': return v ? (f.expires ? expiryChip(v) : fmtDay(v)) : null;
      case 'url': { const href = safeHref(v); return v ? (href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, v) : v) : null; }
      case 'email': return v ? h('a', { href: `mailto:${v}` }, v) : null;
      case 'phone': return v ? phoneLink(v) : null;
      case 'textarea': return v ? h('div', { class: 'doc-pre' }, v) : null;
      case 'number': return v === undefined ? null : Number(v).toLocaleString();
      default: return v === undefined || v === '' ? null : String(v);
    }
  };
  const rows = d.fields.map((f) => [f, value(f)]);
  const filled = rows.filter(([, v]) => v != null), empty = rows.filter(([, v]) => v == null);
  const upload = h('input', { type: 'file', multiple: true, style: 'display:none' });
  upload.addEventListener('change', action(async () => {
    for (const f of upload.files) { if (f.size > 25 * 1024 * 1024) { toast(`${f.name} is over 25 MB`); continue; } await api('POST', `/api/docs/item/${d.id}/files`, { name: f.name, type: f.type, data: await readB64(f) }); }
    upload.value = ''; render();
  }));
  main.append(
    h('div', { class: 'cf-crumb' }, h('a', { href: `#/t/${tid}/docs`, onclick: () => { docUI.ctype = d.typeId; } }, d.type), ' › ', d.name),
    header(`${d.icon} ${d.name}`, null,
      h('button', { class: 'primary', onclick: () => docEditor(main, t, d, d.typeId) }, 'Edit'),
      h('button', { onclick: () => docRevisions(d) }, `History${d.revisions ? ` (${d.revisions})` : ''}`),
      h('button', { onclick: action(async () => { await api('PATCH', `/api/docs/item/${d.id}`, { archived: !d.archived }); toast(d.archived ? 'Restored' : 'Archived'); render(); }) }, d.archived ? 'Restore' : 'Archive'),
      h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete “${d.name}”? Its history and attachments are deleted too.`)) return; await api('DELETE', `/api/docs/item/${d.id}`); toast('Deleted'); go(`#/t/${tid}/docs`); }) }, 'Delete')),
    h('div', { class: 'kb-meta', style: 'margin:-8px 0 14px' }, h('span', { class: 'chip' }, d.type), h('span', { class: 'chip accent' }, d.customer), d.archived ? h('span', { class: 'chip warn' }, 'archived') : null,
      h('span', { class: 'sub' }, `Updated ${ago(d.updatedAt)} by ${d.updatedBy}`)),
    h('div', { class: 'doc-view' },
      h('div', { class: 'card' },
        filled.length ? h('table', { class: 'doc-fields' }, h('tbody', {}, filled.map(([f, v]) => h('tr', {}, h('th', {}, f.label), h('td', {}, v))))) : h('div', { class: 'sub' }, 'Nothing filled in yet.'),
        empty.length ? h('details', { class: 'sub', style: 'margin-top:10px' }, h('summary', {}, `${empty.length} empty field${empty.length === 1 ? '' : 's'}`), empty.map(([f]) => f.label).join(', ')) : null),
      h('div', {},
        h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h3', { style: 'margin:0' }, 'Related items'), h('button', { class: 'sm', onclick: () => docRelatedModal(d) }, '+ Add')),
          d.related.length ? h('div', { class: 'doc-links', style: 'margin-top:8px' }, d.related.map((x) => h('span', { class: 'doc-rel' }, linkChip(x.target, x),
            h('button', { class: 'att-x', title: 'Remove', onclick: action(async () => { await api('PATCH', `/api/docs/item/${d.id}`, { related: d.related.filter((y) => !(y.target === x.target && y.id === x.id)).map((y) => ({ target: y.target, id: y.id })) }); render(); }) }, '×'))))
            : h('div', { class: 'sub', style: 'margin-top:6px' }, 'Link anything else that belongs with this.'),
          d.backlinks.length ? [h('h3', { style: 'margin:14px 0 6px' }, 'Referenced by'), h('div', { class: 'doc-links' }, d.backlinks.map((x) => h('a', { class: 'doc-link', href: docHref(tid, x.id) }, x.icon, ' ', x.name, h('span', { class: 'sub' }, ` · ${x.type}`))))] : null),
        h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h3', { style: 'margin:0' }, `Attachments${d.files.length ? ` (${d.files.length})` : ''}`), upload, h('button', { class: 'sm', onclick: () => upload.click() }, '📎 Add files')),
          d.files.length ? h('div', { class: 'att-list', style: 'margin-top:8px' }, d.files.map((f) => h('span', { class: 'att' }, h('a', { href: `/api/docs/files/${f.id}`, style: 'color:inherit;text-decoration:none' }, `${kbFileIcon(f.name)} ${f.name}`),
            h('span', { class: 'sub' }, fmtBytes(f.size)), h('button', { class: 'att-x', title: 'Remove', onclick: action(async () => { if (!confirm(`Remove ${f.name}?`)) return; await api('DELETE', `/api/docs/files/${f.id}`); render(); }) }, '×'))))
            : h('div', { class: 'sub', style: 'margin-top:6px' }, 'Diagrams, configs, PDFs, screenshots — up to 25 MB each.')))));
}

async function docEditor(main, t, d, typeId) {
  const { types } = await docTypes();
  const type = types.find((x) => x.id === typeId);
  if (!type) { main.append(h('div', { class: 'err' }, 'That template no longer exists.')); return; }
  const tid = d ? d.tenantId : t.id;
  const opts = await api('GET', `/api/docs/options/${tid}`);
  const err = h('div');
  const name = h('input', { type: 'text', value: d?.name || '', placeholder: 'Leave blank to use the first field' });
  const inputs = {};
  const control = (f) => {
    const v = d ? d.data[f.key] : undefined;
    switch (f.type) {
      case 'textarea': return h('textarea', { rows: 4 }, v || '');
      case 'number': return h('input', { type: 'number', step: 'any', value: v ?? '' });
      case 'date': return h('input', { type: 'date', value: v || '' });
      case 'select': return h('select', {}, h('option', { value: '' }, '—'), f.options.map((o) => h('option', { value: o, selected: v === o }, o)));
      case 'checkbox': return h('input', { type: 'checkbox', checked: !!v });
      case 'url': return h('input', { type: 'text', value: v || '', placeholder: 'https://…' });
      case 'email': return h('input', { type: 'email', value: v || '' });
      case 'phone': return h('input', { type: 'text', value: v || '' });
      case 'secret': { const i = h('input', { type: 'password', autocomplete: 'new-password', placeholder: d?.secretsSet.includes(f.key) ? '(unchanged — type to replace)' : '' }); i.dataset.secret = '1'; i.addEventListener('input', () => { i.dataset.dirty = '1'; }); return i; }
      case 'link': {
        const list = opts[f.target] || [];
        const cur = new Set(v === undefined ? [] : f.multi ? v : [v]);
        if (!f.multi) return h('select', {}, h('option', { value: '' }, list.length ? '— none —' : `No ${DOC_TARGET[f.target][0].toLowerCase()}s for this customer yet`), list.map((x) => h('option', { value: x.id, selected: cur.has(x.id) }, `${x.name}${x.sub ? ` · ${x.sub}` : ''}`)));
        const box = h('div', { class: 'tp-list doc-multi' }, list.length ? list.map((x) => h('label', { class: 'tp-row' }, h('input', { type: 'checkbox', value: x.id, checked: cur.has(x.id) }), h('span', {}, x.name, x.sub ? h('span', { class: 'sub' }, ` · ${x.sub}`) : null)))
          : h('div', { class: 'sub', style: 'padding:6px' }, `No ${DOC_TARGET[f.target][0].toLowerCase()}s for this customer yet.`));
        box.dataset.multi = '1';
        return box;
      }
      default: return h('input', { type: 'text', value: v ?? '' });
    }
  };
  const fieldsEl = type.fields.map((f) => {
    const c = control(f); inputs[f.key] = c;
    return f.type === 'checkbox' ? h('label', { class: 'check doc-field' }, c, ` ${f.label}`)
      : h('div', { class: `field doc-field ${['textarea', 'link'].includes(f.type) && (f.type === 'textarea' || f.multi) ? 'wide' : ''}` }, h('label', {}, f.label, f.required ? h('span', { class: 'req' }, ' *') : null, f.expires ? h('span', { class: 'sub' }, ' (tracked in Expirations)') : null, f.type === 'secret' ? h('span', { class: 'sub' }, ' 🔒 encrypted') : null), c, f.help ? h('div', { class: 'hint' }, f.help) : null);
  });
  const save = action(async () => {
    const values = {};
    for (const f of type.fields) {
      const c = inputs[f.key];
      if (f.type === 'secret') { if (c.dataset.dirty) values[f.key] = c.value; continue; }
      if (f.type === 'checkbox') values[f.key] = c.checked;
      else if (f.type === 'link' && f.multi) values[f.key] = [...c.querySelectorAll('input:checked')].map((x) => x.value);
      else values[f.key] = c.value;
    }
    const out = d ? await api('PATCH', `/api/docs/item/${d.id}`, { name: name.value || d.name, values }) : await api('POST', '/api/docs', { tenantId: tid, typeId: type.id, name: name.value, values });
    toast('Saved');
    if (d && state.routeArg === d.id) render(); else go(docHref(tid, out.id));
  }, err);
  main.replaceChildren(
    h('div', { class: 'cf-crumb' }, h('a', { href: `#/t/${tid}/docs`, onclick: () => { docUI.ctype = type.id; } }, type.name), ' › ', d ? d.name : 'New'),
    header(d ? `Edit ${d.name}` : `New ${type.name}`, null, h('button', { onclick: () => (d ? render() : history.back()) }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save')),
    err,
    h('div', { class: 'card doc-form' }, h('div', { class: 'field' }, h('label', {}, 'Document name'), name), h('div', { class: 'doc-grid' }, fieldsEl)),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Save')));
  setTimeout(() => (inputs[type.fields[0].key]?.focus?.()), 0);
}

async function docRelatedModal(d) {
  const opts = await api('GET', `/api/docs/options/${d.tenantId}`);
  const err = h('div');
  const target = h('select', { style: 'width:auto' }, Object.entries(DOC_TARGET).map(([k, [l, i]]) => h('option', { value: k }, `${i} ${l}`)));
  const item = h('select', {});
  const fill = () => item.replaceChildren(...(opts[target.value] || []).filter((x) => !(target.value === 'doc' && x.id === d.id)).map((x) => h('option', { value: x.id }, `${x.name}${x.sub ? ` · ${x.sub}` : ''}`)));
  target.addEventListener('change', fill); fill();
  openModal('Add a related item', err, h('div', { class: 'row', style: 'flex-wrap:nowrap' }, target, item),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: action(async () => {
      if (!item.value) throw new Error('nothing to link');
      await api('PATCH', `/api/docs/item/${d.id}`, { related: [...d.related.map((y) => ({ target: y.target, id: y.id })), { target: target.value, id: item.value }] });
      closeModal(); render();
    }, err) }, 'Add'), h('button', { onclick: closeModal }, 'Cancel')));
}

async function docRevisions(d) {
  const { revisions } = await api('GET', `/api/docs/item/${d.id}/revisions`);
  const show = (data) => h('table', { class: 'doc-fields' }, h('tbody', {}, d.fields.filter((f) => f.type !== 'secret' && data[f.key] !== undefined && data[f.key] !== '').map((f) => {
    const v = data[f.key], cur = d.data[f.key];
    const same = JSON.stringify(v) === JSON.stringify(cur);
    return h('tr', { class: same ? '' : 'doc-changed' }, h('th', {}, f.label), h('td', {}, f.type === 'link' ? `${(Array.isArray(v) ? v : [v]).length} linked` : f.type === 'checkbox' ? (v ? 'Yes' : 'No') : String(v)));
  })));
  openModal(`${d.name} — history`, revisions.length ? h('div', { style: 'max-height:65vh;overflow:auto' }, h('p', { class: 'sub' }, 'Earlier versions, newest first. Highlighted fields differ from now. Secrets are not kept in the history.'),
    revisions.map((r) => h('details', { class: 'doc-rev' }, h('summary', {}, `${fmtDate(r.at)} · ${r.by}${r.name !== d.name ? ` · was “${r.name}”` : ''}`), show(r.data))))
    : h('div', { class: 'empty' }, 'No earlier versions yet.'));
}

function deviceDocs(n) {
  const box = h('div', { style: 'margin-bottom:14px' });
  api('GET', `/api/docs/linked/device/${n.id}`).then(({ docs }) => {
    if (!docs.length) return;
    box.append(h('h3', {}, 'Documentation'), h('div', { class: 'doc-links' }, docs.map((d) => h('a', { class: 'doc-link', href: docHref(d.tenantId, d.id), onclick: () => closeModal() }, d.icon, ' ', d.name, h('span', { class: 'sub' }, ` · ${d.type}`)))));
  }).catch(() => {});
  return box;
}

// Templates: the built-in ones (editable) and your own.
async function docTemplatesModal() {
  const { types } = await docTypes(true);
  const cats = [...new Set(types.map((x) => x.category))];
  openModal('Documentation templates',
    h('p', { class: 'sub' }, 'Each template is a form for one kind of documentation. Edit the built-in ones to fit how you work, or create your own.'),
    h('div', { style: 'max-height:60vh;overflow:auto' }, cats.map((c) => [h('h3', { style: 'margin-top:12px' }, c), types.filter((x) => x.category === c).map((x) => h('div', { class: 'row doc-tpl-row' },
      h('span', { style: 'flex:1' }, `${x.icon} ${x.name}`, h('span', { class: 'sub' }, ` · ${x.fields.length} fields${x.count ? ` · ${x.count} documents` : ''}`)),
      h('button', { class: 'sm', onclick: () => docTemplateEditor(x, cats) }, 'Edit')))])),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: () => docTemplateEditor(null, cats) }, '+ New template')));
}
function docTemplateEditor(x, cats) {
  const err = h('div');
  const name = h('input', { type: 'text', value: x?.name || '', placeholder: 'e.g. Alarm system' });
  const category = h('input', { type: 'text', value: x?.category || '', list: 'doc-cats', placeholder: 'e.g. Building' });
  const icon = h('input', { type: 'text', value: x?.icon || '📄', style: 'width:70px', maxlength: 4 });
  const rows = h('div', { class: 'doc-tpl-fields' });
  const addRow = (f = { label: '', type: 'text' }) => {
    const label = h('input', { type: 'text', value: f.label, placeholder: 'Field name' });
    const type = h('select', { style: 'width:auto' }, Object.entries(DOC_FTYPE).map(([k, l]) => h('option', { value: k, selected: f.type === k }, l)));
    const extra = h('div', { class: 'row', style: 'gap:8px;flex-wrap:wrap' });
    const required = h('input', { type: 'checkbox', checked: !!f.required });
    const state2 = { options: (f.options || []).join('\n'), expires: !!f.expires, target: f.target || 'device', multi: !!f.multi };
    const drawExtra = () => {
      extra.replaceChildren();
      if (type.value === 'select') { const o = h('textarea', { rows: 2, placeholder: 'One choice per line', oninput: (e) => { state2.options = e.target.value; } }, state2.options); extra.append(o); }
      if (type.value === 'date') extra.append(h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', checked: state2.expires, onchange: (e) => { state2.expires = e.target.checked; } }), ' Track in Expirations'));
      if (type.value === 'link') extra.append(h('select', { style: 'width:auto', onchange: (e) => { state2.target = e.target.value; } }, Object.entries(DOC_TARGET).map(([k, [l]]) => h('option', { value: k, selected: state2.target === k }, l))),
        h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', checked: state2.multi, onchange: (e) => { state2.multi = e.target.checked; } }), ' Several'));
    };
    type.addEventListener('change', drawExtra); drawExtra();
    const r = h('div', { class: 'doc-tpl-field' },
      h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:6px' }, label, type, h('label', { class: 'check', style: 'margin:0;white-space:nowrap' }, required, ' Required'),
        h('button', { type: 'button', class: 'rb-x', title: 'Move up', onclick: () => r.previousElementSibling && rows.insertBefore(r, r.previousElementSibling) }, '↑'),
        h('button', { type: 'button', class: 'rb-x', title: 'Remove (its values are hidden)', onclick: () => r.remove() }, '×')), extra);
    r.get = () => ({ key: f.key, label: label.value, type: type.value, required: required.checked, options: state2.options, expires: state2.expires, target: state2.target, multi: state2.multi });
    rows.append(r);
  };
  (x?.fields || [{ label: 'Name', type: 'text', required: true }, { label: 'Notes', type: 'textarea' }]).forEach(addRow);
  openModal(x ? `Edit template: ${x.name}` : 'New template', err,
    h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:8px' }, h('div', { class: 'field', style: 'flex:2' }, h('label', {}, 'Name'), name), h('div', { class: 'field', style: 'flex:2' }, h('label', {}, 'Category'), category, h('datalist', { id: 'doc-cats' }, cats.map((c) => h('option', { value: c })))), h('div', { class: 'field' }, h('label', {}, 'Icon'), icon)),
    h('label', {}, h('b', {}, 'Fields')), h('div', { style: 'max-height:48vh;overflow:auto' }, rows), h('button', { type: 'button', class: 'linkbtn', onclick: () => addRow() }, '+ Add field'),
    h('div', { class: 'row', style: 'margin-top:12px' },
      h('button', { class: 'primary', onclick: action(async () => {
        const body = { name: name.value, category: category.value, icon: icon.value, fields: [...rows.children].map((r) => r.get()) };
        if (x) await api('PUT', `/api/docs/types/${x.id}`, body); else await api('POST', '/api/docs/types', body);
        docTypesCache = null; closeModal(); toast('Template saved'); render();
      }, err) }, 'Save'),
      x ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the template “${x.name}”?`)) return; await api('DELETE', `/api/docs/types/${x.id}`); docTypesCache = null; closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : null,
      h('button', { onclick: closeModal }, 'Cancel')));
  modal.classList.add('wide');
  const onClose = () => { if (modal.open) return; modal.removeEventListener('close', onClose); modal.classList.remove('wide'); };
  modal.addEventListener('close', onClose);
}

// ---------- network topology map (Network tab → Topology map) ----------
// Internet → gateway → switches → devices, from the scanners' data. Pan by dragging, zoom with the wheel or the buttons.
const TOPO_ICON = { internet: '🌐', gateway: '🛡️', windows: '🖥️', mac: '💻', linux: '🐧', server: '🗄️', printer: '🖨️', network: '🔀', firewall: '🛡️', wifi: '📶', nas: '💾', camera: '📷', phone: '☎️', mobile: '📱', tv: '📺', iot: '💡', unknown: '❔' };
const topoUI = { site: '', q: '', infraOnly: false, sel: null };
const TW = 176, TH = 52, HG = 16, VG = 70, RG = 34, COLS = 4;

async function topologyView(main, t, d) {
  const { sites } = await api('GET', `/api/t/${t.id}/network/topology`);
  if (!sites.length) { main.append(h('div', { class: 'card empty' }, 'Add a scanner and run a scan to draw the map.')); return; }
  if (!sites.some((s) => s.scannerId === topoUI.site)) topoUI.site = sites[0].scannerId;
  const site = sites.find((s) => s.scannerId === topoUI.site);
  const devById = new Map(d.devices.map((x) => [x.id, x]));
  const search = h('input', { type: 'search', placeholder: 'Find a device (name, IP, MAC)…', value: topoUI.q, style: 'max-width:260px' });
  const infra = h('label', { class: 'check', style: 'margin:0' }, h('input', { type: 'checkbox', checked: topoUI.infraOnly, onchange: (e) => { topoUI.infraOnly = e.target.checked; draw(true); } }), ' Network equipment only');
  const svgWrap = h('div', { class: 'topo-canvas' });
  const side = h('div', { class: 'topo-side' });
  const legend = h('div', { class: 'topo-legend' },
    h('span', {}, h('i', { class: 'lg solid' }), 'switch port (from SNMP)'), h('span', {}, h('i', { class: 'lg lldp' }), 'switch link (LLDP)'), h('span', {}, h('i', { class: 'lg dash' }), 'assumed'),
    h('span', {}, h('i', { class: 'lg box ok' }), 'watched: up'), h('span', {}, h('i', { class: 'lg box bad' }), 'down'), h('span', {}, h('i', { class: 'lg box agent' }), 'has the agent'));
  let view = null, svgEl = null, layout = null;
  const zoomBy = (f, cx, cy) => {
    if (!view) return;
    const nw = Math.max(200, Math.min(layout.w * 3, view.w / f)), nh = nw * (view.h / view.w);
    const px = cx ?? view.x + view.w / 2, py = cy ?? view.y + view.h / 2;
    view = { x: px - ((px - view.x) * nw) / view.w, y: py - ((py - view.y) * nh) / view.h, w: nw, h: nh };
    svgEl.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
  };
  const fit = () => {
    const box = svgWrap.getBoundingClientRect(), ar = (box.height || 600) / (box.width || 1000);
    let w = layout.w + 80, hh = layout.h + 80;
    if (hh / w > ar) w = hh / ar; else hh = w * ar;
    view = { x: (layout.w - w) / 2, y: -40 - (hh - layout.h - 80) / 2, w, h: hh };
    // Large networks: don't shrink below readable; start at the top, centred on the Internet and gateway.
    const minScale = 0.7, bw = box.width || 1000;
    if (bw / w < minScale) { w = bw / minScale; hh = w * ar; view = { x: layout.w / 2 - w / 2, y: -30, w, h: hh }; }
    svgEl.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
  };
  const download = () => {
    const clone = svgEl.cloneNode(true);
    clone.setAttribute('viewBox', `-40 -40 ${layout.w + 80} ${layout.h + 80}`);
    clone.setAttribute('width', layout.w + 80); clone.setAttribute('height', layout.h + 80);
    clone.insertBefore(svg('rect', { x: -40, y: -40, width: layout.w + 80, height: layout.h + 80, fill: '#ffffff' }), clone.firstChild);
    const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' }));
    const a = h('a', { href: url, download: `${t.name} - ${site.site} network map.svg`.replace(/[^\w .-]+/g, '') }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  main.append(
    h('div', { class: 'row topo-bar' },
      sites.length > 1 ? h('select', { style: 'width:auto', onchange: (e) => { topoUI.site = e.target.value; topoUI.sel = null; render(); } }, sites.map((s) => h('option', { value: s.scannerId, selected: s.scannerId === topoUI.site }, s.site))) : h('b', {}, site.site),
      search, infra, h('span', { style: 'flex:1' }),
      h('button', { class: 'sm', title: 'Zoom out', onclick: () => zoomBy(1 / 1.25) }, '−'), h('button', { class: 'sm', title: 'Zoom in', onclick: () => zoomBy(1.25) }, '+'),
      h('button', { class: 'sm', onclick: () => fit() }, 'Fit'), h('button', { class: 'sm', onclick: download }, '⬇ Image (SVG)')),
    !site.switchData ? h('div', { class: 'secret', style: 'margin-bottom:10px' }, 'Devices are drawn on the gateway because no switch reported its port table yet. Add your switches’ read-only SNMP community in this site’s scanner settings (', h('a', { href: '#', onclick: (e) => { e.preventDefault(); const sc = d.scanners.find((x) => x.nodeId === site.scannerId); if (sc) scannerModal(t, sc, d); } }, 'Settings'), ') and scan again: the map then shows which switch port each device is on.')
      : h('div', { class: 'sub', style: 'margin-bottom:8px' }, `${site.switches} switch${site.switches === 1 ? '' : 'es'} reported port data${site.gateway ? ` · gateway ${site.gateway}` : ''}.`),
    h('div', { class: 'nmap' }, svgWrap, side), legend);
  search.addEventListener('input', () => { topoUI.q = search.value; draw(false); });

  function buildTree() {
    const keep = (n) => !topoUI.infraOnly || n.kind !== 'device';
    const nodes = new Map(site.nodes.filter(keep).map((n) => [n.id, { ...n, kids: [] }]));
    const edgeTo = new Map();
    for (const e of site.edges) { if (!nodes.has(e.to) || !nodes.has(e.from)) continue; nodes.get(e.from).kids.push(nodes.get(e.to)); edgeTo.set(e.to, e); }
    const order = (a, b) => (a.kind === b.kind ? 0 : a.kind === 'device' ? 1 : -1) || String(a.type).localeCompare(String(b.type)) || String(a.name).localeCompare(String(b.name), undefined, { numeric: true });
    for (const n of nodes.values()) n.kids.sort(order);
    return { root: nodes.get('internet'), edgeTo, nodes };
  }
  // Each node: its leaf devices as a grid block, then its sub-trees, side by side on the row below.
  function measure(n) {
    const leaves = n.kids.filter((k) => !k.kids.length && k.kind === 'device'), subs = n.kids.filter((k) => !leaves.includes(k));
    n.leaves = leaves; n.subs = subs;
    const cols = Math.min(COLS, leaves.length);
    n.leafW = cols ? cols * TW + (cols - 1) * HG : 0;
    n.leafRows = Math.ceil(leaves.length / COLS);
    const blocks = [...(leaves.length ? [n.leafW + 16] : []), ...subs.map((k) => measure(k))];
    n.childW = blocks.reduce((a, b) => a + b, 0) + Math.max(0, blocks.length - 1) * HG * 2;
    n.w = Math.max(TW, n.childW);
    return n.w;
  }
  function place(n, left, top, out) {
    n.x = left + n.w / 2; n.y = top; out.push(n);
    let bx = left + (n.w - n.childW) / 2;
    const rowTop = top + TH + VG;
    let bottom = top + TH;
    if (n.leaves.length) {
      n.grid = { left: bx + 16, top: rowTop };
      n.leaves.forEach((k, i) => { const r = Math.floor(i / COLS), c = i % COLS; k.x = bx + 16 + c * (TW + HG) + TW / 2; k.y = rowTop + r * (TH + RG); out.push(k); });
      bottom = Math.max(bottom, rowTop + n.leafRows * (TH + RG) - RG);
      bx += n.leafW + 16 + HG * 2;
    }
    for (const k of n.subs) { bottom = Math.max(bottom, place(k, bx, rowTop, out)); bx += k.w + HG * 2; }
    return bottom;
  }
  function draw(refit) {
    const { root, edgeTo } = buildTree();
    measure(root);
    const all = [];
    const height = place(root, 0, 0, all);
    layout = { w: root.w, h: height };
    const q = topoUI.q.trim().toLowerCase();
    const hit = (n) => q && [n.name, n.ip, n.mac, n.vendor, n.model].some((v) => v && String(v).toLowerCase().includes(q));
    const g = [];
    const line = (x1, y1, x2, y2, style) => svg('line', { x1, y1, x2, y2, stroke: style === 'lldp' ? '#1f5fa8' : style === 'dash' ? '#94a3b8' : '#64748b', 'stroke-width': style === 'lldp' ? 2.5 : 1.5, 'stroke-dasharray': style === 'dash' ? '5 4' : null });
    const styleOf = (e) => (!e || e.assumed ? 'dash' : e.lldp ? 'lldp' : 'solid');
    const label = (x, y, text) => (text ? svg('text', { x, y, 'font-size': 10.5, fill: '#475569', 'text-anchor': 'middle', 'font-family': 'Inter, system-ui, sans-serif' }, text) : null);
    // Links
    for (const n of all) {
      if (!n.kids.length) continue;
      const busY = n.y + TH + VG / 2;
      const subs = n.subs, xs = subs.map((k) => k.x);
      if (n.leaves.length) xs.push(n.grid.left - 10);
      const anySolid = n.kids.some((k) => styleOf(edgeTo.get(k.id)) !== 'dash');
      g.push(line(n.x, n.y + TH, n.x, busY, anySolid ? 'solid' : 'dash'));
      if (xs.length) g.push(line(Math.min(n.x, ...xs), busY, Math.max(n.x, ...xs), busY, anySolid ? 'solid' : 'dash'));
      for (const k of subs) { const e = edgeTo.get(k.id); g.push(line(k.x, busY, k.x, k.y, styleOf(e)), label(k.x, k.y - 6, e?.port ? `${e.port}${e.remotePort ? ` ↔ ${e.remotePort}` : ''}` : '')); }
      if (n.leaves.length) {
        const tx = n.grid.left - 10, lastRowY = n.grid.top + (n.leafRows - 1) * (TH + RG) - RG / 2;
        const leafSolid = n.leaves.some((k) => styleOf(edgeTo.get(k.id)) !== 'dash');
        g.push(line(tx, busY, tx, lastRowY, leafSolid ? 'solid' : 'dash'));
        for (let r = 0; r < n.leafRows; r++) {
          const rowY = n.grid.top + r * (TH + RG) - RG / 2;
          const row = n.leaves.slice(r * COLS, r * COLS + COLS);
          g.push(line(tx, rowY, Math.max(...row.map((k) => k.x)), rowY, leafSolid ? 'solid' : 'dash'));
          for (const k of row) { const e = edgeTo.get(k.id); g.push(line(k.x, rowY, k.x, k.y, styleOf(e)), e?.port ? svg('text', { x: k.x + 4, y: rowY + 12, 'font-size': 10, fill: '#475569', 'font-family': 'Inter, system-ui, sans-serif' }, e.port) : null); }
        }
      }
    }
    // Boxes
    for (const n of all) {
      const big = n.kind !== 'device';
      const stroke = hit(n) ? '#f59e0b' : n.status === 'down' ? '#dc2626' : n.status === 'up' ? '#16a34a' : n.agent ? '#2563eb' : big ? '#1f5fa8' : '#cbd5e1';
      const fill = n.kind === 'internet' ? '#eef5fc' : big ? '#f3f8fd' : '#ffffff';
      const name = String(n.name || '').length > 22 ? `${String(n.name).slice(0, 21)}…` : n.name;
      const sub = n.kind === 'internet' ? (site.gateway ? 'WAN' : '') : [n.ip, n.isScanner ? 'scanner' : n.agent ? 'agent' : n.model].filter(Boolean).join(' · ');
      const grp = svg('g', { transform: `translate(${n.x - TW / 2},${n.y})`, style: 'cursor:pointer', opacity: n.missing ? 0.5 : 1, 'data-id': n.id },
        svg('rect', { width: TW, height: TH, rx: 9, fill, stroke, 'stroke-width': hit(n) || topoUI.sel === n.id ? 3 : n.status || n.agent || big ? 2 : 1 }),
        svg('text', { x: 12, y: 32, 'font-size': 20 }, TOPO_ICON[n.kind === 'internet' ? 'internet' : n.kind === 'gateway' && (!n.type || n.type === 'unknown') ? 'gateway' : n.type] || '❔'),
        svg('text', { x: 42, y: 22, 'font-size': 12.5, 'font-weight': 600, fill: '#0f172a', 'font-family': 'Inter, system-ui, sans-serif' }, name),
        svg('text', { x: 42, y: 39, 'font-size': 11, fill: '#64748b', 'font-family': 'ui-monospace, SFMono-Regular, Menlo, monospace' }, sub.length > 26 ? `${sub.slice(0, 25)}…` : sub),
        svg('title', {}, [n.name, n.ip, n.mac, n.vendor].filter(Boolean).join('\n')));
      grp.addEventListener('click', (e) => { e.stopPropagation(); topoUI.sel = n.id; showSide(n, edgeTo); draw(false); });
      g.push(grp);
    }
    const prev = view;
    svgEl = svg('svg', { class: 'topo-svg', xmlns: 'http://www.w3.org/2000/svg', role: 'img', 'aria-label': `Network map of ${site.site}` }, ...g.filter(Boolean));
    svgWrap.replaceChildren(svgEl);
    if (refit || !prev) requestAnimationFrame(() => { fit(); if (q) focusFirst(); }); else { view = prev; svgEl.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`); if (q) focusFirst(); }
    function focusFirst() {
      const m = all.find(hit);
      if (!m || !view) return;
      view = { ...view, x: m.x - view.w / 2, y: m.y + TH / 2 - view.h / 2 };
      svgEl.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
    }
    // Pan and zoom
    let drag = null;
    svgEl.addEventListener('pointerdown', (e) => { if (e.target.closest('g[data-id]')) return; drag = { x: e.clientX, y: e.clientY, v: { ...view } }; svgEl.setPointerCapture(e.pointerId); svgEl.classList.add('drag'); });
    svgEl.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const s = view.w / svgWrap.getBoundingClientRect().width;
      view = { ...drag.v, x: drag.v.x - (e.clientX - drag.x) * s, y: drag.v.y - (e.clientY - drag.y) * s };
      svgEl.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
    });
    const end = () => { drag = null; svgEl.classList.remove('drag'); };
    svgEl.addEventListener('pointerup', end); svgEl.addEventListener('pointercancel', end);
    svgEl.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = svgWrap.getBoundingClientRect();
      zoomBy(e.deltaY < 0 ? 1.15 : 1 / 1.15, view.x + ((e.clientX - r.left) / r.width) * view.w, view.y + ((e.clientY - r.top) / r.height) * view.h);
    }, { passive: false });
    svgEl.addEventListener('click', () => { if (topoUI.sel) { topoUI.sel = null; side.replaceChildren(sideHint()); draw(false); } });
  }
  const sideHint = () => h('div', { class: 'sub' }, h('b', {}, `${site.nodes.filter((n) => n.kind !== 'internet').length} devices`), h('br'), 'Click a device for details. Drag to move around, scroll to zoom.');
  function showSide(n, edgeTo) {
    const e = edgeTo.get(n.id);
    const parent = e && site.nodes.find((x) => x.id === e.from);
    const kv = (k, v) => (v || v === 0 ? [h('dt', {}, k), h('dd', {}, v)] : null);
    const x = devById.get(n.id);
    side.replaceChildren(...[
      h('div', { class: 'topo-side-h' }, h('span', { style: 'font-size:22px' }, TOPO_ICON[n.kind === 'internet' ? 'internet' : n.type] || TOPO_ICON.gateway), h('b', {}, n.name)),
      h('dl', { class: 'kv' },
        kv('Type', n.kind === 'internet' ? 'Internet' : NET_TYPES[n.type] || (n.kind === 'gateway' ? 'Router / gateway' : '')), kv('IP address', n.ip), kv('MAC', n.mac), kv('Maker', n.vendor), kv('Model', n.model),
        kv('Connected to', parent ? `${parent.name}${e.port ? ` · port ${e.port}` : ''}${e.remotePort ? ` (its ${e.remotePort})` : ''}` : null),
        kv('How we know', e ? (e.assumed ? 'Assumed — no switch reported this device' : e.lldp ? 'LLDP (the switches told each other)' : 'The switch’s port table') : null),
        kv('Watched', n.monitor ? (n.status === 'down' ? 'Down' : `Up${n.latencyMs != null ? ` · ${n.latencyMs} ms` : ''}`) : null),
        kv('Agent', n.agent ? n.agent.name : null), kv('Seen', n.missing ? 'Not found in the latest scan' : null)),
      x ? h('button', { class: 'sm primary', style: 'margin-top:8px', onclick: () => deviceModal(t, x, d) }, 'Details & settings') : null,
      n.kind === 'gateway' && n.assumed ? h('div', { class: 'sub', style: 'margin-top:8px' }, 'The scanner hasn’t reported its gateway yet (it needs agent 1.3.2). It will after the next scan.') : null].filter(Boolean));
  }
  side.replaceChildren(sideHint());
  draw(true);
  if (topoUI.sel) { const n = site.nodes.find((x) => x.id === topoUI.sel); if (n) showSide(n, buildTree().edgeTo); }
}

// ---------- contacts (a customer's people) ----------
// Everyone at the customer: name, email, phones, title, department, location, flags — and whether they have a portal login.
const ctUI = { q: '' };
async function contactsPage(main, t, admin) {
  const d = await api('GET', `/api/t/${t.id}/contacts`);
  const canEdit = d.canEdit;
  const res = h('div');
  const mailPw = () => localStorage.getItem('mailTempPw') !== '0';
  const tempPwNote = (who, r, reset) => h('div', { class: 'secret' },
    r.emailed ? `${reset ? 'Password reset' : 'Portal access given'}. We emailed ${who} the temporary password and a sign-in link. In case they need it again (shown once): `
      : `${reset ? 'Password reset' : 'Portal access given'}. Send ${who} this temporary password (shown once): `,
    h('code', {}, r.tempPassword), ' — they’ll choose their own when they sign in.');
  main.append(header('Contacts', `${t.name}’s people. Only contacts (and technicians) can open tickets by email.`,
    canEdit ? h('button', { class: 'primary', onclick: () => contactModal(t, null, res, tempPwNote) }, '+ Add contact') : null));
  const prim = d.contacts.find((c) => c.primary);
  main.append(h('div', { class: 'stats' },
    h('div', { class: 'stat' }, h('div', { class: 'n' }, String(d.contacts.length)), h('div', { class: 'l' }, 'Contacts')),
    h('div', { class: 'stat' }, h('div', { class: 'n' }, String(d.contacts.filter((c) => c.login).length)), h('div', { class: 'l' }, 'With a portal login')),
    h('div', { class: 'stat' }, h('div', { class: 'n', style: 'font-size:16px;padding-top:6px' }, prim ? prim.name : '—'), h('div', { class: 'l' }, 'Primary contact')),
    h('div', { class: 'stat' }, h('div', { class: 'n' }, String(d.contacts.filter((c) => c.vip).length)), h('div', { class: 'l' }, 'VIPs'))));
  const q = h('input', { type: 'search', placeholder: 'Search name, email, phone, title…', value: ctUI.q, style: 'max-width:320px' });
  res.classList.add('ct-res');
  main.append(h('div', { class: 'row kb-filters' }, q), res);
  const box = h('div');
  main.append(box);
  const draw = () => {
    const words = ctUI.q.toLowerCase().split(/\s+/).filter(Boolean);
    const list = d.contacts.filter((c) => words.every((w) => `${c.name} ${c.email} ${c.phone} ${c.mobile} ${c.title} ${c.department} ${c.location}`.toLowerCase().includes(w)));
    if (!list.length) { box.replaceChildren(h('div', { class: 'card empty' }, d.contacts.length ? 'Nothing matches.' : 'No contacts yet.')); return; }
    box.replaceChildren(h('div', { class: 'tablewrap' }, h('table', { class: 'ct-table' },
      h('thead', {}, h('tr', {}, ['Name', 'Email', 'Office phone', 'Mobile', 'Department / location', 'Portal access', 'Tickets', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((c) => h('tr', {},
        h('td', {}, h('div', { class: 'row', style: 'gap:10px;flex-wrap:nowrap' }, avatar(c.name || c.email, 'sm'),
          h('div', {}, h('div', { class: 'name' }, c.name || c.email, c.primary ? h('span', { class: 'chip accent ct-flag' }, 'Primary') : null, c.billing ? h('span', { class: 'chip ct-flag' }, 'Billing') : null, c.vip ? h('span', { class: 'chip warn ct-flag' }, 'VIP') : null),
            c.title ? h('div', { class: 'sub' }, c.title) : null))),
        h('td', {}, c.email ? h('a', { href: `mailto:${c.email}` }, c.email) : h('span', { class: 'sub' }, '—')),
        h('td', {}, c.phone ? [phoneLink(c.phone), c.ext ? h('span', { class: 'sub' }, ` ext. ${c.ext}`) : null] : h('span', { class: 'sub' }, '—')),
        h('td', {}, c.mobile ? phoneLink(c.mobile) : h('span', { class: 'sub' }, '—')),
        h('td', {}, c.department || c.location ? [c.department, c.location].filter(Boolean).join(' · ') : h('span', { class: 'sub' }, '—')),
        h('td', {}, c.login ? [h('span', { class: `chip ${c.login.role === 'member' ? 'ok' : 'accent'}` }, roleName(c.login.role, false)), h('div', { class: 'sub' }, `since ${fmtDay(new Date(c.login.joinedAt).toISOString().slice(0, 10))}${c.login.machines ? ` · ${c.login.machines} device${c.login.machines === 1 ? '' : 's'}` : ''}`)]
          : h('span', { class: 'sub' }, 'No login')),
        h('td', {}, c.tickets ? h('a', { href: `#/t/${t.id}/tickets` }, String(c.tickets)) : h('span', { class: 'sub' }, '0')),
        h('td', { style: 'text-align:right;white-space:nowrap' },
          canEdit ? h('button', { class: 'sm', onclick: () => contactModal(t, c, res, tempPwNote) }, 'Edit') : null, ' ',
          canEdit ? h('button', { class: 'sm', onclick: () => contactMenu(t, c, res, tempPwNote, mailPw) }, '⋯') : null)))))));
  };
  q.addEventListener('input', () => { ctUI.q = q.value; draw(); });
  draw();
}

function contactMenu(t, c, res, tempPwNote, mailPw) {
  const me = state.me.user;
  const btn = (label, fn, cls = '') => h('button', { class: `sw-menu-btn ${cls}`, onclick: action(async () => { closeModal(); await fn(); }) }, label);
  openModal(c.name || c.email, h('div', { class: 'sw-menu' },
    !c.login && c.email ? btn('Give portal access…', () => portalAccessModal(t, c, res, tempPwNote)) : null,
    c.login && c.login.userId !== me.id ? btn('Reset password', async () => {
      if (!confirm(`Reset the password for ${c.email}? They will be signed out and need the new temporary password to sign in.`)) return;
      const r = await api('POST', `/api/t/${t.id}/members/${c.login.userId}/reset-password`, { sendEmail: mailPw() });
      res.replaceChildren(tempPwNote(c.email, r, true)); res.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }) : null,
    c.login && c.login.userId !== me.id ? btn('Remove portal access', async () => {
      if (!confirm(`Remove ${c.email}'s portal access? Their devices will be disabled. They stay a contact.`)) return;
      await api('DELETE', `/api/t/${t.id}/members/${c.login.userId}`); toast('Access removed'); render();
    }) : null,
    !c.login ? btn('Delete contact', async () => { if (!confirm(`Delete ${c.name || c.email}? They will no longer be able to open tickets by email.`)) return; await api('DELETE', `/api/t/${t.id}/contacts/${c.id}`); toast('Deleted'); render(); }, 'danger') : null));
}

function portalAccessModal(t, c, res, tempPwNote) {
  const err = h('div');
  const role = h('select', { style: 'width:auto' }, ['member', 'admin'].map((r) => h('option', { value: r }, roleName(r, false))));
  const mail = h('input', { type: 'checkbox', checked: localStorage.getItem('mailTempPw') !== '0' });
  openModal(`Portal access for ${c.name || c.email}`, err,
    h('p', { class: 'sub' }, `They sign in at ${location.origin} with ${c.email}. Members see their own devices and tickets; Customer Administrators manage the organization (usually the primary contact).`),
    h('div', { class: 'field' }, h('label', {}, 'Role'), role),
    h('label', { class: 'check' }, mail, h('span', {}, 'Email them the temporary password')),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: action(async () => {
      try { localStorage.setItem('mailTempPw', mail.checked ? '1' : '0'); } catch { /* private mode */ }
      const r = await api('POST', `/api/t/${t.id}/members`, { email: c.email, role: role.value, sendEmail: mail.checked });
      closeModal(); await render();
      const note = document.querySelector('.ct-res');
      (note || res).replaceChildren(r.tempPassword ? tempPwNote(c.email, r, false) : h('div', { class: 'okbox' }, `${c.email} already had an account, so they sign in with their own password.`));
    }, err) }, 'Give access'), h('button', { onclick: closeModal }, 'Cancel')));
}

function contactModal(t, c, res, tempPwNote) {
  const err = h('div');
  const v = (k) => (c ? c[k] || '' : '');
  const inp = (k, attrs = {}) => h('input', { type: 'text', value: v(k), ...attrs });
  const f = {
    firstName: inp('firstName', { maxlength: 80 }), lastName: inp('lastName', { maxlength: 80 }),
    email: inp('email', { type: 'email', disabled: !!c?.login, title: c?.login ? 'This person signs in with this email' : '' }),
    phone: inp('phone', { placeholder: '(804) 555-0100' }), ext: inp('ext', { style: 'width:90px', maxlength: 12 }), mobile: inp('mobile', { placeholder: '(804) 555-0199' }),
    title: inp('title', { placeholder: 'e.g. Office manager' }), department: inp('department'), location: inp('location', { placeholder: 'e.g. Main office' }),
    notes: h('textarea', { rows: 3, placeholder: 'Anything technicians should know (preferred contact method, hours…)' }, v('notes')),
    primary: h('input', { type: 'checkbox', checked: !!c?.primary }), billing: h('input', { type: 'checkbox', checked: !!c?.billing }), vip: h('input', { type: 'checkbox', checked: !!c?.vip }),
  };
  const portal = h('input', { type: 'checkbox' });
  const role = h('select', { style: 'width:auto' }, ['member', 'admin'].map((r) => h('option', { value: r }, roleName(r, false))));
  const mail = h('input', { type: 'checkbox', checked: localStorage.getItem('mailTempPw') !== '0' });
  const portalBox = h('div', { class: 'ct-portal', style: 'display:none' }, h('div', { class: 'row', style: 'gap:10px' }, h('span', { class: 'sub' }, 'Role'), role, h('label', { class: 'check', style: 'margin:0' }, mail, h('span', {}, 'Email the temporary password'))));
  portal.addEventListener('change', () => { portalBox.style.display = portal.checked ? '' : 'none'; });
  const field = (label, el) => h('div', { class: 'field' }, h('label', {}, label), el);
  const save = action(async () => {
    const body = Object.fromEntries(['firstName', 'lastName', 'email', 'phone', 'ext', 'mobile', 'title', 'department', 'location', 'notes'].map((k) => [k, f[k].value]));
    for (const k of ['primary', 'billing', 'vip']) body[k] = f[k].checked;
    if (c?.login) delete body.email;
    if (c) { await api('PATCH', `/api/t/${t.id}/contacts/${c.id}`, body); if (cfVals) await api('PUT', `/api/custom-values/contact/${c.id}`, { values: cfVals() }); }
    else {
      const r = await api('POST', `/api/t/${t.id}/contacts`, body);
      if (r.existing) throw new Error('a contact with that email already exists');
    }
    let note = null;
    if (!c && portal.checked) {
      if (!body.email) throw new Error('portal access needs an email address');
      try { localStorage.setItem('mailTempPw', mail.checked ? '1' : '0'); } catch { /* private mode */ }
      const r = await api('POST', `/api/t/${t.id}/members`, { email: body.email, role: role.value, sendEmail: mail.checked });
      note = r.tempPassword ? tempPwNote(body.email, r, false) : h('div', { class: 'okbox' }, `${body.email} already had an account, so they sign in with their own password.`);
    }
    closeModal(); toast(c ? 'Contact saved' : 'Contact added'); await render();
    if (note) document.querySelector('.ct-res')?.replaceChildren(note);
  }, err);
  const cfWrap = h('div');
  let cfVals = null;
  if (c && isStaff()) api('GET', `/api/custom-values/contact/${c.id}`).then((r) => { if (!r.fields.length) return; const x = customFieldInputs(r.fields); cfVals = x.values; cfWrap.replaceChildren(h('h3', { style: 'margin:12px 0 6px' }, 'More'), x.el); }).catch(() => {});
  openModal(c ? `Edit ${c.name || c.email}` : 'Add contact', err,
    h('div', { class: 'grid2' }, field('First name', f.firstName), field('Last name', f.lastName)),
    field('Email', f.email),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Office phone'), h('div', { class: 'row', style: 'flex-wrap:nowrap;gap:6px' }, f.phone, f.ext)), field('Mobile', f.mobile)),
    h('div', { class: 'grid2' }, field('Job title', f.title), field('Department', f.department)),
    field('Location / site', f.location),
    field('Notes', f.notes),
    cfWrap,
    h('div', { class: 'row', style: 'gap:18px;margin-bottom:10px' },
      h('label', { class: 'check', style: 'margin:0' }, f.primary, h('span', {}, 'Primary contact')),
      h('label', { class: 'check', style: 'margin:0' }, f.billing, h('span', {}, 'Billing contact')),
      h('label', { class: 'check', style: 'margin:0' }, f.vip, h('span', {}, 'VIP'))),
    !c ? [h('label', { class: 'check' }, portal, h('span', {}, 'Give portal access (they can sign in, see their devices and tickets)')), portalBox] : null,
    h('div', { class: 'row', style: 'margin-top:14px' }, h('button', { class: 'primary', onclick: save }, c ? 'Save' : 'Add contact'), h('button', { onclick: closeModal }, 'Cancel')));
  setTimeout(() => f.firstName.focus(), 0);
}

render();

// ---------- the device page ----------
// #/t/<tid>/device/<nodeId>/<tab>. Overview for everyone who can see the device; the rest for the provider's technicians.
const DEV_TABS = [['overview', 'Overview'], ['hardware', 'Hardware'], ['disks', 'Disks'], ['ossec', 'OS & Security'], ['software', 'Software'], ['scripts', 'Scripts'], ['console', 'Console'], ['services', 'Services'], ['processes', 'Task Manager'],
  ['files', 'Files'], ['events', 'Event viewer'], ['registry', 'Registry'], ['cleanup', 'Clean up']];
const DEV_MORE = ['files', 'events', 'registry', 'cleanup']; // under More ▾
// Older links: Install software, CMD, PowerShell, Terminal.
const DEV_ALIAS = { install: 'software', cmd: 'console', powershell: 'console', bash: 'console' };
async function devicePage(main, t, admin) {
  const nodes = await api('GET', `/api/t/${t.id}/nodes`);
  const n = nodes.find((x) => x.id === state.routeArg);
  const back = h('a', { class: 'dev-back', href: `#/t/${t.id}/machines` }, `← ${t.name}: all devices`);
  if (!n) { main.append(back, header('Device not found', 'It may have been removed.')); return; }
  const win = /windows/i.test(n.os || '');
  const staff = isStaff() && n.managed;
  const shown = (k) => k === 'overview' || (staff && ({ registry: win }[k] ?? true));
  const tabs = DEV_TABS.filter(([k]) => shown(k)).map(([k, l]) => [k, k === 'events' && !win ? 'Logs' : l]);
  const want = DEV_ALIAS[state.routeArg2] || state.routeArg2;
  if (DEV_ALIAS[state.routeArg2] === 'console' && state.routeArg2 !== 'console') devConsoleShell[n.id] = state.routeArg2 === 'bash' ? 'bash' : state.routeArg2;
  const cur = tabs.some(([k]) => k === want) ? want : 'overview';
  main.append(back,
    header(h('span', { class: 'dev-title' }, h('span', { class: `dot ${n.online ? 'on' : ''}` }), n.name),
      [n.os, n.ip, !n.managed ? 'Static WireGuard config' : n.online ? 'Online' : `Last seen ${ago(n.lastSeen)}`, n.disabled && 'disabled', n.unmanaged && 'not managed'].filter(Boolean).join(' · '),
      staff && !n.disabled ? h('button', { class: 'primary', onclick: () => deviceActions(n) }, 'Actions ▾') : null),
    devTabBar(t, n, tabs, cur));
  if (n.unmanaged && isStaff()) main.append(h('div', { class: 'secret' }, 'Not managed: this device gets no patches, monitoring, alerts or automations. Remote access, the VPN and the tools still work. ',
    h('a', { href: '#', onclick: (e) => { e.preventDefault(); setManaged(n, true); } }, 'Manage it again')));
  const body = h('div', { class: 'dev-body' });
  main.append(body);
  const fn = { overview: devOverview, hardware: devSystemTab, disks: devSystemTab, ossec: devSystemTab, software: devSoftwareTab, scripts: devScripts, services: devServices, processes: devProcesses, files: devFiles, events: devEvents, registry: devRegistry, console: devConsoleTab, cleanup: devCleanup }[cur];
  await fn(body, t, n, admin, state.routeArg2 === 'install' ? 'install' : cur);
}
// The device tabs: the everyday ones in a row, the rest under More ▾ (the one you are on stays visible).
function devTabBar(t, n, tabs, cur) {
  const tab = ([k, l]) => h('button', { class: `bk-tab ${cur === k ? 'on' : ''}`, onclick: () => go(`#/t/${t.id}/device/${n.id}/${k}`) }, l);
  const more = tabs.filter(([k]) => DEV_MORE.includes(k) && k !== cur);
  const box = h('div', { class: 'tb-menu dev-more-menu', style: 'display:none' }, more.map(([k, l]) => h('a', { class: 'tb-mi', href: `#/t/${t.id}/device/${n.id}/${k}` }, h('span', {}, l))));
  const btn = h('button', { class: 'bk-tab', onclick: (e) => { e.stopPropagation(); const open = box.style.display === 'none'; for (const m of document.querySelectorAll('.tb-menu')) m.style.display = 'none'; box.style.display = open ? '' : 'none'; } }, 'More ▾');
  return h('div', { class: 'bk-tabs dev-tabs' }, tabs.filter(([k]) => !DEV_MORE.includes(k) || k === cur).map(tab), more.length ? h('div', { class: 'tb-wrap' }, btn, box) : null);
}

// ---------- Clean up: a CCleaner-style cleaner and tune-up ----------
const cleanUI = {}; // per device: { picked: Set, regPicked: Set }
const gb = (b) => (b == null ? '—' : b < 1024 * 1024 ? `${Math.round(b / 1024)} KB` : b < 1024 ** 3 ? `${(b / 1024 ** 2).toFixed(1)} MB` : `${(b / 1024 ** 3).toFixed(2)} GB`);
const REG_CAT = { startup: 'Startup item', uninstall: 'Uninstall entry', apppaths: 'App path', shareddlls: 'Shared DLL', muicache: 'MUI cache' };
async function devCleanup(body, t, n) {
  const d = await api('GET', `/api/devices/${n.id}/cleanup`);
  const ui = cleanUI[n.id] ||= { picked: new Set(d.categories.filter((c) => c.on).map((c) => c.key)), regPicked: null };
  const err = h('div');
  const alive = () => document.body.contains(body);
  const status = h('div', { class: 'cu-status' });
  const busy = !!d.pending;
  const start = async (path, payload, label) => {
    const r = await api('POST', `/api/devices/${n.id}/cleanup${path}`, payload || {});
    toast(label); render(); void r;
  };
  if (busy) {
    const what = { analyze: 'Analyzing', clean: 'Cleaning', scan: 'Scanning the registry', fix: 'Fixing the registry', restore: 'Restoring the registry' }[d.pending.kind] || 'Working';
    if (d.pending.progress) cuProgress(status, n, what, d.pending.progress);
    else status.replaceChildren(h('span', { class: 'spinner' }), ` ${what} on ${n.name}… `, h('span', { class: 'sub' }, n.online ? 'This can take a few minutes.' : `${n.name} is offline: this runs when it comes back.`));
    // Refresh the progress every 2 seconds; the whole tab once it is done.
    const runId = d.pending.runId;
    (async () => {
      while (alive()) {
        await new Promise((z) => setTimeout(z, 2000));
        if (!alive()) return;
        const x = await api('GET', `/api/devices/${n.id}/cleanup`).catch(() => null);
        if (!x) continue;
        if (!x.pending || x.pending.runId !== runId) { if (alive()) render(); return; }
        if (x.pending.progress) cuProgress(status, n, what, x.pending.progress);
      }
    })();
  }
  // Disks
  const disks = (d.clean?.result || d.analyze?.result)?.disks || [];
  if (disks.length) body.append(h('div', { class: 'cu-disks' }, disks.map((x) => {
    const used = x.size ? Math.round(((x.size - x.free) / x.size) * 100) : 0;
    return h('div', { class: 'cu-disk' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('b', {}, x.drive), h('span', { class: 'sub' }, `${gb(x.free)} free of ${gb(x.size)}`)),
      h('div', { class: 'cu-bar' }, h('div', { class: used > 90 ? 'bad' : used > 75 ? 'warn' : '', style: `width:${used}%` })));
  })));
  // What analyze found
  const found = Object.fromEntries((d.analyze?.result?.items || []).map((i) => [i.key, i]));
  const last = Object.fromEntries((d.clean?.result?.items || []).map((i) => [i.key, i]));
  const total = [...ui.picked].reduce((a, k) => a + (found[k]?.bytes || 0), 0);
  const label = (k) => d.categories.find((c) => c.key === k)?.label || k;
  const confirmRun = (keys, title) => {
    const warn = d.categories.filter((c) => keys.includes(c.key) && c.warn);
    openModal(title, h('p', {}, `On ${n.name}:`), h('ul', {}, keys.map((k) => h('li', {}, label(k), found[k]?.bytes ? h('span', { class: 'sub' }, ` (${gb(found[k].bytes)})`) : null))),
      warn.length ? h('div', { class: 'secret' }, h('b', {}, 'Heads up: '), warn.map((c) => `${c.label}: ${c.warn}`).join(' ')) : null,
      h('p', { class: 'muted small' }, 'Files that are in use are skipped. Nothing restarts the computer.'),
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => { closeModal(); await start('/clean', { items: keys }, `${title} started on ${n.name}`); }, err) }, title), h('button', { onclick: closeModal }, 'Cancel')));
  };
  const recommended = d.categories.filter((c) => c.on).map((c) => c.key);
  body.append(h('div', { class: 'card cu-card' },
    h('div', { class: 'row', style: 'justify-content:space-between;flex-wrap:wrap;gap:10px' },
      h('div', {}, h('h2', { style: 'margin:0' }, 'Cleaner'),
        h('div', { class: 'sub' }, d.analyze ? `Analyzed ${ago(d.analyze.at)}${d.analyze.result ? ` · ${gb(total)} can be freed from what is ticked` : ''}` : 'Click Analyze to see how much space each item uses.')),
      h('div', { class: 'row' },
        h('button', { disabled: busy, onclick: action(() => start('/analyze', null, `Analyzing ${n.name}`), err) }, 'Analyze'),
        h('button', { disabled: busy || !ui.picked.size, onclick: () => confirmRun(d.categories.filter((c) => ui.picked.has(c.key)).map((c) => c.key), 'Clean') }, `Clean ${ui.picked.size} selected`),
        h('button', { class: 'primary', disabled: busy, title: 'Every recommended clean-up and tune-up task', onclick: () => confirmRun(recommended, 'Run full tune-up') }, '⚡ Run full tune-up'))),
    status, err,
    [...new Set(d.categories.map((c) => c.group))].map((g) => h('div', { class: 'cu-group' }, h('div', { class: 'cu-gtitle' }, g),
      d.categories.filter((c) => c.group === g).map((c) => {
        const cb = h('input', { type: 'checkbox', checked: ui.picked.has(c.key), disabled: busy, onchange: (e) => { if (e.target.checked) ui.picked.add(c.key); else ui.picked.delete(c.key); render(); } });
        const f = found[c.key], l = last[c.key];
        return h('label', { class: 'cu-row' }, cb,
          h('div', { style: 'min-width:0;flex:1' }, h('div', { class: 'name' }, c.label, c.on ? h('span', { class: 'chip', style: 'margin-left:8px' }, 'Recommended') : null),
            h('div', { class: 'sub' }, c.desc), c.warn ? h('div', { class: 'sub', style: 'color:#b45309' }, '⚠ ', c.warn) : null,
            l && d.clean ? h('div', { class: 'sub cu-last' }, `Last clean (${ago(d.clean.at)}): `, l.freed ? `freed ${gb(l.freed)}` : '', l.note ? `${l.freed ? ' · ' : ''}${l.note}` : (!l.freed ? 'nothing to remove' : '')) : null),
          h('div', { class: 'cu-size' }, f ? (c.key === 'regfix' ? `${f.issues ?? f.files} problem${(f.issues ?? f.files) === 1 ? '' : 's'}` : f.bytes ? gb(f.bytes) : ['dns', 'spooler', 'compstore', 'sfc', 'chkdsk', 'optimize', 'trim', 'autoremove'].includes(c.key) ? '' : h('span', { class: 'sub' }, 'Nothing')) : ''));
      })))));
  // Last result and history
  if (d.clean) {
    const r = d.clean.result;
    const freed = (r?.items || []).reduce((a, i) => a + (i.freed || 0), 0);
    body.append(h('div', { class: 'card cu-card' }, h('h2', {}, 'Last clean'),
      d.clean.error && !r ? h('div', { class: 'err' }, d.clean.error) : h('div', { class: 'cu-result' },
        h('div', { class: 'cu-big' }, gb(freed), h('span', {}, ' freed')),
        h('div', { class: 'sub' }, `${fmtDate(d.clean.at)} · by ${d.clean.by}`, r && r.systemFreeAfter ? ` · system drive ${gb(r.systemFreeBefore)} → ${gb(r.systemFreeAfter)} free` : '')),
      d.history.length > 1 ? h('details', { style: 'margin-top:10px' }, h('summary', {}, `Earlier cleans (${d.history.length - 1})`), h('table', { class: 'mini' }, h('tbody', {}, d.history.slice(1).map((x) => h('tr', {},
        h('td', {}, fmtDate(x.at)), h('td', { class: 'sub' }, x.by), h('td', { style: 'text-align:right' }, x.result ? gb(x.result.items.reduce((a, i) => a + (i.freed || 0), 0)) : x.status)))))) : null));
  }
  if (d.registry) body.append(devRegistryCleaner(n, d, ui, busy, start, err));
}
// The progress bar: percent, the step it is on, time left, and every step with how long it took.
const cuDur = (s) => (s == null ? '' : s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`);
function cuProgress(box, n, what, p) {
  const cur = p.current;
  const nSteps = p.steps.length, doneSteps = p.steps.filter((x) => x.state === 'done').length;
  const left = p.waiting ? null : p.etaSecs <= 10 ? 'Almost done' : `About ${cuDur(p.etaSecs < 60 ? Math.max(10, Math.round(p.etaSecs / 10) * 10) : p.etaSecs)} left`;
  const detail = !cur ? '' : cur.total > 0 ? ` · ${cur.done.toLocaleString()} of ${cur.total.toLocaleString()} files` : { sfc: ' · usually 15 to 45 minutes', optimize: ' · can take a while on hard drives', compstore: ' · can take 10 minutes or more' }[cur.key] || '';
  box.className = 'cu-progress';
  box.replaceChildren(
    h('div', { class: 'row', style: 'justify-content:space-between;align-items:baseline;gap:10px;flex-wrap:wrap' },
      h('b', {}, `${what} ${n.name}`),
      h('span', { class: 'cu-eta' }, p.waiting ? (n.online ? `Starting… (about ${cuDur(p.etaSecs)} in all)` : `${n.name} is offline: this starts when it comes back`) : left)),
    h('div', { class: 'cu-pbar', role: 'progressbar', 'aria-valuenow': p.percent, 'aria-valuemin': 0, 'aria-valuemax': 100 }, h('div', { class: p.waiting ? 'waiting' : '', style: `width:${p.waiting ? 100 : Math.max(2, p.percent)}%` })),
    h('div', { class: 'row', style: 'justify-content:space-between;gap:10px;flex-wrap:wrap' },
      h('span', {}, cur ? h('span', {}, h('span', { class: 'spinner' }), ` Step ${cur.i + 1} of ${nSteps}: `, h('b', {}, cur.label), detail) : p.waiting ? 'Waiting for the device to pick it up' : `${doneSteps} of ${nSteps} steps done`),
      h('span', { class: 'sub' }, p.waiting ? '' : `${p.percent}% · ${cuDur(p.elapsedSecs)} so far`)),
    h('div', { class: 'cu-steps' }, p.steps.map((x) => h('span', { class: `cu-step ${x.state}`, title: x.secs != null ? `took ${cuDur(x.secs)}` : '' },
      x.state === 'done' ? '✓ ' : x.state === 'running' ? '● ' : '', x.label, x.secs != null && x.secs >= 1 ? h('small', {}, ` ${cuDur(x.secs)}`) : null))));
}
function devRegistryCleaner(n, d, ui, busy, start, err) {
  const scan = d.registry.scan?.result;
  const issues = scan?.issues || [];
  if (scan && !ui.regPicked) ui.regPicked = new Set(issues.map((x) => x.id));
  const picked = ui.regPicked || new Set();
  const lastR = d.registry.last?.result;
  const note = lastR?.mode === 'fix' ? `Fixed ${lastR.result.fixed} problem${lastR.result.fixed === 1 ? '' : 's'}${lastR.result.failed ? `, ${lastR.result.failed} could not be fixed` : ''}${lastR.result.backup ? ` · backup ${lastR.result.backup}` : ''} (${ago(d.registry.last.at)})`
    : lastR?.mode === 'restore' ? `Restored backup ${lastR.backup}: ${lastR.restored} entr${lastR.restored === 1 ? 'y' : 'ies'} (${ago(d.registry.last.at)})` : '';
  const stamp = (b) => `${b.slice(0, 4)}-${b.slice(4, 6)}-${b.slice(6, 8)} ${b.slice(9, 11)}:${b.slice(11, 13)}`;
  return h('div', { class: 'card cu-card' },
    h('div', { class: 'row', style: 'justify-content:space-between;flex-wrap:wrap;gap:10px' },
      h('div', {}, h('h2', { style: 'margin:0' }, 'Registry'), h('div', { class: 'sub' }, 'Finds entries that point to programs and files that no longer exist. Every fix is backed up on the device first, and can be restored.')),
      h('div', { class: 'row' },
        h('button', { disabled: busy, onclick: action(() => { ui.regPicked = null; return start('/registry/scan', null, `Scanning the registry on ${n.name}`); }, err) }, scan ? 'Scan again' : 'Scan registry'),
        issues.length ? h('button', { class: 'primary', disabled: busy || !picked.size, onclick: action(async () => {
          if (!confirm(`Fix ${picked.size} registry problem${picked.size === 1 ? '' : 's'} on ${n.name}? A backup is saved first.`)) return;
          await start('/registry/fix', { ids: [...picked] }, `Fixing the registry on ${n.name}`); ui.regPicked = null;
        }, err) }, `Back up and fix ${picked.size}`) : null)),
    note ? h('div', { class: 'okbox', style: 'margin:10px 0' }, note) : null,
    scan ? (issues.length ? h('div', { style: 'margin-top:10px' },
      h('div', { class: 'row', style: 'gap:12px;margin-bottom:6px' }, h('span', { class: 'sub' }, `Found ${scan.total} problem${scan.total === 1 ? '' : 's'} ${ago(d.registry.scan.at)}`),
        h('button', { class: 'linkbtn', onclick: () => { ui.regPicked = new Set(issues.map((x) => x.id)); render(); } }, 'Select all'), h('button', { class: 'linkbtn', onclick: () => { ui.regPicked = new Set(); render(); } }, 'None')),
      h('div', { class: 'cu-reg' }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'Type', 'Problem', 'Where'].map((x) => h('th', {}, x)))),
        h('tbody', {}, issues.map((x) => h('tr', {},
          h('td', {}, h('input', { type: 'checkbox', checked: picked.has(x.id), disabled: busy, onchange: (e) => { if (e.target.checked) picked.add(x.id); else picked.delete(x.id); ui.regPicked = picked; render(); } })),
          h('td', {}, h('span', { class: 'chip' }, REG_CAT[x.cat] || x.cat)), h('td', {}, x.detail),
          h('td', { class: 'sub mono', style: 'word-break:break-all;font-size:11.5px' }, x.key.replace(/^HKEY_LOCAL_MACHINE/, 'HKLM').replace(/^HKEY_USERS/, 'HKU'), x.name ? ` → ${x.name}` : ''))))))) : h('p', { class: 'sub', style: 'margin-top:10px' }, `No problems found ${ago(d.registry.scan.at)}. 🎉`)) : null,
    d.registry.backups.length ? h('details', { style: 'margin-top:12px' }, h('summary', {}, `Backups on ${n.name} (${d.registry.backups.length})`),
      h('table', { class: 'mini' }, h('tbody', {}, d.registry.backups.map((b) => h('tr', {}, h('td', {}, stamp(b.name)), h('td', { class: 'sub' }, `${b.entries} entr${b.entries === 1 ? 'y' : 'ies'}`),
        h('td', { style: 'text-align:right' }, h('button', { class: 'sm', disabled: busy, onclick: action(async () => {
          if (!confirm(`Put back the ${b.entries} registry entr${b.entries === 1 ? 'y' : 'ies'} removed at ${stamp(b.name)}?`)) return;
          await start('/registry/restore', { backup: b.name }, `Restoring the registry on ${n.name}`);
        }, err) }, 'Restore'))))))) : null);
}

// Software: what is installed, and (Windows) install from the repository.
async function devSoftwareTab(body, t, n, admin, which) {
  const win = /windows/i.test(n.os || '');
  const mode = which === 'install' ? 'install' : devSwUI.mode || 'inventory';
  if (!win) return devSoftware(body, t, n);
  body.append(h('div', { class: 'seg', style: 'margin-bottom:14px' }, [['inventory', 'Installed'], ['install', 'Install from repository']].map(([k, l]) => h('button', { class: mode === k ? 'on' : '', onclick: () => { devSwUI.mode = k; go(`#/t/${t.id}/device/${n.id}/software`); render(); } }, l))));
  const inner = h('div'); body.append(inner);
  return mode === 'install' ? devInstall(inner, t, n) : devSoftware(inner, t, n);
}
// Console: CMD or PowerShell on Windows, Bash elsewhere.
const devConsoleShell = {};
async function devConsoleTab(body, t, n, admin) {
  const win = /windows/i.test(n.os || '');
  const shell = win ? (devConsoleShell[n.id] === 'powershell' ? 'powershell' : 'cmd') : 'bash';
  if (win) body.append(h('div', { class: 'seg', style: 'margin-bottom:12px' }, [['cmd', 'Command Prompt'], ['powershell', 'PowerShell']].map(([k, l]) => h('button', { class: shell === k ? 'on' : '', onclick: () => { devConsoleShell[n.id] = k; render(); } }, l))));
  return devConsole(body, t, n, admin, shell);
}

// Wait for a run started from the device page; null if the page was left first.
async function devWait(n, runId, alive, onTick) {
  for (;;) {
    const r = await api('GET', `/api/devices/${n.id}/runs/${runId}`);
    if (r.finishedAt) return r;
    if (!alive()) return null;
    onTick?.(r);
    await new Promise((res) => setTimeout(res, 1500));
  }
}
const devWaitText = (n, r) => (r?.message ? r.message : !n.online ? `${n.name} is offline: this runs when it comes back.` : 'Waiting for the device…');

async function devOverview(body, t, n, admin) {
  const o = await api('GET', `/api/t/${t.id}/nodes/${n.id}/overview`);
  const d = o.details;
  const when = (ms) => (ms ? h('span', { title: new Date(ms).toLocaleString() }, `${new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}`, h('span', { class: 'sub' }, ` · ${ago(ms)}`)) : h('span', { class: 'sub' }, '—'));
  const newAgent = 'Reported by agent 1.3.4 and later';
  const pn = d.patches ? d.patches.os + d.patches.apps : null;
  const rows = [
    ['Machine name', h('span', { class: 'mono' }, d.machineName || '—'), d.machineName && d.machineName !== d.name ? h('div', { class: 'sub' }, `Shown here as ${d.name}`) : null],
    ['Patches', pn === null ? h('span', { class: 'sub' }, 'Not scanned') : pn ? h('a', { href: '#', title: 'See the updates, select all or some, and install', onclick: (e) => { e.preventDefault(); action(() => patchDeviceModal({ id: n.id, tenantId: t.id }))(); } }, h('span', { class: `chip ${d.patches.urgent ? 'bad' : 'warn'}` }, `${pn} update${pn === 1 ? '' : 's'} available`), d.patches.urgent ? h('span', { class: 'sub' }, ` ${d.patches.urgent} security/critical`) : null) : h('span', { class: 'chip ok' }, 'Up to date')],
    ['Restart pending', d.rebootPending ? h('span', { class: 'chip warn' }, 'Yes') : h('span', { class: 'sub' }, 'No')],
    ['Domain', d.domain ? (d.domain.joined ? h('span', {}, d.domain.name, h('span', { class: 'chip ok', style: 'margin-left:6px' }, 'joined')) : d.domain.name ? h('span', {}, d.domain.name, h('span', { class: 'sub' }, /windows/i.test(d.os) ? ' (workgroup)' : '')) : h('span', { class: 'sub' }, 'Not in a domain')) : h('span', { class: 'sub', title: newAgent }, d.managed ? 'Not reported yet' : '—')],
    ['Public IP', d.publicIp ? h('span', { class: 'mono' }, d.publicIp) : h('span', { class: 'sub' }, '—')],
    ['Private IP', d.privateIps.length ? h('span', { class: 'mono' }, d.privateIps.join(', ')) : h('span', { class: 'sub' }, '—')],
    ['VPN IP', d.vpnIp ? h('span', { class: 'mono' }, d.vpnIp) : h('span', { class: 'sub' }, 'VPN off')],
    ['Last login', d.lastLogin ? h('span', {}, h('b', {}, d.lastLogin.user), ' ', d.lastLogin.signedIn ? h('span', { class: 'chip ok' }, 'signed in now') : h('span', { class: 'sub' }, ago(d.lastLogin.at))) : h('span', { class: 'sub', title: 'Reported by agent 1.3.3 and later' }, d.managed ? 'Not reported yet' : '—')],
    ['Last reboot', d.lastReboot ? when(d.lastReboot) : h('span', { class: 'sub' }, '—')],
    ['Status', d.online ? h('span', { class: 'chip ok' }, 'Online') : h('span', {}, h('span', { class: 'chip' }, 'Offline'), ' ', h('span', { class: 'sub' }, d.lastSeen ? `last seen ${ago(d.lastSeen)}` : 'never seen'))],
    ['Operating system', d.os || '—'],
    ['Agent version', d.agentVersion ? h('span', { class: 'mono' }, d.agentVersion) : h('span', { class: 'sub' }, d.managed ? '?' : 'No agent (static config)')],
    ['Date added', when(d.createdAt)],
  ];
  const details = h('div', { class: 'card' }, h('h3', {}, 'Details'), h('dl', { class: 'dev-dl' }, rows.flatMap(([k, v, extra]) => [h('dt', {}, k), h('dd', {}, v, extra || null)])));
  // Alerts
  let alertsCard = null;
  if (o.alerts) {
    const open = o.alerts.filter((a) => !a.resolvedAt), done = o.alerts.filter((a) => a.resolvedAt);
    const canAct = admin || isStaff();
    const alertRow = (a) => h('div', { class: `dev-alert ${a.resolvedAt ? 'done' : ''}` },
      h('div', { class: 'row', style: 'justify-content:space-between;flex-wrap:nowrap;align-items:flex-start' },
        h('div', { style: 'min-width:0' }, h('span', { class: `chip ${a.resolvedAt ? '' : a.severity === 'critical' ? 'bad' : 'warn'}` }, a.resolvedAt ? 'Resolved' : a.severity === 'critical' ? 'Critical' : 'Warning'), ' ', h('b', {}, a.message),
          h('div', { class: 'sub' }, `${a.rule} · opened ${ago(a.openedAt)}`, a.resolvedAt ? ` · resolved ${ago(a.resolvedAt)}${a.resolvedBy ? ` by ${a.resolvedBy}` : ''}` : a.ackedAt ? ` · acknowledged by ${a.ackedBy} ${ago(a.ackedAt)}` : '')),
        !a.resolvedAt && canAct ? h('div', { class: 'row', style: 'gap:6px;flex-wrap:nowrap' },
          !a.ackedAt ? h('button', { class: 'sm', onclick: action(async () => { await api('POST', `/api/t/${t.id}/alerts/${a.id}/ack`); toast('Acknowledged'); render(); }) }, 'Acknowledge') : null,
          h('button', { class: 'sm', onclick: action(async () => { await api('POST', `/api/t/${t.id}/alerts/${a.id}/resolve`); toast('Resolved'); render(); }) }, 'Resolve'),
          h('button', { class: 'sm ghost', onclick: () => forwardAlertModal(t.id, t.name, { ...a, nodeName: n.name }) }, 'Forward')) : null));
    alertsCard = h('div', { class: 'card' }, h('h3', {}, `Alerts${open.length ? ` (${open.length} open)` : ''}`),
      open.length ? open.map(alertRow) : h('div', { class: 'okline' }, '✓ No open alerts'),
      done.length ? h('details', { style: 'margin-top:10px' }, h('summary', { class: 'sub' }, `Resolved in the last 7 days (${done.length})`), done.map(alertRow)) : null);
  }
  body.append(h('div', { class: 'grid2 dev-grid dev-ov' }, details, alertsCard || h('div')));
  if (isStaff()) body.append(customFieldsCard('device', n.id, 'More about this device'));
  // Activity log
  if (o.activity) {
    const KIND = { audit: ['Action', ''], run: ['Script', 'accent'], remote: ['Remote', 'accent'], alert: ['Alert', 'warn'], login: ['Sign-in', ''], added: ['Added', 'ok'] };
    const label = (a) => {
      if (a.kind !== 'audit') return a.what;
      const nice = { 'device.console': 'Console command', 'device.service': 'Service', 'device.restart': 'Restart', 'device.shutdown': 'Shut down', 'device.safemode': 'Safe Mode restart', 'device.cancel': 'Canceled restart',
        'device.files.download': 'Downloaded', 'device.files.upload': 'Uploaded', 'device.files.delete': 'Deleted', 'device.files.rename': 'Renamed', 'device.files.mkdir': 'New folder',
        'device.reg.set': 'Registry value set', 'device.reg.deleteValue': 'Registry value deleted', 'device.reg.newKey': 'Registry key created', 'device.reg.deleteKey': 'Registry key deleted', 'alert.resolve': 'Alert resolved', 'alert.ack': 'Alert acknowledged', 'machine.register': 'Agent installed (joined)', 'node.update': 'Settings changed', 'node.delete': 'Removed',
        'software.install': 'Software install', 'software.uninstall': 'Software uninstall', 'script.run': 'Script run' }[a.what] || (a.what.charAt(0).toUpperCase() + a.what.slice(1)).replace(/[._]/g, ' ');
      return `${nice}${a.text && a.text !== n.name ? `: ${a.text}` : ''}`;
    };
    let kind = '', shown = 40;
    const filters = h('div', { class: 'row', style: 'gap:6px' });
    const listEl = h('div', { class: 'dlist dev-activity' });
    const draw = () => {
      filters.replaceChildren(...[['', 'All'], ['audit', 'Technician actions'], ['run', 'Scripts'], ['remote', 'Remote'], ['alert', 'Alerts']].map(([k, l]) => h('button', { class: `sm ${kind === k ? 'primary' : ''}`, onclick: () => { kind = k; shown = 40; draw(); } }, l)));
      const list = o.activity.filter((a) => !kind || a.kind === kind);
      listEl.replaceChildren(...(list.length ? list.slice(0, shown).map((a) => h(a.runId ? 'a' : 'div', { class: 'drow', href: a.runId ? '#' : null, onclick: a.runId ? (e) => { e.preventDefault(); runOutputModal(a.runId); } : null },
        h('span', { class: 'dev-when sub', title: new Date(a.at).toLocaleString() }, new Date(a.at).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })),
        h('span', { class: `chip ${KIND[a.kind]?.[1] || ''}` }, KIND[a.kind]?.[0] || a.kind),
        h('div', { style: 'min-width:0' }, h('div', { class: 'name dev-what' }, label(a)), a.who ? h('div', { class: 'sub' }, a.who) : null),
        a.status ? (a.kind === 'run' ? runStatusChip(a.status) : h('span', { class: `chip ${a.status === 'critical' ? 'bad' : a.status === 'warning' ? 'warn' : 'ok'}` }, a.status)) : h('span')))
        : [h('div', { class: 'sub' }, 'Nothing yet.')]),
      ...(list.length > shown ? [h('button', { class: 'sm', style: 'margin-top:8px', onclick: () => { shown += 60; draw(); } }, `Show more (${list.length - shown})`)] : []));
    };
    draw();
    body.append(h('div', { class: 'card', style: 'margin-top:16px' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h3', { style: 'margin:0' }, 'Activity log'), filters), listEl));
  }
  body.append(h('div', { class: 'card', style: 'margin-top:16px' }, h('h3', {}, 'Settings'), machineForm(t, n, admin, () => render(), true)));
}

// Software inventory: read from the device's registry (Windows) or package manager (Linux).
const devSwUI = { q: '', mode: 'inventory' };
async function devSoftware(body, t, n) {
  const alive = () => body.isConnected;
  const q = h('input', { type: 'search', placeholder: 'Search name or publisher', value: devSwUI.q, style: 'max-width:280px' });
  const info = h('span', { class: 'sub' });
  const refreshBtn = h('button', {}, 'Refresh');
  const csvBtn = h('button', { disabled: true }, 'Export CSV');
  const wrap = h('div', { class: 'tablewrap' }, h('div', { class: 'empty' }, 'Loading…'));
  body.append(h('div', { class: 'row', style: 'margin-bottom:12px' }, q, info, h('span', { style: 'flex:1' }), csvBtn, refreshBtn), wrap);
  let rows = [];
  const draw = () => {
    devSwUI.q = q.value;
    const s = q.value.trim().toLowerCase();
    const list = rows.filter((r) => !s || `${r.name} ${r.publisher}`.toLowerCase().includes(s));
    wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Version', 'Publisher', 'Installed', 'Size'].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((r) => h('tr', {}, h('td', {}, h('b', {}, r.name)), h('td', { class: 'mono sub' }, r.version), h('td', { class: 'sub' }, r.publisher), h('td', { class: 'sub' }, r.installed ? fmtDay(r.installed) : ''), h('td', { class: 'sub' }, r.size ? fmtBytes(r.size) : '')))))
      : h('div', { class: 'empty' }, rows.length ? 'Nothing matches.' : 'No software reported.'));
  };
  q.addEventListener('input', draw);
  csvBtn.onclick = () => download(`${n.name} software.csv`, [['Name', 'Version', 'Publisher', 'Installed', 'Size (bytes)'], ...rows.map((r) => [r.name, r.version, r.publisher, r.installed, r.size || ''])]
    .map((l) => l.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\r\n'));
  const show = (d) => {
    rows = (d.rows || []).sort((a, b) => a.name.localeCompare(b.name));
    csvBtn.disabled = !rows.length;
    info.textContent = d.at ? `${rows.length} item${rows.length === 1 ? '' : 's'} · updated ${ago(d.at)}` : '';
    draw();
  };
  const refresh = action(async (runId) => {
    refreshBtn.disabled = true;
    try {
      const id = typeof runId === 'string' ? runId : (await api('POST', `/api/devices/${n.id}/live/software`)).runId;
      const r = await devWait(n, id, alive, (x) => { info.textContent = devWaitText(n, x); if (!rows.length) wrap.replaceChildren(h('div', { class: 'empty' }, 'Reading the installed software…')); });
      if (!r) return;
      if (r.status !== 'success') toast(`Couldn't read the software list: ${r.message || r.output.slice(-200) || r.status}`);
      show(await api('GET', `/api/devices/${n.id}/live/software`));
    } finally { refreshBtn.disabled = false; }
  });
  refreshBtn.onclick = refresh;
  const d = await api('GET', `/api/devices/${n.id}/live/software`);
  show(d);
  if (d.pendingRunId) refresh(d.pendingRunId);
  else if (!d.rows) refresh();
}

// Install from the software repository, and what was installed here.
async function devInstall(body, t, n) {
  const [d, runs] = await Promise.all([api('GET', `/api/software/for-node/${n.id}`), api('GET', `/api/automation/runs?nodeId=${encodeURIComponent(n.id)}`)]);
  const err = h('div');
  let q = '';
  const list = h('div', { class: 'tp-list' });
  const fill = () => list.replaceChildren(...(d.packages.filter((p) => !q || `${p.name} ${p.vendor} ${p.category}`.toLowerCase().includes(q.toLowerCase())).map((p) =>
    h('div', { class: 'tp-row' }, h('span', { style: 'flex:1;min-width:0' }, h('b', {}, p.name), p.version ? h('span', { class: 'sub' }, ` ${p.version}`) : null,
      h('div', { class: 'sub' }, `${SW_KIND[p.kind]}${p.tenantId ? ` · ${p.customer}` : ' · Global'}${p.vendor ? ` · ${p.vendor}` : ''}`)),
    h('button', { class: 'sm primary', onclick: action(async () => {
      const r = await api('POST', `/api/software/${p.id}/deploy`, { targets: { nodeIds: [n.id] } });
      toast(`Installing ${p.name} on ${n.name}${r.runs ? '' : ' (queued)'}`); render();
    }, err) }, 'Install')))));
  const search = h('input', { type: 'search', placeholder: 'Search the repository' });
  search.addEventListener('input', () => { q = search.value; fill(); });
  fill();
  const installs = runs.filter((r) => /^(Install|Uninstall): /.test(r.script));
  body.append(h('div', { class: 'grid2 dev-grid' },
    h('div', { class: 'card' }, h('h3', {}, 'Software repository'), err,
      d.packages.length ? [search, list] : h('div', { class: 'empty' }, 'The repository has nothing for this computer yet. Add software from the Software page.')),
    h('div', { class: 'card' }, h('h3', {}, 'Installed from here'), devRunList(installs, 'Nothing installed from the repository yet.'))));
  if (installs.some((r) => !r.finishedAt)) setTimeout(() => { if (body.isConnected) render(); }, 5000);
}
const devRunList = (runs, empty) => (runs.length ? h('div', { class: 'dlist' }, runs.slice(0, 30).map((r) => h('a', { class: 'drow', href: '#', onclick: (e) => { e.preventDefault(); runOutputModal(r.id); } },
  runStatusChip(r.status), h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, r.script), h('div', { class: 'sub' }, `by ${r.requestedBy}`)), h('span', { class: 'sub' }, ago(r.finishedAt || r.createdAt)))))
  : h('div', { class: 'sub' }, empty));

// Run a library script (or a one-off) and see this device's runs.
async function devScripts(body, t, n) {
  const [d, runs] = await Promise.all([api('GET', '/api/automation'), api('GET', `/api/automation/runs?nodeId=${encodeURIComponent(n.id)}`)]);
  const win = /windows/i.test(n.os || '');
  let q = '';
  const list = h('div', { class: 'tp-list' });
  const search = h('input', { type: 'search', placeholder: 'Search scripts' });
  const draw = () => list.replaceChildren(...d.scripts.filter((x) => (x.shell === 'bash') !== win && (!q || `${x.name} ${x.description} ${x.category}`.toLowerCase().includes(q.toLowerCase()))).map((x) =>
    h('button', { type: 'button', class: 'pick-row', onclick: () => runModal(d, x, { nodeIds: [n.id] }) },
      h('div', { style: 'flex:1;min-width:0;text-align:left' }, h('div', { style: 'font-weight:600' }, x.name), x.description ? h('div', { class: 'sub' }, x.description) : null),
      h('span', { class: `chip shell-${x.shell}` }, SHELL_LABEL[x.shell]))));
  search.addEventListener('input', () => { q = search.value; draw(); });
  draw();
  const recent = h('div');
  const showRuns = (rs) => recent.replaceChildren(devRunList(rs, 'No scripts run on this device yet.'));
  showRuns(runs);
  body.append(h('div', { class: 'grid2 dev-grid' },
    h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h3', { style: 'margin:0' }, 'Script library'),
      h('button', { class: 'sm', onclick: () => runModal(d, null, { nodeIds: [n.id] }) }, 'Type a one-off script…')), search, list),
    h('div', { class: 'card' }, h('h3', {}, 'Runs on this device'), recent)));
  const tick = async () => {
    if (!body.isConnected) return;
    showRuns(await api('GET', `/api/automation/runs?nodeId=${encodeURIComponent(n.id)}`).catch(() => runs));
    setTimeout(tick, 5000);
  };
  setTimeout(tick, 5000);
}

// Services: list, start / stop / restart, startup type.
const devSvcUI = { q: '', st: '' };
function devStartupOpts(win, cur) {
  const o = win ? [['automatic', 'Automatic', 'auto'], ['manual', 'Manual', 'manual'], ['disabled', 'Disabled', 'disabled']] : [['automatic', 'Enabled', 'auto'], ['disabled', 'Disabled', 'disabled']];
  if (!o.some(([v]) => v === cur)) o.push([cur, cur || '—', '']);
  return o;
}
async function devServices(body, t, n) {
  const alive = () => body.isConnected;
  const win = /windows/i.test(n.os || '');
  const q = h('input', { type: 'search', placeholder: 'Search services', value: devSvcUI.q, style: 'max-width:260px' });
  const st = h('select', { style: 'width:auto' }, [['', 'All'], ['running', 'Running'], ['stopped', 'Stopped'], ['auto-stopped', 'Automatic but stopped']].map(([v, l]) => h('option', { value: v, selected: v === devSvcUI.st }, l)));
  const info = h('span', { class: 'sub' });
  const refreshBtn = h('button', {}, 'Refresh');
  const wrap = h('div', { class: 'tablewrap' }, h('div', { class: 'empty' }, 'Loading…'));
  body.append(h('div', { class: 'row', style: 'margin-bottom:12px' }, q, st, info, h('span', { style: 'flex:1' }), refreshBtn), wrap);
  let rows = [];
  const busy = new Set();
  const STATE = { running: ['ok', 'Running'], stopped: ['', 'Stopped'], failed: ['bad', 'Failed'], start_pending: ['warn', 'Starting'], stop_pending: ['warn', 'Stopping'], paused: ['warn', 'Paused'] };
  const change = (s, op) => action(async () => {
    if (op === 'stop' && !confirm(`Stop ${s.display} on ${n.name}?`)) return;
    if (op === 'disabled' && !confirm(`Disable ${s.display} on ${n.name}? It won't start again until you change this.`)) return;
    busy.add(s.name); draw();
    try {
      const { runId } = await api('POST', `/api/devices/${n.id}/service`, { name: s.name, op });
      const r = await devWait(n, runId, alive, (x) => { info.textContent = devWaitText(n, x); });
      if (!r) return;
      if (r.status === 'success') toast(r.output.trim().split('\n').pop() || 'Done');
      else toast(`${s.display}: ${(r.output || r.message || r.status).trim().split('\n').slice(-3).join(' ')}`);
    } finally { busy.delete(s.name); }
    await refresh();
  });
  const draw = () => {
    devSvcUI.q = q.value; devSvcUI.st = st.value;
    const s = q.value.trim().toLowerCase();
    const list = rows.filter((r) => (!s || `${r.display} ${r.name}`.toLowerCase().includes(s))
      && (!st.value || (st.value === 'auto-stopped' ? r.startup === 'automatic' && r.state !== 'running' : st.value === 'running' ? r.state === 'running' : r.state !== 'running')));
    wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Service', 'Status', 'Startup', win ? 'Log on as' : '', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((r) => {
        const on = r.state === 'running', b = busy.has(r.name);
        const startup = h('select', { class: 'sm-select', disabled: b || ['boot', 'system', 'static'].includes(r.startup), onchange: (e) => change(r, e.target.value)() },
          devStartupOpts(win, r.startup).map(([v, l, op]) => h('option', { value: op, selected: v === r.startup, disabled: !op }, l)));
        return h('tr', {},
          h('td', {}, h('b', {}, r.display), r.display !== r.name ? h('div', { class: 'sub mono' }, r.name) : null),
          h('td', {}, b ? h('span', { class: 'chip warn' }, 'Working…') : h('span', { class: `chip ${STATE[r.state]?.[0] || ''}` }, STATE[r.state]?.[1] || r.state)),
          h('td', {}, startup),
          h('td', { class: 'sub' }, r.account),
          h('td', { style: 'text-align:right;white-space:nowrap' },
            on ? [h('button', { class: 'sm', disabled: b, onclick: change(r, 'restart') }, 'Restart'), ' ', h('button', { class: 'sm', disabled: b, onclick: change(r, 'stop') }, 'Stop')]
              : h('button', { class: 'sm', disabled: b || r.startup === 'disabled', title: r.startup === 'disabled' ? 'Change startup from Disabled first' : '', onclick: change(r, 'start') }, 'Start')));
      })))
      : h('div', { class: 'empty' }, rows.length ? 'Nothing matches.' : 'No services reported.'));
  };
  q.addEventListener('input', draw); st.addEventListener('change', draw);
  const show = (d) => {
    rows = (d.rows || []).sort((a, b) => a.display.localeCompare(b.display));
    info.textContent = d.at ? `${rows.length} services · ${rows.filter((r) => r.state === 'running').length} running · updated ${ago(d.at)}` : '';
    draw();
  };
  async function refresh(runId) {
    refreshBtn.disabled = true;
    try {
      const id = typeof runId === 'string' ? runId : (await api('POST', `/api/devices/${n.id}/live/services`)).runId;
      const r = await devWait(n, id, alive, (x) => { info.textContent = devWaitText(n, x); if (!rows.length) wrap.replaceChildren(h('div', { class: 'empty' }, 'Reading the services…')); });
      if (!r) return;
      if (r.status !== 'success') toast(`Couldn't read the services: ${r.message || r.output.slice(-200) || r.status}`);
      show(await api('GET', `/api/devices/${n.id}/live/services`));
    } finally { refreshBtn.disabled = false; }
  }
  refreshBtn.onclick = action(() => refresh());
  const d = await api('GET', `/api/devices/${n.id}/live/services`);
  show(d);
  if (d.pendingRunId) refresh(d.pendingRunId).catch((e) => toast(e.message));
  else refresh().catch((e) => toast(e.message)); // services change often: always fetch a fresh list
}

// CMD / PowerShell / Bash: each command runs through the agent; the folder carries over.
const devConsoles = {};
async function devConsole(body, t, n, admin, kind) {
  const shell = kind === 'bash' ? 'bash' : kind;
  const key = `${n.id}:${shell}`;
  const c = devConsoles[key] || (devConsoles[key] = { lines: [], cwd: '', history: [], pos: 0, busy: false });
  const label = { cmd: 'CMD', powershell: 'PowerShell', bash: 'Bash' }[shell];
  const prompt = () => (shell === 'powershell' ? `PS ${c.cwd || '~'}> ` : shell === 'cmd' ? `${c.cwd || ''}>` : `${c.cwd || '~'}$ `);
  const screen = h('div', { class: 'console' });
  const promptEl = h('span', { class: 'console-prompt' });
  const input = h('input', { type: 'text', class: 'console-input', spellcheck: false, autocomplete: 'off', placeholder: c.busy ? '' : 'Type a command and press Enter' });
  const timeout = h('select', { style: 'width:auto' }, [[1, '1 minute'], [5, '5 minutes'], [10, '10 minutes'], [30, '30 minutes'], [60, '1 hour']].map(([v, l]) => h('option', { value: v, selected: v === (c.timeout || 10) }, l)));
  timeout.addEventListener('change', () => { c.timeout = +timeout.value; });
  const paint = () => {
    screen.replaceChildren(...c.lines.map(([cls, text]) => h('div', { class: `cl ${cls}` }, text)));
    promptEl.textContent = prompt();
    input.disabled = c.busy;
    screen.scrollTop = screen.scrollHeight;
  };
  const add = (cls, text) => { c.lines.push([cls, text]); if (c.lines.length > 2000) c.lines.splice(0, c.lines.length - 2000); };
  if (!c.lines.length) add('cl-info', `${label} on ${n.name}, running as ${shell === 'bash' ? 'root' : 'SYSTEM'}. Each command runs on its own: programs that wait for input or open a window won't work.${!n.online ? `\n${n.name} is offline: commands wait until it comes back.` : ''}`);
  const run = async (command) => {
    c.history.push(command); c.pos = c.history.length;
    add('cl-cmd', prompt() + command);
    if (/^(cls|clear)$/i.test(command.trim())) { c.lines = []; paint(); return; }
    c.busy = true; add('cl-wait', 'Running…'); paint();
    try {
      const { runId } = await api('POST', `/api/devices/${n.id}/console`, { shell, cwd: c.cwd, command, timeout: c.timeout || 10 });
      const r = await devWait(n, runId, () => true, (x) => { if (!x.finishedAt && x.message) { c.lines[c.lines.length - 1] = ['cl-wait', x.message]; if (screen.isConnected) paint(); } });
      c.lines.pop();
      if (r.output) add('cl-out', r.output.replace(/^\s*\n/, ''));
      if (r.status === 'timeout') add('cl-err', r.message || 'Stopped: it took too long.');
      else if (r.status !== 'success' && !r.output) add('cl-err', r.message || `Ended: ${r.status}`);
      if (r.cwd) c.cwd = r.cwd;
    } catch (e) { c.lines.pop(); add('cl-err', e.message); }
    c.busy = false;
    if (screen.isConnected) { paint(); input.focus(); }
  };
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && input.value.trim() && !c.busy) { const v = input.value; input.value = ''; run(v); }
    else if (e.key === 'ArrowUp' && c.pos > 0) { c.pos--; input.value = c.history[c.pos]; e.preventDefault(); }
    else if (e.key === 'ArrowDown') { c.pos = Math.min(c.history.length, c.pos + 1); input.value = c.history[c.pos] || ''; e.preventDefault(); }
  });
  screen.addEventListener('click', () => { if (!window.getSelection().toString()) input.focus(); });
  body.append(h('div', { class: 'row', style: 'margin-bottom:10px' }, h('span', { class: 'sub' }, 'Time limit per command'), timeout, h('span', { style: 'flex:1' }),
    h('button', { class: 'sm', onclick: () => { c.lines = []; paint(); } }, 'Clear'),
    h('button', { class: 'sm', onclick: () => download(`${n.name} ${label}.txt`, c.lines.map((l) => l[1]).join('\n')) }, 'Save output')),
  h('div', { class: 'console-wrap' }, screen, h('div', { class: 'console-line' }, promptEl, input)),
  h('div', { class: 'hint', style: 'margin-top:6px' }, 'Every command is recorded in the device’s script history and the audit log. ↑ / ↓ for earlier commands; cls or clear empties the screen.'));
  paint();
  setTimeout(() => input.focus(), 0);
}

// ---------- device page: files, event viewer, registry ----------
// Run one operation on the device and wait for its JSON.
async function devOp(n, op, args, alive = () => true, onWait) {
  const { runId } = await api('POST', `/api/devices/${n.id}/op`, { op, ...args });
  for (;;) {
    const r = await api('GET', `/api/devices/${n.id}/runs/${runId}?op=${encodeURIComponent(op)}`);
    if (r.finishedAt) {
      if (r.status !== 'success') throw new Error((r.output || r.message || r.status).trim().split('\n').filter(Boolean).slice(-3).join(' ').replace(/^.*?: /, '') || r.status);
      return r.data;
    }
    if (!alive()) return null;
    onWait?.(devWaitText(n, r));
    await new Promise((res) => setTimeout(res, 1200));
  }
}
const fileIcon = (it) => (it.d ? '📁' : /\.(exe|msi|bat|cmd|ps1|sh)$/i.test(it.n) ? '⚙️' : /\.(zip|7z|rar|gz|tar|tgz)$/i.test(it.n) ? '🗜️' : /\.(png|jpe?g|gif|bmp|svg|webp)$/i.test(it.n) ? '🖼️' : /\.(log|txt|csv|ini|cfg|conf|json|xml|reg)$/i.test(it.n) ? '📄' : '📄');

// Files: browse, upload, download, new folder, rename, delete.
const devFilesState = {};
async function devFiles(body, t, n) {
  const win = /windows/i.test(n.os || '');
  const st = devFilesState[n.id] || (devFilesState[n.id] = { path: win ? '' : '/', filter: '' });
  const alive = () => body.isConnected;
  const sep = win ? '\\' : '/';
  const join = (a, b) => (a.endsWith(sep) ? a + b : a + sep + b);
  const parent = (p) => {
    if (win) { const parts = p.replace(/\\+$/, '').split('\\'); return parts.length <= 1 ? '' : parts.length === 2 ? `${parts[0]}\\` : parts.slice(0, -1).join('\\'); }
    const parts = p.replace(/\/+$/, '').split('/'); return parts.length <= 2 ? '/' : parts.slice(0, -1).join('/');
  };
  const pathIn = h('input', { type: 'text', class: 'mono', value: st.path, placeholder: win ? 'This PC (drives)' : '/' });
  const filter = h('input', { type: 'search', placeholder: 'Filter names', value: st.filter, style: 'max-width:180px' });
  const info = h('span', { class: 'sub' });
  const upIn = h('input', { type: 'file', multiple: true, style: 'display:none' });
  const btnUp = h('button', { title: 'Up one folder' }, '↑');
  const btnUpload = h('button', {}, 'Upload…');
  const btnMkdir = h('button', {}, 'New folder');
  const wrap = h('div', { class: 'tablewrap' }, h('div', { class: 'empty' }, 'Loading…'));
  const xfers = h('div');
  body.append(h('div', { class: 'row', style: 'margin-bottom:10px;flex-wrap:nowrap' }, btnUp, pathIn, h('button', { onclick: () => open(pathIn.value.trim()) }, 'Go'), filter),
    h('div', { class: 'row', style: 'margin-bottom:10px' }, info, h('span', { style: 'flex:1' }), btnMkdir, btnUpload, h('button', { onclick: () => open(st.path) }, 'Refresh'), upIn),
    wrap, h('div', { class: 'card', style: 'margin-top:16px' }, h('h3', {}, 'Transfers'), xfers));
  const busy = (on) => { for (const b of [btnUp, btnUpload, btnMkdir]) b.disabled = on || (b !== btnUp && !st.path); };
  async function open(p) {
    st.path = p; pathIn.value = p; busy(true);
    wrap.replaceChildren(h('div', { class: 'empty' }, 'Reading the folder…'));
    try {
      const d = await devOp(n, 'files.list', { path: p, filter: st.filter }, alive, (w) => { info.textContent = w; });
      if (!d) return;
      if (d.drives) {
        info.textContent = `${d.drives.length} drive${d.drives.length === 1 ? '' : 's'}`;
        wrap.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['Drive', 'Used', 'Free', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, d.drives.map((dr) => h('tr', { class: 'click', onclick: () => open(dr.n) }, h('td', {}, h('b', {}, `💽 ${dr.n}`)), h('td', { class: 'sub' }, fmtBytes(dr.u)), h('td', { class: 'sub' }, fmtBytes(dr.f)),
            h('td', {}, dr.u + dr.f ? h('div', { class: 'bar', style: 'width:140px' }, h('span', { style: `width:${Math.round((100 * dr.u) / (dr.u + dr.f))}%` })) : null))))));
        return;
      }
      st.path = d.path; pathIn.value = d.path;
      const items = d.items || [];
      info.textContent = `${items.length < d.total ? `First ${items.length} of ${d.total}: filter to narrow · ` : ''}${items.filter((x) => x.d).length} folders, ${items.filter((x) => !x.d).length} files`;
      const row = (it) => {
        const full = join(d.path, it.n);
        return h('tr', { class: it.d ? 'click' : '', style: it.h ? 'opacity:.6' : '', ondblclick: () => { if (!it.d) download(full); }, onclick: () => { if (it.d) open(full); } },
          h('td', {}, h('span', { class: 'fname' }, `${fileIcon(it)} `, it.n)),
          h('td', { class: 'sub', style: 'text-align:right' }, it.d ? '' : fmtBytes(it.s)),
          h('td', { class: 'sub' }, it.m ? new Date(it.m).toLocaleString() : ''),
          h('td', { style: 'text-align:right;white-space:nowrap', onclick: (e) => e.stopPropagation() },
            h('button', { class: 'sm', onclick: () => download(full) }, it.d ? 'Download (zip)' : 'Download'), ' ',
            h('button', { class: 'sm', onclick: () => rename(full, it.n) }, 'Rename'), ' ',
            h('button', { class: 'sm danger', onclick: () => remove(full, it) }, 'Delete')));
      };
      wrap.replaceChildren(items.length ? h('table', { class: 'files' }, h('thead', {}, h('tr', {}, ['Name', 'Size', 'Modified', ''].map((x, i) => h('th', { style: i === 1 ? 'text-align:right' : '' }, x)))), h('tbody', {}, items.map(row)))
        : h('div', { class: 'empty' }, st.filter ? 'Nothing matches the filter.' : 'This folder is empty.'));
    } catch (e) { wrap.replaceChildren(h('div', { class: 'empty' }, `Couldn’t open ${p || 'the drives'}: ${e.message}`)); info.textContent = ''; } finally { busy(false); }
  }
  const op = (name, args, msg) => action(async () => { await devOp(n, name, args, alive, (w) => { info.textContent = w; }); toast(msg); open(st.path); })();
  const rename = (full, old) => { const v = prompt(`New name for ${old}`, old); if (v && v !== old) op('files.rename', { path: full, name: v }, `Renamed to ${v}`); };
  const remove = (full, it) => { if (confirm(`Delete ${it.d ? 'the folder' : ''} ${full}${it.d ? ' and everything in it' : ''} from ${n.name}? This can’t be undone.`)) op('files.delete', { path: full }, `Deleted ${it.n}`); };
  btnMkdir.onclick = () => { const v = prompt('Name of the new folder'); if (v) op('files.mkdir', { path: st.path, name: v }, `Created ${v}`); };
  btnUp.onclick = () => open(parent(st.path));
  pathIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(pathIn.value.trim()); });
  let ft; filter.addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(() => { st.filter = filter.value.trim(); open(st.path); }, 500); });
  // Transfers
  const download = action(async (full) => { const r = await api('POST', `/api/devices/${n.id}/files/download`, { path: full }); toast(`Getting ${full.split(sep).pop()} from ${n.name}…`); watch(r.transferId, true); });
  const upload = (file) => new Promise((resolve) => {
    const x = new XMLHttpRequest();
    const tmp = { id: `local-${Math.random()}`, direction: 'up', name: file.name, path: st.path, size: file.size, status: 'sending', pct: 0 };
    local.unshift(tmp); drawX();
    x.open('PUT', `/api/devices/${n.id}/files/upload?path=${encodeURIComponent(st.path)}&name=${encodeURIComponent(file.name)}`);
    x.setRequestHeader('x-meshgate', '1');
    x.upload.onprogress = (e) => { if (e.lengthComputable) { tmp.pct = Math.round((100 * e.loaded) / e.total); drawX(); } };
    x.onload = () => {
      local.splice(local.indexOf(tmp), 1);
      let r = {}; try { r = JSON.parse(x.responseText); } catch { /* not JSON */ }
      if (x.status >= 400) toast(`${file.name}: ${r.error || x.statusText}`); else watch(r.transferId, false);
      resolve();
    };
    x.onerror = () => { local.splice(local.indexOf(tmp), 1); toast(`${file.name}: upload failed`); drawX(); resolve(); };
    x.send(file);
  });
  btnUpload.onclick = () => upIn.click();
  upIn.addEventListener('change', async () => { const files = [...upIn.files]; upIn.value = ''; for (const f of files) await upload(f); });
  body.addEventListener('dragover', (e) => { if (st.path) e.preventDefault(); });
  body.addEventListener('drop', async (e) => { if (!st.path) return; e.preventDefault(); for (const f of e.dataTransfer.files) await upload(f); });
  const local = [];
  let list = [], watching = new Map();
  const drawX = () => {
    const all = [...local, ...list];
    xfers.replaceChildren(all.length ? h('div', { class: 'dlist' }, all.map((x) => h('div', { class: 'drow' },
      h('span', { class: `chip ${x.status === 'done' ? 'ok' : x.status === 'failed' ? 'bad' : 'warn'}` }, x.status === 'sending' ? `Uploading ${x.pct}%` : x.status === 'done' ? (x.direction === 'up' ? 'Saved on device' : 'Ready') : x.status === 'failed' ? 'Failed' : x.direction === 'up' ? 'Device downloading' : 'Device sending'),
      h('div', { style: 'min-width:0' }, h('div', { class: 'name' }, `${x.direction === 'up' ? '⬆' : '⬇'} ${x.name || x.path.split(sep).pop()}`),
        h('div', { class: 'sub' }, x.status === 'failed' ? x.error : [x.direction === 'up' ? `to ${x.path}` : x.path, x.size ? fmtBytes(x.size) : '', x.by, x.at ? ago(x.at) : ''].filter(Boolean).join(' · '))),
      x.direction === 'down' && x.status === 'done' ? h('a', { class: 'btn sm', href: `/api/devices/${n.id}/transfers/${x.id}/file` }, 'Save') : h('span')))) : h('div', { class: 'sub' }, 'Files you upload or download appear here for a day.'));
  };
  const loadX = async () => { list = await api('GET', `/api/devices/${n.id}/transfers`).catch(() => list); drawX(); return list; };
  async function watch(id, autoSave) {
    if (!id) return;
    watching.set(id, autoSave);
    await loadX();
  }
  const tick = async () => {
    if (!alive()) return;
    const before = new Map(list.map((x) => [x.id, x.status]));
    await loadX();
    for (const x of list) {
      if (before.get(x.id) === 'working' && x.status !== 'working') {
        if (x.status === 'done' && x.direction === 'down' && watching.get(x.id)) location.href = `/api/devices/${n.id}/transfers/${x.id}/file`;
        if (x.status === 'done' && x.direction === 'up') { toast(`${x.name} saved to ${x.path}`); if (x.path === st.path) open(st.path); }
        if (x.status === 'failed') toast(`${x.name || x.path}: ${x.error}`);
        watching.delete(x.id);
      }
    }
    setTimeout(tick, list.some((x) => x.status === 'working') || local.length ? 1500 : 5000);
  };
  loadX(); setTimeout(tick, 1500);
  await open(st.path);
}

// Event viewer (Windows) / logs (Linux journal).
const devEvUI = {};
const EV_LEVEL = { 1: ['bad', 'Critical'], 2: ['bad', 'Error'], 3: ['warn', 'Warning'], 4: ['', 'Information'], 0: ['', 'Information'], 5: ['', 'Verbose'] };
async function devEvents(body, t, n) {
  const win = /windows/i.test(n.os || '');
  const ui = devEvUI[n.id] || (devEvUI[n.id] = { log: 'System', levels: ['critical', 'error', 'warning'], hours: 24, source: '', id: '', text: '', max: 100 });
  const alive = () => body.isConnected;
  const log = h('select', { style: 'width:auto' }, ['System', 'Application', 'Security', 'Setup'].concat(ui.log && !['System', 'Application', 'Security', 'Setup'].includes(ui.log) ? [ui.log] : []).map((l) => h('option', { value: l, selected: l === ui.log }, l)), h('option', { value: '…' }, 'More logs…'));
  const lv = ['critical', 'error', 'warning', 'info'].map((l) => h('label', { class: 'check inline' }, h('input', { type: 'checkbox', value: l, checked: ui.levels.includes(l) }), ` ${{ critical: 'Critical', error: 'Error', warning: 'Warning', info: 'Information' }[l]}`));
  const hours = h('select', { style: 'width:auto' }, [[1, 'Last hour'], [24, 'Last 24 hours'], [168, 'Last 7 days'], [720, 'Last 30 days']].map(([v, l]) => h('option', { value: v, selected: v === ui.hours }, l)));
  const source = h('input', { type: 'text', placeholder: win ? 'Source' : 'Unit (e.g. ssh.service)', value: ui.source, style: 'max-width:170px' });
  const evid = h('input', { type: 'text', placeholder: win ? 'Event ID' : 'PID', value: ui.id, style: 'max-width:90px' });
  const text = h('input', { type: 'search', placeholder: 'Text in message', value: ui.text, style: 'max-width:180px' });
  const max = h('select', { style: 'width:auto' }, [50, 100, 200, 300].map((v) => h('option', { value: v, selected: v === ui.max }, `${v} events`)));
  const info = h('span', { class: 'sub' });
  const loadBtn = h('button', { class: 'primary' }, 'Load');
  const wrap = h('div', { class: 'tablewrap' });
  body.append(h('div', { class: 'row', style: 'margin-bottom:8px' }, win ? log : null, hours, ...lv),
    h('div', { class: 'row', style: 'margin-bottom:12px' }, source, evid, text, max, loadBtn, info), wrap);
  log.addEventListener('change', action(async () => {
    if (log.value !== '…') return;
    log.value = ui.log;
    const logs = await devOp(n, 'events.logs', {}, alive, (w) => { info.textContent = w; });
    info.textContent = '';
    if (!logs) return;
    let q = '';
    const listEl = h('div', { class: 'tp-list', style: 'max-height:55vh' });
    const s = h('input', { type: 'search', placeholder: `Search ${logs.length} logs` });
    const fill = () => listEl.replaceChildren(...logs.filter((l) => !q || l.toLowerCase().includes(q)).slice(0, 300).map((l) => h('button', { type: 'button', class: 'pick-row', onclick: () => { closeModal(); ui.log = l; render(); } }, l)));
    s.addEventListener('input', () => { q = s.value.toLowerCase(); fill(); }); fill();
    openModal('Choose a log', s, listEl); setTimeout(() => s.focus(), 0);
  }));
  const load = action(async () => {
    Object.assign(ui, { log: log.value === '…' ? ui.log : log.value, levels: lv.map((l) => l.firstChild).filter((c) => c.checked).map((c) => c.value), hours: +hours.value, source: source.value.trim(), id: evid.value.trim(), text: text.value.trim(), max: +max.value });
    loadBtn.disabled = true;
    wrap.replaceChildren(h('div', { class: 'empty' }, 'Reading events…'));
    try {
      const ev = await devOp(n, 'events.query', ui, alive, (w) => { info.textContent = w; });
      if (!ev) return;
      info.textContent = `${ev.length} event${ev.length === 1 ? '' : 's'}${ev.length >= ui.max ? ' (newest first; more exist)' : ''}`;
      wrap.replaceChildren(ev.length ? h('table', { class: 'events' }, h('thead', {}, h('tr', {}, ['Level', 'Date and time', win ? 'Source' : 'Unit', win ? 'Event ID' : 'PID', 'Message'].map((x) => h('th', {}, x)))),
        h('tbody', {}, ev.map((e) => h('tr', { class: 'click', onclick: () => eventModal(e) },
          h('td', {}, h('span', { class: `chip ${EV_LEVEL[e.l]?.[0] || ''}` }, EV_LEVEL[e.l]?.[1] || e.l)),
          h('td', { class: 'sub', style: 'white-space:nowrap' }, e.t ? new Date(e.t).toLocaleString() : ''),
          h('td', {}, e.src), h('td', { class: 'mono sub' }, e.id ?? ''),
          h('td', { class: 'ev-msg' }, (e.m || '').split('\n')[0])))))
        : h('div', { class: 'empty' }, 'No events match.'));
    } catch (e) { wrap.replaceChildren(h('div', { class: 'empty' }, `Couldn’t read the log: ${e.message}`)); info.textContent = ''; } finally { loadBtn.disabled = false; }
  });
  loadBtn.onclick = load;
  for (const el of [source, evid, text]) el.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  const eventModal = (e) => {
    const more = h('div');
    openModal(`${EV_LEVEL[e.l]?.[1] || ''} · ${e.src}${e.id != null ? ` · ${win ? 'Event' : 'PID'} ${e.id}` : ''}`,
      h('p', { class: 'sub' }, `${new Date(e.t).toLocaleString()}${win ? ` · ${ui.log} log` : ''}`),
      h('pre', { class: 'ev-full' }, e.m || '(no message)'), more);
    if (win && (e.more || e.r)) {
      more.append(h('p', { class: 'sub' }, 'Loading details…'));
      devOp(n, 'events.one', { log: ui.log, record: String(e.r) }, () => modal.open).then((d) => {
        if (!d) return;
        more.replaceChildren(
          h('div', { class: 'grid2 small' }, h('div', {}, h('b', {}, 'User: '), d.user || '—'), h('div', {}, h('b', {}, 'Computer: '), d.computer || ''), h('div', {}, h('b', {}, 'Task: '), d.task || '—'), h('div', {}, h('b', {}, 'Keywords: '), d.kw || '—')),
          h('details', { style: 'margin-top:10px' }, h('summary', {}, 'XML'), h('pre', { class: 'ev-full' }, d.x)));
        if (e.more) modal.querySelector('.ev-full').textContent = d.m;
      }).catch((err) => more.replaceChildren(h('p', { class: 'sub' }, err.message)));
    }
  };
  wrap.append(h('div', { class: 'empty' }, 'Choose what to see and press Load.'));
  load();
}

// Registry editor (Windows).
const devRegState = {};
const REG_TYPES = { String: 'REG_SZ', ExpandString: 'REG_EXPAND_SZ', DWord: 'REG_DWORD', QWord: 'REG_QWORD', MultiString: 'REG_MULTI_SZ', Binary: 'REG_BINARY', Unknown: 'REG_NONE', None: 'REG_NONE' };
async function devRegistry(body, t, n) {
  const st = devRegState[n.id] || (devRegState[n.id] = { path: '', filter: '' });
  const alive = () => body.isConnected;
  const pathIn = h('input', { type: 'text', class: 'mono', value: st.path, placeholder: 'Computer (choose a hive) — or paste a path like HKLM\\SOFTWARE\\Microsoft' });
  const filter = h('input', { type: 'search', placeholder: 'Filter keys', value: st.filter, style: 'max-width:160px' });
  const info = h('span', { class: 'sub' });
  const keysEl = h('div', { class: 'reg-keys' }), valsEl = h('div', { class: 'tablewrap' });
  const bNewKey = h('button', { class: 'sm' }, 'New key'), bDelKey = h('button', { class: 'sm danger' }, 'Delete key'), bNewVal = h('button', { class: 'sm' }, 'New value'), bExport = h('button', { class: 'sm' }, 'Export .reg');
  body.append(h('div', { class: 'row', style: 'margin-bottom:10px;flex-wrap:nowrap' }, h('button', { title: 'Up one key', onclick: () => open(st.path.split('\\').slice(0, -1).join('\\')) }, '↑'), pathIn, h('button', { onclick: () => open(pathIn.value.trim()) }, 'Go'), filter),
    h('div', { class: 'row', style: 'margin-bottom:10px' }, info, h('span', { style: 'flex:1' }), bNewKey, bNewVal, bExport, bDelKey, h('button', { class: 'sm', onclick: () => open(st.path) }, 'Refresh')),
    h('div', { class: 'reg-split' }, h('div', { class: 'card reg-left' }, keysEl), h('div', { class: 'reg-right' }, valsEl)),
    h('div', { class: 'hint', style: 'margin-top:8px' }, 'Changes run as SYSTEM and take effect at once, with no undo: Export .reg first if you may need to go back. HKEY_CURRENT_USER here is SYSTEM’s own; a signed-in user’s settings are under HKEY_USERS\\<their SID>.'));
  async function open(p) {
    const btns = (q) => { for (const x of [bNewKey, bNewVal, bExport, bDelKey]) x.disabled = !q || (x === bDelKey && q.split('\\').length <= 2) || (x === bNewVal && q.split('\\').length < 2); };
    st.path = p; pathIn.value = p; btns(p);
    keysEl.replaceChildren(h('div', { class: 'sub' }, 'Reading…'));
    try {
      const d = await devOp(n, 'reg.list', { path: p, filter: st.filter }, alive, (w) => { info.textContent = w; });
      if (!d) return;
      st.path = d.path; pathIn.value = d.path; btns(d.path);
      info.textContent = d.path ? `${d.total} subkey${d.total === 1 ? '' : 's'}${d.keys.length < d.total ? ` (first ${d.keys.length}: filter to narrow)` : ''} · ${d.values.length} value${d.values.length === 1 ? '' : 's'}` : '';
      keysEl.replaceChildren(...(d.keys.length ? d.keys.map((k) => h('a', { href: '#', class: 'reg-key', onclick: (e) => { e.preventDefault(); open(d.path ? `${d.path}\\${k}` : k); } }, `📁 ${k}`)) : [h('div', { class: 'sub' }, st.filter ? 'No keys match.' : 'No subkeys.')]));
      const vals = d.values.slice().sort((a, b) => (a.n === '' ? -1 : b.n === '' ? 1 : a.n.localeCompare(b.n)));
      valsEl.replaceChildren(d.path ? h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Type', 'Data', ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, vals.length ? vals.map((v) => h('tr', {},
          h('td', {}, h('b', {}, v.n === '' ? '(Default)' : v.n)), h('td', { class: 'mono sub' }, REG_TYPES[v.k] || v.k),
          h('td', { class: 'mono reg-data' }, v.k === 'DWord' || v.k === 'QWord' ? `0x${BigInt(v.d).toString(16).padStart(v.k === 'DWord' ? 8 : 16, '0')} (${v.d})` : v.d),
          h('td', { style: 'text-align:right;white-space:nowrap' }, REG_TYPES[v.k] && v.k !== 'Unknown' ? h('button', { class: 'sm', onclick: () => valueModal(v) }, 'Edit') : null, ' ',
            h('button', { class: 'sm danger', onclick: () => { if (confirm(`Delete the value ${v.n || '(Default)'} from ${st.path}?`)) op('reg.deleteValue', { path: st.path, name: v.n }, 'Value deleted'); } }, 'Delete'))))
          : h('tr', {}, h('td', { colspan: 4, class: 'sub' }, 'No values.'))))
        : h('div', { class: 'empty' }, 'Choose a hive on the left.'));
    } catch (e) { keysEl.replaceChildren(h('div', { class: 'sub' }, `Couldn’t open ${p}: ${e.message}`)); valsEl.replaceChildren(); info.textContent = ''; }
  }
  const op = (name, args, msg) => action(async () => { await devOp(n, name, args, alive, (w) => { info.textContent = w; }); toast(msg); open(st.path); })();
  function valueModal(v) {
    const isNew = !v;
    const err = h('div');
    const name = h('input', { type: 'text', value: v ? v.n : '', disabled: !isNew, placeholder: '(leave empty for the Default value)' });
    const kind = h('select', { disabled: !isNew }, Object.keys(REG_TYPES).filter((k) => !['Unknown', 'None'].includes(k)).map((k) => h('option', { value: k, selected: v ? v.k === k : k === 'String' }, `${REG_TYPES[k]} (${k})`)));
    const data = h('textarea', { class: 'mono', rows: 4 }, v ? v.d : '');
    const hint = h('div', { class: 'hint' });
    const hints = () => { hint.textContent = { DWord: 'A number: decimal (1) or hex (0x1F).', QWord: 'A number: decimal or hex (0x…).', MultiString: 'One string per line.', Binary: 'Hex bytes, like 01 0A FF.', ExpandString: 'Text; %VARIABLES% are expanded when read.', String: 'Text.' }[kind.value]; };
    kind.addEventListener('change', hints); hints();
    openModal(isNew ? `New value in ${st.path}` : `Edit ${v.n || '(Default)'}`, err,
      h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Type'), kind), h('div', { class: 'field' }, h('label', {}, 'Data'), data, hint),
      h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
        await devOp(n, 'reg.set', { path: st.path, name: name.value, kind: kind.value, value: data.value }, () => true);
        closeModal(); toast('Saved'); open(st.path);
      }, err) }, 'Save')));
    setTimeout(() => (isNew ? name : data).focus(), 0);
  }
  bNewVal.onclick = () => valueModal(null);
  bNewKey.onclick = () => { const v = prompt(`Name of the new key under ${st.path}`); if (v) op('reg.newKey', { path: st.path, name: v }, `Created ${v}`); };
  bDelKey.onclick = () => { if (confirm(`Delete ${st.path} and everything under it? This can’t be undone.`)) { const p = st.path; st.path = p.split('\\').slice(0, -1).join('\\'); op('reg.deleteKey', { path: p }, 'Key deleted'); } };
  bExport.onclick = action(async () => {
    const r = await api('POST', `/api/devices/${n.id}/files/download`, { regExport: st.path });
    toast('Exporting… the .reg file downloads when it is ready');
    for (;;) {
      const x = (await api('GET', `/api/devices/${n.id}/transfers`)).find((y) => y.id === r.transferId);
      if (!x || x.status === 'failed') { toast(`Export failed: ${x?.error || 'unknown'}`); return; }
      if (x.status === 'done') { location.href = `/api/devices/${n.id}/transfers/${x.id}/file`; return; }
      if (!alive()) return;
      await new Promise((res) => setTimeout(res, 1500));
    }
  });
  pathIn.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(pathIn.value.trim()); });
  let ft; filter.addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(() => { st.filter = filter.value.trim(); open(st.path); }, 500); });
  await open(st.path);
}


// ---------- Admin → SLAs & Contracts (System Administrators) ----------
const slaPageUI = { tab: 'contracts', customer: '', state: '' };
const SLA_PRIO = [['urgent', 'Critical'], ['high', 'High'], ['normal', 'Medium'], ['low', 'Low']];
const TZS = ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Phoenix', 'America/Los_Angeles', 'America/Anchorage', 'Pacific/Honolulu', 'UTC', 'Europe/London'];
// "4h", "30m", "1h 30m", "2.5h" → minutes; minutes → "1h 30m".
const slaParseDur = (v) => { const t = String(v || '').trim().toLowerCase(); if (!t) return null; let m = 0, ok = false; for (const [, n, u] of t.matchAll(/(\d+(?:\.\d+)?)\s*(h|m|d)?/g)) { ok = true; m += +n * (u === 'm' ? 1 : u === 'd' ? 1440 : 60); } if (!ok || !(m > 0)) throw new Error(`"${v}" is not a time like 4h or 30m`); return Math.round(m); };
const showDur = (m) => (m ? (m % 60 ? (m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m` : `${m}m`) : `${m / 60}h`) : '');
const calText = (c) => (c.mode === '24x7' ? '24×7' : `${c.days.map((d) => DOW[d]).join(', ')} · ${c.start}–${c.end} · ${c.tz.replace('America/', '').replace('_', ' ')}${c.holidays?.length ? ` · ${c.holidays.length} holiday${c.holidays.length === 1 ? '' : 's'}` : ''}`);
const CT_STATE = { active: ['ok', 'Active'], upcoming: ['accent', 'Starts later'], expired: ['bad', 'Expired'], cancelled: ['', 'Cancelled'] };

async function contractsPage(main, t) {
  if (!isSysAdmin()) { main.append(header('SLAs & Contracts', ''), h('div', { class: 'empty' }, 'Only a System Administrator can open SLAs & Contracts.')); return; }
  main.append(header('SLAs & Contracts', 'Service levels your customers get, and what they pay for. Each customer\'s tickets follow the SLA of its active contract (or the default policy).'),
    h('div', { class: 'bk-tabs', style: 'margin-bottom:16px;padding:0' }, [['contracts', 'Contracts'], ['sla', 'SLA policies'], ['notices', 'Notifications']].map(([k, l]) => h('button', { class: `bk-tab ${slaPageUI.tab === k ? 'on' : ''}`, onclick: () => { slaPageUI.tab = k; render(); } }, l))));
  const body = h('div');
  main.append(body);
  if (slaPageUI.tab === 'sla') return slaPoliciesTab(body);
  if (slaPageUI.tab === 'notices') return noticesTab(body);
  return contractsTab(body);
}

async function contractsTab(body) {
  const [d, pol, cust] = await Promise.all([api('GET', '/api/contracts'), api('GET', '/api/sla/policies'), api('GET', '/api/provider/customers')]);
  const customers = cust.customers.map((c) => [c.id, c.name]).sort((a, b) => a[1].localeCompare(b[1]));
  const cSel = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'All customers'), customers.map(([id, n]) => h('option', { value: id, selected: id === slaPageUI.customer }, n)));
  const sSel = h('select', { style: 'width:auto' }, [['', 'Any status'], ['active', 'Active'], ['expiring', 'Expiring soon'], ['upcoming', 'Starts later'], ['expired', 'Expired'], ['cancelled', 'Cancelled']].map(([v, l]) => h('option', { value: v, selected: v === slaPageUI.state }, l)));
  const wrap = h('div', { class: 'tablewrap' });
  const act = d.contracts.filter((c) => c.state === 'active');
  const mrr = act.reduce((a, c) => a + (c.monthlyValue || 0), 0);
  body.append(h('div', { class: 'stats', style: 'margin-bottom:14px' },
    h('div', { class: 'stat' }, h('div', { class: 'n' }, String(act.length)), h('div', { class: 'l' }, 'Active contracts')),
    h('div', { class: 'stat' }, h('div', { class: 'n' }, fmtMoney(mrr)), h('div', { class: 'l' }, 'Monthly recurring (managed & retainers)')),
    h('div', { class: `stat ${d.contracts.some((c) => c.expiringSoon) ? 'warn' : ''}` }, h('div', { class: 'n' }, String(d.contracts.filter((c) => c.expiringSoon).length)), h('div', { class: 'l' }, 'Expiring soon')),
    h('div', { class: 'stat' }, h('div', { class: 'n' }, String(customers.filter(([id]) => !act.some((c) => c.tenantId === id)).length)), h('div', { class: 'l' }, 'Customers without a contract'))),
  h('div', { class: 'row', style: 'margin-bottom:12px' }, cSel, sSel, h('span', { style: 'flex:1' }), h('button', { class: 'primary', onclick: () => contractModal(null, customers, pol.policies, d.types) }, '+ New contract')), wrap);
  const draw = () => {
    slaPageUI.customer = cSel.value; slaPageUI.state = sSel.value;
    const list = d.contracts.filter((c) => (!cSel.value || c.tenantId === cSel.value) && (!sSel.value || (sSel.value === 'expiring' ? c.expiringSoon : c.state === sSel.value)));
    wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Customer', 'Contract', 'SLA', 'Term', 'Value', 'Hours', 'Status'].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.map((c) => h('tr', { class: 'click', onclick: () => contractModal(c, customers, pol.policies, d.types) },
        h('td', {}, h('a', { href: `#/t/${c.tenantId}/overview`, onclick: (e) => e.stopPropagation() }, c.customer)),
        h('td', {}, h('b', {}, c.name), h('div', { class: 'sub' }, c.typeLabel)),
        h('td', {}, c.slaName || h('span', { class: 'sub' }, 'Default')),
        h('td', { class: 'sub' }, `${fmtDay(c.termStart)} – ${c.termEnd ? fmtDay(c.termEnd) : 'ongoing'}`, c.autoRenew ? h('div', {}, `renews every ${c.renewMonths} mo`) : null),
        h('td', {}, contractValue(c)),
        h('td', {}, hoursCell(c)),
        h('td', {}, h('span', { class: `chip ${c.expiringSoon ? 'warn' : CT_STATE[c.state][0]}` }, c.expiringSoon ? `Ends in ${c.daysLeft} day${c.daysLeft === 1 ? '' : 's'}` : CT_STATE[c.state][1]))))))
      : h('div', { class: 'empty' }, d.contracts.length ? 'No contracts match.' : 'No contracts yet. Add one for each customer: their tickets then follow its SLA, and Billing adds its fees.'));
  };
  cSel.addEventListener('change', draw); sSel.addEventListener('change', draw);
  draw();
}
function contractValue(c) {
  if (c.monthlyValue !== undefined && c.monthlyValue !== null) return h('span', {}, `${fmtMoney(c.monthlyValue)}/mo`, c.perDevice || c.perUser ? h('div', { class: 'sub' }, [c.perDevice ? `${c.devices} devices × ${fmtMoney(c.perDevice)}` : '', c.perUser ? `${c.users} users × ${fmtMoney(c.perUser)}` : ''].filter(Boolean).join(' · ')) : null);
  if (c.type === 'hourly') return c.hourlyRate ? `${fmtMoney(c.hourlyRate)}/h` : h('span', { class: 'sub' }, 'labor rates');
  if (c.fixedFee !== undefined && c.fixedFee !== null) return fmtMoney(c.fixedFee);
  return h('span', { class: 'sub' }, '—');
}
function hoursCell(c) {
  const u = c.usage;
  if (!u) return '';
  if (u.included === null) return h('span', { class: 'sub' }, c.type === 'managed' ? `Unlimited · ${u.used}h this month` : `${u.used}h ${u.period === 'month' ? 'this month' : 'so far'}`);
  const pct = u.included ? Math.min(100, Math.round((100 * u.used) / u.included)) : 0;
  return h('div', { style: 'min-width:140px' }, h('div', { class: 'sub' }, `${u.used} of ${u.included}h ${u.period === 'month' ? 'this month' : 'used'}`),
    h('div', { class: 'meter' }, h('span', { style: `width:${pct}%;background:${pct >= 100 ? 'var(--bad)' : pct >= 80 ? 'var(--warn)' : 'var(--accent)'}` })),
    u.remaining < 0 ? h('div', { class: 'sub', style: 'color:var(--bad)' }, `${-u.remaining}h over`) : null);
}

function contractModal(c, customers, policies, types) {
  const err = h('div');
  const v = c ? { ...c } : { type: 'managed', startDate: new Date().toISOString().slice(0, 10), autoRenew: true, renewMonths: 12, notifyDays: 30 };
  const f = {};
  const inp = (k, attrs = {}) => (f[k] = h('input', { type: 'text', value: v[k] ?? '', ...attrs }));
  const num = (k, ph) => inp(k, { type: 'number', step: '0.01', min: '0', placeholder: ph || '' });
  const field = (label, el, hint, key) => h('div', { class: 'field', 'data-k': key || '' }, h('label', {}, label), el, hint ? h('div', { class: 'hint' }, hint) : null);
  const cust = h('select', { disabled: !!c }, h('option', { value: '' }, 'Choose a customer…'), customers.map(([id, n]) => h('option', { value: id, selected: id === v.tenantId }, n)));
  const type = h('select', {}, Object.entries(types).map(([k, l]) => h('option', { value: k, selected: k === v.type }, l)));
  const sla = h('select', {}, h('option', { value: '' }, `Default policy (${policies.find((p) => p.isDefault)?.name || 'none'})`), policies.map((p) => h('option', { value: p.id, selected: p.id === v.slaId }, p.name)));
  const auto = h('input', { type: 'checkbox', checked: !!v.autoRenew });
  const status = h('select', {}, [['active', 'Active'], ['cancelled', 'Cancelled']].map(([k, l]) => h('option', { value: k, selected: (v.status || 'active') === k }, l)));
  const notes = h('textarea', { rows: 3, placeholder: 'What is covered, exclusions, special terms…' }, v.notes || '');
  const typeHelp = {
    managed: 'A monthly fee (flat, per device and/or per user). Labor is included: leave Included hours empty for unlimited, or cap it.',
    retainer: 'A monthly fee that includes a number of hours each month. Hours past that are billed at the overage rate (or the labor rates).',
    block: 'Prepaid hours used up over the term, billed once when it starts. Hours past the block are billed at the overage rate (or the labor rates).',
    hourly: 'Break-fix: every hour is billed at the labor rates (Billing → Prices). The SLA still applies.',
    project: 'A fixed fee for a project, billed once when it starts, with an optional hours budget.',
  };
  const help = h('div', { class: 'hint' });
  const money = h('div', { class: 'grid2' },
    field('Monthly fee', num('monthlyFee', '0.00'), null, 'monthlyFee'), field('Per device / month', num('perDevice', '0.00'), null, 'perDevice'),
    field('Per user / month', num('perUser', '0.00'), 'Users = the customer\'s contacts', 'perUser'), field('Fixed fee', num('fixedFee', '0.00'), null, 'fixedFee'),
    field('Included hours', num('hoursIncluded', 'unlimited'), null, 'hoursIncluded'), field('Overage rate / hour', num('overageRate', 'labor rates'), 'For hours past the allowance', 'overageRate'),
    field('Hourly rate', num('hourlyRate', 'labor rates'), 'For your reference; Billing uses the labor rates', 'hourlyRate'));
  const SHOW = { managed: ['monthlyFee', 'perDevice', 'perUser', 'hoursIncluded', 'overageRate'], retainer: ['monthlyFee', 'hoursIncluded', 'overageRate'], block: ['fixedFee', 'hoursIncluded', 'overageRate'], hourly: ['hourlyRate'], project: ['fixedFee', 'hoursIncluded', 'overageRate'] };
  const sync = () => {
    help.textContent = typeHelp[type.value];
    for (const el of money.querySelectorAll('[data-k]')) el.style.display = SHOW[type.value].includes(el.dataset.k) ? '' : 'none';
    const hl = money.querySelector('[data-k="hoursIncluded"] label');
    hl.textContent = type.value === 'block' ? 'Hours in the block' : type.value === 'project' ? 'Hours budget' : type.value === 'retainer' ? 'Hours included each month' : 'Included hours each month';
    renewRow.style.display = f.endDate.value ? '' : 'none';
  };
  const renewRow = h('div', { class: 'row' }, h('label', { class: 'check', style: 'margin:0' }, auto, h('span', {}, 'Renews automatically for')), inp('renewMonths', { type: 'number', min: 1, max: 60, style: 'width:80px' }), h('span', {}, 'months'));
  const save = action(async () => {
    const n = (k) => (f[k].value === '' ? null : +f[k].value);
    const b = { tenantId: cust.value, name: f.name.value, type: type.value, slaId: sla.value || null, startDate: f.startDate.value, endDate: f.endDate.value || null, autoRenew: auto.checked && !!f.endDate.value,
      renewMonths: +f.renewMonths.value || 12, status: status.value, notes: notes.value, notifyDays: +f.notifyDays.value || 30 };
    for (const k of ['monthlyFee', 'perDevice', 'perUser', 'fixedFee', 'hoursIncluded', 'overageRate', 'hourlyRate']) b[k] = SHOW[type.value].includes(k) ? n(k) : null;
    if (c) await api('PUT', `/api/contracts/${c.id}`, b); else await api('POST', '/api/contracts', b);
    closeModal(); toast(c ? 'Contract saved' : 'Contract added'); render();
  }, err);
  openModal(c ? `${c.customer}: ${c.name}` : 'New contract', err,
    h('div', { class: 'grid2' }, field('Customer', cust), field('Contract name', inp('name', { placeholder: 'e.g. Managed IT – Gold' }))),
    h('div', { class: 'grid2' }, field('Type', type), field('SLA policy', sla, 'Response and resolution targets for this customer\'s tickets')),
    help, money,
    h('div', { class: 'grid2' }, field('Starts', inp('startDate', { type: 'date' })), field('Ends', inp('endDate', { type: 'date' }), 'Leave empty for month-to-month')),
    renewRow,
    h('div', { class: 'grid2', style: 'margin-top:10px' }, field('Warn before it ends', h('div', { class: 'row', style: 'flex-wrap:nowrap' }, inp('notifyDays', { type: 'number', min: 0, max: 365, style: 'width:90px' }), h('span', {}, 'days'))), field('Status', status)),
    field('Notes', notes),
    c ? h('div', { class: 'sub', style: 'margin-bottom:8px' }, `Hours: `, hoursCell(c)) : null,
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:6px' },
      c ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the contract "${c.name}"? Its customer's tickets will use the default SLA, and Billing stops adding its fees.`)) return; await api('DELETE', `/api/contracts/${c.id}`); closeModal(); toast('Contract deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: save }, c ? 'Save' : 'Add contract'))));
  type.addEventListener('change', sync); f.endDate.addEventListener('input', sync);
  sync();
}

async function slaPoliciesTab(body) {
  const d = await api('GET', '/api/sla/policies');
  body.append(h('div', { class: 'row', style: 'margin-bottom:12px' }, h('p', { class: 'muted small', style: 'margin:0;flex:1' }, 'First response = the first public reply or status change by a technician. The resolution clock runs during the policy\'s hours, pauses while a ticket is waiting on the customer (if set), and stops when it is resolved.'),
    h('button', { class: 'primary', onclick: () => slaModal(null) }, '+ New policy')));
  body.append(...d.policies.map((p) => h('div', { class: 'card sla-card' },
    h('div', { class: 'row', style: 'justify-content:space-between;align-items:flex-start' },
      h('div', {}, h('h2', { style: 'margin:0' }, p.name, p.isDefault ? h('span', { class: 'chip ok', style: 'margin-left:8px;vertical-align:middle' }, 'Default') : null),
        h('div', { class: 'sub' }, calText(p.calendar), p.pauseWaiting ? ' · pauses while waiting on the customer' : '', ` · warns at ${p.warnPct}%`), p.description ? h('p', { class: 'muted small', style: 'margin:6px 0 0' }, p.description) : null),
      h('div', { class: 'row' }, h('span', { class: 'sub' }, `${p.contracts} contract${p.contracts === 1 ? '' : 's'}`), h('button', { class: 'sm', onclick: () => slaModal(p) }, 'Edit'))),
    h('table', { class: 'sla-targets' }, h('thead', {}, h('tr', {}, ['Priority', 'First response', 'Resolution'].map((x) => h('th', {}, x)))),
      h('tbody', {}, SLA_PRIO.map(([k, l]) => h('tr', {}, h('td', {}, prioChip(k)), h('td', {}, showDur(p.targets[k]?.response) || h('span', { class: 'sub' }, 'none')), h('td', {}, showDur(p.targets[k]?.resolution) || h('span', { class: 'sub' }, 'none')))))))));
}
function slaModal(p) {
  const err = h('div');
  const c = p?.calendar || { mode: 'business', tz: 'America/New_York', days: [1, 2, 3, 4, 5], start: '08:00', end: '17:00', holidays: [] };
  const name = h('input', { type: 'text', value: p?.name || '', placeholder: 'e.g. Gold – 24×7' });
  const desc = h('input', { type: 'text', value: p?.description || '' });
  const mode = h('select', {}, [['business', 'Business hours'], ['24x7', '24×7']].map(([k, l]) => h('option', { value: k, selected: c.mode === k }, l)));
  const tz = h('select', {}, [...new Set([c.tz, ...TZS])].map((z) => h('option', { value: z, selected: z === c.tz }, z.replace('_', ' '))));
  const days = DOW.map((l, i) => h('label', { class: 'check inline' }, h('input', { type: 'checkbox', value: i, checked: c.days.includes(i) }), ` ${l}`));
  const start = h('input', { type: 'time', value: c.start }), end = h('input', { type: 'time', value: c.end });
  const hol = h('textarea', { rows: 3, class: 'mono', placeholder: '2026-12-25\n2027-01-01' }, (c.holidays || []).join('\n'));
  const pause = h('input', { type: 'checkbox', checked: p ? p.pauseWaiting : true });
  const warn = h('input', { type: 'number', min: 10, max: 99, value: p?.warnPct ?? 75, style: 'width:80px' });
  const isDef = h('input', { type: 'checkbox', checked: !!p?.isDefault, disabled: !!p?.isDefault });
  const T = {};
  const grid = h('table', { class: 'sla-targets' }, h('thead', {}, h('tr', {}, ['Priority', 'First response', 'Resolution'].map((x) => h('th', {}, x)))),
    h('tbody', {}, SLA_PRIO.map(([k, l]) => {
      T[k] = { response: h('input', { type: 'text', value: showDur(p?.targets[k]?.response), placeholder: 'none', style: 'width:110px' }), resolution: h('input', { type: 'text', value: showDur(p?.targets[k]?.resolution), placeholder: 'none', style: 'width:110px' }) };
      return h('tr', {}, h('td', {}, prioChip(k)), h('td', {}, T[k].response), h('td', {}, T[k].resolution));
    })));
  const hours = h('div', {}, h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Time zone'), tz), h('div', { class: 'field' }, h('label', {}, 'Hours'), h('div', { class: 'row', style: 'flex-wrap:nowrap' }, start, h('span', {}, 'to'), end))),
    h('div', { class: 'field' }, h('label', {}, 'Working days'), h('div', {}, days)),
    h('div', { class: 'field' }, h('label', {}, 'Holidays (no SLA time)'), hol, h('div', { class: 'hint' }, 'One date per line, like 2026-12-25.')));
  const syncMode = () => { hours.style.display = mode.value === '24x7' ? 'none' : ''; };
  mode.addEventListener('change', syncMode); syncMode();
  const save = action(async () => {
    const targets = {};
    for (const [k] of SLA_PRIO) targets[k] = { response: slaParseDur(T[k].response.value), resolution: slaParseDur(T[k].resolution.value) };
    const b = { name: name.value, description: desc.value, calendar: { mode: mode.value, tz: tz.value, days: days.map((l) => l.firstChild).filter((x) => x.checked).map((x) => +x.value), start: start.value, end: end.value, holidays: hol.value },
      targets, pauseWaiting: pause.checked, warnPct: +warn.value, isDefault: isDef.checked };
    if (p) await api('PUT', `/api/sla/policies/${p.id}`, b); else await api('POST', '/api/sla/policies', b);
    closeModal(); toast('SLA policy saved'); render();
  }, err);
  openModal(p ? `SLA policy: ${p.name}` : 'New SLA policy', err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'When the clock runs'), mode)),
    hours,
    h('div', { class: 'field' }, h('label', {}, 'Targets'), grid, h('div', { class: 'hint' }, 'Like 15m, 1h, 4h, 1h 30m, measured in the hours above. Leave empty for no target.')),
    h('label', { class: 'check' }, pause, h('span', {}, 'Pause the resolution clock while waiting on the customer')),
    h('div', { class: 'row', style: 'margin:8px 0' }, h('span', {}, 'Mark tickets at risk when'), warn, h('span', {}, '% of the time is used')),
    h('label', { class: 'check' }, isDef, h('span', {}, 'Default policy (customers without a contract SLA)')),
    h('div', { class: 'field' }, h('label', {}, 'Description'), desc),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:8px' },
      p && !p.isDefault ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete "${p.name}"?${p.contracts ? ` Its ${p.contracts} contract${p.contracts === 1 ? '' : 's'} will use the default policy.` : ''}`)) return; await api('DELETE', `/api/sla/policies/${p.id}`); closeModal(); toast('Policy deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: save }, 'Save'))));
}


// ---------- Help center ----------
const helpUI = { q: '', id: 'getting-started' };
async function helpPage(main) {
  const d = await api('GET', '/api/help');
  const q = h('input', { type: 'search', placeholder: 'Search help', value: helpUI.q });
  const list = h('div', { class: 'help-list' }), view = h('div', { class: 'card help-view' });
  main.append(header('Help', 'How to do things in SBS Beacon. Or ask Beacon in your own words.', h('button', { class: 'primary', onclick: () => commander(true) }, '✦ Ask Beacon')),
    h('div', { class: 'help-split' }, h('div', {}, q, list), view));
  const show = (a) => { helpUI.id = a.id; view.replaceChildren(h('h2', {}, a.title), cmdMd(a.body), h('div', { class: 'help-ask' }, 'Still stuck? ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); commander(true, `About "${a.title}": `); } }, 'Ask Beacon'))); draw(); };
  const draw = () => {
    const words = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = d.articles.filter((a) => words.every((w) => `${a.title} ${a.body}`.toLowerCase().includes(w)));
    list.replaceChildren(...(hits.length ? hits.map((a) => h('button', { class: `help-item ${a.id === helpUI.id ? 'on' : ''}`, onclick: () => show(a) }, a.title)) : [h('div', { class: 'sub', style: 'padding:10px' }, 'Nothing matches. Try asking Beacon.')]));
  };
  q.addEventListener('input', () => { helpUI.q = q.value; draw(); });
  show(d.articles.find((a) => a.id === helpUI.id) || d.articles[0]);
}

// Markdown for help articles and Beacon: headings, lists, bold, code, and links (#/… opens a page here).
function cmdMd(text) {
  const box = h('div', { class: 'md cmd-md' });
  const inline = (str) => {
    const out = [];
    const re = /\*\*(.+?)\*\*|`([^`]+)`|\*(?!\s)(.+?)\*|\[([^\]]+)\]\((#\/[^)\s]*|https?:[^)\s]+|mailto:[^)\s]+)\)/g;
    let last = 0, m;
    while ((m = re.exec(str))) {
      if (m.index > last) out.push(str.slice(last, m.index));
      if (m[1] != null) out.push(h('b', {}, ...inline(m[1])));
      else if (m[2] != null) out.push(h('code', {}, m[2]));
      else if (m[3] != null) out.push(h('i', {}, ...inline(m[3])));
      else out.push(m[5].startsWith('#/') ? h('a', { href: m[5] }, m[4]) : h('a', { href: m[5], target: '_blank', rel: 'noopener noreferrer' }, m[4]));
      last = re.lastIndex;
    }
    if (last < str.length) out.push(str.slice(last));
    return out;
  };
  let list = null, kind = null, code = null, table = null;
  const cells = (line) => line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
  for (const line of String(text || '').split('\n')) {
    if (/^```/.test(line)) { if (code) { box.append(h('pre', {}, code.join('\n'))); code = null; } else code = []; continue; }
    if (code) { code.push(line); continue; }
    // Tables: | a | b | rows; the |---| line after the header is skipped.
    if (/^\s*\|.*\|\s*$/.test(line)) {
      if (/^\s*\|[\s:|-]+\|\s*$/.test(line)) continue;
      if (!table) { table = h('tbody'); box.append(h('div', { class: 'cmd-table' }, h('table', {}, h('thead', {}, h('tr', {}, cells(line).map((c) => h('th', {}, ...inline(c))))), table))); continue; }
      table.append(h('tr', {}, cells(line).map((c) => h('td', {}, ...inline(c)))));
      continue;
    }
    table = null;
    const li = /^\s*(-|\*|\d+\.)\s+(.*)$/.exec(line);
    if (li) { const k = /\d/.test(li[1]) ? 'ol' : 'ul'; if (!list || kind !== k) { list = h(k, {}); kind = k; box.append(list); } list.append(h('li', {}, ...inline(li[2]))); continue; }
    list = null;
    const hd = /^(#{1,4})\s+(.+)$/.exec(line);
    if (hd) { box.append(h('h4', {}, ...inline(hd[2]))); continue; }
    if (line.trim()) box.append(h('p', {}, ...inline(line)));
  }
  if (code) box.append(h('pre', {}, code.join('\n')));
  return box;
}

// ---------- Ask Beacon ----------
const cmdState = { messages: [], open: false, busy: false, enabled: null };
let cmdPanel = null;
async function commander(open, prefill) {
  if (!cmdPanel) {
    cmdPanel = h('aside', { class: 'cmdr' });
    document.body.append(cmdPanel);
  }
  cmdState.open = open ?? !cmdState.open;
  cmdPanel.classList.toggle('open', cmdState.open);
  if (!cmdState.open) return;
  if (cmdState.enabled === null) cmdState.enabled = (await api('GET', '/api/commander/status').catch(() => ({ enabled: false }))).enabled;
  drawCommander(prefill);
}
function drawCommander(prefill) {
  const input = h('textarea', { class: 'cmdr-input', rows: 2, placeholder: 'Ask how to do something, look something up, or ask for an action…', disabled: cmdState.busy || !cmdState.enabled });
  if (prefill) input.value = prefill;
  const send = async () => {
    const text = input.value.trim();
    if (!text || cmdState.busy) return;
    cmdState.messages.push({ role: 'user', content: text });
    cmdState.busy = true; drawCommander();
    try {
      const r = await api('POST', '/api/commander/ask', { messages: cmdState.messages.map(({ role, content }) => ({ role, content })), page: location.hash, tenantId: state.tenant?.id });
      cmdState.messages.push({ role: 'assistant', content: r.reply, actions: r.actions });
    } catch (e) { cmdState.messages.push({ role: 'assistant', content: `Sorry: ${e.message}`, error: true }); }
    cmdState.busy = false; drawCommander();
  };
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } });
  const staff = state.me && isStaff();
  const ideas = staff
    ? ['How do I give a contact portal access?', 'Which devices need a restart?', 'What tickets are breaching their SLA?', 'Show open critical alerts', 'Which contracts end in the next 60 days?']
    : ['How do I open a ticket?', 'What are my open tickets?', 'Which of my devices are offline?'];
  const actionCard = (a) => h('div', { class: `cmdr-act ${a.done ? 'done' : ''} ${a.dismissed ? 'dismissed' : ''}` },
    h('div', { class: 'cmdr-act-sum' }, a.summary),
    a.done ? h('div', { class: 'cmdr-act-state ok' }, `✓ Done${a.result ? `: ${a.result}` : ''}`) : a.dismissed ? h('div', { class: 'cmdr-act-state' }, 'Not done') : a.error ? h('div', { class: 'cmdr-act-state bad' }, a.error) : null,
    !a.done && !a.dismissed ? h('div', { class: 'row', style: 'gap:6px;margin-top:8px' },
      h('button', { class: 'sm primary', onclick: action(async () => {
        try {
          const r = await api(a.method, a.path, a.body);
          a.done = true; a.error = null;
          a.result = r?.number ? `ticket #${r.number}` : r?.runs ? `${r.runs} device${r.runs === 1 ? '' : 's'}` : '';
          toast(`Done: ${a.label}`);
          drawCommander(); render();
        } catch (e) { a.error = e.message; drawCommander(); }
      }) }, a.label), h('button', { class: 'sm', onclick: () => { a.dismissed = true; drawCommander(); } }, 'Cancel')) : null);
  const thread = h('div', { class: 'cmdr-thread' },
    !cmdState.enabled ? h('div', { class: 'cmdr-off' }, h('b', {}, 'Ask Beacon isn’t set up yet.'), h('p', {}, isSysAdmin() ? 'Add an Anthropic API key in Admin → Settings → Ask Beacon.' : 'A System Administrator can turn it on in Admin → Settings.'),
      h('p', {}, 'Meanwhile, the ', h('a', { href: `#/t/${state.me.provider?.id || state.tenant?.id}/help` }, 'Help center'), ' explains every part of SBS Beacon.')) : null,
    cmdState.enabled && !cmdState.messages.length ? h('div', { class: 'cmdr-hello' }, h('div', { class: 'cmdr-big' }, '✦'), h('b', {}, `Hi ${(state.me.user.name || '').split(' ')[0] || 'there'}, what do you need?`),
      h('p', { class: 'sub' }, 'Ask how to do something, look up customers, devices, tickets, alerts and contracts, or ask me to do something. I’ll ask before changing anything.'),
      h('div', { class: 'cmdr-ideas' }, ideas.map((q) => h('button', { onclick: () => { input.value = q; send(); } }, q)))) : null,
    ...cmdState.messages.map((m) => h('div', { class: `cmdr-msg ${m.role} ${m.error ? 'error' : ''}` }, m.role === 'user' ? h('div', {}, m.content) : [cmdMd(m.content), ...(m.actions || []).map(actionCard)])),
    cmdState.busy ? h('div', { class: 'cmdr-msg assistant thinking' }, h('span', { class: 'dots' }, h('i'), h('i'), h('i')), ' Looking into it…') : null);
  cmdPanel.replaceChildren(
    h('div', { class: 'cmdr-head' }, h('span', { class: 'tb-spark' }, '✦'), h('b', {}, 'Ask Beacon'), h('span', { style: 'flex:1' }),
      cmdState.messages.length ? h('button', { class: 'sm ghost', title: 'Start over', onclick: () => { cmdState.messages = []; drawCommander(); } }, 'New chat') : null,
      h('button', { class: 'sm ghost', title: 'Close (Esc)', onclick: () => commander(false) }, '✕')),
    thread,
    h('div', { class: 'cmdr-foot' }, input, h('button', { class: 'primary', disabled: cmdState.busy || !cmdState.enabled, onclick: send }, 'Send'),
      h('div', { class: 'cmdr-note' }, 'AI can make mistakes; check important answers. Enter to send, Shift+Enter for a new line.')));
  thread.scrollTop = thread.scrollHeight;
  if (!cmdState.busy && cmdState.enabled) setTimeout(() => input.focus(), 0);
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && cmdState.open && !document.querySelector('.palette') && !modal.open) commander(false); });
// Links in Beacon's answers open the page and keep the conversation.
document.addEventListener('click', (e) => { const a = e.target.closest?.('.cmdr a[href^="#/"]'); if (a && window.innerWidth < 1100) commander(false); });

// Admin → Settings → Ask Beacon (System Administrators).
async function commanderCard(main) {
  const s = await api('GET', '/api/platform/commander').catch(() => null);
  if (!s) return;
  const err = h('div'), res = h('div');
  const keyIn = h('input', { type: 'password', autocomplete: 'off', placeholder: s.keySet ? `Saved (${s.hint}); paste a new key to replace it` : 'sk-ant-…' });
  const model = h('input', { type: 'text', value: s.model, style: 'max-width:260px' });
  const on = h('input', { type: 'checkbox', checked: s.enabled });
  main.append(h('div', { class: 'card' }, h('h2', {}, '✦ Ask Beacon (AI assistant)'), err,
    h('p', { class: 'muted small' }, 'An assistant in the top bar that answers how-to questions, looks things up (with each person’s own permissions) and proposes actions they confirm. It uses Anthropic’s Claude: create an API key at console.anthropic.com. Usage is billed by Anthropic to that key.'),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Anthropic API key'), keyIn), h('div', { class: 'field' }, h('label', {}, 'Model'), model, h('div', { class: 'hint' }, 'claude-sonnet-5-5 is a good balance; claude-haiku-5-5 is faster and cheaper.'))),
    h('label', { class: 'check' }, on, h('span', {}, 'Turn on Ask Beacon for everyone')),
    s.lastError ? h('div', { class: 'sub', style: 'color:var(--bad);margin-top:6px' }, `Last error: ${s.lastError}`) : null, res,
    h('div', { class: 'row', style: 'margin-top:10px' },
      h('button', { class: 'primary', onclick: action(async () => {
        const body = { model: model.value, enabled: on.checked };
        if (keyIn.value.trim()) body.apiKey = keyIn.value.trim();
        await api('PUT', '/api/platform/commander', body); cmdState.enabled = null; toast('Saved'); render();
      }, err) }, 'Save'),
      h('button', { onclick: action(async () => { const r = await api('POST', '/api/platform/commander/test'); res.replaceChildren(h('div', { class: 'okbox' }, `The AI answered: ${r.reply}`)); }, err) }, 'Test'),
      s.keySet ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm('Remove the API key and turn Ask Beacon off?')) return; await api('PUT', '/api/platform/commander', { apiKey: '', enabled: false }); cmdState.enabled = null; toast('Removed'); render(); }, err) }, 'Remove key') : null)));
}

// ---------- Inventory: computers (by serial) and parts (by quantity) that SBS sells ----------
const invUI = { q: '', type: '', stock: false, sort: 'stock', dir: 'desc' };
async function inventoryPage(main, t) {
  const base = `#/t/${t.id}/inventory`;
  const ro = !canEditCustomers(); // technicians see the inventory; System Administrators change it
  if (state.routeArg) {
    await inventoryItemPage(main, t, state.routeArg, base);
    if (ro) for (const b of main.querySelectorAll('button')) b.remove();
    return;
  }
  const d = await api('GET', '/api/inventory');
  main.append(header('Inventory', 'Computers and parts you sell. Computers are kept one by one by serial number; parts and accessories by quantity.',
    h('button', { onclick: () => go(`#/t/${t.id}/reports/sales`) }, 'Sales report'),
    ro ? null : h('button', { class: 'primary', onclick: () => invItemModal(d) }, '+ New item')));
  if (ro) main.append(h('p', { class: 'muted small' }, 'You can look up what\'s in stock. A System Administrator adds stock, changes items and sells.'));
  const tot = d.totals;
  const stat = (n, l) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l));
  main.append(h('div', { class: 'stats' }, stat(tot.items, 'Items'), stat(tot.inStock, 'In stock'), stat(fmtMoney(tot.stockCost), 'Stock at purchase price'), stat(fmtMoney(tot.stockPrice), 'Stock at selling price'), stat(tot.soldThisMonth, 'Sold this month')));
  const q = h('input', { type: 'search', placeholder: 'Search name or part number', value: invUI.q, style: 'max-width:280px' });
  q.addEventListener('input', () => { invUI.q = q.value; draw(); });
  const type = h('select', { style: 'width:auto', onchange: (e) => { invUI.type = e.target.value; draw(); } }, h('option', { value: '' }, 'All types'),
    [...new Set(d.items.map((i) => i.type))].sort().map((x) => h('option', { value: x, selected: invUI.type === x }, x)));
  const stock = h('input', { type: 'checkbox', checked: invUI.stock, onchange: (e) => { invUI.stock = e.target.checked; draw(); } });
  main.append(h('div', { class: 'row kb-filters' }, q, type, h('label', { class: 'check', style: 'margin:0' }, stock, h('span', {}, 'In stock only'))));
  const out = h('div');
  main.append(out);
  function draw() {
    const s = invUI.q.trim().toLowerCase();
    const list = d.items.filter((i) => (!s || `${i.name} ${i.sku}`.toLowerCase().includes(s)) && (!invUI.type || i.type === invUI.type) && (!invUI.stock || i.inStock > 0));
    if (!d.items.length) return out.replaceChildren(h('div', { class: 'card empty' }, 'Nothing in inventory yet. Add an item (for example "Dell Latitude 5450"), then add stock with its serial numbers.'));
    if (!list.length) return out.replaceChildren(h('div', { class: 'card empty' }, 'No items match.'));
    // Sortable columns; In stock first (type a new number for items kept by quantity).
    const SORTS = { stock: (i) => i.inStock, name: (i) => i.name.toLowerCase(), serial: (i) => (i.serials[0] || '').toLowerCase(), type: (i) => i.type.toLowerCase(),
      cost: (i) => i.cost ?? -1, price: (i) => i.price ?? -1, sold: (i) => i.sold || 0 };
    const sk = SORTS[invUI.sort] ? invUI.sort : 'name';
    const sorted = [...list].sort((a, b) => { const x = SORTS[sk](a), y = SORTS[sk](b); return (x < y ? -1 : x > y ? 1 : 0) * (invUI.dir === 'desc' ? -1 : 1); });
    const th = (k, l) => h('th', { class: 'sortable', onclick: () => { if (invUI.sort === k) invUI.dir = invUI.dir === 'desc' ? 'asc' : 'desc'; else { invUI.sort = k; invUI.dir = k === 'stock' || k === 'sold' ? 'desc' : 'asc'; } draw(); } },
      l, sk === k ? (invUI.dir === 'desc' ? ' ▾' : ' ▴') : '');
    const qtyCell = (i) => {
      if (ro) return i.inStock ? h('b', {}, String(i.inStock)) : h('span', { class: 'chip warn' }, 'Out');
      if (i.tracking === 'serial') return i.inStock ? h('a', { href: `${base}/${i.id}`, title: 'Kept by serial number: add or remove units on the item page' }, h('b', {}, String(i.inStock))) : h('span', { class: 'chip warn' }, 'Out');
      const n = h('input', { type: 'number', step: 1, min: 0, value: i.inStock, class: `inv-qty ${i.inStock ? '' : 'out'}`, title: 'Type the number you have and press Enter', onclick: (e) => e.stopPropagation() });
      const save = action(async () => {
        const want = Number(n.value);
        if (!Number.isInteger(want) || want < 0) { n.value = i.inStock; throw new Error('enter a whole number'); }
        if (want === i.inStock) return;
        const r = await api('POST', `/api/inventory/items/${i.id}/stock`, { quantity: want - i.inStock, note: 'Count changed in the list' });
        i.inStock = r.item.inStock; toast(`${i.name}: ${i.inStock} in stock`); render();
      });
      n.addEventListener('change', save);
      n.addEventListener('keydown', (e) => { if (e.key === 'Enter') n.blur(); });
      return n;
    };
    const serialCell = (i) => (i.tracking !== 'serial' ? h('span', { class: 'sub' }, '—') : !i.serials.length ? h('span', { class: 'sub' }, 'none in stock')
      : h('div', { class: 'mono', style: 'font-size:12.5px', title: i.serials.join('\n') }, i.serials.slice(0, 3).join(', '), i.inStock > 3 ? h('span', { class: 'sub' }, ` +${i.inStock - 3} more`) : null));
    out.replaceChildren(h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, th('stock', 'In stock'), th('name', 'Item'), th('serial', 'Serial #'), th('type', 'Type'), th('cost', 'Purchase price'), th('price', 'Selling price'), th('sold', 'Sold'), h('th', {}, ''))),
      h('tbody', {}, sorted.map((i) => h('tr', {},
        h('td', {}, qtyCell(i)),
        h('td', {}, h('a', { class: 'name', href: `${base}/${i.id}` }, i.name), i.sku ? h('div', { class: 'sub' }, i.sku) : null),
        h('td', {}, serialCell(i)),
        h('td', {}, i.type),
        h('td', {}, i.cost != null ? fmtMoney(i.cost) : h('span', { class: 'sub' }, '—'), i.inStock && i.stockCost ? h('div', { class: 'sub' }, `${fmtMoney(i.stockCost)} on hand`) : null),
        h('td', {}, i.price != null ? fmtMoney(i.price) : h('span', { class: 'sub' }, '—')),
        h('td', { class: 'sub' }, i.sold ? `${i.sold}${i.lastSold ? ` · last ${fmtDay(i.lastSold)}` : ''}` : '—'),
        ro ? h('td') : h('td', { style: 'white-space:nowrap;text-align:right' },
          h('button', { class: 'sm', onclick: () => invStockModal(i) }, '+ Stock'), ' ',
          h('button', { class: 'sm primary', disabled: !i.inStock, onclick: action(async () => invSellModal(i, d.customers)) }, 'Sell'), ' ',
          h('button', { class: 'sm', onclick: () => invItemModal(d, i) }, 'Edit'))))))));
  }
  draw();
}

async function inventoryItemPage(main, t, id, base) {
  const [i, d] = await Promise.all([api('GET', `/api/inventory/items/${id}`), api('GET', '/api/inventory')]);
  main.append(h('div', { class: 'asset-head' }, h('a', { href: base, class: 'asset-back', title: 'Back to inventory' }, '←'),
    h('div', {}, h('h1', {}, i.name), h('div', { class: 'sub' }, [i.type, i.tracking === 'serial' ? 'kept by serial number' : 'kept by quantity', i.sku ? `part # ${i.sku}` : '', i.warrantyMonths ? `${i.warrantyMonths}-month warranty` : ''].filter(Boolean).join(' · '))),
    h('div', { class: 'row', style: 'margin-left:auto' },
      h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete ${i.name} from inventory? Past sales stay in the Sales report.`)) return; await api('DELETE', `/api/inventory/items/${i.id}`); toast('Deleted'); go(base); }) }, 'Delete'),
      h('button', { onclick: () => invItemModal(d, i) }, 'Edit'),
      h('button', { onclick: () => invStockModal(i) }, '+ Stock'),
      h('button', { class: 'primary', disabled: !i.inStock, onclick: action(async () => invSellModal(i, d.customers)) }, 'Sell'))));
  const stat = (n, l) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l));
  const profit = i.sales.reduce((s, x) => s + (x.profit ?? 0), 0);
  main.append(h('div', { class: 'stats' }, stat(i.inStock, 'In stock'), stat(fmtMoney(i.stockCost), 'Stock at purchase price'), stat(i.price != null ? fmtMoney(i.price) : '—', 'Selling price'), stat(i.sold, 'Sold'), stat(fmtMoney(profit), 'Profit so far')));
  if (i.notes) main.append(h('div', { class: 'card', style: 'white-space:pre-wrap' }, i.notes));
  if (i.tracking === 'serial') {
    main.append(h('h2', { style: 'margin-top:22px' }, 'In stock'), i.units.length ? h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Serial number', 'Purchase price', 'Sell for', 'Received', 'Note', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, i.units.map((u) => h('tr', {},
        h('td', { class: 'mono' }, u.serial), h('td', {}, u.cost != null ? fmtMoney(u.cost) : h('span', { class: 'sub' }, '—')),
        h('td', {}, u.price != null ? fmtMoney(u.price) : i.price != null ? h('span', { class: 'sub' }, fmtMoney(i.price)) : h('span', { class: 'sub' }, '—')), h('td', { class: 'sub' }, ago(u.receivedAt)), h('td', { class: 'sub' }, u.note || ''),
        h('td', { style: 'white-space:nowrap;text-align:right' },
          h('button', { class: 'sm primary', onclick: action(async () => invSellModal(i, d.customers, [u.id])) }, 'Sell'), ' ',
          h('button', { class: 'sm', onclick: () => invUnitModal(u) }, 'Edit'), ' ',
          h('button', { class: 'sm danger', onclick: action(async () => { if (!confirm(`Remove ${u.serial} from stock? (Not sold: for example lost, broken or kept for yourselves.)`)) return; await api('DELETE', `/api/inventory/units/${u.id}`); toast('Removed'); render(); }) }, 'Remove'))))))) : h('div', { class: 'card empty' }, 'None in stock. Use + Stock to add serial numbers.'));
  }
  main.append(h('h2', { style: 'margin-top:22px' }, 'Sold'), invSalesTable(i.sales, { item: false }));
}

// A table of sales lines (item page and Sales report).
function invSalesTable(rows, { item = true } = {}) {
  if (!rows.length) return h('div', { class: 'card empty' }, 'No sales yet.');
  const prov = state.me.provider?.id;
  return h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Date', 'Sale', 'Customer', item ? 'Item' : null, 'Serial / qty', 'Purchase price', 'Sold price', 'Profit', 'Bill', 'Ticket', ''].filter((x) => x !== null).map((x) => h('th', {}, x)))),
    h('tbody', {}, rows.map((s) => h('tr', {},
      h('td', {}, fmtDay(s.soldOn)), h('td', { class: 'sub' }, `#${s.number}`),
      h('td', {}, h('a', { href: `#/t/${s.tenantId}/overview` }, s.customer)),
      item ? h('td', {}, s.itemId ? h('a', { href: `#/t/${prov}/inventory/${s.itemId}` }, s.itemName) : s.itemName) : null,
      h('td', {}, s.serial ? h('span', { class: 'mono' }, s.serial) : `× ${s.quantity}`, s.assetId ? h('div', {}, h('a', { class: 'sub', href: `#/t/${s.tenantId}/assets/${s.assetId}` }, 'their asset')) : null),
      h('td', {}, s.cost != null ? fmtMoney(s.cost) : h('span', { class: 'sub' }, '—')),
      h('td', {}, fmtMoney(s.revenue), s.quantity > 1 ? h('div', { class: 'sub' }, `${s.quantity} × ${fmtMoney(s.priceEach)}`) : null),
      h('td', {}, s.profit == null ? h('span', { class: 'sub' }, '—') : h('span', { class: s.profit < 0 ? 'chip bad' : '' }, fmtMoney(s.profit))),
      h('td', { class: 'sub' }, s.billed ? 'on bill' : 'not billed'),
      h('td', {}, s.ticketId ? h('a', { href: `#/t/${s.tenantId}/ticket/${s.ticketId}` }, `#${s.ticketNumber}`) : h('span', { class: 'sub' }, '—')),
      h('td', { style: 'text-align:right' }, h('button', { class: 'sm', title: 'The customer gave it back', onclick: action(async () => {
        if (!confirm(`Return ${s.serial ? `${s.itemName} (SN ${s.serial})` : `${s.quantity} × ${s.itemName}`} to stock?\n\nIt comes off ${s.customer}'s bill${s.assetId ? ' and their assets' : ''}. The ticket stays.`)) return;
        await api('POST', `/api/inventory/sales/${s.id}/return`); toast('Back in stock'); render();
      }) }, 'Return')))))));
}

function invItemModal(d, i) {
  const err = h('div');
  const name = h('input', { type: 'text', value: i?.name || '', placeholder: 'e.g. Dell Latitude 5450 (i5, 16 GB, 512 GB)', maxlength: 200 });
  let tracking = i?.tracking || 'quantity';
  const kinds = h('div', { class: 'kind-cards' });
  const drawKinds = () => kinds.replaceChildren(...[['quantity', 'By quantity', 'Parts and accessories: cables, docks, RAM'], ['serial', 'By serial number', 'Computers, laptops, servers: each unit has its own record']].map(([k, l, hint]) =>
    h('label', { class: `kind-card ${tracking === k ? 'on' : ''}`, style: i ? 'cursor:default;opacity:.8' : '' }, h('input', { type: 'radio', name: 'invtrack', checked: tracking === k, disabled: !!i, onchange: () => { tracking = k; showQty(); type.value = k === 'serial' ? 'Laptop' : 'Peripheral'; drawKinds(); } }),
      h('div', {}, h('b', {}, l), h('div', { class: 'sub' }, hint)))));
  drawKinds();
  const type = h('select', {}, [...new Set([...d.types, i?.type].filter(Boolean))].map((x) => h('option', { value: x, selected: (i?.type || 'Peripheral') === x }, x)));
  const sku = h('input', { type: 'text', value: i?.sku || '', placeholder: 'Optional' });
  const cost = h('input', { type: 'number', step: '0.01', min: 0, value: i?.cost ?? '', placeholder: '0.00' });
  const price = h('input', { type: 'number', step: '0.01', min: 0, value: i?.price ?? '', placeholder: '0.00' });
  const warranty = h('input', { type: 'number', step: 1, min: 0, value: i?.warrantyMonths ?? '', placeholder: 'e.g. 36' });
  const notes = h('textarea', { rows: 2, placeholder: 'Specs, vendor, anything useful' }, i?.notes || '');
  const qty = h('input', { type: 'number', step: 1, min: 0, value: i ? i.inStock : '', placeholder: '0', style: 'width:140px' });
  const f = (l, el, hint) => h('div', { class: 'field' }, h('label', {}, l), el, hint ? h('div', { class: 'sub' }, hint) : null);
  const qtyField = f('Quantity in stock', qty, i ? 'Change it to the number you have now.' : 'How many you have now (you can add stock later too).');
  const showQty = () => { qtyField.style.display = tracking === 'quantity' ? '' : 'none'; };
  showQty();
  openModal(i ? `Edit ${i.name}` : 'New inventory item', err, f('Name', name), h('div', { class: 'field' }, h('label', {}, 'Keep it'), kinds, i ? h('div', { class: 'sub' }, 'This can\'t change after the item is made.') : null),
    qtyField,
    h('div', { class: 'grid2' }, f('Type (as it will show in the customer\'s assets)', type), f('Part number', sku)),
    h('div', { class: 'grid2' }, f('Purchase price each', cost, 'The default for new stock'), f('Selling price each', price, 'The default when you sell')),
    f('Warranty (months)', warranty, 'Sets the warranty date on the customer\'s asset, counted from the sale'), f('Notes', notes),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      const body = { name: name.value, type: type.value, sku: sku.value, cost: cost.value, price: price.value, warrantyMonths: warranty.value, notes: notes.value };
      const out = i ? await api('PATCH', `/api/inventory/items/${i.id}`, body) : await api('POST', '/api/inventory/items', { ...body, tracking });
      if (tracking === 'quantity' && qty.value !== '') {
        const want = Number(qty.value), have = i ? i.inStock : 0;
        if (!Number.isInteger(want) || want < 0) throw new Error('quantity must be a whole number');
        if (want !== have) await api('POST', `/api/inventory/items/${out.id || i.id}/stock`, { quantity: want - have, cost: cost.value, note: i ? 'Count changed (edit)' : 'Starting stock' });
      }
      closeModal(); toast('Saved');
      if (i) render(); else go(`#/t/${state.me.provider.id}/inventory/${out.id}`);
    }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
  name.focus();
}

function invStockModal(i) {
  const err = h('div');
  const cost = h('input', { type: 'number', step: '0.01', min: 0, value: i.cost ?? '', placeholder: '0.00' });
  const note = h('input', { type: 'text', placeholder: 'e.g. order 12345 from Ingram' });
  let main;
  if (i.tracking === 'serial') {
    const ta = h('textarea', { rows: 6, placeholder: 'One serial number per line (a barcode scanner works: scan each one)', class: 'mono' });
    const count = h('div', { class: 'sub' }, '0 serial numbers');
    ta.addEventListener('input', () => { const n = ta.value.split(/[\r\n,;\t]+/).filter((x) => x.trim()).length; count.textContent = `${n} serial number${n === 1 ? '' : 's'}`; });
    main = h('div', { class: 'field' }, h('label', {}, 'Serial numbers'), ta, count);
  } else {
    const q = h('input', { type: 'number', step: 1, value: '', placeholder: 'e.g. 10', style: 'width:140px' });
    main = h('div', { class: 'field' }, h('label', {}, 'How many'), q, h('div', { class: 'sub' }, `${i.inStock} in stock now. Enter a minus number to take some off (lost, used yourselves).`));
    main.q = q;
  }
  openModal(`Add stock: ${i.name}`, err, main,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Purchase price each'), cost), h('div', { class: 'field' }, h('label', {}, 'Note'), note)),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      const body = i.tracking === 'serial' ? { serials: main.querySelector('textarea').value, cost: cost.value, note: note.value } : { quantity: Number(main.q.value), cost: cost.value, note: note.value };
      const r = await api('POST', `/api/inventory/items/${i.id}/stock`, body);
      closeModal(); toast(`${r.added > 0 ? `Added ${r.added}` : `Took off ${-r.added}`}: ${r.item.inStock} in stock`); render();
    }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
  (main.querySelector('textarea') || main.q).focus();
}

function invUnitModal(u) {
  const err = h('div');
  const serial = h('input', { type: 'text', value: u.serial, class: 'mono' });
  const cost = h('input', { type: 'number', step: '0.01', min: 0, value: u.cost ?? '' });
  const note = h('input', { type: 'text', value: u.note || '' });
  const sellFor = h('input', { type: 'number', step: '0.01', min: 0, value: u.price ?? '', placeholder: 'The item\'s selling price' });
  openModal(`Edit ${u.serial}`, err, h('div', { class: 'field' }, h('label', {}, 'Serial number'), serial),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Purchase price'), cost), h('div', { class: 'field' }, h('label', {}, 'Sell for'), sellFor, h('div', { class: 'sub' }, 'Empty: the item\'s selling price.'))),
    h('div', { class: 'field' }, h('label', {}, 'Note'), note),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => { await api('PATCH', `/api/inventory/units/${u.id}`, { serial: serial.value, cost: cost.value, note: note.value, price: sellFor.value }); closeModal(); toast('Saved'); render(); }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
}

// Sell: to a customer, with what happens next (their asset, their bill, a setup ticket).
async function invSellModal(i, customers, preselect) {
  const item = i.units ? i : await api('GET', `/api/inventory/items/${i.id}`);
  const err = h('div');
  const cust = h('select', {}, h('option', { value: '' }, 'Choose a customer…'), customers.map((c) => h('option', { value: c.id }, c.name)));
  const price = h('input', { type: 'number', step: '0.01', min: 0, value: item.price ?? '', placeholder: '0.00' });
  const date = h('input', { type: 'date', value: new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10) });
  const note = h('textarea', { rows: 2, placeholder: 'Optional: who it is for, setup notes (goes on the ticket and the asset)' });
  const sel = new Set(preselect || (item.units.length === 1 ? [item.units[0].id] : []));
  let qty = null, pick;
  const summary = h('div', { class: 'inv-sum' });
  const count = () => (item.tracking === 'serial' ? sel.size : Number(qty.value) || 0);
  const costOf = () => (item.tracking === 'serial' ? item.units.filter((u) => sel.has(u.id)).reduce((s, u) => s + (u.cost || 0), 0) : count() * (item.cost || 0));
  const sum = () => {
    const n = count(), rev = n * (Number(price.value) || 0), c = costOf();
    summary.replaceChildren(h('span', {}, `${n} × ${fmtMoney(Number(price.value) || 0)} = `, h('b', {}, fmtMoney(rev))), h('span', { class: 'sub' }, `Cost ${fmtMoney(c)}`), h('span', {}, 'Profit ', h('b', { class: rev - c < 0 ? 'neg' : '' }, fmtMoney(rev - c))));
  };
  // Units with their own "Sell for" price set the price when they're the ones picked.
  const unitPrice = () => {
    const ps = [...new Set(item.units.filter((u) => sel.has(u.id)).map((u) => u.price ?? item.price))];
    if (ps.length === 1 && ps[0] != null) price.value = ps[0];
  };
  if (item.tracking === 'serial') unitPrice();
  if (item.tracking === 'serial') {
    pick = h('div', { class: 'inv-pick' }, item.units.map((u) => h('label', { class: 'check' },
      h('input', { type: 'checkbox', checked: sel.has(u.id), onchange: (e) => { e.target.checked ? sel.add(u.id) : sel.delete(u.id); unitPrice(); sum(); } }),
      h('span', { class: 'mono' }, u.serial), u.cost != null ? h('span', { class: 'sub' }, ` · cost ${fmtMoney(u.cost)}`) : null)));
  } else {
    qty = h('input', { type: 'number', min: 1, max: item.inStock, step: 1, value: 1, style: 'width:120px' });
    qty.addEventListener('input', sum);
    pick = h('div', {}, qty, h('span', { class: 'sub' }, ` of ${item.inStock} in stock`));
  }
  price.addEventListener('input', sum);
  const box = (label, hint, on) => { const c = h('input', { type: 'checkbox', checked: on }); return [c, h('label', { class: 'check' }, c, h('span', {}, h('b', {}, label), h('span', { class: 'sub' }, ` ${hint}`)))]; };
  const [aBox, aRow] = box('Add to their assets', 'with the serial number, prices and warranty', item.tracking === 'serial');
  const [bBox, bRow] = box('Put it on their bill', 'a one-time charge in Billing for that month', true);
  const [tBox, tRow] = box('Open a setup ticket', 'to set it up and deliver it', true);
  const f = (l, el) => h('div', { class: 'field' }, h('label', {}, l), el);
  openModal(`Sell ${item.name}`, err, f('Customer', cust), f(item.tracking === 'serial' ? 'Which ones (serial numbers)' : 'How many', pick),
    h('div', { class: 'grid2' }, f('Selling price each', price), f('Date sold', date)), f('Note', note),
    h('div', { class: 'field' }, h('label', {}, 'Then'), aRow, bRow, tRow), summary,
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: action(async () => {
      if (!cust.value) throw new Error('choose the customer');
      const r = await api('POST', '/api/inventory/sell', { itemId: item.id, tenantId: cust.value, unitIds: [...sel], quantity: qty ? Number(qty.value) : undefined, price: price.value, soldOn: date.value, note: note.value, asset: aBox.checked, bill: bBox.checked, ticket: tBox.checked });
      closeModal(); toast(`Sold to ${customers.find((c) => c.id === cust.value)?.name}${r.ticket ? ` · ticket #${r.ticket.number}` : ''}`); render();
    }, err) }, 'Sell'), h('button', { onclick: closeModal }, 'Cancel')));
  sum();
}

// Reports → Sales: profit per month and per sale.
async function salesReportTab(bar, out, q, pdfBtn) {
  const from = h('input', { type: 'date', value: rpUI.from, style: 'width:auto' }), to = h('input', { type: 'date', value: rpUI.to, style: 'width:auto' });
  for (const el of [from, to]) el.addEventListener('change', () => { rpUI.from = from.value; rpUI.to = to.value; render(); });
  const qs = q({ from: rpUI.from, to: rpUI.to });
  const d = await api('GET', `/api/inventory/sales?${qs}`);
  bar.append(h('span', { class: 'sub' }, 'From'), from, h('span', { class: 'sub' }, 'to'), to, h('span', { style: 'flex:1' }), h('a', { class: 'btn', href: `/api/inventory/sales?${qs}&format=csv` }, '⬇ Export CSV'), pdfBtn('Sales', rangeText(rpUI.from, rpUI.to)));
  const t = d.totals;
  out.append(h('div', { class: 'stats' }, [['Sales', t.sales], ['Units sold', t.units], ['Revenue', fmtMoney(t.revenue)], ['Cost', fmtMoney(t.cost)], ['Profit', `${fmtMoney(t.profit)}${t.margin != null ? ` · ${t.margin}%` : ''}`]]
    .map(([l, n]) => h('div', { class: 'stat' }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l)))));
  if (d.byMonth.length) {
    out.append(h('h2', { style: 'margin-top:22px' }, 'By month'), h('div', { class: 'tablewrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Month', 'Sales', 'Units', 'Revenue', 'Cost', 'Profit', 'Margin'].map((x) => h('th', {}, x)))),
      h('tbody', {}, d.byMonth.map((m) => h('tr', {},
        h('td', {}, new Date(`${m.month}-15T12:00:00`).toLocaleDateString(undefined, { month: 'long', year: 'numeric' })), h('td', {}, String(m.sales)), h('td', {}, String(m.units)),
        h('td', {}, fmtMoney(m.revenue)), h('td', {}, fmtMoney(m.cost)), h('td', {}, h('b', {}, fmtMoney(m.profit))), h('td', { class: 'sub' }, m.margin != null ? `${m.margin}%` : '—')))))));
  }
  out.append(h('h2', { style: 'margin-top:22px' }, 'Each sale'), invSalesTable(d.rows));
}

// What a customer's Members may do (Customer Administrators always can).
async function memberRightsCard(main) {
  const r = await api('GET', '/api/settings/member-rights').catch(() => null);
  if (!r) return;
  const box = (key, label, hint) => {
    const c = h('input', { type: 'checkbox', checked: !!r[key], onchange: action(async () => { await api('PUT', '/api/settings/member-rights', { [key]: c.checked }); toast(c.checked ? 'Members can now do this' : 'Members can no longer do this'); }) });
    return h('label', { class: 'check' }, c, h('span', {}, h('b', {}, label), h('div', { class: 'sub' }, hint)));
  };
  main.append(h('div', { class: 'card', style: 'margin-top:22px' }, h('h2', {}, 'What customer Members can do'),
    h('p', { class: 'muted small' }, 'For every customer\'s Members (their everyday users). Customer Administrators and your technicians can always do these.'),
    box('ticketStatus', 'Change a ticket\'s status', 'Mark their ticket solved or closed, or reopen it. When off, they can still reply; a reply to a solved ticket reopens it so you see it.')));
}

// Reports as PDF: the browser's print dialog, set to "Save as PDF", with a title on top and the file named after the report.
function savePdf(fileName) {
  const was = document.title;
  document.title = `SBS ${fileName}`.replace(/[\\/:*?"<>|]+/g, '-');
  const restore = () => { document.title = was; window.removeEventListener('afterprint', restore); };
  window.addEventListener('afterprint', restore);
  window.print();
}
function reportPdfButton(out, name, sub) {
  return h('button', { title: 'Opens the print dialog: choose "Save as PDF"', onclick: () => {
    out.querySelector(':scope > .rp-print-head')?.remove();
    out.classList.add('rp-wide');
    out.prepend(h('div', { class: 'print-only rp-print-head' }, h('div', { class: 'rp-print-brand' }, 'SBS Beacon'), h('h1', {}, name),
      h('div', { class: 'sub' }, [sub, `Made ${new Date().toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}`].filter(Boolean).join(' · '))));
    savePdf(`${name} ${sub || ''}`.trim());
  } }, '⬇ PDF');
}
function rangeText(from, to) {
  const f = (d) => new Date(`${d}T12:00:00`).toLocaleDateString(undefined, { dateStyle: 'medium' });
  return from && to ? `${f(from)} to ${f(to)}` : from ? `from ${f(from)}` : to ? `to ${f(to)}` : 'all dates';
}

// Tickets the system opens by itself, and who they are assigned to.
async function autoTicketsCard(main) {
  let r = await api('GET', '/api/settings/auto-tickets').catch(() => null);
  if (!r) return;
  const save = async (body) => { r = await api('PUT', '/api/settings/auto-tickets', body); toast('Saved'); };
  const box = (key, label, hint) => {
    const c = h('input', { type: 'checkbox', checked: !!r[key], onchange: action(async () => save({ [key]: c.checked })) });
    return h('label', { class: 'check' }, c, h('span', {}, h('b', {}, label), h('div', { class: 'sub' }, hint)));
  };
  main.append(h('div', { class: 'card', style: 'margin-top:22px' }, h('h2', {}, 'Automatic tickets'),
    h('p', { class: 'muted small' }, 'The system opens a ticket for each of these, filed under that customer. Only things that happen after a switch is turned on make tickets.'),
    box('automation', 'An automation task runs', 'Scheduled automations: one ticket per customer per run, listing each device. Solved right away when every device succeeded; left open when any failed.'),
    box('backup', 'A backup fails', 'A failed backup, no successful backup for too long, or a failed backup check. Solved by itself when the backup works again.'),
    box('offline', 'A device stops checking in', 'When its offline alert opens. Which devices and after how many minutes is set per customer: Alerts tab → Alert rules. Solved by itself when it checks in again.'),
    h('p', { class: 'small', style: 'margin:12px 0 0' }, 'They are assigned to ', h('b', {}, 'Beacon'), ', the automatic technician (it can\'t sign in), and ',
      h('b', {}, 'only SBS sees them'), ': customers never see automatic tickets in their portal. A backup or offline ticket solves itself only while it is still assigned to Beacon and still Open; reassign it or reply to take it over.')));
}

// ---------- Patch profiles: who, when (a maintenance window), what, and approval rules ----------
const DAY_SHORT = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const WEEK_NAME = { 1: '1st', 2: '2nd', 3: '3rd', 4: '4th', '-1': 'last' };
const winText = (w) => `${w.weeks?.length ? `${w.weeks.map((x) => WEEK_NAME[x]).join(', ')} ${w.days.map((x) => DAY_SHORT[x]).join(', ')} of the month` : w.days.length === 7 ? 'Every day' : w.days.map((x) => DAY_SHORT[x]).join(', ')} ${w.from} to ${w.to}${hmMin(w.to) <= hmMin(w.from) ? ' (next morning)' : ''} · ${w.tz.replace('America/', '').replace('_', ' ')}`;
const hmMin = (v) => { const [a, b] = v.split(':').map(Number); return a * 60 + b; };
async function patchProfilesTab(body, d, onlyTenant) {
  const r = await api('GET', '/api/patches/profiles');
  const names = Object.fromEntries((await api('GET', '/api/provider/customers').catch(() => ({ customers: [] }))).customers.map((c) => [c.id, c.name]));
  const covers = (pf) => [pf.targets.all ? 'All customers' : pf.targets.customers.map((id) => names[id] || 'a customer').join(', '),
    pf.targets.types.length ? pf.targets.types.map((x) => r.types[x]).join(' and ') : '', pf.targets.include.length ? `+ ${pf.targets.include.length} device${pf.targets.include.length === 1 ? '' : 's'}` : '',
    pf.targets.exclude.length ? `except ${pf.targets.exclude.length}` : ''].filter(Boolean).join(' · ');
  let list = r.profiles;
  if (onlyTenant) list = list.filter((pf) => pf.targets.all || pf.targets.customers.includes(onlyTenant.id) || d.devices.some((x) => pf.targets.include.includes(x.id)));
  body.append(...[h('div', { class: 'row', style: 'justify-content:space-between;align-items:flex-start;margin-bottom:10px' },
    h('p', { class: 'muted small', style: 'margin:0;max-width:820px' }, 'A profile covers customers, device types or chosen devices. When its maintenance window opens, each computer it covers gets the missing updates that pass its rules; anything a computer hasn\'t picked up by the end of the window waits for the next one, so nothing installs or restarts outside it. A computer follows the first profile in this list that covers it.'),
    h('button', { class: 'primary', onclick: () => patchProfileModal(null, r, d, names) }, '+ New profile')),
  r.uncovered && !onlyTenant ? h('div', { class: 'card', style: 'padding:10px 14px;margin-bottom:10px' }, `${r.uncovered} Windows computer${r.uncovered === 1 ? ' is' : 's are'} not covered by any profile: they're only patched when you install by hand.`) : null,
  list.length ? h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['#', 'Profile', 'Covers', 'Maintenance window', 'Installs', 'Rules', 'Computers', 'On', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, list.map((pf) => h('tr', {},
      h('td', { class: 'sub' }, String(pf.priority)),
      h('td', {}, h('button', { class: 'bk-namelink', onclick: () => patchProfileModal(pf, r, d, names) }, pf.name)),
      h('td', { class: 'sub', style: 'max-width:260px' }, covers(pf)),
      h('td', {}, winText(pf.window)),
      h('td', { class: 'sub' }, [...pf.install.categories.map((c) => r.categories[c]), pf.install.apps && 'Apps'].filter(Boolean).join(', '), h('div', {}, REBOOT_LABEL[pf.reboot])),
      h('td', { class: 'sub' }, [pf.approval.deferDays ? `wait ${pf.approval.deferDays} days` : '', pf.approval.block.length ? `${pf.approval.block.length} blocked` : ''].filter(Boolean).join(' · ') || '—'),
      h('td', {}, String(pf.devices)),
      h('td', {}, h('input', { type: 'checkbox', checked: pf.enabled, onchange: action(async (e) => { await api('PATCH', `/api/patches/profiles/${pf.id}`, { enabled: e.target.checked }); toast(e.target.checked ? 'Profile on' : 'Profile off'); render(); }) })),
      h('td', { style: 'text-align:right;white-space:nowrap' }, h('button', { class: 'sm', onclick: action(async () => patchPreviewModal(pf)) }, 'Preview'), ' ', h('button', { class: 'sm', onclick: () => patchProfileModal(pf, r, d, names) }, 'Edit'))))))) : h('div', { class: 'card empty' }, 'No patch profiles yet. Start with one for workstations and one for servers.')].filter(Boolean));
}

function devicePicker(devices, chosen, label) {
  const set = new Set(chosen);
  const q = h('input', { type: 'search', placeholder: `Search ${devices.length} devices` });
  const box = h('div', { class: 'inv-pick', style: 'max-height:150px' });
  const fill = () => box.replaceChildren(...devices.filter((x) => !q.value || `${x.name} ${x.customer || ''}`.toLowerCase().includes(q.value.toLowerCase())).slice(0, 200).map((x) =>
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: set.has(x.id), onchange: (e) => { e.target.checked ? set.add(x.id) : set.delete(x.id); count.textContent = `${set.size} chosen`; } }),
      h('span', {}, x.name), h('span', { class: 'sub' }, ` · ${x.customer || ''}${x.type === 'server' ? ' · server' : ''}`))));
  const count = h('span', { class: 'sub' }, `${set.size} chosen`);
  q.addEventListener('input', fill); fill();
  const el = h('div', { class: 'field' }, h('label', {}, label, ' ', count), devices.length > 8 ? q : null, box);
  el.value = () => [...set];
  return el;
}

function patchProfileModal(pf, r, d, names) {
  const err = h('div');
  const v = pf || { name: '', enabled: true, priority: (Math.max(0, ...r.profiles.map((x) => x.priority)) || 0) + 10, targets: { all: false, customers: [], types: [], include: [], exclude: [] },
    window: { days: [6], from: '01:00', to: '05:00', tz: 'America/New_York' }, install: { categories: ['security', 'critical', 'definitions'], apps: false }, approval: { deferDays: 0, block: [] }, reboot: 'if_needed' };
  const f = (l, el, hint) => h('div', { class: 'field' }, h('label', {}, l), el, hint ? h('div', { class: 'hint' }, hint) : null);
  const name = h('input', { type: 'text', value: v.name, placeholder: 'e.g. Servers: Sunday night', maxlength: 120 });
  const prio = h('input', { type: 'number', min: 1, max: 9999, value: v.priority, style: 'width:100px' });
  const on = h('input', { type: 'checkbox', checked: v.enabled });
  // Who
  const devs = d.devices.filter((x) => x.status !== 'unsupported').map((x) => ({ id: x.id, name: x.name, customer: x.customer, type: x.type }));
  const allBox = h('input', { type: 'radio', name: 'ppall', checked: v.targets.all });
  const someBox = h('input', { type: 'radio', name: 'ppall', checked: !v.targets.all });
  const custs = Object.entries(names).sort((a, b) => a[1].localeCompare(b[1])).map(([id, n]) => [id, h('input', { type: 'checkbox', checked: v.targets.customers.includes(id) }), n]);
  const custBox = h('div', { class: 'inv-pick', style: 'max-height:140px' }, custs.map(([, b, n]) => h('label', { class: 'check' }, b, h('span', {}, n))));
  const syncWho = () => { custBox.style.display = allBox.checked ? 'none' : ''; };
  allBox.addEventListener('change', syncWho); someBox.addEventListener('change', syncWho); syncWho();
  const types = Object.entries(r.types).map(([k, l]) => [k, h('input', { type: 'checkbox', checked: v.targets.types.includes(k) }), l]);
  const inc = devicePicker(devs, v.targets.include, 'Also these devices');
  const exc = devicePicker(devs, v.targets.exclude, 'Except these devices');
  // When
  const days = DAY_SHORT.map((l, i) => [i, h('input', { type: 'checkbox', checked: v.window.days.includes(i) }), l]);
  const from = h('input', { type: 'time', value: v.window.from, style: 'width:auto' }), to = h('input', { type: 'time', value: v.window.to, style: 'width:auto' });
  const tz = h('select', { style: 'width:auto' }, [...new Set([v.window.tz, ...TZS])].map((z) => h('option', { value: z, selected: z === v.window.tz }, z.replace('_', ' '))));
  const repeat = h('select', { style: 'width:auto' }, h('option', { value: 'weekly', selected: !v.window.weeks?.length }, 'Every week'), h('option', { value: 'monthly', selected: !!v.window.weeks?.length }, 'Monthly, on these weeks'));
  const weeks = [1, 2, 3, 4, -1].map((x) => [x, h('input', { type: 'checkbox', checked: (v.window.weeks || [2]).includes(x) && !!v.window.weeks?.length || (!v.window.weeks?.length && x === 2) }), WEEK_NAME[x]]);
  const weekRow = h('div', { style: `display:${v.window.weeks?.length ? '' : 'none'}` });
  repeat.addEventListener('change', () => { weekRow.style.display = repeat.value === 'monthly' ? '' : 'none'; });
  // What and rules
  const cats = Object.entries(r.categories).filter(([k]) => k !== 'other').map(([k, l]) => [k, h('input', { type: 'checkbox', checked: v.install.categories.includes(k) }), l]);
  const apps = h('input', { type: 'checkbox', checked: v.install.apps });
  const defer = h('input', { type: 'number', min: 0, max: 90, value: v.approval.deferDays || 0, style: 'width:90px' });
  const block = h('textarea', { rows: 3, placeholder: 'One per line: a KB number (KB5034441), an app ID (Google.Chrome) or words in the title (Feature update)' }, v.approval.block.join('\n'));
  const reboot = h('select', { style: 'width:auto' }, Object.entries(REBOOT_LABEL).map(([k, l]) => h('option', { value: k, selected: k === v.reboot }, l)));
  const checks = (list) => h('div', { class: 'row', style: 'flex-wrap:wrap;gap:4px 14px' }, list.map(([, b, l]) => h('label', { class: 'check', style: 'margin:0' }, b, h('span', {}, l))));
  const sec = (t) => h('h3', { style: 'margin:18px 0 6px' }, t);
  weekRow.append(f('Weeks of the month', checks(weeks), 'e.g. 2nd + Tue = Patch Tuesday; 1st + Tue = the first Tuesday of each month'));
  openModal(pf ? `Patch profile: ${pf.name}` : 'New patch profile', err,
    h('div', { class: 'grid2' }, f('Name', name), f('Order', prio, 'A computer follows the first profile (lowest number) that covers it')),
    h('label', { class: 'check' }, on, h('span', {}, h('b', {}, 'On'))),
    sec('Covers'),
    h('label', { class: 'check' }, allBox, h('span', {}, 'All customers')), h('label', { class: 'check' }, someBox, h('span', {}, 'These customers')), custBox,
    f('Device types', checks(types), 'None ticked: both'),
    h('div', { class: 'grid2' }, inc, exc),
    sec('Maintenance window'),
    f('Repeat', repeat), weekRow,
    f('Days', checks(days)), h('div', { class: 'row', style: 'gap:8px;align-items:center' }, h('span', {}, 'From'), from, h('span', {}, 'to'), to, tz),
    h('div', { class: 'hint' }, 'Installs start when the window opens. A computer that is offline until the window closes waits for the next window. A window can run past midnight (22:00 to 04:00).'),
    sec('Install'),
    checks(cats), h('label', { class: 'check' }, apps, h('span', {}, 'Third-party apps (winget)')),
    f('Restart', reboot, 'Right after installing, with a 5-minute warning on screen.'),
    sec('Approval rules'),
    f('Wait after release (days)', defer, '0 installs as soon as an update is out. 7 gives Microsoft a week to pull bad updates.'),
    f('Never install', block),
    h('div', { class: 'row', style: 'margin-top:14px' },
      h('button', { class: 'primary', onclick: action(async () => {
        const body = { name: name.value, priority: Number(prio.value), enabled: on.checked,
          targets: { all: allBox.checked, customers: custs.filter(([, b]) => b.checked).map(([id]) => id), types: types.filter(([, b]) => b.checked).map(([k]) => k), include: inc.value(), exclude: exc.value() },
          window: { days: days.filter(([, b]) => b.checked).map(([i]) => i), from: from.value, to: to.value, tz: tz.value, weeks: repeat.value === 'monthly' ? weeks.filter(([, b]) => b.checked).map(([x]) => x) : [] },
          install: { categories: cats.filter(([, b]) => b.checked).map(([k]) => k), apps: apps.checked },
          approval: { deferDays: defer.value, block: block.value }, reboot: reboot.value };
        if (pf) await api('PATCH', `/api/patches/profiles/${pf.id}`, body); else await api('POST', '/api/patches/profiles', body);
        closeModal(); toast('Profile saved'); render();
      }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel'),
      pf ? h('button', { class: 'danger', style: 'margin-left:auto', onclick: action(async () => { if (!confirm(`Delete the patch profile "${pf.name}"? Its computers move to the next profile that covers them.`)) return; await api('DELETE', `/api/patches/profiles/${pf.id}`); closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : null));
}

async function patchPreviewModal(pf) {
  const r = await api('GET', `/api/patches/profiles/${pf.id}/preview`);
  openModal(`Preview: ${pf.name}`,
    h('p', { class: 'muted small' }, `${winText(pf.window)}. ${r.next ? `Next window opens ${fmtWhen(r.next)}.` : pf.enabled ? '' : 'The profile is off.'} If the window opened now:`),
    r.devices.length ? h('div', { class: 'tablewrap', style: 'max-height:60vh;overflow:auto' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Device', 'Would install', 'Held back'].map((x) => h('th', {}, x)))),
      h('tbody', {}, r.devices.map((x) => h('tr', {},
        h('td', {}, h('div', { class: 'name' }, x.name), h('div', { class: 'sub' }, x.customer),
          x.follows?.id !== pf.id ? h('div', { class: 'sub' }, x.follows ? `follows "${x.follows.name}" (earlier in the list)` : '') : null, x.skip ? h('div', { class: 'sub' }, x.skip) : null),
        h('td', {}, x.follows?.id !== pf.id ? h('span', { class: 'sub' }, '—') : x.install.length ? h('ul', { style: 'margin:0;padding-left:18px' }, x.install.map((t) => h('li', {}, t))) : h('span', { class: 'sub' }, x.held.length ? 'Nothing yet (see held back)' : 'Nothing missing')),
        h('td', { class: 'sub' }, x.held.map((y) => h('div', {}, `${y.title}: ${y.why}`)))))))) : h('div', { class: 'empty' }, 'It covers no Windows computers yet.'));
}

// ---------- Task Manager: running programs (CPU over a second, memory, user); end one ----------
const devProcUI = { q: '', sort: 'cpu' };
async function devProcesses(body, t, n) {
  const alive = () => body.isConnected;
  const win = /windows/i.test(n.os || '');
  const q = h('input', { type: 'search', placeholder: 'Search programs or users', value: devProcUI.q, style: 'max-width:260px' });
  const sort = h('select', { style: 'width:auto' }, [['cpu', 'Most CPU first'], ['memory', 'Most memory first'], ['name', 'By name']].map(([v, l]) => h('option', { value: v, selected: v === devProcUI.sort }, l)));
  const info = h('span', { class: 'sub' });
  const refreshBtn = h('button', {}, 'Refresh');
  const wrap = h('div', { class: 'tablewrap' }, h('div', { class: 'empty' }, 'Loading…'));
  body.append(h('div', { class: 'row', style: 'margin-bottom:12px' }, q, sort, info, h('span', { style: 'flex:1' }), refreshBtn), wrap);
  let rows = [], meta = null;
  const busy = new Set();
  const end = (r) => action(async () => {
    if (!confirm(`End ${r.name} (process ${r.pid}) on ${n.name}? Unsaved work in it is lost.`)) return;
    busy.add(r.pid); draw();
    try {
      const { runId } = await api('POST', `/api/devices/${n.id}/process`, { pid: r.pid, name: r.name });
      const x = await devWait(n, runId, alive, (y) => { info.textContent = devWaitText(n, y); });
      if (x) toast((x.output || x.message || x.status).trim().split('\n').pop());
    } finally { busy.delete(r.pid); }
    await refresh();
  });
  const draw = () => {
    devProcUI.q = q.value; devProcUI.sort = sort.value;
    const s = q.value.trim().toLowerCase();
    const list = rows.filter((r) => !s || `${r.name} ${r.description} ${r.user} ${r.pid}`.toLowerCase().includes(s))
      .sort((a, b) => (sort.value === 'name' ? a.name.localeCompare(b.name) : (b[sort.value] - a[sort.value]) || a.name.localeCompare(b.name)));
    wrap.replaceChildren(list.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Program', 'PID', 'CPU', 'Memory', 'User', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, list.slice(0, 400).map((r) => h('tr', {},
        h('td', {}, h('b', {}, r.name), r.description && r.description !== r.name ? h('div', { class: 'sub', style: 'max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap' }, r.description) : null),
        h('td', { class: 'sub mono' }, String(r.pid)),
        h('td', {}, r.cpu >= 1 ? h('span', { class: r.cpu >= 50 ? 'chip bad' : r.cpu >= 15 ? 'chip warn' : '' }, `${r.cpu.toFixed(r.cpu < 10 ? 1 : 0)}%`) : h('span', { class: 'sub' }, `${r.cpu.toFixed(1)}%`)),
        h('td', {}, fmtBytes(r.memory)),
        h('td', { class: 'sub' }, r.user || ''),
        h('td', { style: 'text-align:right' }, h('button', { class: 'sm', disabled: busy.has(r.pid) || (win && r.pid <= 4), onclick: end(r) }, busy.has(r.pid) ? 'Ending…' : 'End task'))))))
      : h('div', { class: 'empty' }, rows.length ? 'Nothing matches.' : 'No programs reported.'));
  };
  q.addEventListener('input', draw); sort.addEventListener('change', draw);
  const show = (d) => {
    rows = d.rows || []; meta = d.meta;
    const cpu = rows.reduce((a, r) => a + r.cpu, 0);
    info.textContent = d.at ? `${rows.length} programs · CPU ${Math.min(100, Math.round(cpu))}%${meta?.memoryTotal ? ` · memory ${Math.round((1 - meta.memoryFree / meta.memoryTotal) * 100)}% used of ${fmtBytes(meta.memoryTotal)}` : ''} · updated ${ago(d.at)}` : '';
    draw();
  };
  async function refresh(runId) {
    refreshBtn.disabled = true;
    try {
      const id = typeof runId === 'string' ? runId : (await api('POST', `/api/devices/${n.id}/live/processes`)).runId;
      const r = await devWait(n, id, alive, (x) => { info.textContent = devWaitText(n, x); if (!rows.length) wrap.replaceChildren(h('div', { class: 'empty' }, 'Reading the running programs…')); });
      if (!r) return;
      if (r.status !== 'success') toast(`Couldn't read the programs: ${r.message || r.output.slice(-200) || r.status}`);
      show(await api('GET', `/api/devices/${n.id}/live/processes`));
    } finally { refreshBtn.disabled = false; }
  }
  refreshBtn.onclick = action(() => refresh());
  const d = await api('GET', `/api/devices/${n.id}/live/processes`);
  show(d);
  if (d.pendingRunId) refresh(d.pendingRunId).catch((e) => toast(e.message));
  else refresh().catch((e) => toast(e.message)); // programs change all the time: always fetch a fresh list
}

// ---------- Software bundles: several programs installed together, in order ----------
async function bundleList(main, t, isMain, d) {
  const { bundles } = await api('GET', `/api/software/bundles?scope=${isMain ? 'all' : t.id}`);
  main.append(h('p', { class: 'muted small' }, 'A bundle installs several programs from the repository on the computers you choose, one after another in the order shown (for example, everything a new workstation needs).'));
  if (!bundles.length) { main.append(h('div', { class: 'card empty' }, 'No bundles yet. Make one from programs in the repository: + New bundle.')); return; }
  main.append(h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, ['Bundle', 'Who can use it', 'Programs (in order)', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, bundles.map((b) => h('tr', {},
      h('td', {}, h('a', { href: '#', class: 'name', onclick: (e) => { e.preventDefault(); bundleModal(b, d); } }, b.name), b.description ? h('div', { class: 'sub' }, b.description) : null),
      h('td', {}, kindChip(b.useBy, b.useBy === 'customer' ? b.customer : '')),
      h('td', {}, h('ol', { class: 'bdl-list' }, b.packages.map((p) => h('li', {}, p.name, p.version ? h('span', { class: 'sub' }, ` ${p.version}`) : null, !p.ready ? h('span', { class: 'chip warn', style: 'margin-left:4px' }, 'no file yet') : null)))),
      h('td', { style: 'text-align:right;white-space:nowrap' },
        h('button', { class: 'sm primary', disabled: !b.ready, title: b.ready ? 'Install every program on devices' : 'Upload the missing installers first', onclick: () => bundleDeploy(b) }, 'Install…'), ' ',
        h('button', { class: 'sm', onclick: () => bundleModal(b, d) }, 'Edit'), ' ',
        h('button', { class: 'sm danger', onclick: action(async () => { if (!confirm(`Delete the bundle ${b.name}? The programs stay in the repository.`)) return; await api('DELETE', `/api/software/bundles/${b.id}`); toast('Deleted'); render(); }) }, 'Delete'))))))));
}

function bundleModal(b, d, defScope) {
  const err = h('div');
  const name = h('input', { type: 'text', value: b?.name || '', placeholder: 'e.g. New workstation', maxlength: 120 });
  const desc = h('input', { type: 'text', value: b?.description || '', placeholder: 'Optional: what it is for', maxlength: 300 });
  const who = kindChooser(b ? b.useBy : defScope ? (defScope === state.me.provider?.id ? 'sbs' : 'customer') : 'everyone', b ? b.tenantId : defScope,
    { sbsNoCustomer: true, hints: { sbs: 'Only your own (SBS) computers', customer: 'One customer\'s computers (can hold that customer\'s programs)', everyone: 'Every customer\'s computers' } });
  let chosen = (b?.packages || []).map((p) => p.id);
  const all = d.packages;
  const byId = new Map(all.map((p) => [p.id, p]));
  const order = h('div', { class: 'bdl-order' });
  const pickBox = h('div', { class: 'inv-pick', style: 'max-height:200px' });
  const q = h('input', { type: 'search', placeholder: `Search ${all.length} programs` });
  const label = (p) => `${p.name}${p.version ? ` ${p.version}` : ''}`;
  const drawOrder = () => order.replaceChildren(...(chosen.length ? chosen.map((id, i) => {
    const p = byId.get(id) || b?.packages.find((x) => x.id === id) || { name: '(removed)' };
    return h('div', { class: 'bdl-row' }, h('span', { class: 'bdl-n' }, String(i + 1)), h('span', { style: 'flex:1' }, label(p), p.useBy === 'customer' ? h('span', { class: 'sub' }, ` · ${p.customer} only`) : null),
      h('button', { class: 'sm', disabled: i === 0, title: 'Earlier', onclick: () => { [chosen[i - 1], chosen[i]] = [chosen[i], chosen[i - 1]]; drawOrder(); } }, '↑'),
      h('button', { class: 'sm', disabled: i === chosen.length - 1, title: 'Later', onclick: () => { [chosen[i + 1], chosen[i]] = [chosen[i], chosen[i + 1]]; drawOrder(); } }, '↓'),
      h('button', { class: 'sm', title: 'Take out', onclick: () => { chosen = chosen.filter((x) => x !== id); drawOrder(); drawPick(); } }, '✕'));
  }) : [h('div', { class: 'sub' }, 'No programs yet: tick them below.')]));
  const drawPick = () => pickBox.replaceChildren(...all.filter((p) => !q.value || label(p).toLowerCase().includes(q.value.toLowerCase())).map((p) =>
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: chosen.includes(p.id), onchange: (e) => { if (e.target.checked) chosen.push(p.id); else chosen = chosen.filter((x) => x !== p.id); drawOrder(); } }),
      h('span', {}, label(p)), h('span', { class: 'sub' }, ` · ${p.useBy === 'customer' ? `${p.customer} only` : p.useBy === 'sbs' ? 'SBS only' : 'everyone'}${p.ready ? '' : ' · no file yet'}`))));
  q.addEventListener('input', drawPick);
  drawOrder(); drawPick();
  const f = (l, el) => h('div', { class: 'field' }, h('label', {}, l), el);
  openModal(b ? `Edit ${b.name}` : 'New bundle', err, f('Name', name), f('Description', desc), f('Who can use it', who.el),
    f('Programs, in the order they install', order), f('Add programs', h('div', {}, all.length > 8 ? q : null, pickBox)),
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: action(async () => {
      const body = { name: name.value, description: desc.value, useBy: who.kind(), tenantId: who.tenantId(), packageIds: chosen };
      if (b) await api('PATCH', `/api/software/bundles/${b.id}`, body); else await api('POST', '/api/software/bundles', body);
      closeModal(); toast('Bundle saved'); swUI.tab = 'bundles'; render();
    }, err) }, 'Save'), h('button', { onclick: closeModal }, 'Cancel')));
  modal.classList.add('wide');
  const onClose = () => { if (modal.open) return; modal.removeEventListener('close', onClose); modal.classList.remove('wide'); };
  modal.addEventListener('close', onClose);
}

async function bundleDeploy(b) {
  const d = await api('GET', '/api/automation');
  const scoped = b.tenantId ? { ...d, tenants: d.tenants.filter((x) => x.id === b.tenantId), devices: d.devices.filter((x) => x.tenantId === b.tenantId) } : d;
  const err = h('div');
  const picker = targetPicker(scoped, b.tenantId ? { tenantIds: [b.tenantId] } : {}, () => 'powershell');
  openModal(`Install ${b.name}`, err,
    h('p', { class: 'sub' }, `Installs ${b.packages.length} program${b.packages.length === 1 ? '' : 's'} silently as SYSTEM on each Windows computer you choose, one after another: ${b.packages.map((p) => p.name).join(', ')}. Computers that are offline install when they next connect.`),
    picker.el,
    h('div', { class: 'row', style: 'margin-top:12px' }, h('button', { class: 'primary', onclick: action(async () => {
      const r = await api('POST', `/api/software/bundles/${b.id}/deploy`, { targets: picker.value() });
      closeModal();
      toast(`Installing ${r.installed.length} program${r.installed.length === 1 ? '' : 's'} on ${r.devices} computer${r.devices === 1 ? '' : 's'}${r.skipped.length ? ` · skipped: ${r.skipped.map((x) => `${x.name} (${x.why})`).join(', ')}` : ''}`);
    }, err) }, 'Install'), h('button', { onclick: closeModal }, 'Cancel')));
  modal.classList.add('wide');
  const onClose = () => { if (modal.open) return; modal.removeEventListener('close', onClose); modal.classList.remove('wide'); };
  modal.addEventListener('close', onClose);
}

// ---------- Hardware, Disks, OS & Security: one "System details" script, three tabs ----------
async function devSystemTab(body, t, n, admin, tab) {
  const alive = () => body.isConnected;
  const win = /windows/i.test(n.os || '');
  const info = h('span', { class: 'sub' });
  const refreshBtn = h('button', {}, 'Refresh');
  const out = h('div', {}, h('div', { class: 'card empty' }, 'Loading…'));
  body.append(h('div', { class: 'row', style: 'margin-bottom:12px' }, info, h('span', { style: 'flex:1' }), refreshBtn), out);
  const dash = h('span', { class: 'sub' }, '—');
  const v = (x) => (x === null || x === undefined || x === '' ? dash : String(x));
  const dl = (rows) => h('dl', { class: 'dev-dl' }, rows.filter(Boolean).flatMap(([k, x]) => [h('dt', {}, k), h('dd', {}, x instanceof Node ? x : v(x))]));
  const card = (title, ...kids) => h('div', { class: 'card' }, h('h3', {}, title), ...kids);
  const onOff = (on, yes = 'On', no = 'Off') => h('span', { class: `chip ${on ? 'ok' : 'bad'}` }, on ? yes : no);
  const pct = (used, size) => (size ? Math.round((100 * used) / size) : 0);
  const bar = (used, size) => { const p = pct(used, size); return h('div', { class: 'dk-bar', title: `${p}% used` }, h('div', { style: `width:${p}%`, class: p >= 90 ? 'bad' : p >= 75 ? 'warn' : '' })); };
  const copyable = (key) => (key ? h('span', { class: 'mono', style: 'user-select:all' }, key) : dash);
  function draw(sys) {
    if (!sys) { out.replaceChildren(h('div', { class: 'card empty' }, 'Not read yet: press Refresh.')); return; }
    const hw = sys.hardware, os = sys.os;
    if (tab === 'hardware') {
      out.replaceChildren(h('div', { class: 'grid2 dev-grid' },
        card('Computer', dl([['Vendor', hw.vendor], ['Model #', hw.model], ['Serial #', hw.serial ? h('span', { class: 'mono', style: 'user-select:all' }, hw.serial) : dash],
          ['BIOS version', hw.bios ? `${hw.bios}${hw.biosDate ? ` (${hw.biosDate})` : ''}` : ''], ['BIOS maker', hw.biosMaker]])),
        card('Processor and memory', dl([['Processor', hw.cpu], ['Cores', hw.cores ? `${hw.cores} cores, ${hw.threads} threads${hw.sockets > 1 ? `, ${hw.sockets} processors` : ''}` : hw.threads ? `${hw.threads} threads` : ''],
          ['Memory', hw.memory ? fmtBytes(hw.memory) : ''],
          hw.dimms.length ? ['Memory sticks', h('div', {}, hw.dimms.map((m) => h('div', {}, `${m.slot || 'Slot'}: ${fmtBytes(m.size)}${m.speed ? ` at ${m.speed} MT/s` : ''}${m.maker ? ` · ${m.maker}` : ''}`)))] : null]))),
      card('Network adapters (MAC addresses)', hw.nics.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Adapter', 'MAC address', 'Status'].map((x) => h('th', {}, x)))),
        h('tbody', {}, hw.nics.map((x) => h('tr', {}, h('td', {}, h('b', {}, x.name || x.adapter), x.name && x.adapter !== x.name ? h('div', { class: 'sub' }, x.adapter) : null),
          h('td', { class: 'mono', style: 'user-select:all' }, x.mac), h('td', {}, x.up ? h('span', { class: 'chip ok' }, `Connected${x.speed ? ` · ${x.speed >= 1e9 ? `${x.speed / 1e9} Gb/s` : `${Math.round(x.speed / 1e6)} Mb/s`}` : ''}`) : h('span', { class: 'chip' }, 'Not connected')))))) : h('div', { class: 'sub' }, 'None reported.')));
    } else if (tab === 'disks') {
      out.replaceChildren(...(sys.disks.length ? sys.disks.map((d) => card(`Disk ${d.number}: ${d.name || ''}`,
        h('div', { class: 'row', style: 'gap:8px;margin:-4px 0 10px' }, d.type ? h('span', { class: 'chip' }, d.type) : null, d.bus ? h('span', { class: 'chip' }, d.bus) : null, h('span', { class: 'sub' }, `${fmtBytes(d.size)}${d.health ? ` · health ${d.health}` : ''}`)),
        d.drives.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Drive', 'BitLocker', 'Total', 'Used', 'Free', ''].map((x) => h('th', {}, x)))),
          h('tbody', {}, d.drives.map((x) => h('tr', {},
            h('td', {}, h('b', {}, x.letter), x.label || x.fs ? h('div', { class: 'sub' }, [x.label, x.fs].filter(Boolean).join(' · ')) : null),
            h('td', {}, !win ? dash : x.bitlocker ? h('span', {}, onOff(x.bitlocker.on), x.bitlocker.status && x.bitlocker.status !== 'FullyEncrypted' && x.bitlocker.status !== 'FullyDecrypted' ? h('div', { class: 'sub' }, `${x.bitlocker.status} ${x.bitlocker.percent}%`) : null) : h('span', { class: 'chip bad' }, 'Off')),
            h('td', {}, fmtBytes(x.size)), h('td', {}, x.free == null ? dash : fmtBytes(x.size - x.free)), h('td', {}, x.free == null ? dash : fmtBytes(x.free)),
            h('td', { style: 'width:160px' }, x.free == null ? null : h('div', {}, bar(x.size - x.free, x.size), h('div', { class: 'sub' }, `${pct(x.size - x.free, x.size)}% used`))))))) : h('div', { class: 'sub' }, 'No drives on this disk.')))
        : [h('div', { class: 'card empty' }, 'No disks reported.')]));
    } else {
      const sec = (list, label) => (list.length ? h('div', {}, list.map((x) => h('div', {}, h('b', {}, x.name), ' ', onOff(x.on), x.on && x.current === false ? h('span', { class: 'chip warn', style: 'margin-left:4px' }, 'out of date') : null,
        x.viaAntivirus ? h('span', { class: 'sub' }, ' (by the antivirus: Windows no longer reports anti-spyware on its own)') : null))) : h('span', { class: 'sub' }, label));
      const fw = os.firewall.length ? h('div', {}, os.firewall.map((x) => h('span', { style: 'margin-right:10px' }, `${x.name} `, onOff(x.on)))) : dash;
      const officeKeys = os.officeKeys.length ? h('div', {}, os.officeKeys.map((k) => h('div', {}, h('span', { class: 'mono' }, `•••••-•••••-•••••-•••••-${k.partial}`), h('span', { class: 'sub' }, ` ${k.name.replace(/^Office \d+, /, '')}${k.status === 1 ? ' · activated' : ''}`)))) : dash;
      out.replaceChildren(h('div', { class: 'grid2 dev-grid' },
        card('Operating system', dl([['OS edition', os.caption], ['OS version', [os.version, os.release, os.build && os.ubr ? `build ${os.build}.${os.ubr}` : ''].filter(Boolean).join(' · ')], ['Architecture', os.arch],
          win ? ['Windows key', os.oemKey || os.installedKey ? h('div', {}, os.oemKey ? h('div', {}, copyable(os.oemKey), h('span', { class: 'sub' }, ' (in the BIOS, from the maker)')) : null,
            os.installedKey && os.installedKey !== os.oemKey ? h('div', {}, copyable(os.installedKey), h('span', { class: 'sub' }, ' (installed)')) : null) : os.partialKey ? h('span', { class: 'mono' }, `•••••-•••••-•••••-•••••-${os.partialKey}`) : dash] : null,
          win ? ['Activation', os.partialKey ? h('span', {}, onOff(os.activated, 'Activated', 'Not activated'), os.licenseDesc ? h('div', { class: 'sub' }, os.licenseDesc) : null) : dash] : null,
          win && os.installed ? ['Installed', os.installed] : null])),
        win ? card('Microsoft Office', dl([['Office version', os.office.length ? h('div', {}, os.office.map((o) => h('div', {}, o.name, h('span', { class: 'sub' }, ` ${o.version}`)))) : os.officeC2R?.version ? `Click-to-Run ${os.officeC2R.version}` : h('span', { class: 'sub' }, 'Not installed')],
          os.officeC2R?.products ? ['Products', os.officeC2R.products.split(',').join(', ')] : null,
          ['Office key', officeKeys]]), h('div', { class: 'hint' }, 'Windows only keeps the last 5 characters of an Office key; Microsoft 365 uses the signed-in account instead of a key.')) : h('div')),
      card('Security on this computer', dl([['Antivirus', win ? sec(os.antivirus, os.defender ? '' : 'Not reported (Windows Server has no Security Center)') : dash],
        win && os.defender && !os.antivirus.length ? ['Microsoft Defender', h('span', {}, onOff(os.defender.av), os.defender.av ? h('span', { class: 'sub' }, ` real-time ${os.defender.realtime ? 'on' : 'off'} · definitions ${os.defender.sigAge} day${os.defender.sigAge === 1 ? '' : 's'} old`) : null)] : null,
        ['Anti-spyware', win ? sec(os.antispyware, os.defender ? '' : 'Not reported') : dash],
        win && os.defender && !os.antispyware.length ? ['Microsoft Defender', onOff(os.defender.spyware)] : null,
        ['Firewall', fw], os.firewallProducts?.length ? ['Other firewalls', sec(os.firewallProducts, '')] : null])));
    }
  }
  const show = (d) => { info.textContent = d.at ? `Read ${ago(d.at)}` : ''; draw(d.rows); };
  async function refresh(runId) {
    refreshBtn.disabled = true;
    try {
      const id = typeof runId === 'string' ? runId : (await api('POST', `/api/devices/${n.id}/live/system`)).runId;
      const r = await devWait(n, id, alive, (x) => { info.textContent = devWaitText(n, x); });
      if (!r) return;
      if (r.status !== 'success') toast(`Couldn't read the details: ${r.message || r.output.slice(-200) || r.status}`);
      show(await api('GET', `/api/devices/${n.id}/live/system`));
    } finally { refreshBtn.disabled = false; }
  }
  refreshBtn.onclick = action(() => refresh());
  const d = await api('GET', `/api/devices/${n.id}/live/system`);
  show(d);
  if (d.pendingRunId) refresh(d.pendingRunId).catch((e) => toast(e.message));
  else if (!d.rows || Date.now() - d.at > 3600_000) refresh().catch((e) => toast(e.message)); // read again when over an hour old
}


// ---------- Ticket automation rules (Automation → Ticket rules) ----------
// Conditions, grouped like Atera's: [label, kind, group].
const TR_FIELDS = {
  subject: ['Subject', 'text', 'Ticket field'], body: ['Description / reply text', 'text', 'Ticket field'], priority: ['Priority', 'priority', 'Ticket field'],
  status: ['Status', 'status', 'Ticket field'], type: ['Type', 'type', 'Ticket field'], impact: ['Impact', 'impact', 'Ticket field'], source: ['Source (came in by)', 'source', 'Ticket field'],
  technician: ['Technician', 'technician', 'Ticket field'], group: ['Technician group', 'group', 'Ticket field'], device: ['Device name', 'text', 'Ticket field'], has_device: ['Has a device', 'bool', 'Ticket field'],
  customer: ['Customer', 'list', 'Customer and requester'], requester_name: ['Requester name', 'text', 'Customer and requester'], requester_email: ['Requester email', 'text', 'Customer and requester'], requester_domain: ['Requester email domain', 'text', 'Customer and requester'],
  sbs_closed: ['SBS is closed today', 'bool', 'Time'], business_hours: ['During business hours', 'bool', 'Time'], weekday: ['Day of the week', 'days', 'Time'],
  hours_since_update: ['Hours since last update', 'number', 'Time'], hours_open: ['Hours since created', 'number', 'Time'],
};
const trField = (c, k) => TR_FIELDS[k] || (k?.startsWith('cf_') ? [c.customFields?.find((f) => `cf_${f.id}` === k)?.label || 'Custom field', 'text', 'Custom fields'] : [k, 'text', '']);
const TR_OPS = { text: [['contains', 'contains'], ['not_contains', 'does not contain'], ['is', 'equals'], ['is_not', 'not equals'], ['starts_with', 'starts with'], ['ends_with', 'ends with']], list: [['is', 'is any of'], ['is_not', 'is none of']], days: [['is', 'is any of'], ['is_not', 'is none of']], bool: [['is', 'is']], number: [['at_least', 'at least'], ['less_than', 'less than']], other: [['is', 'equals'], ['is_not', 'not equals']] };
// Actions, grouped like Atera's: [label, group].
const TR_ACTIONS = {
  assign: ['Technician', 'Set field value'], group: ['Technician group', 'Set field value'], priority: ['Priority', 'Set field value'], status: ['Status', 'Set field value'],
  type: ['Type', 'Set field value'], impact: ['Impact', 'Set field value'], due_hours: ['Due within (hours)', 'Set field value'],
  email_requester: ['Send email to the requester', 'Send email'], email_technician: ['Send email to the technician', 'Send email'], email_group: ['Send email to all group members', 'Send email'], email_to: ['Send an email to…', 'Send email'],
  forward: ['Forward the ticket to email', 'Other'], note: ['Add an internal note', 'Other'],
};
const TR_TRIGGER = { created: 'New ticket created', reply: 'Customer responded', both: 'New ticket created or customer responded', status: 'Ticket status changed', closed: 'Ticket closed or resolved', assigned: 'Technician assignment changed', group: 'Group assignment changed', time: 'Time-based (checked every 10 minutes)' };
const TR_DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const groupedOptions = (entries, selected) => {
  const groups = new Map();
  for (const [k, label, g] of entries) { if (!groups.has(g)) groups.set(g, []); groups.get(g).push(h('option', { value: k, selected: k === selected }, label)); }
  return [...groups].map(([g, opts]) => (g ? h('optgroup', { label: g }, opts) : opts));
};
const TR_SOURCE = { web: 'Console', portal: 'Customer portal', alert: 'Alert', tray: 'Tray icon', email: 'Email' };
const trWord = (x) => String(x).replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());

function trChoices(c, kind) {
  if (kind === 'priority') return c.priorities.map((x) => [x, trWord(x)]);
  if (kind === 'status') return c.statuses.map((x) => [x.key, x.label]);
  if (kind === 'source') return c.sources.map((x) => [x, TR_SOURCE[x] || x]);
  if (kind === 'type') return c.types.map((x) => [x, trWord(x)]);
  if (kind === 'impact') return c.impacts.map((x) => [x, trWord(x)]);
  if (kind === 'group') return c.groups.map((x) => [x, x]);
  if (kind === 'assign') return [['', 'Nobody (unassign)'], ...c.technicians.map((x) => [x.id, x.name])];
  if (kind === 'technician') return [['none', 'Nobody (unassigned)'], ...c.technicians.map((x) => [x.id, x.name])];
  if (['email_requester', 'email_technician', 'email_group', 'email_to'].includes(kind)) return (c.templates || []).map((x) => [x.id, x.name]);
  return [];
}
function trSummary(r, c) {
  const val = (cond) => {
    const kind = trField(c, cond.field)[1];
    if (kind === 'list') return cond.value.map((id) => c.customers.find((x) => x.id === id)?.name || 'deleted customer').join(', ');
    if (kind === 'days') return cond.value.map((d) => TR_DAYS[d]).join(', ');
    if (kind === 'bool') return cond.value ? 'yes' : 'no';
    if (kind === 'number') return `${cond.value} h`;
    if (kind === 'text') return `"${cond.value}"`;
    return trChoices(c, kind).find(([k]) => k === cond.value)?.[1] || cond.value;
  };
  const ops = (cond) => { const k = trField(c, cond.field)[1]; return (TR_OPS[k] || TR_OPS.other).find(([o]) => o === cond.op)?.[1] || cond.op; };
  const when = r.conditions.length ? r.conditions.map((x) => `${trField(c, x.field)[0]} ${ops(x)} ${val(x)}`).join(r.match === 'any' ? ' or ' : ' and ') : 'Every ticket';
  const tpl = (id) => `"${(c.templates || []).find((x) => x.id === id)?.name || 'deleted template'}"`;
  const does = r.actions.map((a) => {
    if (a.type === 'note') return 'add a note';
    if (a.type === 'due_hours') return `due in ${a.value} h`;
    if (a.type === 'forward') return `forward to ${a.to || a.value}`;
    if (a.type === 'email_requester') return `email ${tpl(a.value)} to the requester`;
    if (a.type === 'email_technician') return `email ${tpl(a.value)} to the technician`;
    if (a.type === 'email_group') return `email ${tpl(a.value)} to the group`;
    if (a.type === 'email_to') return `email ${tpl(a.value)} to ${a.to}`;
    const label = trChoices(c, a.type).find(([k]) => k === a.value)?.[1] || a.value;
    return `${(TR_ACTIONS[a.type]?.[0] || a.type).toLowerCase()}: ${label}`;
  }).join(', ');
  return { when, does };
}

async function ticketRulesPage(main) {
  main.append(header('Ticket automation rules', 'Like Atera: when something happens to a ticket, rules that match set fields, send emails or forward it. Rules run top to bottom; one rule never triggers another.'));
  return ticketRulesTab(main);
}

async function ticketRulesTab(main) {
  let d;
  try { d = await api('GET', '/api/ticket-rules'); } catch (e) { main.append(h('div', { class: 'err' }, e.message)); return; }
  const c = d.choices;
  main.append(h('div', { class: 'row', style: 'margin-bottom:10px;justify-content:space-between' },
    h('div', { class: 'sub', style: 'max-width:760px' }, 'Each rule has a trigger, conditions and actions. A rule can stop the ones below it. Beacon\'s automatic tickets are skipped unless a rule includes them. ', h('a', { href: `#/t/${state.me.provider.id}/hours` }, 'Business hours and closed days'), ' · ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); tsUI.tab = 'email'; go(`#/t/${state.me.provider.id}/ticketsettings`); } }, 'Email templates')),
    d.canEdit ? h('button', { class: 'primary', onclick: () => ticketRuleModal(c, null) }, '+ New ticket rule') : null));
  if (!d.canEdit) main.append(h('div', { class: 'secret' }, 'Only a System Administrator can add or change ticket rules.'));
  if (!c.emailOn && d.rules.some((r) => r.actions.some((a) => a.type.startsWith('email_') || a.type === 'forward'))) main.append(h('div', { class: 'secret' }, 'Ticket email is off (Admin → Settings → Email settings), so rules that send email can\'t send it yet.'));
  const move = (i, dir) => action(async () => {
    const ids = d.rules.map((r) => r.id); const j = i + dir; [ids[i], ids[j]] = [ids[j], ids[i]];
    await api('POST', '/api/ticket-rules/order', { ids }); render();
  });
  main.append(h('div', { class: 'tablewrap' }, d.rules.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['#', 'Rule', 'Runs when', 'If', 'Then', 'Used', 'On', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.rules.map((r, i) => { const sm = trSummary(r, c); return h('tr', {},
      h('td', { class: 'sub' }, String(i + 1)),
      h('td', {}, d.canEdit ? h('button', { class: 'bk-namelink', onclick: () => ticketRuleModal(c, r) }, r.name) : r.name,
        r.stop ? h('div', { class: 'sub' }, 'Stops the rules below') : null, r.includeAuto ? h('div', { class: 'sub' }, 'Includes Beacon\'s tickets') : null),
      h('td', { class: 'sub' }, TR_TRIGGER[r.trigger] || r.trigger),
      h('td', { style: 'max-width:320px' }, sm.when),
      h('td', { style: 'max-width:260px' }, sm.does),
      h('td', { class: 'sub' }, r.runs ? h('button', { class: 'linkbtn', onclick: () => ticketRuleLog(r) }, `${r.runs}× · ${ago(r.lastRunAt)}`) : 'never'),
      h('td', {}, h('input', { type: 'checkbox', checked: r.enabled, disabled: !d.canEdit, onchange: action(async (e) => { await api('PATCH', `/api/ticket-rules/${r.id}`, { enabled: e.target.checked }); toast(`${r.name}: ${e.target.checked ? 'on' : 'off'}`); render(); }) })),
      h('td', { style: 'text-align:right;white-space:nowrap' }, d.canEdit ? [
        h('button', { class: 'sm', title: 'Move up', disabled: i === 0, onclick: move(i, -1) }, '↑'), ' ',
        h('button', { class: 'sm', title: 'Move down', disabled: i === d.rules.length - 1, onclick: move(i, 1) }, '↓'), ' ',
        h('button', { class: 'sm', onclick: () => ticketRuleModal(c, r) }, 'Edit')] : null)); })))
    : h('div', { class: 'empty' }, 'No ticket rules yet. Example: tickets from Trinity Steel Erection whose subject contains "server" go to Scott as Urgent.')));
}

async function ticketRuleLog(r) {
  const { log } = await api('GET', `/api/ticket-rules/${r.id}/log`);
  openModal(`${r.name}: recent tickets`, h('div', {},
    h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['When', 'Ticket', 'On', 'Changed'].map((x) => h('th', {}, x)))),
      h('tbody', {}, log.map((x) => h('tr', {}, h('td', { class: 'sub' }, ago(x.at)),
        h('td', {}, h('a', { href: `#/t/${x.tenantId}/ticket/${x.ticketId}`, onclick: () => closeModal() }, `#${x.number} ${x.subject}`)),
        h('td', { class: 'sub' }, TR_TRIGGER[x.trigger] || x.trigger), h('td', {}, x.changes)))))),
    h('div', { class: 'row', style: 'justify-content:flex-end;margin-top:12px' }, h('button', { onclick: closeModal }, 'Close'))));
}

function ticketRuleModal(c, r) {
  const name = h('input', { type: 'text', value: r?.name || '', placeholder: 'e.g. Trinity server tickets to Scott' });
  const trigger = h('select', {}, Object.entries(TR_TRIGGER).map(([k, l]) => h('option', { value: k, selected: (r?.trigger || 'created') === k }, l)));
  const match = h('select', { style: 'width:auto' }, h('option', { value: 'all', selected: r?.match !== 'any' }, 'all'), h('option', { value: 'any', selected: r?.match === 'any' }, 'any'));
  const stop = h('input', { type: 'checkbox', checked: !!r?.stop });
  const auto = h('input', { type: 'checkbox', checked: !!r?.includeAuto });
  const enabled = h('input', { type: 'checkbox', checked: r ? r.enabled : true });
  const conds = []; const acts = [];
  const condBox = h('div', { class: 'stack' }); const actBox = h('div', { class: 'stack' });
  const preview = h('div', { class: 'sub', style: 'min-height:1.2em' });

  function condRow(x) {
    const fieldEntries = [...Object.entries(TR_FIELDS).map(([k, [l, , g]]) => [k, l, g]), ...(c.customFields || []).map((f) => [`cf_${f.id}`, f.label, 'Custom fields'])];
    const field = h('select', { class: 'tr-field' }, groupedOptions(fieldEntries, x.field));
    const op = h('select', { style: 'width:auto' });
    const valWrap = h('span', { style: 'flex:1;min-width:180px' });
    let getVal = () => '';
    const draw = (keep) => {
      const kind = trField(c, field.value)[1];
      op.replaceChildren(...(TR_OPS[kind] || TR_OPS.other).map(([k, l]) => h('option', { value: k, selected: keep && x.op === k }, l)));
      if (kind === 'text') { const i = h('input', { type: 'text', value: keep ? x.value || '' : '', placeholder: 'text' }); valWrap.replaceChildren(i); getVal = () => i.value; }
      else if (kind === 'number') { const i = h('input', { type: 'number', min: 0, step: 1, value: keep ? x.value ?? 24 : 24, style: 'width:110px' }); valWrap.replaceChildren(h('span', { class: 'row', style: 'gap:6px' }, i, 'hours')); getVal = () => Number(i.value); }
      else if (kind === 'bool') { const i = h('select', {}, h('option', { value: '1', selected: !keep || x.value }, 'Yes'), h('option', { value: '0', selected: keep && x.value === false }, 'No')); valWrap.replaceChildren(i); getVal = () => i.value === '1'; }
      else if (kind === 'days') {
        const picked = new Set(keep && Array.isArray(x.value) ? x.value : [1, 2, 3, 4, 5]);
        const boxes = TR_DAYS.map((d, i) => { const b = h('input', { type: 'checkbox', checked: picked.has(i) }); return [i, h('label', { class: 'row', style: 'gap:4px;font-weight:normal' }, b, d), b]; });
        valWrap.replaceChildren(h('div', { class: 'row', style: 'gap:10px;flex-wrap:wrap' }, boxes.map((b) => b[1])));
        getVal = () => boxes.filter((b) => b[2].checked).map((b) => b[0]);
      } else if (kind === 'list') {
        const picked = new Set(keep && Array.isArray(x.value) ? x.value : []);
        const boxes = c.customers.map((cu) => { const b = h('input', { type: 'checkbox', checked: picked.has(cu.id) }); return [cu.id, h('label', { class: 'row', style: 'gap:6px;font-weight:normal' }, b, cu.name), b]; });
        valWrap.replaceChildren(h('div', { style: 'max-height:140px;overflow:auto;border:1px solid var(--line);border-radius:6px;padding:6px 8px' }, boxes.map((b) => b[1])));
        getVal = () => boxes.filter((b) => b[2].checked).map((b) => b[0]);
      } else { const i = h('select', {}, trChoices(c, kind).map(([k, l]) => h('option', { value: k, selected: keep && x.value === k }, l))); valWrap.replaceChildren(i); getVal = () => i.value; }
    };
    draw(true);
    field.addEventListener('change', () => draw(false));
    const row = h('div', { class: 'row', style: 'align-items:flex-start;gap:6px' }, field, op, valWrap,
      h('button', { class: 'sm', title: 'Remove', onclick: () => { conds.splice(conds.indexOf(item), 1); row.remove(); } }, '✕'));
    const item = { read: () => ({ field: field.value, op: op.value, value: getVal() }) };
    conds.push(item); condBox.append(row);
  }
  function actRow(a) {
    const type = h('select', { class: 'tr-field' }, groupedOptions(Object.entries(TR_ACTIONS).map(([k, [l, g]]) => [k, l, g]), a.type));
    const valWrap = h('span', { style: 'flex:1;min-width:180px' });
    let getVal = () => ({});
    const tplSelect = (keep) => {
      const list = c.templates || [];
      const sel = h('select', {}, list.length ? list.map((x) => h('option', { value: x.id, selected: keep && a.value === x.id }, x.name)) : h('option', { value: '' }, 'No templates yet'));
      return [sel, h('div', { class: 'sub', style: 'margin-top:4px' }, list.length ? 'Template: ' : '', h('a', { href: '#', onclick: (e) => { e.preventDefault(); closeModal(); tsUI.tab = 'email'; go(`#/t/${state.me.provider.id}/ticketsettings`); } }, list.length ? 'edit or add templates' : 'Make a template first'))];
    };
    const draw = (keep) => {
      const k = type.value;
      if (k === 'note') { const i = h('textarea', { rows: 3, placeholder: 'Only technicians see this note. It is added by Beacon.' }, keep ? a.value || '' : ''); valWrap.replaceChildren(i); getVal = () => ({ value: i.value }); }
      else if (k === 'due_hours') { const i = h('input', { type: 'number', min: 1, max: 2160, value: keep ? a.value || 4 : 4, style: 'width:110px' }); valWrap.replaceChildren(i); getVal = () => ({ value: Number(i.value) }); }
      else if (k === 'forward') { const i = h('input', { type: 'email', value: keep ? a.to || a.value || '' : '', placeholder: 'e.g. dispatch@sbsva.com' }); valWrap.replaceChildren(i); getVal = () => ({ value: i.value, to: i.value }); }
      else if (k === 'email_to') {
        const [sel, hint] = tplSelect(keep);
        const to = h('input', { type: 'text', value: keep ? a.to || '' : '', placeholder: 'Email address(es), separated by commas' });
        valWrap.replaceChildren(h('div', { class: 'stack', style: 'gap:6px' }, to, sel, hint)); getVal = () => ({ value: sel.value, to: to.value });
      } else if (k.startsWith('email_')) { const [sel, hint] = tplSelect(keep); valWrap.replaceChildren(h('div', {}, sel, hint)); getVal = () => ({ value: sel.value }); }
      else { const i = h('select', {}, trChoices(c, k).map(([v, l]) => h('option', { value: v, selected: keep && a.value === v }, l))); valWrap.replaceChildren(i); getVal = () => ({ value: i.value }); }
    };
    draw(true);
    type.addEventListener('change', () => draw(false));
    const row = h('div', { class: 'row', style: 'align-items:flex-start;gap:6px' }, type, valWrap,
      h('button', { class: 'sm', title: 'Remove', onclick: () => { acts.splice(acts.indexOf(item), 1); row.remove(); } }, '✕'));
    const item = { read: () => ({ type: type.value, ...getVal() }) };
    acts.push(item); actBox.append(row);
  }
  (r?.conditions || [{ field: 'subject', op: 'contains', value: '' }]).forEach(condRow);
  (r?.actions || [{ type: 'assign', value: c.technicians[0]?.id || '' }]).forEach(actRow);

  const body = () => ({ name: name.value, trigger: trigger.value, match: match.value, conditions: conds.map((x) => x.read()), actions: acts.map((x) => x.read()), stop: stop.checked, includeAuto: auto.checked, enabled: enabled.checked });
  const test = action(async () => {
    const p = await api('POST', '/api/ticket-rules/preview', { match: match.value, conditions: conds.map((x) => x.read()) });
    preview.replaceChildren(`Of the last ${p.checked} tickets, ${p.count} would have matched${p.count ? ':' : '.'}`,
      p.tickets.length ? h('div', {}, p.tickets.slice(0, 8).map((t) => h('div', {}, `#${t.number} ${t.subject} · ${t.customer}`))) : null);
  });
  modal.classList.add('wide');
  modal.addEventListener('close', () => modal.classList.remove('wide'), { once: true });
  openModal(r ? 'Edit ticket rule' : 'New ticket rule', h('div', {},
    h('label', {}, 'Rule name', name),
    h('label', {}, 'Trigger', trigger),
    h('div', { class: 'sub', style: 'margin:-4px 0 6px' }, 'Time-based rules check open tickets every 10 minutes and act on each ticket once (again only after someone changes it). Use them with "Hours since last update" or "Hours since created".'),
    h('h4', { style: 'margin:14px 0 6px' }, 'If the ticket matches ', match, ' of these'),
    h('div', { class: 'sub', style: 'margin-bottom:6px' }, 'No conditions means every ticket.'),
    condBox, h('button', { class: 'sm', style: 'margin-top:6px', onclick: () => condRow({ field: 'subject', op: 'contains', value: '' }) }, '+ Condition'),
    ' ', h('button', { class: 'sm', style: 'margin-top:6px', onclick: test }, 'Test on recent tickets'), preview,
    h('h4', { style: 'margin:14px 0 6px' }, 'Then'),
    actBox, h('button', { class: 'sm', style: 'margin-top:6px', onclick: () => actRow({ type: 'priority', value: 'high' }) }, '+ Action'),
    h('div', { class: 'stack', style: 'margin-top:14px' },
      h('label', { class: 'row', style: 'gap:8px;font-weight:normal' }, stop, 'Stop: don\'t run the rules below this one when it matches'),
      h('label', { class: 'row', style: 'gap:8px;font-weight:normal' }, auto, 'Also apply to Beacon\'s automatic tickets'),
      h('label', { class: 'row', style: 'gap:8px;font-weight:normal' }, enabled, 'Rule is on')),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:16px' },
      r ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the rule "${r.name}"?`)) return; await api('DELETE', `/api/ticket-rules/${r.id}`); closeModal(); toast('Rule deleted'); render(); }) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'),
        h('button', { class: 'primary', onclick: action(async () => { await api(r ? 'PATCH' : 'POST', r ? `/api/ticket-rules/${r.id}` : '/api/ticket-rules', body()); closeModal(); toast(r ? 'Rule saved' : 'Rule added'); render(); }) }, r ? 'Save' : 'Add rule')))));
}


// A customer's own sign-in takes that customer's color (Customers → Edit → Color): buttons, links, the banner and the menu.
function portalTheme(hex) {
  const root = document.documentElement.style;
  const keys = ['--accent', '--accent-soft', '--portal-dark', '--side'];
  const m = /^#?([0-9a-f]{6})$/i.exec(hex || '');
  if (!m) { for (const k of keys) root.removeProperty(k); return; }
  const rgb = [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16));
  const mix = (c, w, t) => `#${c.map((x, i) => Math.round(x * (1 - t) + w[i] * t).toString(16).padStart(2, '0')).join('')}`;
  const lum = (0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]) / 255;
  const accent = lum > 0.55 ? mix(rgb, [0, 0, 0], 0.45) : lum > 0.42 ? mix(rgb, [0, 0, 0], 0.25) : mix(rgb, [0, 0, 0], 0); // dark enough for white text
  const a = [1, 3, 5].map((i) => parseInt(accent.slice(i, i + 2), 16));
  root.setProperty('--accent', accent);
  root.setProperty('--accent-soft', mix(a, [255, 255, 255], 0.88));
  root.setProperty('--portal-dark', mix(a, [10, 18, 32], 0.55));
  root.setProperty('--side', mix(a, [10, 18, 32], 0.78));
}

// Admin → Templates → Email templates: your own, which ticket automation rules send.
async function customTemplatesCard(main) {
  const d = await api('GET', '/api/email/custom-templates').catch(() => null);
  if (!d) return;
  const card = h('div', { class: 'card', style: 'max-width:920px' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h2', { style: 'margin:0' }, 'Your templates'),
    d.canEdit ? h('button', { class: 'primary sm', onclick: () => customTemplateModal(d) }, '+ New template') : null),
  h('p', { class: 'muted small' }, 'Emails that ticket automation rules send: for example "We\'re closed today" to the requester, or "New urgent ticket" to a group. ', !d.configured ? h('b', {}, 'Ticket email is off, so nothing is sent yet.') : ''),
  d.templates.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Subject', 'Signature', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.templates.map((x) => h('tr', {},
      h('td', {}, d.canEdit ? h('button', { class: 'bk-namelink', onclick: () => customTemplateModal(d, x) }, x.name) : x.name),
      h('td', { class: 'sub' }, x.subject), h('td', { class: 'sub' }, x.toCustomer ? 'Yes (to customers)' : 'No (to staff)'),
      h('td', { style: 'text-align:right' }, d.canEdit ? h('button', { class: 'sm', onclick: () => customTemplateModal(d, x) }, 'Edit') : null))))))
    : h('div', { class: 'empty' }, 'No templates yet.'));
  main.append(card);
}
function customTemplateModal(d, x) {
  const err = h('div');
  const name = h('input', { type: 'text', value: x?.name || '', placeholder: 'e.g. New urgent ticket' });
  const subject = h('input', { type: 'text', value: x?.subject || 'Re: [#{number}] {subject}' });
  const body = h('textarea', { rows: 9 }, x?.body || 'Hello {requester_first},\n\n');
  const toCustomer = h('input', { type: 'checkbox', checked: x ? x.toCustomer : true });
  openModal(x ? `Edit template: ${x.name}` : 'New email template', err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), name),
    h('div', { class: 'field' }, h('label', {}, 'Subject'), subject, h('div', { class: 'hint' }, '[#{number}] is added if you leave it out: it is how replies find their ticket.')),
    h('div', { class: 'field' }, h('label', {}, 'Message'), body, h('div', { class: 'hint' }, `Filled in for each ticket: ${d.vars.map((v) => `{${v}}`).join(' ')}`)),
    h('label', { class: 'check' }, toCustomer, h('span', {}, 'For customers: add the signature and the customer portal link')),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:14px' },
      x ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the template "${x.name}"?`)) return; await api('DELETE', `/api/email/custom-templates/${x.id}`); closeModal(); toast('Template deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'),
        h('button', { class: 'primary', onclick: action(async () => {
          const b = { name: name.value, subject: subject.value, body: body.value, toCustomer: toCustomer.checked };
          await api(x ? 'PATCH' : 'POST', x ? `/api/email/custom-templates/${x.id}` : '/api/email/custom-templates', b); closeModal(); toast('Template saved'); render();
        }, err) }, x ? 'Save' : 'Add template'))));
  setTimeout(() => name.focus(), 0);
}

// Admin → Business → Business hours: when SBS is open, and the days it's closed (holidays).
async function businessHoursPage(main) {
  const d = await api('GET', '/api/business-hours');
  const err = h('div');
  main.append(header('Business hours', 'When SBS is open, and the days you\'re closed. Ticket automation rules can check "SBS is closed today" and "During business hours" (for example: email the customer that you\'ll reply on the next business day). SLA clocks keep their own hours, set in each SLA.'));
  const now = d.now;
  main.append(h('p', { class: 'small' }, 'Right now: ', now.sbs_closed ? h('span', { class: 'chip warn' }, 'Closed today') : now.business_hours ? h('span', { class: 'chip ok' }, 'Open') : h('span', { class: 'chip' }, 'Outside business hours')));
  const zones = (() => { try { return Intl.supportedValuesOf('timeZone'); } catch { return ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'UTC']; } })();
  const tz = h('select', { disabled: !d.canEdit }, zones.map((z) => h('option', { value: z, selected: z === d.tz }, z)));
  const dayBoxes = TR_DAYS.map((l, i) => { const b = h('input', { type: 'checkbox', checked: d.days.includes(i), disabled: !d.canEdit }); return [i, b, h('label', { class: 'row', style: 'gap:4px;font-weight:normal' }, b, l)]; });
  const start = h('input', { type: 'time', value: d.start, disabled: !d.canEdit, style: 'width:auto' });
  const end = h('input', { type: 'time', value: d.end, disabled: !d.canEdit, style: 'width:auto' });
  let closed = d.closed.map((c) => ({ ...c }));
  const list = h('div');
  const drawClosed = () => list.replaceChildren(closed.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Date', 'Name', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, closed.map((c, i) => h('tr', {},
      h('td', {}, new Date(`${c.date}T12:00:00`).toLocaleDateString([], { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' }), c.date < new Date().toISOString().slice(0, 10) ? h('span', { class: 'sub' }, ' (past)') : null),
      h('td', {}, c.name || h('span', { class: 'sub' }, '—')),
      h('td', { style: 'text-align:right' }, d.canEdit ? h('button', { class: 'sm', onclick: () => { closed.splice(i, 1); drawClosed(); } }, 'Remove') : null))))))
    : h('p', { class: 'muted small' }, 'No closed days yet.'));
  drawClosed();
  const nd = h('input', { type: 'date', style: 'width:auto' }), nn = h('input', { type: 'text', placeholder: 'e.g. Christmas Day', style: 'max-width:260px' });
  const US = (y) => {
    const nth = (m, wd, n) => { const d0 = new Date(Date.UTC(y, m, 1)); const off = (wd - d0.getUTCDay() + 7) % 7; return new Date(Date.UTC(y, m, 1 + off + 7 * (n - 1))); };
    const last = (m, wd) => { const d0 = new Date(Date.UTC(y, m + 1, 0)); return new Date(Date.UTC(y, m, d0.getUTCDate() - ((d0.getUTCDay() - wd + 7) % 7))); };
    const iso = (x) => x.toISOString().slice(0, 10);
    return [[`${y}-01-01`, 'New Year\'s Day'], [iso(last(4, 1)), 'Memorial Day'], [`${y}-07-04`, 'Independence Day'], [iso(nth(8, 1, 1)), 'Labor Day'], [iso(nth(10, 4, 4)), 'Thanksgiving'], [iso(new Date(Date.UTC(y, 10, nth(10, 4, 4).getUTCDate() + 1))), 'Day after Thanksgiving'], [`${y}-12-24`, 'Christmas Eve'], [`${y}-12-25`, 'Christmas Day']];
  };
  const year = new Date().getFullYear();
  main.append(h('div', { class: 'card', style: 'max-width:820px' }, h('h2', {}, 'Open hours'), err,
    h('div', { class: 'field', style: 'max-width:360px' }, h('label', {}, 'Time zone'), tz),
    h('div', { class: 'field' }, h('label', {}, 'Open on'), h('div', { class: 'row', style: 'gap:12px;flex-wrap:wrap' }, dayBoxes.map((b) => b[2]))),
    h('div', { class: 'field' }, h('label', {}, 'Hours'), h('div', { class: 'row', style: 'gap:8px' }, start, 'to', end))),
  h('div', { class: 'card', style: 'max-width:820px' }, h('h2', {}, 'Closed days'),
    h('p', { class: 'muted small' }, 'Holidays and other days SBS is closed. On these days "SBS is closed today" is Yes all day.'),
    list,
    d.canEdit ? h('div', { class: 'row', style: 'gap:8px;margin-top:10px;flex-wrap:wrap' }, nd, nn, h('button', { onclick: () => {
      if (!nd.value) return toast('Pick a date');
      closed = [...closed.filter((c) => c.date !== nd.value), { date: nd.value, name: nn.value.trim() }].sort((a, b) => a.date.localeCompare(b.date));
      nd.value = ''; nn.value = ''; drawClosed();
    } }, '+ Add day'),
    h('button', { onclick: () => { for (const [date, name] of [...US(year), ...US(year + 1)]) if (date >= new Date().toISOString().slice(0, 10) && !closed.some((c) => c.date === date)) closed.push({ date, name }); closed.sort((a, b) => a.date.localeCompare(b.date)); drawClosed(); toast('US holidays added: remove any you work'); } }, `+ US holidays (${year}–${year + 1})`)) : null),
  d.canEdit ? h('button', { class: 'primary', onclick: action(async () => {
    await api('PUT', '/api/business-hours', { tz: tz.value, days: dayBoxes.filter((b) => b[1].checked).map((b) => b[0]), start: start.value, end: end.value, closed });
    toast('Business hours saved'); render();
  }, err) }, 'Save') : h('div', { class: 'secret' }, 'Only a System Administrator can change business hours.'));
}

// ---------- Admin: every setting in one place, grouped like Atera's Admin ----------
// Each item opens the Beacon screen that does it; items not built yet say so.
const adminUI = { q: '', group: '' };
function adminGroups() {
  const sys = isSysAdmin();
  const P = (page, card, tab) => ({ page, card, tab });
  const soon = (note) => ({ soon: note || 'Coming soon' });
  // The groups and their order follow SBS's Admin navigation (like Atera's Admin menu).
  return [
    ['account', 'My Account', 'user', [
      ['Change password', 'Your sign-in password.', { fn: () => passwordModal() }],
      ['Two-step sign-in', 'A code from your phone after your password.', { fn: action(mfaModal) }],
    ]],
    ['monitoring', 'Monitoring & Automation', 'patch', [
      ['Alert settings', 'Who hears about each kind of alert: the bell, email; and which make tickets.', P('alertsettings')],
      ['Configuration policies', 'What applies to each customer: alert rules, remote access, patch profile, automations.', P('configpolicies')],
      ['Event log scans', 'Search Windows event logs on a schedule.', P('eventscan')],
      ['IT automation', 'Scheduled scripts and "when this alert opens, run that".', P('automation', null, 'policies')],
      ['Network Discovery alerts', 'Who hears about new devices on a network.', soon('Planned')],
      ['Patch management', 'Patch profiles: what installs, where and when.', P('patches')],
      ['Thresholds', 'CPU, memory, disk, temperature and offline limits: the defaults, and customers with their own.', P('configpolicies')],
    ]],
    ['software', 'Software & Tools', 'download', [
      ['Scripts', 'Your script library; run one now or on a schedule.', P('automation', null, 'scripts')],
      ['Software management', 'Programs and bundles to install.', P('software')],
    ]],
    ['templates', 'Templates', 'doc', [
      ['Email templates', 'The wording, logo and signature of ticket emails, and your own templates for rules.', sys ? P('ticketsettings', null, 'email') : null],
      ['Quick Reply templates', 'Saved replies to drop into a ticket.', P('ticketsettings', null, 'quick')],
      ['SNMP templates', 'Printer, switch and firewall values to watch.', soon('Later')],
    ]],
    ['users', 'Users & Security', 'lock', [
      ['Access roles', 'Your own roles, like "Tier 1: tickets and remote, no scripts".', soon('Planned')],
      ['Audit log', 'Who did what, and when.', P('audit')],
      ['Security and authentication', 'Two-step sign-in, lockout after wrong passwords, how long a sign-in lasts.', sys ? P('signin') : null],
      ['Technicians', 'SBS staff: add, remove, set their role.', sys ? P('users') : null],
      ['Technician groups', 'Groups with members: unassigned tickets in a group tell its members.', P('ticketsettings', null, 'groups')],
    ]],
    ['customers', 'Customers', 'customers', [
      ['Contract expiration', 'Reminders before a contract ends.', sys ? P('contracts') : null],
      ['Contracts', 'Customer contracts and what they include.', sys ? P('contracts') : null],
      ['Customer portal', 'What customers see when they sign in, and the portal\'s address.', sys ? P('settings', 'Customer portal') : null],
      ['Service Level Agreements', 'Response and fix times.', sys ? P('contracts') : null],
      ['White label', 'Your logo and colors on the portal and emails.', soon('Planned')],
    ]],
    ['settings', 'Settings', 'admin', [
      ['Auth keys', 'Keys for installing the agent.', P('keys')],
      ['Email settings', 'Ticket email in and out (Postmark).', sys ? P('settings', 'Ticket email') : null],
      ['General settings', 'Backup storage, AI assistant, the provider organization and other platform settings.', sys ? P('settings') : null],
      ['Remote access settings', 'Ask the user first or unattended; who may take control.', sys ? P('remotesettings') : null],
      ['Ticket automation rules', 'When a ticket is created, changes or waits too long: assign it, set fields, send an email, forward it.', P('ticketrules')],
      ['Ticket forms', 'Forms like "New employee setup" for customers and technicians.', P('ticketforms')],
      ['Ticket settings', 'Default priority, auto-close, statuses, what customer Members may do.', P('ticketsettings', null, 'general')],
      ['WhatsApp settings', 'Tickets by WhatsApp.', soon('Later')],
    ]],
    ['business', 'Business', 'reports', [
      ['Accounting (billing)', 'Monthly billing per customer.', sys ? P('billing') : null],
      ['Business hours', 'SBS\'s open hours and closed days (holidays), used by ticket automation rules.', P('hours')],
      ['Contract rates', 'Labor rates and service prices.', sys ? P('billing') : null],
      ['Inventory', 'Computers and parts you keep in stock and sell.', P('inventory')],
      ['Products and expenses', 'Parts, services and expenses to add to tickets and bill.', P('products')],
      ['Taxes', 'Sales tax rate, exempt customers, whether services are taxed.', sys ? P('billing', 'Sales tax') : null],
    ]],
    ['custom', 'Custom', 'box', [
      ['Custom assets', 'Asset types and their fields.', P('assets')],
      ['Custom fields', 'Your own fields on customers, devices, contacts and tickets.', P('customfields')],
    ]],
    ['apps', 'Apps', 'network', [
      ['API', 'Keys for other tools to read SBS Beacon or open tickets.', sys ? P('apikeys') : null],
      ['Calendar integration', 'Your tickets with a due time in your Microsoft 365 / Outlook calendar.', { fn: action(calendarModal) }],
      ['Import data', 'Bring customers, contacts, devices and tickets over from Atera.', sys ? P('atera') : null],
      ['Integrations', 'Backup storage (Backblaze), AI assistant, Webroot.', sys ? P('settings', 'Backup storage') : null],
    ]],
  ].map(([key, label, ic, items]) => ({ key, label, ic, items: items.map(([name, desc, to]) => ({ name, desc, to })).filter((x) => x.to) }));
}
// Pages that belong to Admin (in SBS's own organization): they show the Admin menu bar, and technicians don't open them.
const ADMIN_PAGES = new Set(['admin', 'ticketrules', 'hours', 'apikeys', 'customfields', 'ticketforms', 'products', 'configpolicies', 'alertsettings', 'remotesettings', 'signin', 'ticketsettings', 'users', 'billing', 'contracts', 'keys', 'audit', 'settings', 'atera', 'automation', 'eventscan', 'software']);
// The Admin menu bar: each group opens a list of its settings.
function adminBar(page) {
  const groups = adminGroups();
  const tabOf = (to) => (to.page === 'automation' ? autoUI.tab : to.page === 'ticketsettings' ? tsUI.tab : null);
  const isHere = (it) => it.to.page === page && (!it.to.tab || it.to.tab === tabOf(it.to)) && !it.to.card;
  const cur = page === 'admin' ? groups.find((g) => g.key === adminUI.group) : groups.find((g) => g.items.some(isHere)) || groups.find((g) => g.items.some((it) => it.to.page === page));
  const close = () => { for (const m of bar.querySelectorAll('.admbar-menu')) m.style.display = 'none'; for (const b of bar.querySelectorAll('.admbar-btn')) b.classList.remove('open'); };
  const bar = h('nav', { class: 'admbar' },
    h('a', { href: `#/t/${state.me.provider.id}/admin`, class: `admbar-home ${page === 'admin' && !adminUI.group ? 'on' : ''}`, onclick: () => { adminUI.group = ''; adminUI.q = ''; } }, 'Admin'),
    groups.map((g) => {
      const menu = h('div', { class: 'admbar-menu', style: 'display:none' }, g.items.map((it) => h(it.to.soon ? 'div' : 'button', {
        type: 'button', class: `admbar-item ${it.to.soon ? 'soon' : ''} ${isHere(it) ? 'on' : ''}`, onclick: it.to.soon ? null : () => { close(); adminOpen(it); },
      }, h('span', {}, it.name), it.to.soon ? h('span', { class: 'chip' }, it.to.soon) : null)));
      const btn = h('button', { type: 'button', class: `admbar-btn ${cur === g ? 'on' : ''}`, onclick: (e) => { e.stopPropagation(); const open = menu.style.display === 'none'; close(); if (open) { menu.style.display = ''; btn.classList.add('open'); } } },
        g.label, h('span', { class: 'admbar-caret' }, '▾'));
      return h('div', { class: 'admbar-grp' }, btn, menu);
    }));
  document.addEventListener('click', (e) => { if (!bar.contains(e.target)) close(); });
  return bar;
}
function adminOpen(it) {
  const to = it.to;
  if (to.soon) return;
  if (to.fn) return to.fn();
  if (to.tab && to.page === 'automation') autoUI.tab = to.tab;
  if (to.tab && to.page === 'ticketsettings') tsUI.tab = to.tab;
  if (to.card) sessionStorage.setItem('scrollToCard', to.card);
  go(`#/t/${state.me.provider.id}/${to.page}`);
}
async function adminHomePage(main) {
  const groups = adminGroups();
  main.append(header('Admin', 'Every setting in one place. Pick a group in the bar above, or search. Items marked "Coming soon" or "Planned" aren\'t built yet.'));
  const q = h('input', { type: 'search', placeholder: 'Search settings', value: adminUI.q, style: 'max-width:420px;margin-bottom:14px' });
  const body = h('div', { class: 'adm-body' });
  const draw = () => {
    const words = adminUI.q.toLowerCase().split(/\s+/).filter(Boolean);
    const hit = (it, g) => words.every((w) => `${it.name} ${it.desc} ${g.label}`.toLowerCase().includes(w));
    const shown = groups.map((g) => ({ ...g, items: g.items.filter((it) => hit(it, g)) })).filter((g) => g.items.length && (words.length || !adminUI.group || adminUI.group === g.key));
    body.replaceChildren(...(shown.length ? shown.map((g) => h('div', { class: 'card adm-card' }, h('h2', {}, g.label),
      h('div', { class: 'adm-items' }, g.items.map((it) => h(it.to.soon ? 'div' : 'button', { type: 'button', class: `adm-item ${it.to.soon ? 'soon' : ''}`, onclick: it.to.soon ? null : () => adminOpen(it) },
        h('div', { class: 'adm-name' }, it.name, it.to.soon ? h('span', { class: 'chip' }, it.to.soon) : null),
        h('div', { class: 'sub' }, it.desc)))))) : [h('div', { class: 'empty' }, 'No settings match.')]));
  };
  q.addEventListener('input', () => { adminUI.q = q.value; draw(); });
  draw();
  main.append(q, body);
  if (adminUI.group) { const g = groups.find((x) => x.key === adminUI.group); if (g) main.append(h('p', { class: 'small' }, h('a', { href: '#', onclick: (e) => { e.preventDefault(); adminUI.group = ''; render(); } }, '← All groups'))); }
  q.focus();
}

// ---------- Admin → Security and authentication ----------
async function signinPage(main) {
  if (!isSysAdmin()) { main.append(header('Security and authentication'), h('div', { class: 'err' }, 'Only a System Administrator can change this.')); return; }
  const d = await api('GET', '/api/platform/security');
  const me = await api('GET', '/api/me/mfa');
  const s = d.settings;
  const err = h('div');
  main.append(header('Security and authentication', 'How people sign in to SBS Beacon: two-step sign-in, lockout after wrong passwords, and how long a sign-in lasts.'));
  if (!me.enabled) main.append(h('div', { class: 'secret' }, 'Your own account doesn\'t use two-step sign-in yet. ', h('a', { href: '#', onclick: (e) => { e.preventDefault(); mfaModal(); } }, 'Set it up now'), ' (you need it on before you can require it).'));
  const req = h('select', {}, [['off', 'Not required (anyone may turn it on for themselves)'], ['staff', 'Required for SBS staff (technicians and administrators)'], ['everyone', 'Required for everyone, customers too']].map(([k, l]) => h('option', { value: k, selected: s.require === k }, l)));
  const num = (v, min, max) => h('input', { type: 'number', value: v, min, max, style: 'width:90px' });
  const attempts = num(s.attempts, 3, 50), lock = num(s.lockMinutes, 1, 1440);
  const hours = h('select', { style: 'width:auto' }, [[8, '8 hours (a work day)'], [12, '12 hours'], [24, '1 day'], [72, '3 days'], [168, '7 days'], [336, '14 days'], [720, '30 days']].map(([v, l]) => h('option', { value: v, selected: s.sessionHours === v }, l)),
    ![8, 12, 24, 72, 168, 336, 720].includes(s.sessionHours) ? h('option', { value: s.sessionHours, selected: true }, `${s.sessionHours} hours`) : null);
  main.append(h('div', { class: 'card', style: 'max-width:820px' }, h('h2', {}, 'Settings'), err,
    h('div', { class: 'field' }, h('label', {}, 'Two-step sign-in'), req,
      h('div', { class: 'hint' }, 'People it applies to are asked to set it up the next time they use Beacon, and can do nothing else until they do. Each person sets it up from the menu under their initials → Two-step sign-in.')),
    h('div', { class: 'field' }, h('label', {}, 'Lockout'), h('div', { class: 'row' }, 'After', attempts, 'wrong passwords or codes, the account waits', lock, 'minutes.'),
      h('div', { class: 'hint' }, 'Even the right password is refused while an account is locked. You can unlock someone below.')),
    h('div', { class: 'field' }, h('label', {}, 'A sign-in lasts'), hours, h('div', { class: 'hint' }, 'Then Beacon asks for the password (and code) again. Applies to new sign-ins.')),
    h('button', { class: 'primary', onclick: action(async () => {
      await api('PUT', '/api/platform/security', { require: req.value, attempts: +attempts.value, lockMinutes: +lock.value, sessionHours: +hours.value });
      toast('Security settings saved'); await loadMe(); render();
    }, err) }, 'Save')));
  const staffN = d.people.filter((p) => p.staff), on = (l) => l.filter((p) => p.mfa).length;
  main.append(h('div', { class: 'card' }, h('h2', {}, 'People'),
    h('p', { class: 'muted small' }, `Two-step sign-in: ${on(staffN)} of ${staffN.length} SBS staff, ${on(d.people) - on(staffN)} of ${d.people.length - staffN.length} customer logins.`),
    h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Person', 'Type', 'Two-step sign-in', 'Locked', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, [...d.people].sort((a, b) => (b.staff - a.staff) || a.email.localeCompare(b.email)).map((p) => h('tr', {},
        h('td', {}, p.name || p.email, p.name ? h('div', { class: 'sub' }, p.email) : null),
        h('td', { class: 'sub' }, p.staff ? 'SBS staff' : 'Customer'),
        h('td', {}, p.mfa ? h('span', { class: 'chip ok' }, 'On') : h('span', { class: `chip ${(s.require === 'everyone' || (s.require === 'staff' && p.staff)) ? 'warn' : ''}` }, (s.require === 'everyone' || (s.require === 'staff' && p.staff)) ? 'Not set up yet' : 'Off')),
        h('td', { class: 'sub' }, p.lockedMinutes ? `${p.lockedMinutes} min` : '—'),
        h('td', { style: 'text-align:right;white-space:nowrap' },
          p.lockedMinutes ? h('button', { class: 'sm', onclick: action(async () => { await api('POST', `/api/platform/security/${p.id}/unlock`); toast(`${p.email} unlocked`); render(); }) }, 'Unlock') : null, ' ',
          p.mfa && p.id !== state.me.user.id ? h('button', { class: 'sm', title: 'For a lost phone: switches it off and signs them out; they set it up again', onclick: action(async () => {
            if (!confirm(`Reset two-step sign-in for ${p.email}? They'll be signed out and must set it up again${s.require !== 'off' ? ' next time' : ' if they want it'}.`)) return;
            await api('POST', `/api/platform/security/${p.id}/reset-mfa`); toast('Reset'); render();
          }) }, 'Reset') : null))))))));
}


// ---------- Quick Reply templates (in the ticket reply box) ----------
let quickCache = null;
function fillQuick(text, d) {
  const k = d.ticket || {};
  const req = k.requester?.name || k.requesterName || '';
  const vars = { requester: req, requester_first: (req.split(/\s+/)[0] || 'there'), customer: k.customer || k.tenantName || '', number: k.number, subject: k.subject, me: state.me.user.name || state.me.user.email, me_first: (state.me.user.name || '').split(/\s+/)[0] || '' };
  return String(text).replace(/\{(\w+)\}/g, (m, x) => (x in vars ? String(vars[x] ?? '') : m));
}
async function quickReplyMenu(btn, use) {
  document.querySelector('.qr-menu')?.remove();
  quickCache = (await api('GET', '/api/quick-replies')).replies;
  const q = h('input', { type: 'search', placeholder: 'Search replies', style: 'margin-bottom:6px' });
  const list = h('div', { class: 'qr-list' });
  const box = h('div', { class: 'qr-menu tb-menu', onclick: (e) => e.stopPropagation() }, q, list,
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:6px;border-top:1px solid var(--line);padding-top:6px' },
      h('button', { class: 'sm', onclick: () => { box.remove(); quickReplyModal(null); } }, '+ New'),
      h('button', { class: 'sm', onclick: () => { box.remove(); tsUI.tab = 'quick'; go(`#/t/${state.me.provider.id}/ticketsettings`); } }, 'Manage')));
  const draw = () => {
    const w = q.value.toLowerCase();
    const items = quickCache.filter((r) => !w || `${r.title} ${r.body}`.toLowerCase().includes(w));
    list.replaceChildren(...(items.length ? items.map((r) => h('button', { type: 'button', class: 'tb-mi', onclick: () => { box.remove(); use(r.body); } },
      h('span', {}, r.title, r.shared ? null : h('span', { class: 'chip', style: 'margin-left:6px;font-size:11px' }, 'Mine')), h('span', { class: 'sub' }, r.body.replace(/\s+/g, ' ').slice(0, 80)))) : [h('div', { class: 'sub', style: 'padding:8px' }, quickCache.length ? 'No match.' : 'No saved replies yet. Click + New.')]));
  };
  q.addEventListener('input', draw);
  draw();
  const r = btn.getBoundingClientRect();
  const up = r.top > innerHeight / 2;
  Object.assign(box.style, { position: 'fixed', right: 'auto', left: `${Math.max(8, Math.min(r.left, innerWidth - 380))}px`, width: '360px', display: '',
    top: up ? 'auto' : `${r.bottom + 6}px`, bottom: up ? `${innerHeight - r.top + 6}px` : 'auto', maxHeight: `${Math.max(200, (up ? r.top : innerHeight - r.bottom) - 20)}px` });
  document.body.append(box);
  setTimeout(() => document.addEventListener('click', () => box.remove(), { once: true }), 0);
  q.focus();
}
function quickReplyModal(r, after) {
  const err = h('div');
  const title = h('input', { type: 'text', value: r?.title || '', placeholder: 'e.g. Please restart' });
  const body = h('textarea', { rows: 8, placeholder: 'Hi {requester_first},\n\nPlease restart your computer and let us know if the problem comes back.\n\nThanks,\n{me_first}' }, r?.body || '');
  const shared = h('input', { type: 'checkbox', checked: r ? r.shared : true });
  openModal(r ? 'Edit quick reply' : 'New quick reply', err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), title),
    h('div', { class: 'field' }, h('label', {}, 'Reply'), body,
      h('div', { class: 'hint' }, 'Filled in when you use it: {requester_first} {requester} {customer} {number} {subject} {me_first} {me}')),
    h('label', { class: 'check' }, shared, h('span', {}, 'Shared with every technician', h('div', { class: 'hint' }, 'Unticked: only you see it.'))),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:12px' },
      r && r.canEdit ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete "${r.title}"?`)) return; await api('DELETE', `/api/quick-replies/${r.id}`); closeModal(); toast('Deleted'); (after || render)(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'),
        h('button', { class: 'primary', onclick: action(async () => {
          await api(r ? 'PATCH' : 'POST', r ? `/api/quick-replies/${r.id}` : '/api/quick-replies', { title: title.value, body: body.value, shared: shared.checked });
          closeModal(); toast(r ? 'Saved' : 'Quick reply added'); (after || (() => {}))();
        }, err) }, r ? 'Save' : 'Add'))));
  title.focus();
}

// ---------- Admin → Ticket settings ----------
const tsUI = { tab: 'general' };
async function ticketSettingsPage(main) {
  const sys = isSysAdmin();
  main.append(header('Ticket settings', 'How tickets behave: defaults, auto-close, technician groups, saved replies, the emails customers get, and statuses.'));
  const TABS = [['general', 'General'], ['groups', 'Technician groups'], ['quick', 'Quick replies'], ...(sys ? [['email', 'Email templates'], ['statuses', 'Statuses'], ['members', 'Customer Members']] : [])];
  if (!TABS.some(([k]) => k === tsUI.tab)) tsUI.tab = 'general';
  main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, TABS.map(([k, l]) => h('button', { class: `bk-tab ${tsUI.tab === k ? 'on' : ''}`, onclick: () => { tsUI.tab = k; render(); } }, l))));
  if (tsUI.tab === 'general') return tsGeneral(main);
  if (tsUI.tab === 'groups') return tsGroups(main);
  if (tsUI.tab === 'quick') return tsQuick(main);
  if (tsUI.tab === 'email') return tsEmail(main);
  if (tsUI.tab === 'statuses') return ticketStatusesCard(main);
  if (tsUI.tab === 'members') return memberRightsCard(main);
}
async function tsGeneral(main) {
  const { settings: s, canEdit } = await api('GET', '/api/ticket-settings');
  const err = h('div');
  const prio = h('select', { style: 'width:auto', disabled: !canEdit }, ['low', 'normal', 'high', 'urgent'].map((p) => h('option', { value: p, selected: s.defaultPriority === p }, p[0].toUpperCase() + p.slice(1))));
  const days = h('input', { type: 'number', min: 0, max: 365, value: s.autoCloseDays, style: 'width:90px', disabled: !canEdit });
  const notify = h('input', { type: 'checkbox', checked: s.notifyGroup, disabled: !canEdit });
  main.append(h('div', { class: 'card', style: 'max-width:760px' }, h('h2', {}, 'General'), err,
    h('div', { class: 'field' }, h('label', {}, 'Default priority for new tickets'), prio, h('div', { class: 'hint' }, 'Used when whoever opens the ticket (a customer, an email, the tray icon) doesn\'t choose one. Ticket rules can still change it.')),
    h('div', { class: 'field' }, h('label', {}, 'Auto-close'), h('div', { class: 'row' }, 'Close resolved tickets after', days, 'days'),
      h('div', { class: 'hint' }, '0 = never. A customer reply reopens a resolved ticket; on a closed ticket the reply is added but it stays closed. Checked every 15 minutes.')),
    h('label', { class: 'check' }, notify, h('span', {}, 'Tell a technician group about tickets put in it with nobody assigned', h('div', { class: 'hint' }, 'The bell for each member, plus email when ticket email is on. Set members on the Technician groups tab.'))),
    canEdit ? h('button', { class: 'primary', style: 'margin-top:10px', onclick: action(async () => {
      await api('PUT', '/api/ticket-settings', { defaultPriority: prio.value, autoCloseDays: +days.value, notifyGroup: notify.checked });
      toast('Saved');
    }, err) }, 'Save') : h('p', { class: 'sub' }, 'Only a System Administrator can change these.')));
}
async function tsGroups(main) {
  const d = await api('GET', '/api/ticket-groups');
  const err = h('div');
  const rows = d.groups.map((g) => ({ name: g.name, was: g.name, members: new Set(g.members), active: g.active }));
  const wrap = h('div');
  const draw = () => wrap.replaceChildren(h('div', { class: 'tablewrap' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Group'), h('th', {}, 'Members'), h('th', {}, 'Open tickets'), h('th', {}, ''))),
    h('tbody', {}, rows.map((g, i) => h('tr', {},
      h('td', { style: 'width:220px' }, d.canEdit ? h('input', { type: 'text', value: g.name, oninput: (e) => { g.name = e.target.value; } }) : h('b', {}, g.name)),
      h('td', {}, h('div', { class: 'row', style: 'flex-wrap:wrap;gap:6px 14px' }, d.technicians.map((tch) => h('label', { class: 'row', style: 'gap:5px;font-weight:normal' },
        h('input', { type: 'checkbox', checked: g.members.has(tch.id), disabled: !d.canEdit, onchange: (e) => { if (e.target.checked) g.members.add(tch.id); else g.members.delete(tch.id); } }), tch.name)))),
      h('td', { class: 'sub' }, String(g.active || 0)),
      h('td', { style: 'text-align:right' }, d.canEdit ? h('button', { class: 'sm', title: 'Remove the group (its tickets keep no group)', onclick: () => { if (g.active && !confirm(`${g.name} has ${g.active} open ticket(s). Remove the group anyway?`)) return; rows.splice(i, 1); draw(); } }, '✕') : null)))))));
  draw();
  main.append(h('div', { class: 'card' }, h('h2', {}, 'Technician groups'), err,
    h('p', { class: 'muted small' }, `Put a ticket in a group (on the ticket, or with a ticket rule) and, while nobody is assigned, every member is told. Each technician also gets a "My Groups" view in Tickets. You're in: ${d.mine.length ? d.mine.join(', ') : 'no groups'}.`),
    wrap,
    d.canEdit ? h('div', { class: 'row', style: 'justify-content:space-between;margin-top:10px' },
      h('button', { onclick: () => { rows.push({ name: '', was: null, members: new Set(), active: 0 }); draw(); wrap.querySelector('tr:last-child input')?.focus(); } }, '+ Add group'),
      h('button', { class: 'primary', onclick: action(async () => {
        await api('PUT', '/api/ticket-groups', { groups: rows.map((g) => ({ name: g.name.trim(), was: g.was, members: [...g.members] })) });
        toast('Groups saved'); render();
      }, err) }, 'Save groups')) : h('p', { class: 'sub' }, 'Only a System Administrator can change groups.')));
}
async function tsQuick(main) {
  const { replies } = await api('GET', '/api/quick-replies');
  main.append(h('div', { class: 'card' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('h2', {}, 'Quick replies'), h('button', { class: 'primary', onclick: () => quickReplyModal(null, render) }, '+ New quick reply')),
    h('p', { class: 'muted small' }, 'Saved replies for tickets: in a ticket, click Quick reply ▾ under the message box. Shared ones are for every technician; the rest are only yours.'),
    replies.length ? h('div', { class: 'tablewrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Name', 'Reply', 'Who sees it', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, replies.map((r) => h('tr', {},
        h('td', {}, r.canEdit ? h('button', { class: 'bk-namelink', onclick: () => quickReplyModal(r, render) }, r.title) : r.title),
        h('td', { class: 'sub', style: 'max-width:520px' }, r.body.replace(/\s+/g, ' ').slice(0, 140)),
        h('td', { class: 'sub' }, r.shared ? `Everyone · by ${r.owner || 'someone'}` : 'Only you'),
        h('td', { style: 'text-align:right' }, r.canEdit ? h('button', { class: 'sm', onclick: () => quickReplyModal(r, render) }, 'Edit') : null))))))
      : h('div', { class: 'empty' }, 'No quick replies yet.')));
}
async function tsEmail(main) {
  await customTemplatesCard(main);
  const d = await api('GET', '/api/platform/email/templates');
  const t = structuredClone(d.templates);
  const err = h('div');
  const KINDS = [['created', 'New ticket received', 'To the customer, when their ticket is opened.'], ['reply', 'Technician replied', 'To the customer, for each public reply.'],
    ['resolved', 'Ticket resolved', 'To the customer, when a technician resolves it.'], ['toTech', 'Customer replied', 'To the assigned technician.']];
  let kind = 'created';
  const subj = h('input', { type: 'text' });
  const body = h('textarea', { rows: 9 });
  const sig = h('textarea', { rows: 4, placeholder: 'e.g.\nSmall Business Solutions\n804-555-0100 · support@sbsva.com' }, t.signature || '');
  const logo = h('input', { type: 'checkbox', checked: !!t.logo });
  const tabs = h('div', { class: 'bk-tabs', style: 'margin:4px 0 10px' });
  const desc = h('div', { class: 'hint', style: 'margin-bottom:8px' });
  const prev = h('div', { class: 'em-prev' });
  const keep = () => { t[kind] = { subject: subj.value, body: body.value }; t.signature = sig.value; t.logo = logo.checked; };
  const load = () => {
    subj.value = t[kind].subject; body.value = t[kind].body; desc.textContent = KINDS.find((k) => k[0] === kind)[2];
    tabs.replaceChildren(...KINDS.map(([k, l]) => h('button', { class: `bk-tab ${kind === k ? 'on' : ''}`, onclick: () => { keep(); kind = k; load(); preview(); } }, l)));
  };
  let pt = null;
  const preview = () => { clearTimeout(pt); pt = setTimeout(async () => {
    keep();
    try {
      const r = await api('POST', '/api/platform/email/templates/preview', { kind, templates: t });
      const frame = h('iframe', { sandbox: '', style: 'width:100%;height:520px;border:0;background:#f5f7fa;border-radius:8px' });
      frame.srcdoc = r.html || `<pre style="font-family:Segoe UI,Arial,sans-serif;white-space:pre-wrap;padding:18px;margin:0">${r.text.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]))}</pre>`;
      prev.replaceChildren(h('div', { class: 'sub', style: 'margin-bottom:6px' }, h('b', {}, 'Subject: '), r.subject), frame);
    } catch (e) { prev.replaceChildren(h('div', { class: 'err' }, e.message)); }
  }, 250); };
  for (const el of [subj, body, sig]) el.addEventListener('input', preview);
  logo.addEventListener('change', preview);
  load();
  main.append(
    d.configured ? null : h('div', { class: 'secret' }, 'Ticket email isn\'t switched on yet (Admin → Settings → Ticket email). You can still set up the templates now.'),
    h('div', { class: 'em-grid' },
      h('div', { class: 'card' }, h('h2', {}, 'Email templates'), err, tabs, desc,
        h('div', { class: 'field' }, h('label', {}, 'Subject'), subj, h('div', { class: 'hint' }, '[#number] is added if you leave it out: it\'s how replies find their ticket.')),
        h('div', { class: 'field' }, h('label', {}, 'Message'), body,
          h('div', { class: 'hint' }, `Filled in for each ticket: ${d.vars.map((v) => `{${v}}`).join(' ')}`)),
        h('div', { class: 'field' }, h('label', {}, 'Signature (emails to customers)'), sig),
        h('label', { class: 'check' }, logo, h('span', {}, 'Logo at the top', h('div', { class: 'hint' }, d.hasOwnLogo ? 'Your organization\'s logo (Customers → SBS → logo).' : 'The SBS Beacon logo. To use your own, upload a logo for your organization.'))),
        h('div', { class: 'row', style: 'justify-content:space-between;margin-top:12px' },
          h('button', { onclick: action(async () => { if (!confirm('Put every email back to the original wording, with no signature or logo?')) return; await api('PUT', '/api/platform/email/templates', { reset: true }); toast('Back to the defaults'); render(); }, err) }, 'Reset to defaults'),
          h('div', { class: 'row' },
            d.configured ? h('button', { onclick: action(async () => { keep(); const r = await api('POST', '/api/platform/email/templates/preview', { kind, templates: t, send: true }); toast(`Test sent to ${r.sent}`); }, err) }, 'Send me a test') : null,
            h('button', { class: 'primary', onclick: action(async () => { keep(); await api('PUT', '/api/platform/email/templates', t); toast('Templates saved'); }, err) }, 'Save templates')))),
      h('div', { class: 'card' }, h('h2', {}, 'Preview'), h('p', { class: 'muted small' }, 'With a sample ticket.'), prev)));
  preview();
}


// ---------- Products & expenses: on a ticket, and the catalog ----------
let productsCache = null;
async function ticketItemModal(ticketId, x, done) {
  const err = h('div');
  productsCache = (await api('GET', '/api/products')).products.filter((p) => p.active);
  const pick = h('select', { disabled: !!x }, h('option', { value: '' }, x ? x.name : 'Type it in (not from the catalog)'),
    x ? null : ['product', 'service', 'expense'].map((kind) => { const list = productsCache.filter((p) => p.kind === kind); return list.length ? h('optgroup', { label: { product: 'Products', service: 'Services', expense: 'Expenses' }[kind] }, list.map((p) => h('option', { value: p.id }, `${p.name} · ${fmtMoney(p.price)}`))) : null; }));
  const name = h('input', { type: 'text', value: x?.name || '', placeholder: 'e.g. 16GB RAM stick', disabled: !!x });
  const kind = h('select', { style: 'width:auto', disabled: !!x }, [['product', 'Product'], ['service', 'Service'], ['expense', 'Expense']].map(([v, l]) => h('option', { value: v, selected: (x?.kind || 'product') === v }, l)));
  const qty = h('input', { type: 'number', min: 0, step: 'any', value: x?.quantity ?? 1, style: 'width:110px' });
  const price = h('input', { type: 'number', min: 0, step: '0.01', value: x?.price ?? '', style: 'width:130px' });
  const taxable = h('input', { type: 'checkbox', checked: x ? x.taxable : true });
  const billable = h('input', { type: 'checkbox', checked: x ? x.billable : true });
  const note = h('input', { type: 'text', value: x?.note || '', placeholder: 'Optional' });
  const custom = h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'Kind'), kind));
  pick.addEventListener('change', () => {
    const p = productsCache.find((y) => y.id === pick.value);
    custom.style.display = p ? 'none' : '';
    if (p) { price.value = p.price; taxable.checked = p.taxable; }
  });
  kind.addEventListener('change', () => { taxable.checked = kind.value === 'product'; });
  openModal(x ? `Edit ${x.name}` : 'Add a product or expense', err,
    x ? null : h('div', { class: 'field' }, h('label', {}, 'From the catalog'), pick, h('div', { class: 'hint' }, h('a', { href: `#/t/${state.me.provider.id}/products`, onclick: () => closeModal() }, 'Manage the catalog'))),
    x ? null : custom,
    h('div', { class: 'row', style: 'gap:14px' }, h('div', { class: 'field' }, h('label', {}, 'Quantity'), qty), h('div', { class: 'field' }, h('label', {}, 'Price each'), price)),
    h('label', { class: 'check' }, billable, h('span', {}, 'Bill the customer', h('div', { class: 'hint' }, 'On their bill for this month (Billing).'))),
    h('label', { class: 'check' }, taxable, h('span', {}, 'Sales tax applies')),
    h('div', { class: 'field' }, h('label', {}, 'Note'), note),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'),
      h('button', { class: 'primary', onclick: action(async () => {
        const body = { quantity: qty.value, price: price.value, taxable: taxable.checked, billable: billable.checked, note: note.value };
        const r = x ? await api('PATCH', `/api/tickets/${ticketId}/items/${x.id}`, body)
          : await api('POST', `/api/tickets/${ticketId}/items`, pick.value ? { ...body, productId: pick.value } : { ...body, name: name.value, kind: kind.value });
        closeModal(); toast(x ? 'Saved' : 'Added'); done(r.items);
      }, err) }, x ? 'Save' : 'Add')));
}
function productModal(p) {
  const err = h('div');
  const name = h('input', { type: 'text', value: p?.name || '', placeholder: 'e.g. Onsite visit (flat fee)' });
  const kind = h('select', { style: 'width:auto' }, [['product', 'Product (parts, licenses)'], ['service', 'Service (a flat-fee job)'], ['expense', 'Expense (mileage, travel, purchases)']].map(([v, l]) => h('option', { value: v, selected: (p?.kind || 'product') === v }, l)));
  const sku = h('input', { type: 'text', value: p?.sku || '', placeholder: 'Optional' });
  const price = h('input', { type: 'number', min: 0, step: '0.01', value: p?.price ?? '' });
  const cost = h('input', { type: 'number', min: 0, step: '0.01', value: p?.cost ?? '', placeholder: 'Optional' });
  const taxable = h('input', { type: 'checkbox', checked: p ? p.taxable : true });
  const active = h('input', { type: 'checkbox', checked: p ? p.active : true });
  kind.addEventListener('change', () => { if (!p) taxable.checked = kind.value === 'product'; });
  openModal(p ? `Edit ${p.name}` : 'New product or expense', err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), name),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Kind'), kind), h('div', { class: 'field' }, h('label', {}, 'Part number / SKU'), sku)),
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Price (to the customer)'), price), h('div', { class: 'field' }, h('label', {}, 'Your cost'), cost)),
    h('label', { class: 'check' }, taxable, h('span', {}, 'Sales tax applies', h('div', { class: 'hint' }, 'Usually yes for products, no for services and expenses.'))),
    h('label', { class: 'check' }, active, h('span', {}, 'Offer it on tickets')),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:10px' },
      p ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete ${p.name}? Tickets that already have it keep it.`)) return; await api('DELETE', `/api/products/${p.id}`); closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
        const body = { name: name.value, kind: kind.value, sku: sku.value, price: price.value || 0, cost: cost.value, taxable: taxable.checked, active: active.checked };
        await api(p ? 'PATCH' : 'POST', p ? `/api/products/${p.id}` : '/api/products', body); closeModal(); toast('Saved'); render();
      }, err) }, p ? 'Save' : 'Add'))));
  name.focus();
}
async function productsPage(main) {
  const { products } = await api('GET', '/api/products');
  const KIND = { product: 'Product', service: 'Service', expense: 'Expense' };
  main.append(header('Products and expenses', 'Things you add to tickets: parts and licenses, flat-fee services, and expenses like mileage. Billable ones go on the customer\'s bill for the month, with sales tax where it applies. Computers you keep in stock are under Inventory.',
    h('button', { class: 'primary', onclick: () => productModal(null) }, '+ New')));
  main.append(h('div', { class: 'tablewrap' }, products.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Name', 'Kind', 'Price', 'Cost', 'Tax', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, products.map((p) => h('tr', { style: p.active ? '' : 'opacity:.55' },
      h('td', {}, h('button', { class: 'bk-namelink', onclick: () => productModal(p) }, p.name), p.sku ? h('div', { class: 'sub' }, p.sku) : null, p.active ? null : h('div', { class: 'sub' }, 'Not offered')),
      h('td', {}, KIND[p.kind]), h('td', {}, fmtMoney(p.price)), h('td', { class: 'sub' }, p.cost != null ? fmtMoney(p.cost) : '—'),
      h('td', { class: 'sub' }, p.taxable ? 'Taxable' : '—'),
      h('td', { style: 'text-align:right' }, h('button', { class: 'sm', onclick: () => productModal(p) }, 'Edit'))))))
    : h('div', { class: 'empty' }, 'Nothing yet. Examples: "Onsite visit" (service, $125), "Mileage" (expense, $0.67), "Microsoft 365 Business Standard" (product, $12.50).')));
}


// ---------- Custom fields ----------
const CF_TYPES = { text: 'Text', textarea: 'Long text', number: 'Number', date: 'Date', select: 'Choice from a list', checkbox: 'Yes / no', url: 'Link' };
function cfShow(f) {
  if (f.type === 'checkbox') return f.value ? 'Yes' : 'No';
  if (f.value === '' || f.value == null) return h('span', { class: 'sub' }, '—');
  if (f.type === 'url') return h('a', { href: f.value, target: '_blank', rel: 'noopener' }, f.value.replace(/^https?:\/\//, ''));
  if (f.type === 'date') return fmtDay ? fmtDay(f.value) : f.value;
  return String(f.value);
}
function customFieldInputs(fields) {
  const els = fields.map((f) => {
    const el = f.type === 'textarea' ? h('textarea', { rows: 3 }, f.value || '')
      : f.type === 'select' ? h('select', {}, h('option', { value: '' }, '—'), f.options.map((o) => h('option', { value: o, selected: f.value === o }, o)))
        : f.type === 'checkbox' ? h('input', { type: 'checkbox', checked: !!f.value })
          : h('input', { type: f.type === 'number' ? 'number' : f.type === 'date' ? 'date' : f.type === 'url' ? 'url' : 'text', value: f.value || '', placeholder: f.type === 'url' ? 'https://' : '' });
    return [f, el];
  });
  return {
    el: h('div', {}, els.map(([f, el]) => f.type === 'checkbox' ? h('label', { class: 'check' }, el, h('span', {}, f.label)) : h('div', { class: 'field' }, h('label', {}, f.label, f.required ? h('span', { class: 'req' }, ' *') : null, !f.staffOnly ? h('span', { class: 'sub', style: 'font-weight:normal' }, ' · customer sees it') : null), el))),
    values: () => Object.fromEntries(els.map(([f, el]) => [f.id, f.type === 'checkbox' ? el.checked : el.value])),
  };
}
// A card showing a record's custom fields, with Edit (technicians). Hidden when there are none.
function customFieldsCard(entity, id, title, opts = {}) {
  const box = h('div', { class: opts.compact ? 'cf-box' : 'card cf-card', style: 'display:none' + (opts.compact ? '' : ';margin-top:18px') });
  const load = async () => {
    let r;
    try { r = await api('GET', `/api/custom-values/${entity}/${id}`); } catch { return; }
    if (!r.fields.length) { box.style.display = 'none'; return; }
    box.style.display = '';
    const edit = r.canEdit ? h('button', { class: opts.compact ? 'linkbtn' : 'sm', onclick: () => {
      const err = h('div'); const x = customFieldInputs(r.fields);
      openModal(title, err, x.el, h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'),
        h('button', { class: 'primary', onclick: action(async () => { await api('PUT', `/api/custom-values/${entity}/${id}`, { values: x.values() }); closeModal(); toast('Saved'); load(); }, err) }, 'Save')));
    } }, 'Edit') : null;
    box.replaceChildren(
      opts.compact ? h('div', { class: 'tkp-sub row', style: 'justify-content:space-between' }, h('span', {}, title), edit) : h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:8px' }, h('h2', { style: 'margin:0' }, title), edit),
      h('dl', { class: 'dev-dl' }, r.fields.flatMap((f) => [h('dt', {}, f.label), h('dd', {}, cfShow(f))])));
  };
  load();
  return box;
}
// Admin → Custom fields
const cfUI = { entity: 'customer' };
async function customFieldsPage(main) {
  const d = await api('GET', '/api/custom-fields');
  main.append(header('Custom fields', 'Your own fields on customers, devices, contacts and tickets. They show on each record\'s page; technicians fill them in. A field is for SBS only unless you let the customer see it.',
    d.canEdit ? h('button', { class: 'primary', onclick: () => customFieldModal(null) }, '+ New field') : null));
  main.append(h('div', { class: 'bk-tabs', style: 'margin-bottom:14px' }, Object.entries(d.entities).map(([k, l]) => h('button', { class: `bk-tab ${cfUI.entity === k ? 'on' : ''}`, onclick: () => { cfUI.entity = k; render(); } },
    l, ' ', h('span', { class: 'sub' }, String(d.fields.filter((f) => f.entity === k).length))))));
  const list = d.fields.filter((f) => f.entity === cfUI.entity);
  const move = (i, dir) => action(async () => { const ids = list.map((f) => f.id); [ids[i], ids[i + dir]] = [ids[i + dir], ids[i]]; await api('POST', '/api/custom-fields/order', { ids }); render(); });
  const where = { customer: 'the customer\'s Overview', device: 'the device\'s Overview', contact: 'Edit contact', ticket: 'the ticket\'s side panel' }[cfUI.entity];
  main.append(h('div', { class: 'tablewrap' }, list.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Field', 'Type', 'Who sees it', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, list.map((f, i) => h('tr', {},
      h('td', {}, d.canEdit ? h('button', { class: 'bk-namelink', onclick: () => customFieldModal(f) }, f.label) : f.label, f.required ? h('span', { class: 'sub' }, ' · required') : null),
      h('td', {}, CF_TYPES[f.type], f.type === 'select' ? h('div', { class: 'sub' }, f.options.join(', ')) : null),
      h('td', { class: 'sub' }, f.staffOnly ? 'SBS only' : 'SBS and the customer'),
      h('td', { style: 'text-align:right;white-space:nowrap' }, d.canEdit ? [h('button', { class: 'sm', disabled: i === 0, onclick: move(i, -1) }, '↑'), ' ', h('button', { class: 'sm', disabled: i === list.length - 1, onclick: move(i, 1) }, '↓'), ' ',
        h('button', { class: 'sm', onclick: () => customFieldModal(f) }, 'Edit')] : null)))))
    : h('div', { class: 'empty' }, `No custom fields for ${d.entities[cfUI.entity].toLowerCase()} yet. They show on ${where}.`)));
}
function customFieldModal(f) {
  const err = h('div');
  const label = h('input', { type: 'text', value: f?.label || '', placeholder: 'e.g. Contract #, Location, Internet provider' });
  const type = h('select', { disabled: !!f }, Object.entries(CF_TYPES).map(([k, l]) => h('option', { value: k, selected: (f?.type || 'text') === k }, l)));
  const options = h('textarea', { rows: 4, placeholder: 'One choice per line' }, (f?.options || []).join('\n'));
  const optWrap = h('div', { class: 'field', style: `display:${(f?.type || 'text') === 'select' ? '' : 'none'}` }, h('label', {}, 'Choices'), options);
  type.addEventListener('change', () => { optWrap.style.display = type.value === 'select' ? '' : 'none'; });
  const required = h('input', { type: 'checkbox', checked: !!f?.required });
  const shown = h('input', { type: 'checkbox', checked: f ? !f.staffOnly : false });
  openModal(f ? `Edit ${f.label}` : `New field on ${({ customer: 'customers', device: 'devices', contact: 'contacts', ticket: 'tickets' })[cfUI.entity]}`, err,
    h('div', { class: 'field' }, h('label', {}, 'Name'), label),
    h('div', { class: 'field' }, h('label', {}, 'Type'), type, f ? h('div', { class: 'hint' }, 'The type can\'t change once made.') : null), optWrap,
    h('label', { class: 'check' }, required, h('span', {}, 'Required when filled in')),
    h('label', { class: 'check' }, shown, h('span', {}, 'The customer can see it too', h('div', { class: 'hint' }, 'Off: only SBS staff see it.'))),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:10px' },
      f ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete "${f.label}" and every value filled in for it?`)) return; await api('DELETE', `/api/custom-fields/${f.id}`); closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
        const body = { label: label.value, type: type.value, options: options.value, required: required.checked, staffOnly: !shown.checked };
        if (f) await api('PATCH', `/api/custom-fields/${f.id}`, body); else await api('POST', '/api/custom-fields', { ...body, entity: cfUI.entity });
        closeModal(); toast('Saved'); render();
      }, err) }, f ? 'Save' : 'Add'))));
  label.focus();
}

// ---------- Ticket forms ----------
const TF_TYPES = { text: 'Short answer', textarea: 'Long answer', number: 'Number', date: 'Date', select: 'Choice from a list', checkbox: 'Yes / no', email: 'Email' };
async function ticketFormsPage(main) {
  const d = await api('GET', '/api/ticket-forms');
  main.append(header('Ticket forms', 'Forms with their own questions, like "New employee setup" or "Printer problem". The answers become the ticket\'s description, and a form can set the title, priority, type and group. Customers pick one when they open a ticket in the portal; technicians in New ticket.',
    d.canEdit ? h('button', { class: 'primary', onclick: () => ticketFormModal(null) }, '+ New form') : null));
  main.append(h('div', { class: 'tablewrap' }, d.forms.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Form', 'Questions', 'Sets', 'Offered to', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, d.forms.map((f) => h('tr', { style: f.active ? '' : 'opacity:.55' },
      h('td', {}, d.canEdit ? h('button', { class: 'bk-namelink', onclick: () => ticketFormModal(f) }, f.name) : f.name, f.description ? h('div', { class: 'sub' }, f.description) : null),
      h('td', { class: 'sub' }, f.fields.map((q) => q.label).join(', ')),
      h('td', { class: 'sub' }, [f.priority && `${T_PRIO[f.priority]} priority`, f.type && T_TYPE[f.type], f.group && `group ${f.group}`].filter(Boolean).join(' · ') || '—'),
      h('td', { class: 'sub' }, !f.active ? 'Off' : f.forCustomers ? 'Customers and technicians' : 'Technicians only'),
      h('td', { style: 'text-align:right' }, d.canEdit ? h('button', { class: 'sm', onclick: () => ticketFormModal(f) }, 'Edit') : null)))))
    : h('div', { class: 'empty' }, 'No forms yet. Start with "New employee setup": full name, start date, department, needs a laptop?')));
}
async function ticketFormModal(f) {
  const err = h('div');
  const groups = (await api('GET', '/api/ticket-groups').catch(() => ({ groups: [] }))).groups.map((g) => g.name);
  const name = h('input', { type: 'text', value: f?.name || '', placeholder: 'e.g. New employee setup' });
  const desc = h('input', { type: 'text', value: f?.description || '', placeholder: 'Optional: shown under the form name' });
  const subject = h('input', { type: 'text', value: f?.subject || '', placeholder: 'e.g. New employee: {Full name}' });
  const prio = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Default'), Object.entries(T_PRIO).map(([k, l]) => h('option', { value: k, selected: f?.priority === k }, l)));
  const type = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'Default'), Object.entries(T_TYPE).map(([k, l]) => h('option', { value: k, selected: f?.type === k }, l)));
  const group = h('select', { style: 'width:auto' }, h('option', { value: '' }, 'None'), groups.map((g) => h('option', { value: g, selected: f?.group === g }, g)));
  const forCust = h('input', { type: 'checkbox', checked: f ? f.forCustomers : true });
  const active = h('input', { type: 'checkbox', checked: f ? f.active : true });
  const qs = (f?.fields || [{ label: '', type: 'text', required: true }]).map((q) => ({ ...q, options: (q.options || []).join('\n') }));
  const qBox = h('div', { class: 'stack' });
  const drawQs = () => qBox.replaceChildren(...qs.map((q, i) => {
    const label = h('input', { type: 'text', value: q.label, placeholder: `Question ${i + 1}`, oninput: (e) => { q.label = e.target.value; } });
    const t = h('select', { style: 'width:auto', onchange: (e) => { q.type = e.target.value; drawQs(); } }, Object.entries(TF_TYPES).map(([k, l]) => h('option', { value: k, selected: q.type === k }, l)));
    const req = h('input', { type: 'checkbox', checked: !!q.required, onchange: (e) => { q.required = e.target.checked; } });
    return h('div', { class: 'tf-q' }, h('div', { class: 'row', style: 'gap:6px;flex-wrap:nowrap' }, label, t, h('label', { class: 'row', style: 'gap:4px;font-weight:normal;white-space:nowrap' }, req, 'Required'),
      h('button', { class: 'sm', disabled: i === 0, onclick: () => { [qs[i - 1], qs[i]] = [qs[i], qs[i - 1]]; drawQs(); } }, '↑'),
      h('button', { class: 'sm', title: 'Remove', onclick: () => { qs.splice(i, 1); drawQs(); } }, '✕')),
      q.type === 'select' ? h('textarea', { rows: 3, placeholder: 'Choices, one per line', oninput: (e) => { q.options = e.target.value; } }, q.options || '') : null);
  }));
  drawQs();
  modal.classList.add('wide'); modal.addEventListener('close', () => modal.classList.remove('wide'), { once: true });
  openModal(f ? `Edit form: ${f.name}` : 'New ticket form', err,
    h('div', { class: 'grid2' }, h('div', { class: 'field' }, h('label', {}, 'Form name'), name), h('div', { class: 'field' }, h('label', {}, 'Description'), desc)),
    h('h3', { style: 'margin:12px 0 6px' }, 'Questions'), qBox,
    h('button', { class: 'sm', style: 'margin-top:6px', onclick: () => { qs.push({ label: '', type: 'text', required: false }); drawQs(); qBox.lastChild?.querySelector('input')?.focus(); } }, '+ Question'),
    h('h3', { style: 'margin:14px 0 6px' }, 'The ticket it makes'),
    h('div', { class: 'field' }, h('label', {}, 'Title'), subject, h('div', { class: 'hint' }, 'Put a question\'s name in braces to use the answer: {Full name}. Empty: the form name.')),
    h('div', { class: 'row', style: 'gap:14px' }, h('div', { class: 'field' }, h('label', {}, 'Priority'), prio), h('div', { class: 'field' }, h('label', {}, 'Type'), type), h('div', { class: 'field' }, h('label', {}, 'Group'), group)),
    h('label', { class: 'check' }, forCust, h('span', {}, 'Offer it to customers in the portal', h('div', { class: 'hint' }, 'Off: technicians only.'))),
    h('label', { class: 'check' }, active, h('span', {}, 'Form is on')),
    h('div', { class: 'row', style: 'justify-content:space-between;margin-top:12px' },
      f ? h('button', { class: 'danger', onclick: action(async () => { if (!confirm(`Delete the form "${f.name}"? Tickets made with it stay.`)) return; await api('DELETE', `/api/ticket-forms/${f.id}`); closeModal(); toast('Deleted'); render(); }, err) }, 'Delete') : h('span'),
      h('div', { class: 'row' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
        const body = { name: name.value, description: desc.value, subject: subject.value, priority: prio.value, type: type.value, group: group.value, forCustomers: forCust.checked, active: active.checked,
          fields: qs.filter((q) => q.label.trim()).map((q) => ({ id: q.id, label: q.label, type: q.type, required: !!q.required, options: q.options || '' })) };
        if (f) await api('PATCH', `/api/ticket-forms/${f.id}`, body); else await api('POST', '/api/ticket-forms', body);
        closeModal(); toast('Form saved'); render();
      }, err) }, f ? 'Save' : 'Add'))));
  name.focus();
}
// The questions of a form, for New ticket.
function ticketFormFields(form) {
  const els = form.fields.map((q) => {
    const el = q.type === 'textarea' ? h('textarea', { rows: 3 }) : q.type === 'select' ? h('select', {}, h('option', { value: '' }, 'Choose…'), q.options.map((o) => h('option', { value: o }, o)))
      : q.type === 'checkbox' ? h('input', { type: 'checkbox' }) : h('input', { type: q.type === 'number' ? 'number' : q.type === 'date' ? 'date' : q.type === 'email' ? 'email' : 'text' });
    return [q, el];
  });
  return {
    el: h('div', { class: 'tf-answers' }, form.description ? h('p', { class: 'sub', style: 'margin-top:0' }, form.description) : null,
      els.map(([q, el]) => q.type === 'checkbox' ? h('label', { class: 'check' }, el, h('span', {}, q.label, q.required ? h('span', { class: 'req' }, ' *') : null))
        : h('div', { class: 'field' }, h('label', {}, q.label, q.required ? h('span', { class: 'req' }, ' *') : null), el))),
    answers: () => Object.fromEntries(els.map(([q, el]) => [q.id, q.type === 'checkbox' ? el.checked : el.value])),
    missing: () => els.filter(([q, el]) => q.required && (q.type === 'checkbox' ? !el.checked : !String(el.value).trim())).map(([q, el]) => [q.label, el]),
    inputs: els.map(([, el]) => el),
  };
}


// ---------- Admin → API ----------
async function apiKeysPage(main) {
  if (!isSysAdmin()) { main.append(header('API'), h('div', { class: 'err' }, 'Only a System Administrator can manage API keys.')); return; }
  const { keys } = await api('GET', '/api/api-keys');
  const res = h('div');
  main.append(header('API', 'Keys that let other tools (a report, your website\'s contact form, a script, your accounting system) read SBS Beacon or open tickets in it.',
    h('button', { class: 'primary', onclick: () => apiKeyModal(res) }, '+ New key')));
  main.append(res);
  main.append(h('div', { class: 'tablewrap' }, keys.length ? h('table', {},
    h('thead', {}, h('tr', {}, ['Key', 'Can', 'Made', 'Last used', ''].map((x) => h('th', {}, x)))),
    h('tbody', {}, keys.map((k) => h('tr', { style: k.revoked ? 'opacity:.5' : '' },
      h('td', {}, h('b', {}, k.name), h('div', { class: 'sub mono' }, `${k.prefix}…`)),
      h('td', {}, k.scope === 'write' ? 'Read and open tickets' : 'Read only'),
      h('td', { class: 'sub' }, `${fmtDate(k.createdAt)} · ${k.createdBy}`),
      h('td', { class: 'sub' }, k.revoked ? `Revoked ${fmtDate(k.revokedAt)}` : k.lastUsedAt ? ago(k.lastUsedAt) : 'never'),
      h('td', { style: 'text-align:right' }, k.revoked ? null : h('button', { class: 'sm danger', onclick: action(async () => { if (!confirm(`Revoke "${k.name}"? Anything using it stops working at once.`)) return; await api('DELETE', `/api/api-keys/${k.id}`); toast('Revoked'); render(); }) }, 'Revoke'))))))
    : h('div', { class: 'empty' }, 'No API keys yet.')));
  const base = location.origin;
  main.append(h('div', { class: 'card', style: 'margin-top:18px' }, h('h2', {}, 'Using the API'),
    h('p', { class: 'muted small' }, 'Send the key in the Authorization header. Answers are JSON. 60 requests a minute per key.'),
    h('pre', { class: 'mono api-ref' }, `curl -H "Authorization: Bearer sbsk_…" ${base}/api/v1/tickets

GET  /api/v1/customers                    customers, with device and open-ticket counts
GET  /api/v1/devices?customer=ID          devices (online, last seen, open alerts…)
GET  /api/v1/tickets?status=all&customer=ID   open tickets (or all), newest first
GET  /api/v1/tickets/1042                 one ticket and its conversation
GET  /api/v1/alerts?customer=ID           open alerts
POST /api/v1/tickets                      { customerId, subject, body, priority, requesterName, requesterEmail }
POST /api/v1/tickets/1042/comments        { body, internal: true|false }        (POST needs a "read and open tickets" key)`)));
}
function apiKeyModal(res) {
  const err = h('div');
  const name = h('input', { type: 'text', placeholder: 'What will use it, e.g. Website contact form' });
  const scope = h('select', {}, h('option', { value: 'read' }, 'Read only'), h('option', { value: 'write' }, 'Read and open tickets'));
  openModal('New API key', err, h('div', { class: 'field' }, h('label', {}, 'Name'), name), h('div', { class: 'field' }, h('label', {}, 'It can'), scope),
    h('div', { class: 'row', style: 'justify-content:flex-end' }, h('button', { onclick: closeModal }, 'Cancel'), h('button', { class: 'primary', onclick: action(async () => {
      const k = await api('POST', '/api/api-keys', { name: name.value, scope: scope.value });
      closeModal(); await render();
      document.querySelector('.api-newkey')?.remove();
      const box = h('div', { class: 'okbox api-newkey', style: 'margin-bottom:14px' }, h('b', {}, `Copy the key for "${k.name}" now: it won\'t be shown again.`),
        h('div', { class: 'row', style: 'margin-top:8px;flex-wrap:nowrap' }, h('code', { class: 'mono', style: 'user-select:all;word-break:break-all;flex:1' }, k.key),
          h('button', { class: 'sm', onclick: () => { navigator.clipboard.writeText(k.key); toast('Copied'); } }, 'Copy')));
      document.querySelector('main')?.querySelector('.tablewrap')?.before(box);
    }, err) }, 'Make the key')));
  name.focus();
}

// ---------- Calendar feed (my tickets with a due time, in Outlook / Microsoft 365) ----------
async function calendarModal() {
  const st = await api('GET', '/api/me/calendar');
  const err = h('div'), out = h('div');
  const scope = h('select', { style: 'width:auto' }, h('option', { value: 'mine', selected: st.scope !== 'all' }, 'Tickets assigned to me'), h('option', { value: 'all', selected: st.scope === 'all' }, 'Every ticket (all technicians)'));
  const show = (url) => out.replaceChildren(h('div', { class: 'okbox' }, h('b', {}, 'Your private calendar address'), h('div', { class: 'sub', style: 'margin:4px 0' }, 'Anyone with it can see these tickets, so keep it to yourself.'),
    h('div', { class: 'row', style: 'flex-wrap:nowrap' }, h('code', { class: 'mono', style: 'user-select:all;word-break:break-all;flex:1' }, url), h('button', { class: 'sm', onclick: () => { navigator.clipboard.writeText(url); toast('Copied'); } }, 'Copy'))),
    h('ol', { style: 'padding-left:18px;line-height:1.7;margin-top:10px' },
      h('li', {}, 'Outlook on the web (Microsoft 365): Calendar → Add calendar → Subscribe from web → paste the address → Import.'),
      h('li', {}, 'Outlook on Windows (new Outlook): same steps. Classic Outlook: Add Calendar → From Internet.'),
      h('li', {}, 'Google Calendar: Other calendars + → From URL. iPhone: Settings → Calendar → Accounts → Add subscribed calendar.')),
    h('p', { class: 'sub' }, 'Each ticket with a Due time shows as a 1-hour event. Calendars check the address on their own schedule (Outlook: every few hours), so changes can take a while to appear.'));
  openModal('Calendar: tickets in Outlook', err,
    h('p', { class: 'muted small', style: 'margin-top:0' }, 'Tickets with a Due time, as events in your Microsoft 365 / Outlook calendar (or Google, Apple).'),
    h('div', { class: 'field' }, h('label', {}, 'Show'), scope),
    h('div', { class: 'row' },
      h('button', { class: 'primary', onclick: action(async () => { if (st.on && !confirm('Make a new address? The old one stops working, so you\'d subscribe again.')) return; const r = await api('POST', '/api/me/calendar', { scope: scope.value }); st.on = true; show(r.url.startsWith('/') ? location.origin + r.url : r.url); }, err) }, st.on ? 'Make a new address' : 'Get my calendar address'),
      st.on ? h('button', { onclick: action(async () => { if (!confirm('Turn the calendar off? The address stops working.')) return; await api('DELETE', '/api/me/calendar'); closeModal(); toast('Calendar off'); }, err) }, 'Turn off') : null),
    st.on ? h('p', { class: 'sub' }, `On since ${fmtDate(st.createdAt)}. For security the address is shown only when made: make a new one if you need it again.`) : null,
    out);
}
