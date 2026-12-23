/* The public support page: enter the 9-digit code, download SBS Quick Support, follow its progress. */
'use strict';
const $ = (id) => document.getElementById(id);
const input = $('code');
input.addEventListener('input', () => {
  const d = input.value.replace(/\D/g, '').slice(0, 9);
  input.value = d.replace(/(\d{3})(?=\d)/g, '$1 ');
});
let token = null;
$('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('err').classList.add('hidden');
  const code = input.value.replace(/\D/g, '');
  if (code.length !== 9) { $('err').textContent = 'The code has 9 digits.'; $('err').classList.remove('hidden'); return; }
  $('go').disabled = true;
  try {
    const res = await fetch('/api/support/join', { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: JSON.stringify({ code }) });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(d.error || 'Something went wrong. Try again.');
    token = d.token;
    $('who').textContent = `You are connecting with ${d.technician} from SBS (session ${d.code}).`;
    $('dl').href = d.download;
    $('step-code').classList.add('hidden');
    $('step-run').classList.remove('hidden');
    poll();
  } catch (err) {
    $('err').textContent = err.message.charAt(0).toUpperCase() + err.message.slice(1); $('err').classList.remove('hidden');
  } finally { $('go').disabled = false; }
});
$('dl').addEventListener('click', () => $('s1').classList.add('done'));
const TEXT = {
  joined: 'Waiting for SBS Quick Support to start…',
  waiting: 'Waiting for SBS Quick Support to start…',
  online: 'SBS Quick Support is running. Waiting for your technician to connect…',
  viewing: 'Connected. Your technician can see your screen. You can close this page.',
  ended: 'This support session has ended. Thank you!',
};
async function poll() {
  try {
    const d = await (await fetch(`/api/support/status/${encodeURIComponent(token)}`)).json();
    $('state-text').textContent = TEXT[d.state] || TEXT.waiting;
    $('state').classList.toggle('ok', d.state === 'online' || d.state === 'viewing');
    if (d.state === 'online' || d.state === 'viewing') { $('s1').classList.add('done'); $('s2').classList.add('done'); }
    if (d.state === 'viewing') $('s3').classList.add('done');
    if (d.state === 'ended') return;
  } catch { /* keep trying */ }
  setTimeout(poll, 3000);
}
