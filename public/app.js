const $ = (s, el = document) => el.querySelector(s);
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

async function api(url, opts = {}) {
  const r = await fetch(url, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    body: opts.body && typeof opts.body !== 'string' ? JSON.stringify(opts.body) : opts.body,
  });
  if (r.status === 401) {
    location.href = '/login.html';
    throw new Error('401');
  }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 2000);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast('Copied: ' + text);
}

// Rambler folders are stored as "rambler:<path>"
function fmtFolder(f) {
  return String(f).startsWith('rambler:') ? 'Rambler · ' + f.slice(8) : f;
}

function fmtDate(ms) {
  const d = new Date(ms);
  const today = new Date();
  return d.toDateString() === today.toDateString()
    ? d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'numeric', year: '2-digit' });
}

// ---------------- role ----------------
let ME = { admin: true };

// ---------------- tabs ----------------
const views = { mail: loadMail, otp: loadOtp, accounts: loadAccounts, account: loadAccount };
function show(view) {
  if (views[view] === undefined) view = 'mail';
  // Guard: account users can't open the admin Mailboxes tab, and vice versa.
  if (view === 'accounts' && !ME.admin) view = 'mail';
  if (view === 'account' && ME.admin) view = 'mail';
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.view === view));
  document.querySelectorAll('.view').forEach((v) => (v.hidden = v.id !== 'view-' + view));
  localStorage.setItem('view', view);
  views[view]();
}
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => show(t.dataset.view)));
$('#logout').onclick = async () => {
  await api('/api/logout', { method: 'POST' });
  location.href = '/login.html';
};

// ---------------- MAIL ----------------
let page = 1;
let currentId = null;
let searchTimer;

async function loadAccountFilter() {
  if (!ME.admin) return; // account users have a single mailbox, no filter
  const accs = await api('/api/accounts');
  const sel = $('#accountFilter');
  const cur = sel.value;
  sel.innerHTML =
    '<option value="">All mailboxes</option>' +
    accs.map((a) => `<option value="${a.id}">${esc(a.label)} (${a.count})</option>`).join('');
  sel.value = cur;
}

// On serverless hosts (Vercel) there's no background sync loop, so the open page
// asks the server to sync mailboxes that haven't been synced recently.
let staleSyncing = false;
async function staleSync() {
  if (staleSyncing) return;
  staleSyncing = true;
  try {
    const r = await api('/api/sync', { method: 'POST', body: { stale: true } });
    if (Object.values(r).some((x) => x.added)) loadMail(false);
  } catch {}
  staleSyncing = false;
}

async function loadMail(triggerSync = true) {
  if (triggerSync) staleSync();
  loadAccountFilter();
  const q = $('#search').value;
  const account = $('#accountFilter').value;
  const data = await api(`/api/messages?q=${encodeURIComponent(q)}&account=${account}&page=${page}`);
  const list = $('#mailList');
  if (!data.messages.length) {
    list.innerHTML = '<div class="empty">No messages. Add a mailbox in the Mailboxes tab.</div>';
  } else {
    list.innerHTML = data.messages
      .map(
        (m) => `
      <article class="mail-item ${m.seen ? '' : 'unread'} ${m.id === currentId ? 'active' : ''}" data-id="${m.id}">
        <div class="mi-top"><span class="from">${esc(m.from_addr)}</span><span class="date">${fmtDate(m.date)}</span></div>
        <div class="subject">${esc(m.subject)}</div>
        <div class="snippet">${esc(m.snippet)}</div>
        <div class="to">${String(m.folder).startsWith('rambler:') ? '<span class="src">Rambler</span> ' : ''}→ ${esc(m.to_addr)}</div>
      </article>`
      )
      .join('');
  }
  const pages = Math.max(1, Math.ceil(data.total / data.limit));
  $('#pageInfo').textContent = `${page} / ${pages} · ${data.total} messages`;
  $('#prev').disabled = page <= 1;
  $('#next').disabled = page >= pages;
}

$('#mailList').addEventListener('click', (e) => {
  const item = e.target.closest('.mail-item');
  if (item) openMessage(Number(item.dataset.id));
});

function findCodes(text) {
  const codes = new Set();
  for (const m of String(text).matchAll(/(?<![\w#])(\d{4,8}|[A-Z0-9]{6})(?![\w])/g)) {
    if (/\d/.test(m[1]) && !/^(19|20)\d\d$/.test(m[1])) codes.add(m[1]);
    if (codes.size >= 4) break;
  }
  return [...codes];
}

async function openMessage(id) {
  currentId = id;
  document.querySelectorAll('.mail-item').forEach((el) => {
    el.classList.toggle('active', Number(el.dataset.id) === id);
    if (Number(el.dataset.id) === id) el.classList.remove('unread');
  });
  const m = await api('/api/messages/' + id);
  const codes = findCodes((m.subject || '') + ' ' + (m.text || ''));
  const v = $('#mailView');
  v.classList.add('open');
  v.innerHTML = `
    <div class="mv-head">
      <button class="btn ghost back">‹ Back</button>
      <h2>${esc(m.subject)}</h2>
      <div class="meta"><b>From:</b> ${esc(m.from_addr)}</div>
      <div class="meta"><b>To:</b> ${esc(m.to_addr)}</div>
      <div class="meta"><b>Date:</b> ${new Date(m.date).toLocaleString('en-GB')} · <span class="tag">${esc(m.account)} · ${esc(fmtFolder(m.folder))}</span></div>
      ${codes.length ? `<div class="codes">Detected codes: ${codes.map((c) => `<button class="code-chip" data-code="${esc(c)}">${esc(c)}</button>`).join('')}</div>` : ''}
      <div class="row"><button class="btn ghost del">🗑 Delete from web</button></div>
    </div>
    <iframe class="mv-body" sandbox="allow-popups allow-popups-to-escape-sandbox" referrerpolicy="no-referrer"></iframe>`;
  const frame = $('.mv-body', v);
  const html = m.html
    ? m.html
    : `<pre style="white-space:pre-wrap;font:14px/1.5 system-ui,sans-serif">${esc(m.text)}</pre>`;
  frame.srcdoc = `<!doctype html><meta charset="utf-8"><base target="_blank"><style>body{margin:12px;font-family:system-ui,sans-serif;color:#111;background:#fff}img{max-width:100%;height:auto}</style>${html}`;
  $('.back', v).onclick = () => v.classList.remove('open');
  $('.del', v).onclick = async () => {
    if (!confirm('Delete this message from the web app? (It stays on the IMAP server.)')) return;
    await api('/api/messages/' + id, { method: 'DELETE' });
    v.innerHTML = '<div class="empty">Deleted</div>';
    v.classList.remove('open');
    loadMail();
  };
  v.querySelectorAll('.code-chip').forEach((b) => (b.onclick = () => copy(b.dataset.code)));
}

$('#search').addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => ((page = 1), loadMail()), 250);
});
$('#accountFilter').onchange = () => ((page = 1), loadMail());
$('#prev').onclick = () => (page--, loadMail());
$('#next').onclick = () => (page++, loadMail());
$('#syncBtn').onclick = async () => {
  const b = $('#syncBtn');
  b.disabled = true;
  b.textContent = '↻ Syncing…';
  try {
    const r = await api('/api/sync', { method: 'POST', body: {} });
    const added = Object.values(r).reduce((s, x) => s + (x.added || 0), 0);
    const errs = Object.values(r).filter((x) => x.error);
    toast(errs.length ? 'Error: ' + errs[0].error : `New messages: ${added}`);
    loadMail();
  } finally {
    b.disabled = false;
    b.textContent = '↻ Refresh';
  }
};

// ---------------- AUTHENTICATOR ----------------
let otpData = [];
let otpFetchedAt = 0;
let otpTimer;

async function loadOtp() {
  otpData = await api('/api/otp');
  otpFetchedAt = Date.now();
  renderOtp();
  clearInterval(otpTimer);
  otpTimer = setInterval(tickOtp, 250);
}

function renderOtp() {
  const q = $('#otpSearch').value.toLowerCase();
  const items = otpData.filter((o) => (o.issuer + ' ' + o.name).toLowerCase().includes(q));
  $('#otpList').innerHTML = items.length
    ? items
        .map(
          (o) => `
    <article class="otp-card" data-id="${o.id}">
      <div class="otp-info">
        <div class="issuer">${esc(o.issuer || '—')}</div>
        <div class="acc">${esc(o.name)}</div>
      </div>
      <button class="otp-code" data-code="${esc(o.code)}" title="Click to copy">${fmtCode(o.code)}</button>
      <div class="otp-foot">
        <svg class="ring" viewBox="0 0 36 36"><circle cx="18" cy="18" r="15" class="bg"/><circle cx="18" cy="18" r="15" class="fg"/></svg>
        <span class="secs"></span>
        <span class="next">next: ${esc(o.next)}</span>
        <span class="spacer"></span>
        <button class="icon edit" title="Rename">✏️</button>
        <button class="icon secret" title="Show secret">👁</button>
        <button class="icon del" title="Delete">🗑</button>
      </div>
    </article>`
        )
        .join('')
    : '<div class="empty">No 2FA accounts yet. Click “+ Add”.</div>';
  tickOtp();
}

function fmtCode(c) {
  return c.length === 6 ? c.slice(0, 3) + ' ' + c.slice(3) : c;
}

function tickOtp() {
  if ($('#view-otp').hidden) return clearInterval(otpTimer);
  const elapsed = (Date.now() - otpFetchedAt) / 1000;
  let needRefresh = false;
  for (const o of otpData) {
    const card = document.querySelector(`.otp-card[data-id="${o.id}"]`);
    const left = o.remaining - elapsed;
    if (left <= 0) needRefresh = true;
    if (!card) continue;
    const frac = Math.max(0, left) / o.period;
    const fg = $('.fg', card);
    fg.style.strokeDashoffset = String(94.25 * (1 - frac));
    card.classList.toggle('expiring', left <= 5);
    $('.secs', card).textContent = Math.max(0, Math.ceil(left)) + ' s';
  }
  if (needRefresh && Date.now() - otpFetchedAt > 1000) loadOtp();
}

$('#otpSearch').addEventListener('input', renderOtp);
$('#otpAddBtn').onclick = () => {
  $('#otpForm').hidden = false;
  $('#otpForm').issuer.focus();
};
$('#otpCancel').onclick = () => {
  $('#otpForm').reset();
  $('#otpForm').hidden = true;
};
$('#otpForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#otpErr').textContent = '';
  try {
    await api('/api/otp', { method: 'POST', body: Object.fromEntries(new FormData(e.target)) });
    e.target.reset();
    e.target.hidden = true;
    toast('Saved');
    loadOtp();
  } catch (err) {
    $('#otpErr').textContent = err.message;
  }
});

$('#otpList').addEventListener('click', async (e) => {
  const card = e.target.closest('.otp-card');
  if (!card) return;
  const id = card.dataset.id;
  const o = otpData.find((x) => String(x.id) === id);
  if (e.target.closest('.otp-code')) return copy(o.code);
  if (e.target.closest('.del')) {
    if (!confirm(`Delete ${o.issuer} – ${o.name}? Without the secret you won't be able to log in!`)) return;
    await api('/api/otp/' + id, { method: 'DELETE' });
    return loadOtp();
  }
  if (e.target.closest('.edit')) {
    const issuer = prompt('Service', o.issuer);
    if (issuer === null) return;
    const name = prompt('Account name', o.name);
    if (name === null) return;
    await api('/api/otp/' + id, { method: 'PATCH', body: { issuer, name } });
    return loadOtp();
  }
  if (e.target.closest('.secret')) {
    const { secret } = await api(`/api/otp/${id}/secret`);
    if (confirm(`Secret for ${o.name}:\n\n${secret}\n\nCopy it?`)) copy(secret);
  }
});

// ---------------- ACCOUNTS (admin) ----------------
let accData = [];

function accStatus(a) {
  const parts = [];
  if (!a.enabled) parts.push('<span class="tag">disabled</span>');
  if (a.has_login) parts.push('<span class="tag" title="Can log into the web app">🔑</span>');
  if (a.otp_count) parts.push(`<span class="tag" title="2FA entries">🔐 ${a.otp_count}</span>`);
  if (a.last_error && !a.expired) parts.push(`<span class="tag bad" title="${esc(a.last_error)}">⚠ mail</span>`);
  if (a.rambler_last_error) parts.push(`<span class="tag bad" title="${esc(a.rambler_last_error)}">⚠ Rambler</span>`);
  return parts.join(' ');
}

async function loadAccounts() {
  accData = await api('/api/accounts');
  const failing = accData.filter((a) => (a.last_error && !a.expired) || a.rambler_last_error).length;
  $('#accCount').textContent = accData.length
    ? `${accData.length} account${accData.length === 1 ? '' : 's'}` + (failing ? ` · ${failing} with errors` : '')
    : '';
  $('#accClear').hidden = accData.length === 0;
  renderAccounts();
}

function renderAccounts() {
  const q = ($('#accSearch').value || '').toLowerCase();
  const rows = accData.filter((a) => (a.username + ' ' + a.rambler_email).toLowerCase().includes(q));
  if (!accData.length) {
    $('#accList').innerHTML = '<div class="empty">No accounts yet.</div>';
    return;
  }
  $('#accList').innerHTML = `
    <div class="table-wrap"><table class="acc-table">
      <thead><tr>
        <th>My email</th><th>Rambler email</th><th>Email disappears at</th>
        <th class="num">Mail</th><th>Status</th><th></th>
      </tr></thead>
      <tbody>${rows
        .map(
          (a) => `
        <tr data-id="${a.id}" class="${a.enabled ? '' : 'off'}">
          <td class="mono">${a.expired ? '<span class="muted">— expired —</span>' : esc(a.username)}</td>
          <td class="mono">${a.rambler_email ? esc(a.rambler_email) : '<span class="muted">—</span>'}</td>
          <td><input class="expires ${a.expired ? 'is-expired' : ''}" value="${esc(a.expires_text)}"
                placeholder="1.12.2026 23:35:18" title="Type the time and press Enter (empty = never)" /></td>
          <td class="num">${a.count}</td>
          <td>${accStatus(a)}</td>
          <td>
            <select class="act" aria-label="Actions">
              <option value="">Actions…</option>
              <option value="sync">↻ Sync now</option>
              <option value="rambler">Set Rambler email / password</option>
              <option value="showrambler">Show stored Rambler login</option>
              <option value="weblogin">Set web login password</option>
              <option value="gamepw">Game password</option>
              <option value="pass">Change mail (IMAP) password</option>
              <option value="toggle">${a.enabled ? 'Disable' : 'Enable'}</option>
              <option value="del">Delete</option>
            </select>
          </td>
        </tr>`
        )
        .join('')}</tbody>
    </table></div>
    ${rows.length ? '' : '<div class="empty">No account matches.</div>'}`;
}

$('#accSearch').addEventListener('input', renderAccounts);

// Expiry time: save on Enter or when leaving the field.
async function saveExpiry(input) {
  const id = input.closest('tr').dataset.id;
  const a = accData.find((x) => String(x.id) === id);
  const value = input.value.trim();
  if (a && value === a.expires_text) return;
  try {
    const updated = await api('/api/accounts/' + id, { method: 'PATCH', body: { expires: value } });
    Object.assign(a, updated);
    toast(value ? 'Saved: ' + updated.expires_text : 'Expiry cleared');
    renderAccounts();
  } catch (err) {
    input.classList.add('invalid');
    toast('Error: ' + err.message);
  }
}
$('#accList').addEventListener('keydown', (e) => {
  if (e.target.classList.contains('expires') && e.key === 'Enter') {
    e.preventDefault();
    e.target.blur();
  }
});
$('#accList').addEventListener('focusout', (e) => {
  if (e.target.classList.contains('expires')) saveExpiry(e.target);
});
$('#accList').addEventListener('input', (e) => {
  if (e.target.classList.contains('expires')) e.target.classList.remove('invalid');
});

$('#accList').addEventListener('change', async (e) => {
  if (!e.target.classList.contains('act')) return;
  const action = e.target.value;
  e.target.value = '';
  const id = e.target.closest('tr').dataset.id;
  const a = accData.find((x) => String(x.id) === id);
  const patch = (body) => api('/api/accounts/' + id, { method: 'PATCH', body });
  try {
    if (action === 'sync') {
      toast('Syncing…');
      const r = await api('/api/sync', { method: 'POST', body: { id } });
      toast(r[id].error ? 'Error: ' + r[id].error : `New messages: ${r[id].added}`);
    } else if (action === 'rambler') {
      const rambler_email = prompt('Rambler email:', a.rambler_email || '');
      if (rambler_email === null) return;
      const rambler_password = prompt('Rambler password (leave empty to keep the current one):', '');
      if (rambler_password === null) return;
      await patch(rambler_password ? { rambler_email, rambler_password } : { rambler_email });
      toast('Rambler saved');
    } else if (action === 'showrambler') {
      const r = await api(`/api/accounts/${id}/rambler-password`);
      const pw = r.rambler_password || '';
      const shown = pw ? JSON.stringify(pw) : '(not set)';
      const hint = pw && pw !== pw.trim() ? '\n\n⚠ The password has spaces at the start or end.' : '';
      if (confirm(`Stored Rambler login:\n\nEmail: ${a.rambler_email || '(not set)'}\nPassword: ${shown}${hint}\n\nCopy the password?`) && pw) copy(pw);
      return;
    } else if (action === 'weblogin') {
      const web_password = prompt("Web login password for this account.\nThe account logs in with its email (or Rambler email) + this password.\nLeave empty and confirm to remove its web login.");
      if (web_password === null) return;
      await patch({ web_password });
      toast(web_password ? 'Web login set' : 'Web login removed');
    } else if (action === 'gamepw') {
      const cur = await api(`/api/accounts/${id}/game-password`);
      const game_password = prompt('Game password (shown to this account):', cur.game_password || '');
      if (game_password === null) return;
      await patch({ game_password });
      toast('Game password saved');
    } else if (action === 'pass') {
      const password = prompt('New mail (IMAP) password for ' + a.username);
      if (!password) return;
      await patch({ password });
      toast('Mail password changed');
    } else if (action === 'toggle') {
      await patch({ enabled: !a.enabled });
    } else if (action === 'del') {
      if (!confirm('Delete this account and all its downloaded messages from the web app?')) return;
      await api('/api/accounts/' + id, { method: 'DELETE' });
    } else return;
  } catch (err) {
    toast('Error: ' + err.message);
  }
  loadAccounts();
});

$('#accClear').onclick = async () => {
  if (!confirm('Remove ALL mailboxes and their downloaded messages? This cannot be undone.')) return;
  try {
    const r = await api('/api/accounts', { method: 'DELETE' });
    toast(`Removed ${r.removed} mailboxes`);
  } catch (e) {
    toast('Error: ' + e.message);
  }
  loadAccounts();
};

$('#accForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = Object.fromEntries(new FormData(f));
  body.secure = f.secure.checked;
  $('#accMsg').textContent = 'Connecting and syncing…';
  $('#accMsg').className = '';
  try {
    const r = await api('/api/accounts', { method: 'POST', body });
    if (r.result?.error) {
      $('#accMsg').textContent = 'Saved, but connection failed: ' + r.result.error;
      $('#accMsg').className = 'error';
    } else {
      $('#accMsg').textContent = `Done, fetched ${r.result?.added ?? 0} messages.`;
      f.reset();
    }
  } catch (err) {
    $('#accMsg').textContent = err.message;
    $('#accMsg').className = 'error';
  }
  loadAccounts();
});

// Suggest the default port when SSL is toggled (993 = implicit TLS, 143 = plaintext/STARTTLS)
function bindPortToggle(secureEl, portEl) {
  secureEl.addEventListener('change', () => {
    const v = portEl.value.trim();
    if (secureEl.checked && (v === '' || v === '143')) portEl.value = '993';
    if (!secureEl.checked && (v === '' || v === '993')) portEl.value = '143';
  });
}
bindPortToggle($('#impSecure'), $('#impPort'));
bindPortToggle($('#accForm').secure, $('#accForm').port);

$('#impBtn').onclick = async () => {
  const csv = $('#impCsv').value.trim();
  const host = $('#impHost').value.trim();
  if (!csv) return;
  if (!host) return (($('#impMsg').textContent = 'Fill in the IMAP server first'), ($('#impMsg').className = 'error'));
  $('#impMsg').className = '';
  $('#impMsg').textContent = 'Importing…';
  $('#impBtn').disabled = true;
  try {
    const r = await api('/api/accounts/import', {
      method: 'POST',
      body: {
        csv,
        host,
        port: Number($('#impPort').value) || 993,
        secure: $('#impSecure').checked,
        folders: $('#impFolders').value.trim() || 'INBOX',
      },
    });
    $('#impMsg').textContent =
      `Imported ${r.added} new, updated ${r.updated}, skipped ${r.skipped}` +
      (r.errors.length ? ` · ${r.errors.length} errors (${r.errors[0]})` : '') +
      '. Mail will be fetched by the next sync.';
    if (r.added || r.updated) $('#impCsv').value = '';
    loadAccounts();
  } catch (err) {
    $('#impMsg').textContent = 'Error: ' + err.message;
    $('#impMsg').className = 'error';
  }
  $('#impBtn').disabled = false;
};

// ---------------- MY ACCOUNT (account users) ----------------
async function loadAccount() {
  const me = await api('/api/me');
  $('#emailRow').hidden = !me.email;
  $('#myEmail').textContent = me.email || '';
  $('#expiresRow').hidden = !me.expires_text || me.expired;
  $('#myExpires').textContent = me.expires_text || '';
  $('#ramblerRow').hidden = !me.rambler_email;
  $('#myRambler').textContent = me.rambler_email || '';
  $('#ramblerPwRow').hidden = !me.has_rambler_password;
  $('#gamePwRow').hidden = !me.has_game_password;
  for (const k of ['GamePw', 'RamblerPw']) {
    $('#my' + k).textContent = '••••••••';
    $('#reveal' + k).hidden = false;
    $('#copy' + k).hidden = true;
  }
}
$('#copyEmail').onclick = () => copy($('#myEmail').textContent);
$('#copyRambler').onclick = () => copy($('#myRambler').textContent);
function bindReveal(key, url, field) {
  $('#reveal' + key).onclick = async () => {
    const r = await api(url(ME.account_id));
    $('#my' + key).textContent = r[field] || '(not set)';
    $('#reveal' + key).hidden = true;
    $('#copy' + key).hidden = !r[field];
    $('#copy' + key).onclick = () => copy(r[field]);
  };
}
bindReveal('GamePw', (id) => `/api/accounts/${id}/game-password`, 'game_password');
bindReveal('RamblerPw', (id) => `/api/accounts/${id}/rambler-password`, 'rambler_password');

// auto-refresh mail
setInterval(() => {
  if (!$('#view-mail').hidden) loadMail();
}, 30000);

// ---------------- init (role-aware) ----------------
(async () => {
  try {
    ME = await api('/api/me');
  } catch {
    ME = { admin: true };
  }
  document.querySelectorAll('.admin-only').forEach((el) => (el.hidden = !ME.admin));
  document.querySelectorAll('.account-only').forEach((el) => (el.hidden = ME.admin));
  // Account users have one mailbox -> no mailbox filter in the Mail toolbar.
  $('#accountFilter').hidden = !ME.admin;
  $('#whoami').textContent = ME.admin ? 'admin' : ME.username || '';
  show(localStorage.getItem('view') || 'mail');
})();
