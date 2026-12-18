/* SHADOWTRACE front end */
const $ = id => document.getElementById(id);
const MODES = {
  email:    {icon:'fa-envelope', ph:'name@example.com',   inputmode:'email', unit:['account found','accounts found'],   hint:'We check which services have an account registered to this address.'},
  username: {icon:'fa-at',       ph:'johndoe',            inputmode:'text',  unit:['profile found','profiles found'],   hint:'Letters, numbers, dots, dashes and underscores. No @ needed.'},
  domain:   {icon:'fa-globe',    ph:'example.com',        inputmode:'url',   unit:['record found','records found'],     hint:'Just the domain. Protocols and paths are stripped for you.'},
  phone:    {icon:'fa-phone',    ph:'+91 98765 43210',    inputmode:'tel',   unit:['account found','accounts found'],   hint:'Country code is required. Start with + (e.g. +91 for India).'},
};
const MODE_ORDER = ['email','username','domain','phone'];
const PRIMARY_ICON = [[/e-?mail/i,'fa-envelope'],[/name/i,'fa-id-card'],[/user|login|handle|nick/i,'fa-at'],[/phone|mobile/i,'fa-phone']];

let mode = 'email', jobId = null, es = null, timer = null, t0 = 0;
let cards = [], summary = null, groups = new Map(), counted = 0, targetShown = '';
let breaches = [], breachPage = 0, breachReport = null;
let scanHistory = [];
try { scanHistory = JSON.parse(localStorage.getItem('st_history') || '[]'); } catch {}

const targetIn = $('target'), runBtn = $('runBtn'), errMsg = $('errMsg');

/* ── helpers ── */
function el(tag, cls, html) { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
function esc(s) { const d = document.createElement('div'); d.textContent = s == null ? '' : String(s); return d.innerHTML; }
function safeUrl(u) { try { const p = new URL(u); return p.protocol === 'http:' || p.protocol === 'https:'; } catch { return false; } }
function pretty(k) { return String(k).replace(/_/g, ' '); }
function hue(s) { let h = 0; for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h % 6; }

/* ── mode ── */
function setMode(m) {
  if (runBtn.disabled || !MODES[m]) return;
  const prev = mode; mode = m;
  if (prev !== m) { resetUI(); $('emptyState').classList.add('show'); $('emptyTitle').textContent = 'How it works'; $('emptyText').textContent = 'Three simple steps.'; $('steps').style.display = ''; }
  document.querySelectorAll('.tab').forEach(t => {
    const on = t.dataset.mode === m; t.classList.toggle('active', on); t.setAttribute('aria-selected', on);
  });
  const c = MODES[m];
  targetIn.placeholder = c.ph; targetIn.inputMode = c.inputmode;
  $('iicon').className = 'fas ' + c.icon;
  if (prev !== m) targetIn.value = m === 'phone' ? '+' : '';
  $('phoneConsentRow').hidden = m !== 'phone';
  if (prev !== m) $('phoneConsent').checked = false;
  setHint(c.hint);
  clearErr();
}
function setHint(t, warn) { $('hintTxt').textContent = t; $('hint').classList.toggle('warn', !!warn); }
document.querySelectorAll('.tab').forEach(t => t.addEventListener('click', () => setMode(t.dataset.mode)));

targetIn.addEventListener('input', () => {
  clearErr();
  if (mode === 'phone') {
    $('phoneConsent').checked = false;
    const v = targetIn.value.trim();
    if (v && !v.startsWith('+')) setHint('Add the country code with + in front, e.g. +91…', true);
    else setHint(MODES.phone.hint);
  }
});
targetIn.addEventListener('keydown', e => {
  if (e.key === 'Enter') runBtn.click();
  if (e.key === 'Escape') { targetIn.value = mode === 'phone' ? '+' : ''; $('phoneConsent').checked = false; clearErr(); }
});
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); targetIn.focus(); }
  if (e.altKey && /^[1-4]$/.test(e.key)) { e.preventDefault(); setMode(MODE_ORDER[+e.key - 1]); targetIn.focus(); }
  if (e.key === 'Escape') {
    document.querySelectorAll('.modal-bg.show').forEach(m => m.classList.remove('show'));
    closeMob(); document.body.style.overflow = '';
  }
});

/* ── scan flow ── */
runBtn.addEventListener('click', async () => {
  const target = targetIn.value.trim();
  if (!target || target === '+') { showErr(mode === 'phone' ? 'Enter a number with its country code, e.g. +91 98765 43210' : 'Enter a target to scan'); return; }
  if (mode === 'phone' && !target.startsWith('+')) { showErr('Country code is required. Start with + (e.g. +91 98765 43210)'); return; }
  if (mode === 'phone' && !$('phoneConsent').checked) { showErr('Confirm you have permission to scan this number.'); return; }
  const phone_consent = mode === 'phone' && $('phoneConsent').checked;
  resetUI(); targetShown = target;
  $('phoneConsent').checked = false;
  setBusy(true); showProgress('Starting');
  try {
    const res = await fetch('/start', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({mode, target, phone_consent})});
    const data = await res.json();
    if (data.status === 'error') throw new Error(data.message);
    jobId = data.job_id; saveHistory(mode, target);
    if (data.status === 'queued') { hideProgress(); $('queueCard').classList.add('show'); $('queuePos').textContent = data.queue_position; pollQueue(); }
    else startStream();
  } catch (err) { hideProgress(); showErr(err.message || 'Server error'); setBusy(false); }
});

async function pollQueue() {
  if (!jobId) return;
  try {
    const d = await (await fetch(`/queue-status/${jobId}`)).json();
    if (d.status === 'started') { $('queueCard').classList.remove('show'); showProgress('Starting'); startStream(); }
    else if (d.status === 'queued') { $('queuePos').textContent = d.queue_position; setTimeout(pollQueue, 2000); }
    else throw new Error(d.message || 'Job lost');
  } catch (e) { $('queueCard').classList.remove('show'); showErr('Queue check failed. Please try again.'); setBusy(false); }
}

function startStream() {
  es = new EventSource(`/stream/${jobId}`);
  es.onmessage = e => {
    if (e.data === '__DONE__') { es.close(); finish(); return; }
    let m; try { m = JSON.parse(e.data); } catch { return; }
    if (m.type === 'card') addCard(m);
    else if (m.type === 'status') setStatus(m.text, m.pct);
    else if (m.type === 'breaches') setBreaches(m);
    else if (m.type === 'summary') { summary = m; updateHead(); }
  };
  es.onerror = () => {
    es.close();
    if (cards.length || breachReport) { finish(true); } else { hideProgress(); showErr('Connection lost during the scan. Try again.'); setBusy(false); }
  };
}

function finish(partial) {
  hideProgress(); setBusy(false);
  $('results').classList.add('show');
  $('emptyState').classList.remove('show');
  updateHead(); updateFilter();
  $('exportBtn').disabled = false;
  $('copyBtn').disabled = !cards.length && !breachReport;
  if (partial) { const w = $('resWarn'); w.textContent = 'The connection dropped before the scan finished, so this list may be incomplete.'; w.classList.add('show'); }
  if (!counted && !cards.length && !breachReport) showEmpty();
  $('results').scrollIntoView({behavior: 'smooth', block: 'start'});
}

function showEmpty() {
  $('emptyState').classList.add('show');
  $('emptyTitle').textContent = 'Nothing found';
  $('emptyText').textContent = 'No public matches for this target. That is usually good news.';
  $('steps').style.display = 'none';
}

function setBreaches(message) {
  breaches = Array.isArray(message.items) ? message.items : []; breachPage = 0;
  const section = $('breachResource'), wrap = $('breachTableWrap'), source = $('breachSource');
  const phone = message.provider === 'LeakCheck';
  const fields = Array.isArray(message.fields) ? message.fields : [];
  const found = Number.isSafeInteger(message.found) && message.found >= 0 ? message.found : 0;
  breachReport = {provider: phone ? 'LeakCheck' : 'XposedOrNot', found: phone ? message.found : breaches.length,
                  fields, sources: breaches, error: message.error || ''};
  section.hidden = false;
  if (phone) $('groups').before(section); else $('groups').after(section);
  section.classList.toggle('phone-breach', phone);
  section.dataset.state = message.error ? 'unavailable' : (phone ? found : breaches.length) > 0 ? 'exposed' : 'clear';
  source.textContent = phone ? 'Powered by LeakCheck' : 'XposedOrNot';
  source.href = phone ? 'https://leakcheck.io/' : 'https://xposedornot.com/';
  $('breachExposure').hidden = !phone || !!message.error || found === 0;
  $('results').classList.add('show'); $('emptyState').classList.remove('show');
  if (message.error) {
    $('breachTitle').textContent = 'Breach check unavailable';
    $('breachSummary').textContent = message.error; wrap.hidden = true; $('breachNav').hidden = true; return;
  }
  if (phone) {
    $('breachTitle').textContent = found > 0 ? 'Phone number found in breach records' : 'No known breaches found';
    $('breachSummary').textContent = found > 0
      ? 'LeakCheck found matching records. Multiple records can come from the same breach source.'
      : 'LeakCheck returned no matches for this number. This does not guarantee your data is safe.';
    $('breachRecordCount').textContent = found.toLocaleString();
    $('breachSourceCount').textContent = breaches.length.toLocaleString();
    const list = $('breachFields'); list.replaceChildren();
    if (fields.length) {
      fields.forEach(field => {
        const chip = el('span', 'breach-field' + (/password/i.test(field) ? ' sensitive' : ''));
        chip.textContent = String(field); list.appendChild(chip);
      });
    } else {
      const empty = el('span', 'breach-field'); empty.textContent = 'Data categories not provided'; list.appendChild(empty);
    }
    if (found > 0 && !breaches.length) $('breachSummary').textContent += ' No individual breach sources were provided.';
  } else {
    $('breachTitle').textContent = breaches.length ? `Breached in ${breaches.length} known incident${breaches.length === 1 ? '' : 's'}` : 'No known breaches found';
    $('breachSummary').textContent = breaches.length ? 'Platforms associated with this email in public breach records.' : 'XposedOrNot did not return any known breach exposure for this email.';
  }
  wrap.hidden = !breaches.length;
  renderBreachPage();
}

function renderBreachPage() {
  const pageSize = 10, pages = Math.max(1, Math.ceil(breaches.length / pageSize));
  breachPage = Math.min(Math.max(0, breachPage), pages - 1);
  const phone = breachReport && breachReport.provider === 'LeakCheck';
  const rows = $('breachRows'); rows.replaceChildren();
  const cell = (row, text, cls) => { const td = el('td', cls || ''); td.textContent = text; row.appendChild(td); return td; };
  for (const b of breaches.slice(breachPage * pageSize, (breachPage + 1) * pageSize)) {
    const row = el('tr'), platform = cell(row, '');
    if (phone && b.url && safeUrl(b.url)) {
      const link = el('a', 'breach-platform-link');
      link.href = b.url; link.target = '_blank'; link.rel = 'noopener noreferrer';
      link.textContent = b.name; link.appendChild(el('i', 'fas fa-arrow-up-right-from-square'));
      platform.appendChild(link);
    } else {
      const name = el('strong'); name.textContent = b.name; platform.appendChild(name);
      if (phone) { const note = el('small'); note.textContent = 'Website not specified'; platform.appendChild(note); }
    }
    if (!phone) {
      if (b.industry) { const note = el('small'); note.textContent = b.industry; platform.appendChild(note); }
      cell(row, b.domain || '—', 'email-breach-only');
    }
    cell(row, phone ? formatBreachDate(b.date) : b.date || '—');
    if (!phone) cell(row, b.data || '—', 'email-breach-only');
    rows.appendChild(row);
  }
  $('breachNav').hidden = breaches.length <= pageSize;
  $('breachPage').textContent = `Page ${breachPage + 1} of ${pages}`;
  $('breachPrev').disabled = breachPage === 0; $('breachNext').disabled = breachPage === pages - 1;
}
function formatBreachDate(date) {
  if (!date) return 'Date not reported';
  const match = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/.exec(date);
  if (!match) return date;
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const month = months[Number(match[2]) - 1];
  return month ? (match[3] ? `${Number(match[3])} ` : '') + month + ' ' + match[1] : date;
}

$('breachPrev').addEventListener('click', () => { breachPage--; renderBreachPage(); });
$('breachNext').addEventListener('click', () => { breachPage++; renderBreachPage(); });

/* ── rendering ── */
function ensureGroup(name) {
  name = name || 'Results';
  if (groups.has(name)) return groups.get(name);
  const g = el('div', 'group'); g.appendChild(el('div', 'group-title', esc(name)));
  const rows = el('div', 'rows'); g.appendChild(rows);
  $('groups').appendChild(g); groups.set(name, rows); return rows;
}

function avatarEl(c) {
  if (c.kind !== 'account') { const a = el('div', 'av ic'); a.innerHTML = `<i class="fas ${esc(c.icon || 'fa-circle-info')}"></i>`; return a; }
  const a = el('div', 'av a' + hue(c.title)); a.textContent = (c.title.trim()[0] || '?').toUpperCase();
  if (c.avatar) { const im = new Image(); im.referrerPolicy = 'no-referrer'; im.loading = 'lazy'; im.alt = ''; im.onerror = () => im.remove(); im.src = c.avatar; a.appendChild(im); }
  return a;
}

function valueHtml(v) {
  if (safeUrl(v)) { let t = v; try { const u = new URL(v); t = u.host + (u.pathname === '/' ? '' : u.pathname); } catch {} return `<a href="${esc(v)}" target="_blank" rel="noopener noreferrer">${esc(t)}</a>`; }
  return esc(v);
}

function linksHtml(links) {
  return links && links.length ? `<div class="linkchips">${links.filter(l => safeUrl(l.url)).map(l => `<a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} <i class="fas fa-arrow-up-right-from-square"></i></a>`).join('')}</div>` : '';
}

function actionsEl(c) {
  const a = el('div', 'ract');
  if (safeUrl(c.url)) { const o = el('a', 'ibtn2', '<i class="fas fa-arrow-up-right-from-square"></i>'); o.href = c.url; o.target = '_blank'; o.rel = 'noopener noreferrer'; o.title = 'Open'; o.setAttribute('aria-label', 'Open'); a.appendChild(o); }
  const b = el('button', 'ibtn2', '<i class="fas fa-copy"></i>'); b.title = 'Copy'; b.setAttribute('aria-label', 'Copy');
  b.addEventListener('click', ev => { ev.stopPropagation(); copyText(c.copy || c.title); }); a.appendChild(b);
  return a;
}

function accountRow(c) {
  const row = el('div', 'row t-ok'); row.appendChild(avatarEl(c));
  const main = el('div'); main.appendChild(el('div', 'name', `${esc(c.title)}<span class="tagc">${esc((c.tag || '').toUpperCase())}</span>`));
  const subs = el('div', 'subs'), chips = el('div', 'chips');
  for (const f of c.fields) {
    const p = PRIMARY_ICON.find(([re]) => re.test(f.k));
    if (p || safeUrl(f.v)) {
      const ic = (safeUrl(f.v) ? 'fa-link' : p[1]);
      subs.appendChild(el('div', 'sub', `<i class="fas ${ic}"></i><span class="k">${esc(pretty(f.k))}</span><span class="v">${valueHtml(f.v)}</span>`));
    } else chips.appendChild(el('span', 'chip', `<b>${esc(pretty(f.k))}</b>${esc(f.v)}`));
  }
  if (subs.children.length) main.appendChild(subs);
  if (chips.children.length) main.appendChild(chips);
  row.appendChild(main); row.appendChild(actionsEl(c)); return row;
}

function infoRow(c) {
  const row = el('div', 'row info' + (c.tone ? ' t-' + c.tone : ''));
  row.appendChild(el('div', 'name', `<i class="fas ${esc(c.icon || 'fa-circle-info')}"></i>${esc(c.title)}`));
  const main = el('div');
  if (c.body) main.appendChild(el('p', 'body-txt', esc(c.body)));
  if (c.fields.length) {
    const kv = el('dl', 'kv');
    for (const f of c.fields) {
      if (f.k) { kv.appendChild(el('dt', '', esc(f.k))); kv.appendChild(el('dd', '', valueHtml(f.v))); }
      else kv.appendChild(el('dd', 'full', valueHtml(f.v)));
    }
    main.appendChild(kv);
  }
  if (c.links && c.links.length) main.insertAdjacentHTML('beforeend', linksHtml(c.links));
  row.appendChild(main);
  if (c.copy && !c.links.length) row.appendChild(actionsEl(c)); else row.appendChild(el('div'));
  return row;
}

function addCard(c) {
  cards.push(c); if (c.count) { counted++; }
  const row = c.kind === 'account' ? accountRow(c) : infoRow(c);
  row.dataset.search = (c.title + ' ' + c.body + ' ' + c.fields.map(f => f.k + ' ' + f.v).join(' ')).toLowerCase();
  row.style.animationDelay = Math.min(cards.length * 40, 400) + 'ms';
  ensureGroup(c.group).appendChild(row);
  $('results').classList.add('show'); $('emptyState').classList.remove('show');
  updateHead();
}

function updateHead() {
  const n = summary && summary.found != null ? summary.found : counted;
  const num = $('resNum'); num.textContent = n; num.classList.toggle('zero', n === 0);
  const u = MODES[mode].unit[n === 1 ? 0 : 1];
  $('resLabel').innerHTML = `${esc(u)} for <b>${esc(targetShown)}</b>`;
  if (!summary) { $('resMeta').textContent = ''; return; }
  const parts = [];
  if (summary.checked != null) parts.push(`${summary.checked} platforms checked`);
  if (summary.failed) parts.push(`${summary.failed} unreachable`);
  if (summary.elapsed != null) parts.push(`${summary.elapsed}s`);
  $('resMeta').textContent = parts.join('  ·  ');
  if (summary.failed && summary.failed > (summary.checked || 0) && summary.failed > 20) {
    const w = $('resWarn'); w.textContent = 'Most platforms could not be reached from the server, so this count is probably too low. Try again in a minute.'; w.classList.add('show');
  }
}

function updateFilter() { $('filterRow').classList.toggle('show', document.querySelectorAll('#groups .row').length > 8); }
function filterResults() {
  const q = $('filterInput').value.toLowerCase();
  document.querySelectorAll('#groups .row').forEach(r => r.style.display = r.dataset.search.includes(q) ? '' : 'none');
  groups.forEach(rows => { const any = [...rows.children].some(r => r.style.display !== 'none'); rows.parentElement.style.display = any ? '' : 'none'; });
}

/* ── progress ── */
function showProgress(label) {
  t0 = Date.now(); $('prog').classList.add('show'); $('progLabel').textContent = label;
  $('progTrack').classList.remove('det'); $('progFill').style.width = '';
  clearInterval(timer); timer = setInterval(() => { $('progTime').textContent = Math.floor((Date.now() - t0) / 1000) + 's'; }, 500);
}
function hideProgress() { clearInterval(timer); $('prog').classList.remove('show'); }
function setStatus(text, pct) {
  $('progLabel').textContent = String(text || '').replace(/\s*·\s*\d+s$/, '');
  if (pct != null) { $('progTrack').classList.add('det'); $('progFill').style.width = pct + '%'; }
}
function setBusy(b) { runBtn.disabled = b; document.querySelectorAll('.tab').forEach(t => t.disabled = b); targetIn.disabled = b; $('phoneConsent').disabled = b; $('runLbl').textContent = b ? 'Scanning' : 'Scan'; }

/* ── output actions ── */
function copyList() {
  const lines = cards.map(c => c.copy || [c.title, ...c.fields.map(f => `${f.k}: ${f.v}`)].join('\n'));
  if (breachReport) {
    const b = breachReport;
    lines.push(b.provider + ' breach check: ' + (b.error || (b.found + (b.provider === 'LeakCheck' ? ' matching records' : ' listed incidents'))));
    if (b.fields.length) lines.push('Combined exposed data categories: ' + b.fields.join(', '));
    for (const source of b.sources) lines.push([source.name, source.date || 'Date not reported', source.url || source.domain].filter(Boolean).join(' | '));
  }
  if (lines.length) copyText(lines.join('\n'));
}
function exportResults() {
  const data = {mode, target: targetShown, scanned_at: new Date().toISOString(), summary, results: cards.map(({type, ...r}) => r), breaches, breach_report: breachReport};
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'}));
  a.download = `shadowtrace_${mode}_${Date.now()}.json`; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); showToast('Exported as JSON');
}

/* ── history ── */
function saveHistory(m, t) {
  scanHistory = scanHistory.filter(x => !(x.m === m && x.t === t)); scanHistory.unshift({m, t}); scanHistory = scanHistory.slice(0, 6);
  try { localStorage.setItem('st_history', JSON.stringify(scanHistory)); } catch {} renderHistory();
}
function renderHistory() {
  const p = $('histPanel'), l = $('histList'); if (!scanHistory.length) { p.classList.remove('show'); return; }
  p.classList.add('show'); l.innerHTML = '';
  scanHistory.forEach(x => {
    const b = el('button', 'hist-item', `<i class="fas ${(MODES[x.m] || MODES.email).icon}"></i>${esc(x.t)}`);
    b.addEventListener('click', () => { if (runBtn.disabled) return; setMode(x.m); targetIn.value = x.t; $('phoneConsent').checked = false; targetIn.focus(); }); l.appendChild(b);
  });
}
function clearHistory() { scanHistory = []; try { localStorage.removeItem('st_history'); } catch {} $('histPanel').classList.remove('show'); }

/* ── state / messages ── */
function resetUI() {
  clearErr(); if (es) es.close();
  $('breachResource').hidden = true; $('results').classList.remove('show'); $('queueCard').classList.remove('show'); $('resWarn').classList.remove('show');
  $('emptyState').classList.remove('show'); $('groups').innerHTML = ''; $('filterInput').value = ''; $('filterRow').classList.remove('show');
  $('exportBtn').disabled = true; $('copyBtn').disabled = true; $('resNum').textContent = '0'; $('resMeta').textContent = '';
  cards = []; breaches = []; breachPage = 0; breachReport = null; summary = null; groups = new Map(); counted = 0;
}
function showErr(t) { errMsg.textContent = t; errMsg.classList.add('show'); }
function clearErr() { errMsg.classList.remove('show'); }
function showToast(msg) { $('toastMsg').textContent = msg; const t = $('toast'); t.classList.add('show'); setTimeout(() => t.classList.remove('show'), 2200); }
async function copyText(text) {
  try { if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); showToast('Copied to clipboard'); return true; } } catch {}
  const area = document.createElement('textarea'); area.value = text; area.style.cssText = 'position:fixed;left:0;top:0;opacity:0'; const parent = document.querySelector('.modal-bg.show .modal') || document.body; parent.appendChild(area); area.focus(); area.select(); area.setSelectionRange(0, area.value.length);
  let ok = false; try { ok = document.execCommand('copy'); } catch {} area.remove();
  if (!ok) { window.prompt('Copy this text manually:', text); return false; }
  showToast('Copied to clipboard'); return true;
}
async function copyWallet(id, okId) { if (await copyText($(id).innerText)) { const e = $(okId); e.classList.add('show'); setTimeout(() => e.classList.remove('show'), 2000); } }
function openM(id) { $('modal-' + id).classList.add('show'); document.body.style.overflow = 'hidden'; }
function closeM(id) { $('modal-' + id).classList.remove('show'); document.body.style.overflow = ''; }
document.querySelectorAll('.modal-bg').forEach(m => m.addEventListener('click', e => { if (e.target === m) { m.classList.remove('show'); document.body.style.overflow = ''; } }));
function toggleMob() { $('mobPanel').classList.toggle('open'); $('mobOverlay').classList.toggle('open'); }
function closeMob() { $('mobPanel').classList.remove('open'); $('mobOverlay').classList.remove('open'); }

setMode('email'); renderHistory();
