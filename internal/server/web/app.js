'use strict';
// Plain JS, no build step. All ES-sourced strings go through textContent (h()),
// never innerHTML, so usernames/role names cannot inject markup.

const state = { me: null, ov: null };
const $ = (s) => document.querySelector(s);

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el && k !== 'list') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const chip = (t) => h('span', { class: 'tag' }, t);
// a table row that opens a drawer: clickable and reachable by keyboard
const goRow = (open, attrs = {}) => ({ ...attrs, class: 'go' + (attrs.class ? ' ' + attrs.class : ''), tabindex: 0, onclick: open,
  onkeydown: (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) { e.preventDefault(); open(); } } });
const clState = (c) => (!c.ok ? 'down' : c.read_only ? 'ro' : '');
const clHead = (n) => { const c = clusterInfo(n);
  return h('th', { class: 'clc ' + clState(c), scope: 'col' }, n, h('span', { class: 'st' }, !c.ok ? 'ติดต่อไม่ได้' : c.read_only ? 'read-only' : `ES ${c.version}`)); };
// absent = the cluster answered and has no such user/role; unknown = the cluster is down
const absentCell = (n) => (clusterInfo(n).ok
  ? h('td', { class: 'absent', title: 'ไม่มีใน cluster นี้' }, h('span', { class: 'sr' }, 'ไม่มี'))
  : h('td', { class: 'unknown', title: 'cluster ติดต่อไม่ได้' }, h('span', { class: 'sr' }, 'ไม่ทราบ')));
const badge = (t, cls) => h('span', { class: 'badge ' + (cls || '') }, t);

async function api(method, path, body) {
  const r = await fetch(path, {
    method, headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && !path.startsWith('api/auth/')) { showLogin(state.me ? 'session หมดอายุ กรุณา login ใหม่' : ''); throw new Error('login required'); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
const enc = encodeURIComponent;

// ---------- settings (per browser; the server is stateless) ----------
const PREFS_KEY = 'esum.prefs';
const prefs = (() => {
  const defaults = { showBuiltinRoles: false };
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(PREFS_KEY) || '{}') || {}; } catch (_) { /* private mode / bad JSON */ }
  const p = { ...defaults, ...saved };
  p.save = () => { try { localStorage.setItem(PREFS_KEY, JSON.stringify({ showBuiltinRoles: p.showBuiltinRoles })); } catch (_) { /* ignore */ } };
  return p;
})();
// a built-in (reserved) role is offered in pickers only when the setting is on
const offerRole = (r) => prefs.showBuiltinRoles || !r.reserved;

function switchEl(on, label, onchange) {
  const sw = h('button', { type: 'button', role: 'switch', class: 'switch neutral', 'aria-checked': String(on), 'aria-label': label }, h('span', { class: 'knob' }));
  sw.addEventListener('click', () => { const v = sw.getAttribute('aria-checked') !== 'true'; sw.setAttribute('aria-checked', v); onchange(v); });
  return sw;
}

function openSettings() {
  const builtin = state.ov ? state.ov.roles.filter((r) => r.reserved).length : 0;
  const status = h('p', { class: 'muted status' });
  const showStatus = () => { status.textContent = prefs.showBuiltinRoles ? 'ตอนนี้: แสดง' : `ตอนนี้: ซ่อนอยู่ ${builtin} roles`; };
  showStatus();
  openDialog('Settings',
    h('div', { class: 'box' }, h('h3', {}, 'การแสดง role'),
      h('div', { class: 'setting' },
        switchEl(prefs.showBuiltinRoles, 'แสดง built-in roles', (v) => {
          prefs.showBuiltinRoles = v; prefs.save(); $('#r-reserved').checked = v; showStatus();
          if (state.ov) renderRoles();
        }),
        h('div', {}, h('b', {}, 'แสดง built-in roles'),
          h('p', { class: 'muted' }, 'role ที่ Elasticsearch สร้างมาให้ เช่น kibana_admin, monitoring_user, beats_system'),
          h('p', { class: 'muted' }, 'ถ้าปิดไว้ จะไม่ขึ้นในรายการค้นหาตอนมอบ role, ใน wizard สร้าง user และในแท็บ Roles'),
          h('p', { class: 'muted' }, 'user ที่ถือ role เหล่านี้อยู่แล้วยังเห็น tag ตามปกติ และพิมพ์ชื่อเต็มเพื่อมอบได้'),
          status))),
    h('p', { class: 'muted' }, 'การตั้งค่าเก็บไว้ในเบราว์เซอร์นี้เท่านั้น ไม่มีผลกับคนอื่น'));
  $('#dlg').classList.add('narrow');
}
const clusterNames = () => state.ov.clusters.map((c) => c.name);
const clusterInfo = (n) => state.ov.clusters.find((c) => c.name === n) || {};
const writable = (n) => { const c = clusterInfo(n); return c.ok && !c.read_only; };

// ---------- load ----------

async function load() {
  $('#refresh').disabled = true;
  try {
    state.ov = await api('GET', 'api/overview');
    $('#loaded').textContent = 'โหลดล่าสุด ' + new Date().toLocaleTimeString();
    renderClusters(); renderUsers(); renderRoles();
  } catch (e) { if (e.message !== 'login required') alert('โหลดข้อมูลไม่สำเร็จ: ' + e.message); }
  finally { $('#refresh').disabled = false; }
}

function renderClusters() {
  $('#clusters').replaceChildren(...state.ov.clusters.map((c) => h('div', { class: 'cl ' + clState(c) },
    h('div', { class: 'cl-name' }, c.name, c.read_only ? badge('read-only', 'muted') : null),
    c.ok
      ? [h('div', { class: 'cl-meta' }, h('span', { class: 'ver-es' }, `ES ${c.version}`), h('span', {}, c.cluster_name), c.license ? h('span', {}, c.license) : null),
        h('div', { class: 'cl-count' }, h('span', {}, h('b', {}, c.user_count), 'users'), h('span', {}, h('b', {}, c.role_count), 'roles'))]
      : [h('div', { class: 'cl-err' }, c.error),
        /Security must be explicitly enabled/i.test(c.error || '')
          ? h('div', { class: 'cl-fix' }, 'วิธีแก้: ตั้ง xpack.security.enabled: true (และ TLS transport) ใน elasticsearch.yml แล้ว restart')
          : null])));
}

// ---------- users table ----------

const isSelf = (name) => state.me && name === state.me.username;
// a user that bulk actions / edits may touch at all
const changeable = (u) => !u.reserved && !u.protected && !isSelf(u.username);
state.sel = new Set();

function userBadges(u) {
  return [u.reserved ? badge('reserved', 'muted') : null,
    u.protected ? h('span', { class: 'badge lock', title: u.protected }, 'protected') : null,
    isSelf(u.username) ? badge('คุณ', 'you') : null,
    u.roles_differ ? badge('roles differ', 'warn') : null];
}

function renderUsers() {
  const q = $('#u-search').value.trim().toLowerCase();
  const showRes = $('#u-reserved').checked, onlyDiff = $('#u-diff').checked;
  const cls = clusterNames();
  const admin = state.me.admin;
  const rows = state.ov.users.filter((u) => {
    if (u.reserved && !showRes) return false;
    if (onlyDiff && !u.roles_differ) return false;
    if (!q) return true;
    return u.username.toLowerCase().includes(q) || Object.values(u.clusters).some((c) =>
      c.roles.some((r) => r.toLowerCase().includes(q)) || (c.email || '').toLowerCase().includes(q) ||
      (c.full_name || '').toLowerCase().includes(q));
  });
  // drop selections that no longer exist / are hidden
  const visible = new Set(rows.filter(changeable).map((u) => u.username));
  for (const n of [...state.sel]) if (!visible.has(n)) state.sel.delete(n);

  const all = h('input', { type: 'checkbox', title: 'เลือกทั้งหมดที่แสดง',
    checked: visible.size > 0 && state.sel.size === visible.size,
    onchange: (e) => { visible.forEach((n) => (e.target.checked ? state.sel.add(n) : state.sel.delete(n))); renderUsers(); } });
  $('#u-table').replaceChildren(
    h('thead', {}, h('tr', {}, admin ? h('th', { class: 'sel' }, all) : null,
      h('th', {}, `Username (${rows.length})`), h('th', {}, 'มีใน'), cls.map(clHead))),
    h('tbody', {}, rows.map((u) => h('tr', goRow(() => openUser(u.username), { class: state.sel.has(u.username) ? 'picked' : '' }),
      admin ? h('td', { class: 'sel', onclick: (e) => e.stopPropagation(), onkeydown: (e) => e.stopPropagation() }, changeable(u)
        ? h('input', { type: 'checkbox', checked: state.sel.has(u.username), 'aria-label': 'เลือก ' + u.username,
          onchange: (e) => { e.target.checked ? state.sel.add(u.username) : state.sel.delete(u.username); renderUsers(); } })
        : null) : null,
      h('td', { class: 'name' }, h('b', {}, u.username), userBadges(u)),
      h('td', { class: 'count' }, `${Object.keys(u.clusters).length} / ${cls.length}`),
      cls.map((c) => {
        const x = u.clusters[c];
        if (!x) return absentCell(c);
        return h('td', { class: 'cell' + (x.enabled ? '' : ' off') }, x.enabled ? null : badge('disabled', 'bad'),
          x.roles.length ? x.roles.map(chip) : h('span', { class: 'muted' }, 'ไม่มี role'));
      })))));
  renderBulkBar();
}

function renderBulkBar() {
  const n = state.sel.size;
  $('#u-bulk').hidden = n === 0;
  if (!n) return;
  const run = (action) => () => bulkUsers(action, [...state.sel]);
  $('#u-bulk').replaceChildren(h('b', {}, `เลือก ${n} users`),
    h('button', { type: 'button', onclick: run('disable') }, 'Disable ทุก cluster'),
    h('button', { type: 'button', onclick: run('enable') }, 'Enable ทุก cluster'),
    h('button', { type: 'button', class: 'danger', onclick: run('delete') }, 'Delete ทุก cluster'),
    h('span', { class: 'spacer' }),
    h('button', { type: 'button', onclick: () => { state.sel.clear(); renderUsers(); } }, 'ล้างการเลือก'));
}

// bulkUsers applies one action to each user on every cluster where it exists
// and that is writable. Runs users sequentially so the audit log stays readable
// and clusters are not hammered.
async function bulkUsers(action, names) {
  const label = { disable: 'Disable', enable: 'Enable', delete: 'Delete' }[action];
  const plan = names.map((n) => {
    const u = state.ov.users.find((x) => x.username === n);
    const cls = Object.keys(u.clusters).filter((c) => writable(c) &&
      (action === 'delete' || (action === 'disable' ? u.clusters[c].enabled : !u.clusters[c].enabled)));
    return { name: n, clusters: cls };
  });
  const todo = plan.filter((p) => p.clusters.length);
  const skipped = plan.filter((p) => !p.clusters.length);
  const total = todo.reduce((a, p) => a + p.clusters.length, 0);
  const out = h('div', { class: 'bulk-results' });
  const go = h('button', { type: 'button', class: action === 'delete' ? 'danger' : 'primary' }, `${label} ${todo.length} users (${total} cluster-accounts)`);
  const confirmInp = action === 'delete' ? h('input', { placeholder: `พิมพ์ DELETE ${todo.length} เพื่อยืนยัน` }) : null;
  openDialog(`Bulk ${label}`,
    h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'User'), h('th', {}, 'Clusters ที่จะทำ'))),
      h('tbody', {}, todo.map((p) => h('tr', {}, h('td', { class: 'name' }, h('b', {}, p.name)), h('td', {}, p.clusters.map(chip)))))),
    skipped.length ? h('p', { class: 'muted' }, `ข้าม (ไม่มีอะไรต้องทำ): ${skipped.map((p) => p.name).join(', ')}`) : null,
    h('div', { class: 'row' }, confirmInp, go), out);
  go.addEventListener('click', async () => {
    if (!todo.length) return;
    if (confirmInp && confirmInp.value.trim() !== `DELETE ${todo.length}`) { confirmInp.focus(); return; }
    go.disabled = true;
    for (const p of todo) {
      const line = h('div', {}, h('b', {}, p.name), ' ', h('span', { class: 'muted' }, 'กำลังทำงาน...'));
      out.append(line);
      try {
        const data = await api('POST', `api/users/${enc(p.name)}/${action}`, { clusters: p.clusters });
        line.replaceChildren(h('b', {}, p.name), ' ', ...data.results.map((r) =>
          h('span', { class: r.ok ? 'ok' : 'bad', title: r.error || '' }, (r.ok ? ' ✔ ' : ' ✘ ') + r.cluster + (r.ok ? '' : ` (${r.error})`))));
      } catch (e) { line.replaceChildren(h('b', {}, p.name), h('span', { class: 'bad' }, ' ✘ ' + e.message)); }
    }
    state.sel.clear();
    out.append(h('p', { class: 'muted' }, 'เสร็จแล้ว ปิดหน้าต่างนี้เพื่อโหลดข้อมูลใหม่'));
  });
}

// ---------- roles table ----------

function renderRoles() {
  const q = $('#r-search').value.trim().toLowerCase();
  const showRes = $('#r-reserved').checked, onlyDiff = $('#r-diff').checked;
  const cls = clusterNames();
  const rows = state.ov.roles.filter((r) => {
    if (r.reserved && !showRes) return false;
    if (onlyDiff && !r.definition_differ) return false;
    if (!q) return true;
    return r.name.toLowerCase().includes(q) || Object.values(r.clusters).some((c) =>
      (c.indices || []).some((i) => i.names.some((n) => n.toLowerCase().includes(q))));
  });
  $('#r-table').replaceChildren(
    h('thead', {}, h('tr', {}, h('th', {}, `Role (${rows.length})`), cls.map(clHead))),
    h('tbody', {}, rows.map((r) => h('tr', goRow(() => openRole(r.name)),
      h('td', { class: 'name' }, h('b', {}, r.name), r.reserved ? badge('reserved', 'muted') : null,
        r.protected ? h('span', { class: 'badge lock', title: r.protected_reason || '' }, 'protected') : null,
        r.definition_differ ? badge('definition differs', 'warn') : null),
      cls.map((c) => {
        const x = r.clusters[c];
        if (!x) return absentCell(c);
        const idx = (x.indices || []).flatMap((i) => i.names);
        return h('td', { class: 'cell' }, h('span', { class: 'muted' }, `${x.users.length} users`),
          x.disabled ? badge('disabled by license' + (x.unlicensed_features ? ': ' + x.unlicensed_features.join(',') : ''), 'bad') : null,
          idx.length ? h('div', { class: 'idx' }, idx.slice(0, 4).join(', ') + (idx.length > 4 ? ` +${idx.length - 4}` : '')) : null);
      })))));
}

// ---------- API keys ----------

state.keys = null;
state.ksel = new Set(); // "cluster/id"

async function loadKeys() {
  try {
    state.keys = await api('GET', 'api/apikeys');
    renderKeys();
  } catch (e) { if (e.message !== 'login required') $('#k-errors').replaceChildren(h('div', { class: 'note bad' }, e.message)); }
}

const fmtDate = (ms) => (ms ? new Date(ms).toLocaleString('th-TH', { dateStyle: 'medium', timeStyle: 'short' }) : '');
function keyStatus(k, now) {
  if (k.invalidated) return 'invalidated';
  if (k.expiration && k.expiration < now) return 'expired';
  return 'active';
}

function renderKeys() {
  if (!state.keys) return;
  const { clusters, now } = state.keys;
  const q = $('#k-search').value.trim().toLowerCase();
  const want = $('#k-status').value, noExp = $('#k-noexp').checked;
  const admin = state.me.admin;
  $('#k-errors').replaceChildren(...clusters.filter((c) => c.error).map((c) =>
    h('div', { class: 'note bad' }, `${c.cluster}: อ่าน API keys ไม่ได้ (${c.error})`,
      /api keys are not enabled/i.test(c.error) ? h('div', { class: 'fix' }, 'วิธีแก้: ES 7.x ปิด API key ไว้เมื่อ HTTP ไม่ได้เปิด TLS: เปิด xpack.security.http.ssl.enabled: true (แนะนำ) หรือตั้ง xpack.security.authc.api_key.enabled: true') : null)));
  const rows = [];
  for (const c of clusters) for (const k of c.keys) {
    const st = keyStatus(k, now);
    if (want !== 'all' && st !== want) continue;
    if (noExp && k.expiration) continue;
    if (q && ![k.name, k.username, k.id].some((x) => (x || '').toLowerCase().includes(q))) continue;
    rows.push({ c: c.cluster, k, st, prot: c.protected_ids.includes(k.id) });
  }
  rows.sort((a, b) => b.k.creation - a.k.creation);
  const keyOf = (r) => r.c + '/' + r.k.id;
  for (const id of [...state.ksel]) if (!rows.some((r) => keyOf(r) === id && r.st === 'active' && !r.prot)) state.ksel.delete(id);
  $('#k-invalidate').disabled = !state.ksel.size;
  $('#k-invalidate').textContent = `Invalidate ที่เลือก (${state.ksel.size})`;
  const soon = now + 14 * 86400000;
  $('#k-table').replaceChildren(
    h('thead', {}, h('tr', {}, admin ? h('th', { class: 'sel' }) : null,
      ['Name', 'Owner', 'Cluster', 'Created', 'Expires', 'Status', 'ID'].map((t) => h('th', {}, t)))),
    h('tbody', {}, rows.map((r) => h('tr', { class: state.ksel.has(keyOf(r)) ? 'picked' : '' },
      admin ? h('td', { class: 'sel' }, r.st === 'active' && !r.prot ? h('input', { type: 'checkbox', checked: state.ksel.has(keyOf(r)), 'aria-label': 'เลือก key ' + (r.k.name || r.k.id),
        onchange: (e) => { e.target.checked ? state.ksel.add(keyOf(r)) : state.ksel.delete(keyOf(r)); renderKeys(); } }) : null) : null,
      h('td', { class: 'name' }, h('b', {}, r.k.name || '(no name)'), r.prot ? h('span', { class: 'badge lock', title: 'key ของ tool นี้เอง หรือของ protected user' }, 'protected') : null),
      h('td', {}, h('span', { class: 'mono' }, r.k.username), h('div', { class: 'muted' }, r.k.realm)),
      h('td', { class: 'nw' }, r.c),
      h('td', { class: 'nw' }, fmtDate(r.k.creation)),
      h('td', { class: 'nw' }, r.k.expiration ? [fmtDate(r.k.expiration), r.st === 'active' && r.k.expiration < soon ? badge('ใกล้หมดอายุ', 'warn') : null]
        : badge('ไม่มีวันหมดอายุ', 'warn')),
      h('td', {}, badge(r.st, r.st === 'active' ? 'ok' : 'muted')),
      h('td', { class: 'mono muted' }, r.k.id)))));
  if (!rows.length) $('#k-table').append(h('tbody', {}, h('tr', {}, h('td', { colspan: 8, class: 'muted' }, 'ไม่มี key ตามเงื่อนไข'))));
}

async function invalidateSelected() {
  const byCluster = {};
  for (const id of state.ksel) { const [c, k] = [id.slice(0, id.indexOf('/')), id.slice(id.indexOf('/') + 1)]; (byCluster[c] ||= []).push(k); }
  const n = state.ksel.size;
  if (prompt(`Invalidate ${n} API keys: ระบบที่ใช้ key เหล่านี้จะเรียก ES ไม่ได้ทันที และย้อนกลับไม่ได้\nพิมพ์ INVALIDATE ${n} เพื่อยืนยัน`) !== `INVALIDATE ${n}`) return;
  const results = [];
  for (const [cluster, ids] of Object.entries(byCluster)) {
    try { results.push(...(await api('POST', 'api/apikeys/invalidate', { cluster, ids })).results); }
    catch (e) { results.push({ cluster, ok: false, error: e.message }); }
  }
  state.ksel.clear();
  openDialog('Invalidate API keys', resultsView(results));
  loadKeys();
}

// ---------- dialog helpers ----------

function openDialog(title, ...body) {
  $('#dlg').classList.remove('narrow');
  $('#dlg').querySelector('.dlg-head').hidden = false;
  $('#dlg-title').textContent = title;
  $('#dlg-body').replaceChildren(...body);
  if (!$('#dlg').open) $('#dlg').showModal();
  $('#dlg').scrollTop = 0; // the same <dialog> is reused: don't keep the previous scroll position
}

function clusterPicker(names, checkedFn) {
  const boxes = names.map((n) => {
    const cb = h('input', { type: 'checkbox', value: n, checked: checkedFn ? checkedFn(n) : true, disabled: !writable(n) });
    if (!writable(n)) cb.checked = false;
    return { n, cb, el: h('label', { title: writable(n) ? '' : 'cluster down / read-only' }, cb, n) };
  });
  const el = h('div', { class: 'row' }, h('span', { class: 'muted' }, 'Clusters'), boxes.map((b) => b.el));
  return { el, selected: () => boxes.filter((b) => b.cb.checked).map((b) => b.n) };
}

function resultsView(res, extra) {
  return h('div', { class: 'results' }, res.map((r) => h('div', {},
    r.ok ? h('span', { class: 'ok' }, '✔ ') : h('span', { class: 'bad' }, '✘ '),
    h('b', {}, r.cluster), r.ok ? ' สำเร็จ' : ': ' + r.error, extra ? extra(r) : null)));
}

async function act(target, fn, extra) {
  target.replaceChildren(h('span', { class: 'muted' }, 'กำลังทำงาน...'));
  try {
    const data = await fn();
    target.replaceChildren(resultsView(data.results, extra));
    return data;
  } catch (e) { target.replaceChildren(h('div', { class: 'results' }, h('span', { class: 'bad' }, '✘ ' + e.message))); }
}

// rolesInput is a tag picker: chosen roles as removable tags, plus a search
// box that suggests the roles that exist (on clusterHint, if given).
// Keyboard: type to filter, Up/Down to move, Enter or comma to add,
// Backspace on an empty box removes the last tag, Escape closes the list.
let tagSeq = 0;
function rolesInput(value, clusterHint) {
  const id = 'tags-' + (++tagSeq);
  const known = state.ov.roles.filter((r) => !clusterHint || r.clusters[clusterHint]);
  const byName = new Map(known.map((r) => [r.name, r]));
  const chosen = [...(value || [])];
  const box = h('div', { class: 'tags' });
  const input = h('input', { type: 'text', class: 'tags-q', autocomplete: 'off', placeholder: 'ค้นหา role',
    role: 'combobox', 'aria-expanded': 'false', 'aria-controls': id, 'aria-autocomplete': 'list' });
  const list = h('ul', { class: 'tags-list', id, role: 'listbox', hidden: true });
  let items = [], cur = 0;

  const blocked = (r) => r && r.grant_blocked;
  const drawTags = () => box.replaceChildren(...chosen.map((n) => {
    const r = byName.get(n);
    return h('span', { class: 'tg' + (r ? '' : ' unknown'), title: r ? '' : clusterHint ? `ไม่มี role นี้ใน ${clusterHint}: user จะไม่ได้สิทธิ์จาก role นี้` : 'ไม่พบ role นี้' },
      n, h('button', { type: 'button', class: 'x', 'aria-label': 'เอา ' + n + ' ออก', onclick: () => { remove(n); input.focus(); } }, '×'));
  }), input);
  const open = (on) => { list.hidden = !on; input.setAttribute('aria-expanded', on); };
  const drawList = () => {
    const q = input.value.trim().toLowerCase();
    items = known.filter((r) => !chosen.includes(r.name) && (offerRole(r) || r.name.toLowerCase() === q)).filter((r) => (!q || r.name.toLowerCase().includes(q) ||
      Object.values(r.clusters).some((c) => (c.indices || []).some((x) => x.names.some((n) => n.toLowerCase().includes(q))))))
      .sort((a, b) => (a.name.toLowerCase().startsWith(q) ? 0 : 1) - (b.name.toLowerCase().startsWith(q) ? 0 : 1) || a.name.localeCompare(b.name))
      .slice(0, 50);
    const exact = q && known.some((r) => r.name.toLowerCase() === q);
    if (q && !exact && !chosen.includes(input.value.trim())) items.push({ name: input.value.trim(), custom: true });
    cur = Math.max(0, Math.min(cur, items.length - 1));
    if (items.length && blocked(items[cur])) cur = items.findIndex((r) => !blocked(r));
    list.replaceChildren(...items.map((r, k) => {
      const src = !r.custom && (r.clusters[clusterHint] || Object.values(r.clusters)[0]);
      const idx = src ? (src.indices || []).flatMap((x) => x.names) : [];
      return h('li', { role: 'option', id: `${id}-${k}`, class: (k === cur ? 'cur' : '') + (blocked(r) ? ' off' : ''),
        'aria-selected': k === cur, 'aria-disabled': blocked(r) ? 'true' : null,
        onmousedown: (e) => { e.preventDefault(); if (!blocked(r)) add(r.name); } },
        h('span', { class: 'nm' }, r.custom ? `ใช้ "${r.name}"` : r.name),
        r.custom ? h('span', { class: 'muted' }, clusterHint ? `ไม่มีใน ${clusterHint}` : 'ไม่พบ role นี้')
          : blocked(r) ? h('span', { class: 'badge lock' }, 'protected')
          : r.reserved ? h('span', { class: 'muted' }, 'built-in')
          : idx.length ? h('span', { class: 'muted mono' }, idx.slice(0, 3).join(', ') + (idx.length > 3 ? ` +${idx.length - 3}` : '')) : null);
    }));
    if (!items.length) list.append(h('li', { class: 'empty' }, 'ไม่มี role ที่ตรงกับคำค้น'));
    const hidden = prefs.showBuiltinRoles ? 0 : known.filter((r) => r.reserved && !chosen.includes(r.name)).length;
    if (hidden) list.append(h('li', { class: 'empty foot' }, `ซ่อน built-in roles ${hidden} รายการ (เปิดได้ใน Settings หรือพิมพ์ชื่อเต็ม)`));
    input.setAttribute('aria-activedescendant', items.length ? `${id}-${cur}` : '');
    open(true);
  };
  const add = (n) => { n = n.trim(); if (n && !chosen.includes(n)) chosen.push(n); input.value = ''; cur = 0; drawTags(); drawList(); input.focus(); };
  const remove = (n) => { chosen.splice(chosen.indexOf(n), 1); drawTags(); if (!list.hidden) drawList(); };
  const move = (d) => { if (!items.length) return; let k = cur;
    for (let t = 0; t < items.length; t++) { k = (k + d + items.length) % items.length; if (!blocked(items[k])) break; }
    cur = k; drawList(); list.children[cur] && list.children[cur].scrollIntoView({ block: 'nearest' }); };

  input.addEventListener('input', () => { cur = 0; drawList(); });
  input.addEventListener('focus', drawList);
  input.addEventListener('blur', () => open(false));
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); list.hidden ? drawList() : move(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); move(-1); }
    else if (e.key === 'Enter' || e.key === ',') {
      if (e.key === 'Enter' && list.hidden && !input.value) return;
      e.preventDefault();
      const r = items[cur];
      if (r && !blocked(r) && !list.hidden) add(r.name); else if (input.value.trim() && e.key === ',') add(input.value);
    } else if (e.key === 'Backspace' && !input.value && chosen.length) remove(chosen[chosen.length - 1]);
    else if (e.key === 'Escape' && !list.hidden) { e.preventDefault(); e.stopPropagation(); open(false); }
  });
  box.addEventListener('mousedown', (e) => { if (e.target === box) { e.preventDefault(); input.focus(); } });
  drawTags();
  return { el: h('div', { class: 'tags-wrap' }, box, list), value: () => [...chosen] };
}

// policyCheck mirrors config.PasswordPolicy.Check so the operator sees
// problems while typing; the server still enforces the same rules.
function policyCheck(username, pw) {
  const p = state.me.password_policy;
  const low = pw.toLowerCase();
  const banned = (p.banned_words || []).find((w) => low.includes(w));
  return [
    [`ยาวอย่างน้อย ${p.min_length} ตัว`, [...pw].length >= p.min_length],
    p.require_upper && ['มีตัวพิมพ์ใหญ่', /\p{Lu}/u.test(pw)],
    p.require_lower && ['มีตัวพิมพ์เล็ก', /\p{Ll}/u.test(pw)],
    p.require_digit && ['มีตัวเลข', /\p{Nd}/u.test(pw)],
    p.require_symbol && ['มีอักขระพิเศษ', /[^\p{L}\p{Nd}\s]/u.test(pw)],
    ['ไม่มีช่องว่าง', !/\s/.test(pw)],
    p.disallow_username && username.length >= 3 && ['ไม่มี username อยู่ใน password', !low.includes(username.toLowerCase())],
    ['ไม่มีคำที่เดาง่าย' + (banned ? ` ("${banned}")` : ''), !banned],
  ].filter(Boolean);
}

function policyHints(input, username) {
  const el = h('ul', { class: 'policy' });
  const upd = () => el.replaceChildren(...policyCheck(username(), input.value).map(([t, ok]) =>
    h('li', { class: input.value ? (ok ? 'ok' : 'bad') : '' }, (input.value ? (ok ? '✓ ' : '✗ ') : '• ') + t)));
  input.addEventListener('input', upd);
  upd();
  return { el, ok: () => policyCheck(username(), input.value).every(([, ok]) => ok) };
}

let pwSeq = 0;
function passwordSection(allowPerCluster = true, username = '') {
  const grp = 'pwmode' + (++pwSeq);
  const pw = h('input', { type: 'password', placeholder: 'กำหนด password เอง', autocomplete: 'new-password', size: 30,
    onfocus: () => { if (!man.checked) { man.checked = true; toggle(); } } });
  const hints = policyHints(pw, () => username);
  hints.el.hidden = true;
  const toggle = () => { hints.el.hidden = !man.checked; if (man.checked && document.activeElement !== pw) pw.focus(); };
  const gen = h('input', { type: 'radio', name: grp, checked: true, onchange: toggle });
  const man = h('input', { type: 'radio', name: grp, onchange: toggle });
  const per = h('input', { type: 'checkbox' });
  const el = h('div', {},
    h('div', { class: 'row' }, h('label', {}, gen, 'Generate อัตโนมัติ'), allowPerCluster ? h('label', {}, per, 'password แยกต่อ cluster') : null,
      h('label', {}, man, 'กำหนดเอง'), pw), hints.el);
  return { el, value: () => ({ generate: gen.checked, per_cluster: per.checked, password: man.checked ? pw.value : '' }),
    valid: () => gen.checked || hints.ok() };
}

const pwExtra = (r) => r.password ? [' password ', h('span', { class: 'pw' }, r.password),
  ' ', h('button', { type: 'button', onclick: (e) => { navigator.clipboard.writeText(r.password); e.target.textContent = 'copied'; } }, 'copy')] : null;

// ---------- user dialog ----------

function openUser(name) {
  const u = state.ov.users.find((x) => x.username === name);
  if (!u) return;
  const admin = state.me.admin;
  const self = isSelf(name);
  const locked = !!u.protected;
  const canChange = admin && changeable(u);
  const present = Object.keys(u.clusters);
  const absent = clusterNames().filter((c) => !u.clusters[c]);
  const body = [];

  if (locked) body.push(h('div', { class: 'note lock' }, `user นี้ถูก protect (${u.protected}) ดูได้อย่างเดียว ถ้าจะแก้ไขต้องทำที่ Elasticsearch โดยตรง`));
  else if (self && admin) body.push(h('div', { class: 'note' }, 'นี่คือบัญชีที่คุณใช้ login อยู่ reset password ได้ แต่แก้ roles, disable หรือลบตัวเองไม่ได้ (กันล็อกตัวเองออกและกันยกสิทธิ์ตัวเอง)'));

  // one row per cluster; on narrow screens CSS stacks each row into a card using data-label
  body.push(h('div', { class: 'tbl' }, h('table', { class: 'utbl' },
    h('thead', {}, h('tr', {}, ['Cluster', 'Status', 'Roles', canChange ? '' : null].filter((x) => x !== null).map((t) => h('th', {}, t)))),
    h('tbody', {}, present.map((c) => {
      const x = u.clusters[c];
      const out = h('div', { class: 'out' });
      const rp = rolesInput(x.roles, c);
      const canEdit = canChange && writable(c);
      return h('tr', {},
        h('td', { class: 'cname' }, h('b', { class: 'nw' }, c),
          x.full_name ? h('div', { class: 'muted' }, x.full_name) : null, x.email ? h('div', { class: 'muted mono' }, x.email) : null),
        h('td', { 'data-label': 'Status' }, h('div', { class: 'v status' }, canEdit ? enableSwitch(name, c, x, out)
          : x.enabled ? badge('enabled', 'ok') : badge('disabled', 'bad'))),
        h('td', { 'data-label': 'Roles' }, h('div', { class: 'v' }, canEdit ? rp.el : x.roles.map(chip))),
        canChange ? h('td', { class: 'act' }, canEdit ? h('button', { type: 'button', class: 'sm', onclick: () => act(out, () =>
          api('PUT', `api/users/${enc(name)}`, { clusters: [c], roles: rp.value(), full_name: x.full_name || '', email: x.email || '', enabled: x.enabled,
            metadata: { [c]: x.metadata || {} } })) }, 'Save roles') : null, out) : null);
    })))));

  if (admin && !locked) {
    const pick = clusterPicker(present);
    const pw = passwordSection(true, name);
    const out = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, 'Reset password'), pick.el, pw.el,
      h('button', { type: 'button', class: 'primary', onclick: () => {
        if (!pw.valid()) return alert('password ยังไม่ผ่าน policy');
        if (!confirm(`Reset password ของ ${name} บน ${pick.selected().join(', ')} ?`)) return;
        act(out, () => api('POST', `api/users/${enc(name)}/password`, { clusters: pick.selected(), ...pw.value() }), pwExtra);
      } }, 'Reset password'), out,
      h('p', { class: 'muted' }, 'password ที่ generate จะแสดงครั้งเดียว ระบบไม่เก็บไว้ที่ไหน')));
  }

  if (canChange) {
    // offboarding: one click, every cluster where the account is still enabled
    const live = present.filter((c) => writable(c) && u.clusters[c].enabled);
    const dead = present.filter((c) => writable(c) && !u.clusters[c].enabled);
    const out = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, 'Offboarding'),
      h('p', { class: 'muted' }, 'ใช้ตอนพนักงานลาออก ย้ายทีม หรือ vendor หมดสัญญา: disable ก่อน (ย้อนกลับได้) แล้วค่อยลบตามรอบ review'),
      h('div', { class: 'row' },
        h('button', { type: 'button', class: 'danger', disabled: !live.length, onclick: async () => {
          if (!confirm(`Disable ${name} บน ${live.join(', ')} ?`)) return;
          await act(out, () => api('POST', `api/users/${enc(name)}/disable`, { clusters: live }));
        } }, `Disable ทุก cluster (${live.length})`),
        h('button', { type: 'button', disabled: !dead.length, onclick: () =>
          act(out, () => api('POST', `api/users/${enc(name)}/enable`, { clusters: dead })) }, `Enable ทุก cluster (${dead.length})`)), out));

    if (present.length > 1) body.push(syncRolesBox(u));
  }

  if (admin && !u.reserved && !locked && absent.length) {
    const src = present[0];
    const pick2 = clusterPicker(absent);
    const rp2 = rolesInput(u.clusters[src].roles);
    const pw2 = passwordSection(false, name);
    const out2 = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, 'เพิ่ม user นี้ไปยัง cluster อื่น'), pick2.el,
      h('div', { class: 'row' }, h('span', { class: 'muted' }, 'Roles'), rp2.el, h('span', { class: 'muted' }, `(copy จาก ${src})`)), pw2.el,
      h('button', { type: 'button', class: 'primary', onclick: async () => {
        if (!pw2.valid()) return alert('password ยังไม่ผ่าน policy');
        const p = pw2.value();
        const password = p.generate ? genLocal(name) : p.password;
        const data = await act(out2, () => api('PUT', `api/users/${enc(name)}`, { create: true, clusters: pick2.selected(),
          roles: rp2.value(), full_name: u.clusters[src].full_name || '', email: u.clusters[src].email || '', password }),
          p.generate ? (r) => pwExtra({ ...r, password: r.ok ? password : '' }) : null);
        if (data) load();
      } }, 'Create'), out2));
  }

  if (canChange) {
    const pick3 = clusterPicker(present, () => false);
    const out3 = h('div');
    body.push(h('div', { class: 'box danger-zone' }, h('h3', {}, 'ลบ user'), pick3.el,
      h('button', { type: 'button', class: 'danger', onclick: async () => {
        const sel = pick3.selected();
        if (!sel.length) return alert('เลือก cluster ก่อน');
        if (prompt(`พิมพ์ "${name}" เพื่อยืนยันการลบจาก ${sel.join(', ')}`) !== name) return;
        if (await act(out3, () => api('POST', `api/users/${enc(name)}/delete`, { clusters: sel }))) load();
      } }, 'Delete'), out3));
  }
  openDialog(`User: ${name}` + (u.reserved ? ' (reserved)' : ''), ...body);
}

// enableSwitch shows and changes whether the account may log in on one
// cluster. Turning it off asks first; on failure it snaps back.
function enableSwitch(name, c, x, out) {
  const label = h('span', { class: 'sw-label' });
  const sw = h('button', { type: 'button', role: 'switch', class: 'switch', 'aria-label': `เปิดใช้งาน ${name} บน ${c}` }, h('span', { class: 'knob' }));
  const show = (on) => { sw.setAttribute('aria-checked', on); label.textContent = on ? 'enabled' : 'disabled'; label.className = 'sw-label ' + (on ? 'ok' : 'bad'); };
  show(x.enabled);
  sw.addEventListener('click', async () => {
    const to = !x.enabled;
    if (!to && !confirm(`Disable ${name} บน ${c}? user จะ login และใช้ API ไม่ได้ทันที (enable กลับได้)`)) return;
    sw.disabled = true; show(to); label.textContent = 'กำลังทำงาน...';
    const data = await act(out, () => api('POST', `api/users/${enc(name)}/${to ? 'enable' : 'disable'}`, { clusters: [c] }));
    if (data && data.results.every((r) => r.ok)) x.enabled = to;
    show(x.enabled); sw.disabled = false;
  });
  return [sw, label];
}

// syncRolesBox makes every other cluster use the role set of a chosen source
// cluster, showing exactly what will be added / removed first.
function syncRolesBox(u) {
  const present = Object.keys(u.clusters);
  const src = h('select', {}, present.map((c) => h('option', { value: c }, c)));
  const preview = h('div');
  const out = h('div');
  const apply = h('button', { type: 'button', class: 'primary' }, 'Sync roles');
  let plan = [];
  const draw = () => {
    const from = u.clusters[src.value].roles;
    plan = present.filter((c) => c !== src.value).map((c) => {
      const cur = u.clusters[c].roles;
      return { c, add: from.filter((r) => !cur.includes(r)), del: cur.filter((r) => !from.includes(r)),
        missing: from.filter((r) => !(state.ov.roles.find((x) => x.name === r) || { clusters: {} }).clusters[c]), ok: writable(c) };
    });
    const changes = plan.filter((p) => p.ok && (p.add.length || p.del.length));
    apply.disabled = !changes.length;
    preview.replaceChildren(h('table', {}, h('tbody', {}, plan.map((p) => h('tr', {},
      h('td', {}, h('b', {}, p.c)),
      h('td', {}, !p.ok ? badge('ทำไม่ได้: cluster down / read-only', 'muted')
        : !p.add.length && !p.del.length ? h('span', { class: 'muted' }, 'ตรงกันแล้ว')
          : [p.add.map((r) => h('span', { class: 'chip add' }, '+ ' + r)), p.del.map((r) => h('span', { class: 'chip del' }, '− ' + r))],
        p.missing.length ? badge('role ไม่มีใน cluster นี้: ' + p.missing.join(', '), 'warn') : null))))));
  };
  src.addEventListener('change', draw);
  apply.addEventListener('click', async () => {
    const targets = plan.filter((p) => p.ok && (p.add.length || p.del.length));
    if (!confirm(`ใช้ roles ของ ${src.value} กับ ${targets.map((p) => p.c).join(', ')} ?`)) return;
    const roles = u.clusters[src.value].roles;
    out.replaceChildren(h('span', { class: 'muted' }, 'กำลังทำงาน...'));
    const results = [];
    for (const p of targets) { // per cluster: keep each cluster's own name/email/enabled/metadata
      const x = u.clusters[p.c];
      try {
        const d = await api('PUT', `api/users/${enc(u.username)}`, { clusters: [p.c], roles, full_name: x.full_name || '',
          email: x.email || '', enabled: x.enabled, metadata: { [p.c]: x.metadata || {} } });
        results.push(...d.results);
      } catch (e) { results.push({ cluster: p.c, ok: false, error: e.message }); }
    }
    out.replaceChildren(resultsView(results));
  });
  draw();
  return h('div', { class: 'box' }, h('h3', {}, 'Sync roles ข้าม cluster'),
    h('div', { class: 'row' }, 'ใช้ roles จาก', src, 'เป็นต้นแบบ'), preview, apply, out);
}

// client-side generator used only when the browser must know the password
// before the request (create). crypto.getRandomValues = CSPRNG.
function genLocal(username = '') {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+';
  const n = Math.max(20, state.me.password_policy.min_length);
  for (;;) {
    const buf = crypto.getRandomValues(new Uint32Array(n));
    const s = Array.from(buf, (x) => a[x % a.length]).join('');
    if (policyCheck(username, s).every(([, ok]) => ok)) return s;
  }
}

// Create-user wizard. Steps follow the data dependency:
// user info → clusters (where it does not exist yet) → roles (from those clusters) → password + review.
function openCreateUser() {
  const st = { step: 0, name: '', full: '', email: '', clusters: [], roles: new Set(), pwMode: 'generate', password: '' };
  const steps = ['ข้อมูล user', 'Clusters', 'Roles', 'Password & ยืนยัน'];
  const existsIn = (n) => Object.keys((state.ov.users.find((u) => u.username === n) || {}).clusters || {});

  const render = (focusSel) => {
    const stepper = h('ol', { class: 'stepper' }, steps.map((t, i) =>
      h('li', { class: i === st.step ? 'cur' : i < st.step ? 'done' : '' }, h('span', { class: 'num' }, i < st.step ? '✓' : i + 1), t)));
    const err = h('div', { class: 'wz-err' });
    const [content, validate] = [renderStep0, renderStep1, renderStep2, renderStep3][st.step](err);
    const next = async () => {
      const msg = validate();
      if (msg) { err.textContent = msg; return; }
      if (st.step < 3) { st.step++; render(); return; }
      await submit(nav, err);
    };
    const nav = h('div', { class: 'wz-nav' },
      st.step > 0 ? h('button', { type: 'button', onclick: () => { st.step--; render(); } }, 'ย้อนกลับ') : h('span'),
      h('span', { class: 'muted' }, `ขั้นที่ ${st.step + 1} / ${steps.length}`),
      h('button', { type: 'submit', class: 'primary' }, st.step < 3 ? 'ถัดไป' : 'Create user'));
    const form = h('form', { class: 'wz', onsubmit: (e) => { e.preventDefault(); next(); } }, stepper, h('div', { class: 'wz-body' }, content), err, nav);
    openDialog('Create user', form);
    $('#dlg').classList.add('narrow');
    const f = form.querySelector(focusSel || 'input:not([disabled])');
    if (f) f.focus();
  };

  function renderStep0() {
    const name = h('input', { value: st.name, autocomplete: 'off', placeholder: 'เช่น dev.loan01', oninput: (e) => { st.name = e.target.value.trim(); hint(); } });
    const full = h('input', { value: st.full, oninput: (e) => { st.full = e.target.value; } });
    const email = h('input', { type: 'email', value: st.email, oninput: (e) => { st.email = e.target.value; } });
    const info = h('div', { class: 'muted' });
    const hint = () => {
      const ex = existsIn(st.name);
      info.replaceChildren(ex.length ? h('span', { class: 'warn-text' }, `มี user นี้อยู่แล้วใน ${ex.join(', ')} cluster เหล่านั้นจะเลือกไม่ได้ในขั้นถัดไป (แก้ไขผ่านหน้า user แทน)`) : '');
    };
    hint();
    return [h('div', { class: 'wz-fields' },
      h('label', {}, 'Username *', name), info,
      h('label', {}, 'Full name', full),
      h('label', {}, 'Email', email)),
    () => {
      if (!st.name) return 'กรุณาใส่ username';
      if (/\s/.test(st.name)) return 'username ห้ามมีช่องว่าง';
      if (st.email && !email.checkValidity()) return 'รูปแบบ email ไม่ถูกต้อง';
      if (existsIn(st.name).length === clusterNames().length) return 'user นี้มีอยู่แล้วในทุก cluster';
      return '';
    }];
  }

  function renderStep1() {
    const ex = existsIn(st.name);
    const reasonFor = (n) => { const c = clusterInfo(n); return ex.includes(n) ? 'มี user นี้อยู่แล้ว' : !c.ok ? 'cluster ติดต่อไม่ได้' : c.read_only ? 'read-only' : ''; };
    st.clusters = st.clusters.filter((n) => !reasonFor(n));
    const opts = clusterNames().map((n) => {
      const c = clusterInfo(n);
      const reason = reasonFor(n);
      const cb = h('input', { type: 'checkbox', disabled: !!reason, checked: !reason && st.clusters.includes(n),
        onchange: (e) => { st.clusters = e.target.checked ? [...st.clusters, n] : st.clusters.filter((x) => x !== n); } });
      return h('label', { class: 'opt' + (reason ? ' off' : '') }, cb,
        h('span', { class: 'grow' }, h('b', {}, n), h('div', { class: 'muted' }, c.ok ? `ES ${c.version}` + (c.license ? `, license ${c.license}` : '') : '')),
        reason ? badge(reason, 'muted') : null);
    });
    return [h('div', {}, h('p', { class: 'muted' }, `สร้าง "${st.name}" ที่ cluster ไหนบ้าง`), h('div', { class: 'opts' }, opts)),
      () => (st.clusters.length ? '' : 'เลือกอย่างน้อย 1 cluster')];
  }

  function renderStep2() {
    const avail = state.ov.roles.filter((r) => st.clusters.some((c) => r.clusters[c]) && (offerRole(r) || st.roles.has(r.name)));
    for (const r of [...st.roles]) if (!avail.some((a) => a.name === r)) st.roles.delete(r);
    const search = h('input', { type: 'search', placeholder: 'ค้นหา role / index pattern' });
    const list = h('div', { class: 'opts roles-list' });
    const summary = h('div', { class: 'muted' });
    const upd = () => { summary.replaceChildren('เลือกแล้ว: ', ...(st.roles.size ? [...st.roles].map(chip) : ['—'])); };
    const draw = () => {
      const q = search.value.trim().toLowerCase();
      list.replaceChildren(...avail.filter((r) => !q || r.name.toLowerCase().includes(q) ||
        Object.values(r.clusters).some((c) => (c.indices || []).some((i) => i.names.some((n) => n.toLowerCase().includes(q)))))
        .map((r) => {
          const missing = st.clusters.filter((c) => !r.clusters[c]);
          const disabledIn = st.clusters.filter((c) => r.clusters[c] && r.clusters[c].disabled);
          const src = r.clusters[st.clusters.find((c) => r.clusters[c])];
          const idx = (src.indices || []).flatMap((i) => i.names);
          const prot = !!r.grant_blocked;
          return h('label', { class: 'opt' + (prot ? ' off' : ''), title: prot ? `มอบ role นี้ไม่ได้ (${r.protected_reason || 'protected'}) ให้ superuser มอบ หรือมอบที่ Elasticsearch โดยตรง` : '' },
            h('input', { type: 'checkbox', disabled: prot, checked: st.roles.has(r.name), onchange: (e) => { e.target.checked ? st.roles.add(r.name) : st.roles.delete(r.name); upd(); } }),
            h('span', { class: 'grow' }, h('b', {}, r.name), r.reserved ? badge('built-in', 'muted') : null,
              h('div', { class: 'muted mono' }, idx.length ? idx.slice(0, 4).join(', ') + (idx.length > 4 ? ` +${idx.length - 4}` : '') : (src.cluster || []).join(', '))),
            prot ? badge('protected', 'lock') : null,
            missing.length ? badge('ไม่มีใน ' + missing.join(', '), 'warn') : null,
            disabledIn.length ? badge('disabled by license', 'bad') : null);
        }));
    };
    search.addEventListener('input', draw);
    draw(); upd();
    return [h('div', {}, search, list, summary),
      () => {
        if (!st.roles.size) return 'เลือกอย่างน้อย 1 role (user ที่ไม่มี role จะ login ได้แต่ทำอะไรไม่ได้)';
        return '';
      }];
  }

  function renderStep3() {
    const mk = (mode, label, extra) => h('label', { class: 'opt' }, h('input', { type: 'radio', name: 'wz-pw', checked: st.pwMode === mode,
      onchange: () => setMode(mode) }), label, extra || null);
    const setMode = (mode) => {
      st.pwMode = mode; hints.el.hidden = mode !== 'manual';
      for (const r of document.querySelectorAll('input[name=wz-pw]')) r.checked = r.parentElement.contains(pw) === (mode === 'manual');
      if (mode === 'manual' && document.activeElement !== pw) pw.focus();
    };
    const pw = h('input', { type: 'password', value: st.password, autocomplete: 'new-password',
      placeholder: 'กำหนด password เอง', onfocus: () => { if (st.pwMode !== 'manual') setMode('manual'); },
      oninput: (e) => { st.password = e.target.value; } });
    const hints = policyHints(pw, () => st.name);
    hints.el.hidden = st.pwMode !== 'manual';
    const warn = [];
    for (const r of st.roles) {
      const rv = state.ov.roles.find((x) => x.name === r);
      const miss = st.clusters.filter((c) => !rv.clusters[c]);
      if (miss.length) warn.push(`role ${r} ไม่มีใน ${miss.join(', ')} user จะไม่ได้สิทธิ์จาก role นี้ใน cluster นั้น`);
    }
    const row = (k, v) => [h('div', { class: 'muted' }, k), h('div', {}, v)];
    return [h('div', {},
      h('div', { class: 'opts' }, mk('generate', 'Generate อัตโนมัติ (20 ตัว, ใช้ password เดียวกันทุก cluster)'), mk('manual', 'กำหนดเอง', pw)), hints.el,
      h('h3', {}, 'สรุปก่อนสร้าง'),
      h('div', { class: 'review' },
        row('Username', h('b', {}, st.name)), row('Full name', st.full || '—'), row('Email', st.email || '—'),
        row('Clusters', st.clusters.map(chip)), row('Roles', [...st.roles].map(chip))),
      warn.map((w) => h('div', { class: 'warn-text' }, '⚠ ' + w))),
    () => (st.pwMode === 'manual' && !hints.ok() ? 'password ยังไม่ผ่าน policy (ดูรายการด้านบน)' : '')];
  }

  async function submit(nav, err) {
    const password = st.pwMode === 'generate' ? genLocal(st.name) : st.password;
    nav.querySelectorAll('button').forEach((b) => { b.disabled = true; });
    const out = h('div');
    err.replaceWith(out);
    const data = await act(out, () => api('PUT', `api/users/${enc(st.name)}`, { create: true, clusters: st.clusters,
      roles: [...st.roles], full_name: st.full, email: st.email, password }),
      st.pwMode === 'generate' ? (r) => pwExtra({ ...r, password: r.ok ? password : '' }) : null);
    if (!data) { nav.querySelectorAll('button').forEach((b) => { b.disabled = false; }); return; }
    nav.replaceChildren(h('span', { class: 'muted' }, st.pwMode === 'generate' ? 'copy password ก่อนปิด ระบบจะไม่แสดงอีก' : ''),
      h('button', { type: 'button', class: 'primary', onclick: () => $('#dlg').close() }, 'เสร็จ'));
  }

  render();
}

// ---------- role dialog ----------

function openRole(name) {
  const r = state.ov.roles.find((x) => x.name === name);
  if (!r) return;
  const admin = state.me.admin && !r.reserved && !r.protected;
  const present = Object.keys(r.clusters);
  const body = [];
  if (r.protected) body.push(h('div', { class: 'note lock' }, `role นี้ถูก protect (${r.protected_reason || 'protected'}) แก้หรือลบ role นี้จากเครื่องมือนี้ไม่ได้` +
    (r.grant_blocked ? ' และมอบให้ user ที่ยังไม่มีไม่ได้' : '') + (state.me.super ? '' : ' (superuser ทำได้)')));
  if (present.length > 1) body.push(roleDiffBox(r));

  for (const c of present) {
    const x = r.clusters[c];
    body.push(h('div', { class: 'box' }, h('h3', {}, c),
      x.disabled ? h('div', { class: 'err' }, `ES ไม่ใช้ role นี้ใน cluster นี้ เพราะ license ปัจจุบันไม่รองรับ ${(x.unlicensed_features || []).join(', ')} user ที่ถือ role นี้จะไม่ได้สิทธิ์จาก role นี้เลย (มักเกิดเมื่อ role ถูกสร้างตอนเป็น trial/platinum แล้ว license กลับเป็น basic)`) : null,
      h('div', { class: 'grid2' },
        'Cluster privs', h('div', {}, (x.cluster || []).map(chip)),
        'Indices', h('div', {}, (x.indices || []).length ? x.indices.map((i) => h('div', { class: 'priv' }, h('span', {}, i.names.map(chip)), h('span', { class: 'on' }, i.privileges.join(', ')))) : h('span', { class: 'muted' }, 'ไม่มี')),
        `Users (${x.users.length})`, h('div', {}, x.users.map(chip))),
      h('details', {}, h('summary', { class: 'muted' }, 'JSON definition'), h('pre', {}, JSON.stringify(x.definition, null, 2)))));
  }

  if (admin) {
    const src = present[0];
    const def = { ...r.clusters[src].definition };
    delete def.transient_metadata;
    const ta = h('textarea', { rows: 14, value: JSON.stringify(def, null, 2) });
    const pick = clusterPicker(clusterNames(), (n) => n === src);
    const out = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, `แก้ไข หรือ copy role ไป cluster อื่น (ตั้งต้นจาก ${src})`), ta, pick.el,
      h('button', { type: 'button', class: 'primary', onclick: async () => {
        let d; try { d = JSON.parse(ta.value); } catch (e) { return alert('JSON ไม่ถูกต้อง: ' + e.message); }
        if (!confirm(`Apply role ${name} ไปที่ ${pick.selected().join(', ')} ?`)) return;
        if (await act(out, () => api('PUT', `api/roles/${enc(name)}`, { clusters: pick.selected(), definition: d }))) load();
      } }, 'Apply'), out));

    const pick2 = clusterPicker(present, () => false);
    const out2 = h('div');
    body.push(h('div', { class: 'box danger-zone' }, h('h3', {}, 'ลบ role'), pick2.el,
      h('button', { type: 'button', class: 'danger', onclick: async () => {
        const sel = pick2.selected();
        if (!sel.length) return alert('เลือก cluster ก่อน');
        if (prompt(`พิมพ์ "${name}" เพื่อยืนยันการลบจาก ${sel.join(', ')}`) !== name) return;
        if (await act(out2, () => api('POST', `api/roles/${enc(name)}/delete`, { clusters: sel }))) load();
      } }, 'Delete'), out2));
  }
  openDialog(`Role: ${name}` + (r.reserved ? ' (reserved, read-only)' : ''), ...body);
}

// ---------- role diff ----------

// canon sorts keys recursively and drops runtime-only fields so two
// definitions compare by meaning, not by key order.
function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).sort()) if (k !== 'transient_metadata') o[k] = canon(v[k]);
    return o;
  }
  return v;
}

// lineDiff: classic LCS on lines (role JSON is small, O(n*m) is fine).
function lineDiff(a, b) {
  const n = a.length, m = b.length;
  const L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
    L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push([' ', a[i]]); i++; j++; }
    else if (L[i + 1][j] >= L[i][j + 1]) out.push(['-', a[i++]]);
    else out.push(['+', b[j++]]);
  }
  while (i < n) out.push(['-', a[i++]]);
  while (j < m) out.push(['+', b[j++]]);
  return out;
}

function roleDiffBox(r) {
  const present = Object.keys(r.clusters);
  const sel = (v) => h('select', {}, present.map((c) => h('option', { value: c, selected: c === v }, c)));
  const A = sel(present[0]), B = sel(present[1]);
  const view = h('pre', { class: 'diff' });
  const draw = () => {
    const ta = JSON.stringify(canon(r.clusters[A.value].definition), null, 2).split('\n');
    const tb = JSON.stringify(canon(r.clusters[B.value].definition), null, 2).split('\n');
    const d = lineDiff(ta, tb);
    const same = d.every(([k]) => k === ' ');
    view.replaceChildren(...(same ? [h('span', { class: 'muted' }, 'เหมือนกันทุกบรรทัด')]
      : d.map(([k, line]) => h('div', { class: k === '+' ? 'add' : k === '-' ? 'del' : '' }, k + ' ' + line))));
  };
  A.addEventListener('change', draw); B.addEventListener('change', draw);
  draw();
  return h('details', { class: 'box', open: r.definition_differ },
    h('summary', {}, h('b', {}, 'เทียบ definition ข้าม cluster'), r.definition_differ ? badge('ต่างกัน', 'warn') : badge('เหมือนกัน', 'ok')),
    h('div', { class: 'row' }, h('span', { class: 'del-text' }, '− '), A, ' เทียบกับ ', h('span', { class: 'add-text' }, '+ '), B), view);
}

function openCreateRole() {
  const name = h('input', { autocomplete: 'off' });
  const ta = h('textarea', { rows: 14, value: JSON.stringify({
    cluster: ['monitor'],
    indices: [{ names: ['app-logs-*'], privileges: ['read', 'view_index_metadata'] }],
    applications: [{ application: 'kibana-.kibana', privileges: ['feature_discover.read'], resources: ['*'] }],
    run_as: [], metadata: {},
  }, null, 2) });
  const pick = clusterPicker(clusterNames(), () => false);
  const out = h('div');
  openDialog('Create role', h('div', { class: 'box' }, h('div', { class: 'grid2' }, 'Role name', name), h('h3', { style: 'margin-top:16px' }, 'Definition (JSON)'), ta, pick.el,
    h('button', { type: 'button', class: 'primary', onclick: async () => {
      if (!name.value.trim()) return alert('ใส่ชื่อ role');
      let d; try { d = JSON.parse(ta.value); } catch (e) { return alert('JSON ไม่ถูกต้อง: ' + e.message); }
      if (await act(out, () => api('PUT', `api/roles/${enc(name.value.trim())}`, { clusters: pick.selected(), definition: d }))) load();
    } }, 'Create'), out));
}

// ---------- wiring ----------

document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('.tabs button').forEach((x) => { x.classList.toggle('active', x === b); x.setAttribute('aria-selected', x === b); });
  for (const t of ['users', 'roles', 'apikeys']) $('#tab-' + t).hidden = b.dataset.tab !== t;
  if (b.dataset.tab === 'apikeys' && !state.keys) loadKeys();
}));
['#u-search', '#u-reserved', '#u-diff'].forEach((s) => $(s).addEventListener('input', renderUsers));
['#r-search', '#r-reserved', '#r-diff'].forEach((s) => $(s).addEventListener('input', renderRoles));
$('#refresh').addEventListener('click', () => { load(); if (!$('#tab-apikeys').hidden) loadKeys(); });
['#k-search', '#k-status', '#k-noexp'].forEach((sel) => $(sel).addEventListener('input', renderKeys));
$('#k-invalidate').addEventListener('click', invalidateSelected);
$('#u-create').addEventListener('click', openCreateUser);
$('#r-create').addEventListener('click', openCreateRole);
$('#settings').addEventListener('click', openSettings);
$('#r-reserved').checked = prefs.showBuiltinRoles;
$('#dlg').addEventListener('close', () => { if (!$('#app').hidden) load(); });

// ---------- login ----------

async function showLogin(msg) {
  if ($('#dlg').open) $('#dlg').close();
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#login-err').textContent = msg || '';
  try {
    const info = await api('GET', 'api/auth/info');
    const parts = [];
    if (info.cluster) parts.push(`ใช้ Elasticsearch user ของ cluster "${info.cluster}" ที่มี role ${[...info.admin_roles, ...(info.viewer_roles || [])].join(' / ')}`);
    if (info.local_users) parts.push('หรือ local break-glass account');
    $('#login-hint').textContent = parts.join(' ');
  } catch (_) { /* ignore */ }
  $('#login-user').focus();
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#login-err').textContent = '';
  try {
    await api('POST', 'api/auth/login', { username: $('#login-user').value, password: $('#login-pass').value });
    $('#login-pass').value = '';
    start();
  } catch (err) { $('#login-err').textContent = err.message; }
});

$('#logout').addEventListener('click', async () => {
  await api('POST', 'api/auth/logout', {}).catch(() => {});
  state.ov = null;
  showLogin();
});

async function start() {
  try { state.me = await api('GET', 'api/me'); } catch (_) { return; }
  $('#login').hidden = true;
  $('#app').hidden = false;
  const lvl = state.me.super ? 'superuser' : state.me.admin ? 'admin' : 'viewer';
  $('#me').replaceChildren(h('span', { class: 'who', title: state.me.realm ? 'realm: ' + state.me.realm : '' }, state.me.username),
    h('span', { class: 'lvl ' + (state.me.super ? 'super' : state.me.admin ? 'admin' : '') }, lvl));
  $('#logout').hidden = state.me.open;
  $('#ver').textContent = state.me.version || '';
  document.body.classList.toggle('is-admin', state.me.admin);
  load();
}
start();
