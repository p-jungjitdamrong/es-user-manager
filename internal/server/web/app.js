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
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
const chip = (t) => h('span', { class: 'chip' }, t);
const badge = (t, cls) => h('span', { class: 'badge ' + (cls || '') }, t);

async function api(method, path, body) {
  const r = await fetch(path, {
    method, headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && !path.startsWith('/api/auth/')) { showLogin('session หมดอายุ กรุณา login ใหม่'); throw new Error('login required'); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
const enc = encodeURIComponent;
const clusterNames = () => state.ov.clusters.map((c) => c.name);
const clusterInfo = (n) => state.ov.clusters.find((c) => c.name === n) || {};
const writable = (n) => { const c = clusterInfo(n); return c.ok && !c.read_only; };

// ---------- load ----------

async function load() {
  $('#refresh').disabled = true;
  try {
    state.ov = await api('GET', '/api/overview');
    $('#loaded').textContent = 'โหลดล่าสุด ' + new Date().toLocaleTimeString();
    renderClusters(); renderUsers(); renderRoles();
  } catch (e) { if (e.message !== 'login required') alert('โหลดข้อมูลไม่สำเร็จ: ' + e.message); }
  finally { $('#refresh').disabled = false; }
}

function renderClusters() {
  $('#clusters').replaceChildren(...state.ov.clusters.map((c) => h('div', { class: 'cl' + (c.ok ? '' : ' down') },
    h('b', {}, c.name, c.read_only ? badge('read-only', 'muted') : null),
    c.ok
      ? h('span', { class: 'muted' }, `ES ${c.version} · ${c.cluster_name} · ${c.user_count} users · ${c.role_count} roles`,
          c.license ? badge(c.license, c.license === 'basic' ? 'muted' : 'ok') : null)
      : h('div', { class: 'err' }, c.error,
          /Security must be explicitly enabled/i.test(c.error || '')
            ? h('div', {}, '→ cluster นี้ปิด security อยู่: ตั้ง xpack.security.enabled: true (+ TLS transport) ใน elasticsearch.yml แล้ว restart')
            : null))));
}

// ---------- users table ----------

function renderUsers() {
  const q = $('#u-search').value.trim().toLowerCase();
  const showRes = $('#u-reserved').checked, onlyDiff = $('#u-diff').checked;
  const cls = clusterNames();
  const rows = state.ov.users.filter((u) => {
    if (u.reserved && !showRes) return false;
    if (onlyDiff && !u.roles_differ) return false;
    if (!q) return true;
    return u.username.toLowerCase().includes(q) || Object.values(u.clusters).some((c) =>
      c.roles.some((r) => r.toLowerCase().includes(q)) || (c.email || '').toLowerCase().includes(q) ||
      (c.full_name || '').toLowerCase().includes(q));
  });
  $('#u-table').replaceChildren(
    h('thead', {}, h('tr', {}, h('th', {}, `Username (${rows.length})`), h('th', {}, 'Clusters'), cls.map((c) => h('th', {}, c)))),
    h('tbody', {}, rows.map((u) => h('tr', { onclick: () => openUser(u.username) },
      h('td', {}, h('b', {}, u.username),
        u.reserved ? badge('reserved', 'muted') : null,
        u.roles_differ ? badge('roles differ', 'warn') : null),
      h('td', {}, `${Object.keys(u.clusters).length}/${cls.length}`),
      cls.map((c) => {
        const x = u.clusters[c];
        if (!x) return h('td', { class: 'absent' }, '—');
        return h('td', {}, x.enabled ? null : badge('disabled', 'bad'), x.roles.length ? x.roles.map(chip) : h('span', { class: 'muted' }, '(no roles)'));
      })))));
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
    h('thead', {}, h('tr', {}, h('th', {}, `Role (${rows.length})`), cls.map((c) => h('th', {}, c)))),
    h('tbody', {}, rows.map((r) => h('tr', { onclick: () => openRole(r.name) },
      h('td', {}, h('b', {}, r.name), r.reserved ? badge('reserved', 'muted') : null,
        r.definition_differ ? badge('definition differs', 'warn') : null),
      cls.map((c) => {
        const x = r.clusters[c];
        if (!x) return h('td', { class: 'absent' }, '—');
        const idx = (x.indices || []).flatMap((i) => i.names);
        return h('td', {}, badge(`${x.users.length} users`, 'ok'),
          x.disabled ? badge('disabled by license' + (x.unlicensed_features ? ': ' + x.unlicensed_features.join(',') : ''), 'bad') : null,
          h('div', { class: 'muted' }, idx.slice(0, 4).join(', ') + (idx.length > 4 ? ` +${idx.length - 4}` : '')));
      })))));
}

// ---------- dialog helpers ----------

function openDialog(title, ...body) {
  $('#dlg').classList.remove('narrow');
  $('#dlg-title').textContent = title;
  $('#dlg-body').replaceChildren(...body);
  if (!$('#dlg').open) $('#dlg').showModal();
}

function clusterPicker(names, checkedFn) {
  const boxes = names.map((n) => {
    const cb = h('input', { type: 'checkbox', value: n, checked: checkedFn ? checkedFn(n) : true, disabled: !writable(n) });
    if (!writable(n)) cb.checked = false;
    return { n, cb, el: h('label', { title: writable(n) ? '' : 'cluster down / read-only' }, cb, n) };
  });
  const el = h('div', { class: 'row' }, h('span', { class: 'muted' }, 'Clusters:'), boxes.map((b) => b.el));
  return { el, selected: () => boxes.filter((b) => b.cb.checked).map((b) => b.n) };
}

function resultsView(res, extra) {
  return h('div', { class: 'results' }, res.map((r) => h('div', {},
    r.ok ? h('span', { class: 'ok' }, '✔ ') : h('span', { class: 'bad' }, '✘ '),
    h('b', {}, r.cluster), r.ok ? ' สำเร็จ' : ' — ' + r.error, extra ? extra(r) : null)));
}

async function act(target, fn, extra) {
  target.replaceChildren(h('span', { class: 'muted' }, 'กำลังทำงาน...'));
  try {
    const data = await fn();
    target.replaceChildren(resultsView(data.results, extra));
    return data;
  } catch (e) { target.replaceChildren(h('div', { class: 'results' }, h('span', { class: 'bad' }, '✘ ' + e.message))); }
}

function rolesInput(value, clusterHint) {
  const listId = 'roles-' + Math.random().toString(36).slice(2);
  const names = state.ov.roles.filter((r) => !clusterHint || r.clusters[clusterHint]).map((r) => r.name);
  return [h('input', { type: 'text', value: (value || []).join(', '), list: listId, size: 28, placeholder: 'role1, role2' }),
    h('datalist', { id: listId }, names.map((n) => h('option', { value: n })))];
}
const parseRoles = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);

let pwSeq = 0;
function passwordSection(allowPerCluster = true) {
  const grp = 'pwmode' + (++pwSeq);
  const gen = h('input', { type: 'radio', name: grp, checked: true });
  const man = h('input', { type: 'radio', name: grp });
  const per = h('input', { type: 'checkbox' });
  const pw = h('input', { type: 'password', placeholder: `อย่างน้อย ${state.me.min_password_length} ตัว`, autocomplete: 'new-password', size: 30 });
  const el = h('div', {},
    h('div', { class: 'row' }, h('label', {}, gen, 'Generate อัตโนมัติ'), allowPerCluster ? h('label', {}, per, 'password แยกต่อ cluster') : null,
      h('label', {}, man, 'กำหนดเอง'), pw));
  return { el, value: () => ({ generate: gen.checked, per_cluster: per.checked, password: man.checked ? pw.value : '' }) };
}

const pwExtra = (r) => r.password ? [' → ', h('span', { class: 'pw' }, r.password),
  ' ', h('button', { type: 'button', onclick: (e) => { navigator.clipboard.writeText(r.password); e.target.textContent = 'copied'; } }, 'copy')] : null;

// ---------- user dialog ----------

function openUser(name) {
  const u = state.ov.users.find((x) => x.username === name);
  if (!u) return;
  const admin = state.me.admin;
  const present = Object.keys(u.clusters);
  const absent = clusterNames().filter((c) => !u.clusters[c]);

  const detail = h('table', {},
    h('thead', {}, h('tr', {}, ['Cluster', 'Status', 'Roles', 'Full name', 'Email', admin && !u.reserved ? '' : null].filter((x) => x !== null).map((t) => h('th', {}, t)))),
    h('tbody', {}, present.map((c) => {
      const x = u.clusters[c];
      const out = h('span');
      const [inp, dl] = rolesInput(x.roles, c);
      const canEdit = admin && !u.reserved && writable(c);
      return h('tr', { style: 'cursor:default' },
        h('td', {}, h('b', {}, c)),
        h('td', {}, x.enabled ? badge('enabled', 'ok') : badge('disabled', 'bad'),
          canEdit ? h('div', {}, h('button', { type: 'button', onclick: () => act(out, () =>
            api('POST', `/api/users/${enc(name)}/${x.enabled ? 'disable' : 'enable'}`, { clusters: [c] })) }, x.enabled ? 'Disable' : 'Enable')) : null),
        h('td', {}, canEdit ? [inp, dl] : x.roles.map(chip)),
        h('td', {}, x.full_name || ''), h('td', {}, x.email || ''),
        admin && !u.reserved ? h('td', {}, canEdit ? h('button', { type: 'button', onclick: () => act(out, () =>
          api('PUT', `/api/users/${enc(name)}`, { clusters: [c], roles: parseRoles(inp.value), full_name: x.full_name || '', email: x.email || '', enabled: x.enabled,
            metadata: { [c]: x.metadata || {} } })) }, 'Save roles') : null, out) : null);
    })));

  const body = [detail];

  if (admin) {
    // reset password
    const pick = clusterPicker(present);
    const pw = passwordSection();
    const out = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, '🔑 Reset password'), pick.el, pw.el,
      h('button', { type: 'button', class: 'primary', onclick: () => {
        if (!confirm(`Reset password ของ ${name} บน ${pick.selected().join(', ')} ?`)) return;
        act(out, () => api('POST', `/api/users/${enc(name)}/password`, { clusters: pick.selected(), ...pw.value() }), pwExtra);
      } }, 'Reset password'), out,
      h('div', { class: 'muted' }, 'password ที่ generate จะแสดงครั้งเดียว — ระบบไม่เก็บไว้ที่ไหนเลย')));

    if (!u.reserved && absent.length) {
      // add the same user to other clusters (copy roles from a source cluster)
      const src = present[0];
      const pick2 = clusterPicker(absent);
      const [inp, dl] = rolesInput(u.clusters[src].roles);
      const pw2 = passwordSection(false);
      const out2 = h('div');
      body.push(h('div', { class: 'box' }, h('h3', {}, '➕ เพิ่ม user นี้ไปยัง cluster อื่น'), pick2.el,
        h('div', { class: 'row' }, 'Roles:', inp, dl, h('span', { class: 'muted' }, `(copy จาก ${src})`)), pw2.el,
        h('button', { type: 'button', class: 'primary', onclick: async () => {
          const p = pw2.value();
          let password = p.password;
          if (p.generate) { password = genLocal(); }
          const data = await act(out2, () => api('PUT', `/api/users/${enc(name)}`, { create: true, clusters: pick2.selected(),
            roles: parseRoles(inp.value), full_name: u.clusters[src].full_name || '', email: u.clusters[src].email || '', password }),
            p.generate ? (r) => pwExtra({ ...r, password: r.ok ? password : '' }) : null);
          if (data) load();
        } }, 'Create'), out2));
    }

    if (!u.reserved) {
      const pick3 = clusterPicker(present, () => false);
      const out3 = h('div');
      body.push(h('div', { class: 'box' }, h('h3', {}, '🗑 ลบ user'), pick3.el,
        h('button', { type: 'button', class: 'danger', onclick: async () => {
          const sel = pick3.selected();
          if (!sel.length) return alert('เลือก cluster ก่อน');
          if (prompt(`พิมพ์ "${name}" เพื่อยืนยันการลบจาก ${sel.join(', ')}`) !== name) return;
          if (await act(out3, () => api('POST', `/api/users/${enc(name)}/delete`, { clusters: sel }))) load();
        } }, 'Delete'), out3));
    }
  }
  openDialog(`User: ${name}` + (u.reserved ? ' (reserved)' : ''), ...body);
}

// client-side generator used only when the browser must know the password
// before the request (create). crypto.getRandomValues = CSPRNG.
function genLocal() {
  const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+';
  for (;;) {
    const buf = crypto.getRandomValues(new Uint32Array(20));
    const s = Array.from(buf, (x) => a[x % a.length]).join('');
    if (/[A-Z]/.test(s) && /[a-z]/.test(s) && /\d/.test(s) && /[^A-Za-z0-9]/.test(s)) return s;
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
      st.step > 0 ? h('button', { type: 'button', onclick: () => { st.step--; render(); } }, '← ย้อนกลับ') : h('span'),
      h('span', { class: 'muted' }, `ขั้นที่ ${st.step + 1} / ${steps.length}`),
      h('button', { type: 'submit', class: 'primary' }, st.step < 3 ? 'ถัดไป →' : 'Create user'));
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
      info.replaceChildren(ex.length ? h('span', { class: 'warn-text' }, `มี user นี้อยู่แล้วใน ${ex.join(', ')} — cluster เหล่านั้นจะเลือกไม่ได้ในขั้นถัดไป (แก้ไขผ่านหน้า user แทน)`) : '');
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
        h('span', {}, h('b', {}, n), h('span', { class: 'muted' }, c.ok ? ` ES ${c.version} · ${c.license || ''}` : '')),
        reason ? badge(reason, 'muted') : null);
    });
    return [h('div', {}, h('p', { class: 'muted' }, `สร้าง "${st.name}" ที่ cluster ไหนบ้าง`), h('div', { class: 'opts' }, opts)),
      () => (st.clusters.length ? '' : 'เลือกอย่างน้อย 1 cluster')];
  }

  function renderStep2() {
    const avail = state.ov.roles.filter((r) => st.clusters.some((c) => r.clusters[c]));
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
          return h('label', { class: 'opt' },
            h('input', { type: 'checkbox', checked: st.roles.has(r.name), onchange: (e) => { e.target.checked ? st.roles.add(r.name) : st.roles.delete(r.name); upd(); } }),
            h('span', { class: 'grow' }, h('b', {}, r.name), r.reserved ? badge('built-in', 'muted') : null,
              h('div', { class: 'muted' }, idx.length ? idx.slice(0, 4).join(', ') + (idx.length > 4 ? ` +${idx.length - 4}` : '') : (src.cluster || []).join(', '))),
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
      onchange: () => { st.pwMode = mode; pw.disabled = mode !== 'manual'; if (mode === 'manual') pw.focus(); } }), label, extra || null);
    const pw = h('input', { type: 'password', value: st.password, disabled: st.pwMode !== 'manual', autocomplete: 'new-password',
      placeholder: `อย่างน้อย ${state.me.min_password_length} ตัว`, oninput: (e) => { st.password = e.target.value; } });
    const warn = [];
    for (const r of st.roles) {
      const rv = state.ov.roles.find((x) => x.name === r);
      const miss = st.clusters.filter((c) => !rv.clusters[c]);
      if (miss.length) warn.push(`role ${r} ไม่มีใน ${miss.join(', ')} — user จะไม่ได้สิทธิ์จาก role นี้ใน cluster นั้น`);
    }
    const row = (k, v) => [h('div', { class: 'muted' }, k), h('div', {}, v)];
    return [h('div', {},
      h('div', { class: 'opts' }, mk('generate', 'Generate อัตโนมัติ (20 ตัว, ใช้ password เดียวกันทุก cluster)'), mk('manual', 'กำหนดเอง', pw)),
      h('h3', {}, 'สรุปก่อนสร้าง'),
      h('div', { class: 'review' },
        row('Username', h('b', {}, st.name)), row('Full name', st.full || '—'), row('Email', st.email || '—'),
        row('Clusters', st.clusters.map(chip)), row('Roles', [...st.roles].map(chip))),
      warn.map((w) => h('div', { class: 'warn-text' }, '⚠ ' + w))),
    () => (st.pwMode === 'manual' && st.password.length < state.me.min_password_length ? `password ต้องยาวอย่างน้อย ${state.me.min_password_length} ตัว` : '')];
  }

  async function submit(nav, err) {
    const password = st.pwMode === 'generate' ? genLocal() : st.password;
    nav.querySelectorAll('button').forEach((b) => { b.disabled = true; });
    const out = h('div');
    err.replaceWith(out);
    const data = await act(out, () => api('PUT', `/api/users/${enc(st.name)}`, { create: true, clusters: st.clusters,
      roles: [...st.roles], full_name: st.full, email: st.email, password }),
      st.pwMode === 'generate' ? (r) => pwExtra({ ...r, password: r.ok ? password : '' }) : null);
    if (!data) { nav.querySelectorAll('button').forEach((b) => { b.disabled = false; }); return; }
    nav.replaceChildren(h('span', { class: 'muted' }, st.pwMode === 'generate' ? 'copy password ก่อนปิด — จะไม่แสดงอีก' : ''),
      h('button', { type: 'button', class: 'primary', onclick: () => $('#dlg').close() }, 'เสร็จ'));
  }

  render();
}

// ---------- role dialog ----------

function openRole(name) {
  const r = state.ov.roles.find((x) => x.name === name);
  if (!r) return;
  const admin = state.me.admin && !r.reserved;
  const present = Object.keys(r.clusters);
  const body = [];

  for (const c of present) {
    const x = r.clusters[c];
    body.push(h('div', { class: 'box' }, h('h3', {}, c),
      x.disabled ? h('div', { class: 'err' }, `⚠ ES ไม่ใช้ role นี้ใน cluster นี้ เพราะ license ไม่รองรับ: ${(x.unlicensed_features || []).join(', ')} — user ที่ถือ role นี้จะไม่ได้สิทธิ์จาก role นี้เลย`) : null,
      h('div', { class: 'grid2' },
        'Cluster privs', h('div', {}, (x.cluster || []).map(chip)),
        'Indices', h('div', {}, (x.indices || []).map((i) => h('div', {}, i.names.map(chip), ' → ', h('span', { class: 'muted' }, i.privileges.join(', '))))),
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
    body.push(h('div', { class: 'box' }, h('h3', {}, `✏️ แก้ไข / copy role ไป cluster อื่น (ตั้งต้นจาก ${src})`), ta, pick.el,
      h('button', { type: 'button', class: 'primary', onclick: async () => {
        let d; try { d = JSON.parse(ta.value); } catch (e) { return alert('JSON ไม่ถูกต้อง: ' + e.message); }
        if (!confirm(`Apply role ${name} ไปที่ ${pick.selected().join(', ')} ?`)) return;
        if (await act(out, () => api('PUT', `/api/roles/${enc(name)}`, { clusters: pick.selected(), definition: d }))) load();
      } }, 'Apply'), out));

    const pick2 = clusterPicker(present, () => false);
    const out2 = h('div');
    body.push(h('div', { class: 'box' }, h('h3', {}, '🗑 ลบ role'), pick2.el,
      h('button', { type: 'button', class: 'danger', onclick: async () => {
        const sel = pick2.selected();
        if (!sel.length) return alert('เลือก cluster ก่อน');
        if (prompt(`พิมพ์ "${name}" เพื่อยืนยันการลบจาก ${sel.join(', ')}`) !== name) return;
        if (await act(out2, () => api('POST', `/api/roles/${enc(name)}/delete`, { clusters: sel }))) load();
      } }, 'Delete'), out2));
  }
  openDialog(`Role: ${name}` + (r.reserved ? ' (reserved, read-only)' : ''), ...body);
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
  openDialog('Create role', h('div', { class: 'grid2' }, 'Role name', name), h('h3', {}, 'Definition (JSON)'), ta, pick.el,
    h('button', { type: 'button', class: 'primary', onclick: async () => {
      if (!name.value.trim()) return alert('ใส่ชื่อ role');
      let d; try { d = JSON.parse(ta.value); } catch (e) { return alert('JSON ไม่ถูกต้อง: ' + e.message); }
      if (await act(out, () => api('PUT', `/api/roles/${enc(name.value.trim())}`, { clusters: pick.selected(), definition: d }))) load();
    } }, 'Create'), out);
}

// ---------- wiring ----------

document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => {
  document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('active', x === b));
  $('#tab-users').hidden = b.dataset.tab !== 'users';
  $('#tab-roles').hidden = b.dataset.tab !== 'roles';
}));
['#u-search', '#u-reserved', '#u-diff'].forEach((s) => $(s).addEventListener('input', renderUsers));
['#r-search', '#r-reserved', '#r-diff'].forEach((s) => $(s).addEventListener('input', renderRoles));
$('#refresh').addEventListener('click', load);
$('#u-create').addEventListener('click', openCreateUser);
$('#r-create').addEventListener('click', openCreateRole);
$('#dlg').addEventListener('close', () => { if (!$('#app').hidden) load(); });

// ---------- login ----------

async function showLogin(msg) {
  if ($('#dlg').open) $('#dlg').close();
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#login-err').textContent = msg || '';
  try {
    const info = await api('GET', '/api/auth/info');
    const parts = [];
    if (info.cluster) parts.push(`ใช้ Elasticsearch user ของ cluster "${info.cluster}" — ต้องมี role ${[...info.admin_roles, ...(info.viewer_roles || [])].join(' / ')}`);
    if (info.local_users) parts.push('หรือ local break-glass account');
    $('#login-hint').textContent = parts.join(' ');
  } catch (_) { /* ignore */ }
  $('#login-user').focus();
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#login-err').textContent = '';
  try {
    await api('POST', '/api/auth/login', { username: $('#login-user').value, password: $('#login-pass').value });
    $('#login-pass').value = '';
    start();
  } catch (err) { $('#login-err').textContent = err.message; }
});

$('#logout').addEventListener('click', async () => {
  await api('POST', '/api/auth/logout', {}).catch(() => {});
  state.ov = null;
  showLogin();
});

async function start() {
  try { state.me = await api('GET', '/api/me'); } catch (_) { return; }
  $('#login').hidden = true;
  $('#app').hidden = false;
  $('#me').textContent = `${state.me.username} (${state.me.admin ? 'admin' : 'viewer'}${state.me.realm ? ' · ' + state.me.realm : ''})`;
  $('#logout').hidden = state.me.open;
  document.body.classList.toggle('is-admin', state.me.admin);
  load();
}
start();
