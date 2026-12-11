// NRP WebUI – Kern: API-Zugriff, DOM-Helfer, Navigation, Dialoge, Formate.
// Kein innerHTML mit Daten: alles Dynamische wird als Textknoten eingefuegt.

export const state = { me: null, status: null };

// ── API ────────────────────────────────────────────────────────────────────

export class ApiError extends Error {
  constructor(status, detail, problem) {
    super(detail);
    this.status = status;
    this.problem = problem;
  }
}

// Anmeldung: auf dem mTLS-Listener schickt der Browser das Client-Zertifikat
// selbst mit; auf dem Token-Listener liegt das Token nur in diesem Tab
// (sessionStorage). Weitere Verfahren (z. B. OIDC) setzen hier an.
const TOKEN_KEY = 'nrp.token';
export const auth = {
  token: () => sessionStorage.getItem(TOKEN_KEY),
  set: (t) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
  headers() {
    const t = this.token();
    return t ? { Authorization: 'Bearer ' + t } : {};
  },
};

let onUnauthorized = () => {};
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

export async function api(method, path, opts = {}) {
  const headers = { Accept: 'application/json', ...auth.headers() };
  let body;
  if (opts.body !== undefined) {
    headers['Content-Type'] = opts.merge ? 'application/merge-patch+json' : 'application/json';
    body = JSON.stringify(opts.body);
  }
  if (opts.etag) headers['If-Match'] = opts.etag;
  if (method === 'POST') headers['Idempotency-Key'] = crypto.randomUUID();
  const res = await fetch('/api/v1' + path, { method, headers, body, credentials: 'same-origin', cache: 'no-store' });
  const type = res.headers.get('Content-Type') || '';
  let data = null;
  if (res.status !== 204) data = type.includes('json') ? await res.json().catch(() => null) : await res.text();
  if (res.status === 401 && !opts.noAuthRedirect) onUnauthorized();
  if (!res.ok) throw new ApiError(res.status, (data && data.detail) || res.statusText || 'Fehler', data);
  return { data, etag: res.headers.get('ETag'), status: res.status };
}

export const get = async (path) => (await api('GET', path)).data;
export const enc = encodeURIComponent;

// ── Rollen ─────────────────────────────────────────────────────────────────

const rank = { viewer: 1, operator: 2, admin: 3 };
export const can = (role) => !!state.me && rank[state.me.role] >= rank[role];

// ── DOM ────────────────────────────────────────────────────────────────────

const PROPS = new Set(['value', 'checked', 'disabled', 'selected', 'hidden', 'open', 'multiple', 'required', 'readOnly']);

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  setProps(el, props);
  append(el, kids);
  return el;
}

const SVG = 'http://www.w3.org/2000/svg';
export function s(tag, props, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, String(v));
  }
  append(el, kids);
  return el;
}

function setProps(el, props) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (PROPS.has(k)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}

export function append(el, ...kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.firstChild.remove();
  return el;
}

// ── Formate ────────────────────────────────────────────────────────────────

const dtf = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
const df = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium' });
const tf = new Intl.DateTimeFormat('de-DE', { hour: '2-digit', minute: '2-digit' });
const nf = new Intl.NumberFormat('de-DE');
const nf1 = new Intl.NumberFormat('de-DE', { maximumFractionDigits: 1 });

export const fmt = {
  dateTime: (v) => (v ? dtf.format(new Date(v)) : '–'),
  date: (v) => (v ? df.format(new Date(v)) : '–'),
  time: (v) => (v ? tf.format(new Date(v)) : '–'),
  num: (v) => nf.format(v ?? 0),
  dec: (v) => nf1.format(v ?? 0),
  compact(v) {
    v = v ?? 0;
    if (Math.abs(v) < 10000) return nf.format(Math.round(v));
    if (Math.abs(v) < 1e6) return nf1.format(v / 1e3) + ' Tsd.';
    return nf1.format(v / 1e6) + ' Mio.';
  },
  ms(v) {
    if (!v) return '–';
    if (v >= 10000) return '> 10 s';
    return v >= 1000 ? nf1.format(v / 1000) + ' s' : nf.format(Math.round(v)) + ' ms';
  },
  bytes(v) {
    v = v ?? 0;
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (i ? nf1.format(v) : nf.format(v)) + ' ' + u[i];
  },
  pct: (v) => nf1.format((v ?? 0) * 100) + ' %',
  ago(v) {
    if (!v) return 'nie';
    const sec = Math.round((Date.now() - new Date(v)) / 1000);
    if (sec < 60) return 'gerade eben';
    if (sec < 3600) return `vor ${Math.round(sec / 60)} min`;
    if (sec < 86400) return `vor ${Math.round(sec / 3600)} h`;
    return `vor ${Math.round(sec / 86400)} Tagen`;
  },
};

// ── Status-Kennzeichen: immer Symbol + Wort, nie Farbe allein ───────────────

const STATUS = {
  active: ['good', '✓', 'aktiv'],
  pending_certificate: ['wait', '◷', 'wartet auf Zertifikat'],
  error: ['bad', '!', 'Fehler'],
  online: ['good', '✓', 'online'],
  offline: ['bad', '!', 'offline'],
  pending: ['wait', '◷', 'wartet'],
  queued: ['wait', '◷', 'wartet'],
  running: ['wait', '↻', 'läuft'],
  succeeded: ['good', '✓', 'erledigt'],
  failed: ['bad', '!', 'fehlgeschlagen'],
  applied: ['good', '✓', 'angewendet'],
  rejected: ['bad', '!', 'abgelehnt'],
  rolled_back: ['wait', '↶', 'zurückgenommen'],
  success: ['good', '✓', 'erfolgreich'],
  denied: ['bad', '!', 'verweigert'],
  disabled: ['wait', '–', 'deaktiviert'],
  revoked: ['bad', '–', 'widerrufen'],
};

export function chip(status, label) {
  const [kind, icon, text] = STATUS[status] || ['wait', '•', status];
  return h('span', { class: 'chip chip-' + kind }, h('span', { class: 'chip-icon', 'aria-hidden': 'true' }, icon), label || text);
}

export const mono = (text, cls = '') => h('code', { class: 'mono ' + cls }, text);

// ── Navigation ─────────────────────────────────────────────────────────────

const routes = [];
let cleanups = [];

export function route(pattern, nav, page) {
  routes.push({ re: new RegExp('^' + pattern.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), nav, page });
}

export const go = (path) => { location.hash = '#' + path; };
export const link = (path, ...kids) => h('a', { href: '#' + path }, ...kids);

// every ruft fn periodisch auf, solange die Seite sichtbar und aktiv ist.
export function every(ms, fn) {
  const id = setInterval(() => { if (document.visibilityState === 'visible') fn(); }, ms);
  cleanups.push(() => clearInterval(id));
}

export function onLeave(fn) { cleanups.push(fn); }

let target = null;

// reload zeichnet die aktuelle Seite neu (nach einer Aenderung).
export function reload() {
  if (target) render(target.main, target.setNav);
}

export async function render(main, setNav) {
  target = { main, setNav };
  for (const c of cleanups) c();
  cleanups = [];
  const path = decodeURIComponent(location.hash.slice(1)).split('?')[0] || '/';
  for (const r of routes) {
    const m = path.match(r.re);
    if (!m) continue;
    setNav(r.nav);
    clear(main);
    main.focus({ preventScroll: true });
    try {
      await r.page(main, m.groups || {});
    } catch (e) {
      clear(main);
      append(main, pageHead('Seite konnte nicht geladen werden'), errorBox(e));
    }
    return;
  }
  setNav('');
  clear(main);
  append(main, pageHead('Seite nicht gefunden'), h('p', {}, 'Diese Adresse gibt es im WebUI nicht. ', link('/', 'Zur Übersicht')));
}

// ── Seitenbausteine ────────────────────────────────────────────────────────

export function pageHead(title, ...actions) {
  return h('header', { class: 'page-head' }, h('h1', {}, title), actions.length ? h('div', { class: 'actions' }, actions) : null);
}

export function section(title, ...kids) {
  return h('section', { class: 'block' }, title ? h('h2', {}, title) : null, kids);
}

export function errorBox(e) {
  const msg = e instanceof ApiError ? `${e.message} (HTTP ${e.status})` : String(e && e.message ? e.message : e);
  return h('div', { class: 'msg msg-bad', role: 'alert' }, msg);
}

export function note(text, kind = 'info') {
  return h('div', { class: 'msg msg-' + kind }, text);
}

export function button(label, onclick, opts = {}) {
  return h('button', { type: opts.type || 'button', class: 'btn ' + (opts.kind ? 'btn-' + opts.kind : ''), onclick, title: opts.title, disabled: opts.disabled }, label);
}

// busy sperrt einen Knopf, solange die Aktion laeuft, und zeigt Fehler als Meldung.
export async function busy(btn, fn) {
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');
  try {
    return await fn();
  } catch (e) {
    toast(e.message || String(e), 'bad');
    throw e;
  } finally {
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
  }
}

export function table(cols, rows, opts = {}) {
  const head = h('thead', {}, h('tr', {}, cols.map((c) => h('th', { scope: 'col', class: c.cls }, c.label))));
  const body = h('tbody', {});
  if (!rows.length) {
    body.append(h('tr', {}, h('td', { class: 'empty', colSpan: cols.length }, opts.empty || 'Keine Einträge.')));
  }
  for (const row of rows) {
    const tr = h('tr', { class: opts.rowClass ? opts.rowClass(row) : '' }, cols.map((c) => h('td', { class: c.cls }, c.cell(row))));
    if (opts.onRow) {
      tr.classList.add('clickable');
      tr.addEventListener('click', (ev) => { if (!ev.target.closest('a,button,input,select,label')) opts.onRow(row); });
    }
    body.append(tr);
  }
  return h('div', { class: 'table-wrap' }, h('table', { class: 'data' }, head, body));
}

// ── Meldungen ──────────────────────────────────────────────────────────────

export function toast(text, kind = 'good') {
  const box = document.getElementById('toasts');
  const t = h('div', { class: 'toast toast-' + kind, role: kind === 'bad' ? 'alert' : 'status' }, text);
  box.append(t);
  setTimeout(() => t.remove(), kind === 'bad' ? 9000 : 4000);
}

// ── Dialoge ────────────────────────────────────────────────────────────────

// dialog oeffnet ein modales Fenster. submit(form) wird beim Bestaetigen
// aufgerufen; wirft es, bleibt der Dialog offen und zeigt den Fehler.
export function dialog({ title, body, submitLabel, danger, submit, wide, cancelLabel = 'Abbrechen' }) {
  return new Promise((resolve) => {
    const err = h('div', { class: 'dialog-error' });
    const ok = submitLabel ? h('button', { type: 'submit', class: 'btn ' + (danger ? 'btn-danger' : 'btn-primary') }, submitLabel) : null;
    const form = h('form', { method: 'dialog', class: 'dialog-form', novalidate: true },
      h('h2', {}, title), h('div', { class: 'dialog-body' }, body), err,
      h('div', { class: 'dialog-actions' },
        h('button', { type: 'button', class: 'btn', onclick: () => close(undefined) }, submitLabel ? cancelLabel : 'Schließen'), ok));
    const dlg = h('dialog', { class: 'dialog' + (wide ? ' dialog-wide' : '') }, form);
    const close = (v) => { dlg.close(); dlg.remove(); resolve(v); };
    dlg.addEventListener('cancel', (e) => { e.preventDefault(); close(undefined); });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (!submit) return close(true);
      clear(err);
      if (!form.checkValidity()) { form.reportValidity(); return; }
      ok.disabled = true;
      try {
        close((await submit(form)) ?? true);
      } catch (ex) {
        append(err, errorBox(ex));
        ok.disabled = false;
      }
    });
    document.body.append(dlg);
    dlg.showModal();
    const first = form.querySelector('input:not([type=hidden]),select,textarea');
    (first || ok || form).focus();
  });
}

export function confirm({ title, text, label, danger = true, extra }) {
  return dialog({ title, body: [h('p', {}, text), extra], submitLabel: label, danger, submit: (form) => form });
}

// ── Formulare ──────────────────────────────────────────────────────────────

export function field(label, input, hint) {
  const id = input.id || 'f-' + Math.random().toString(36).slice(2, 9);
  input.id = id;
  return h('div', { class: 'field' }, h('label', { for: id }, label), input, hint ? h('p', { class: 'hint' }, hint) : null);
}

export function input(name, value, opts = {}) {
  return h('input', { name, value: value ?? '', type: opts.type || 'text', class: opts.mono ? 'mono' : '', placeholder: opts.placeholder,
    required: opts.required, min: opts.min, max: opts.max, step: opts.step, autocomplete: opts.autocomplete || 'off', spellcheck: 'false',
    pattern: opts.pattern, readOnly: opts.readOnly });
}

export function select(name, value, options) {
  return h('select', { name }, options.map(([v, l]) => h('option', { value: v, selected: String(v) === String(value ?? '') }, l)));
}

export function check(name, checked, label, hint) {
  const id = 'c-' + Math.random().toString(36).slice(2, 9);
  return h('div', { class: 'field field-check' },
    h('input', { type: 'checkbox', name, id, checked: !!checked }), h('label', { for: id }, label), hint ? h('p', { class: 'hint' }, hint) : null);
}

export function textarea(name, value, opts = {}) {
  return h('textarea', { name, rows: opts.rows || 6, class: opts.mono !== false ? 'mono' : '', spellcheck: 'false', placeholder: opts.placeholder }, value ?? '');
}

// values liest ein Formular: Checkboxen als bool, Zahlenfelder als Zahl, leere Felder als "".
export function values(form) {
  const out = {};
  for (const el of form.elements) {
    if (!el.name) continue;
    if (el.type === 'checkbox') out[el.name] = el.checked;
    else if (el.type === 'number') out[el.name] = el.value === '' ? null : Number(el.value);
    else if (el.type === 'radio') { if (el.checked) out[el.name] = el.value; }
    else out[el.name] = el.value.trim();
  }
  return out;
}

export const orNull = (v) => (v === '' || v == null ? null : v);

// download speichert Text als Datei.
export function download(name, text, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('In die Zwischenablage kopiert.');
  } catch {
    toast('Kopieren nicht möglich – bitte markieren und manuell kopieren.', 'bad');
  }
}

// secretBox zeigt einen einmalig angezeigten Wert mit Kopieren und Speichern.
export function secretBox(label, text, fileName) {
  return h('div', { class: 'secret' },
    h('div', { class: 'secret-head' }, h('strong', {}, label),
      h('span', { class: 'actions' }, button('Kopieren', () => copy(text)), fileName ? button('Speichern', () => download(fileName, text)) : null)),
    h('pre', { class: 'mono' }, text));
}
