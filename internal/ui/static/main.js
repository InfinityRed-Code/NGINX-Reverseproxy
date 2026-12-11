// NRP WebUI – Einstieg: Anmeldung, Navigation, Darstellung.
import { state, api, auth, h, append, clear, render, setUnauthorizedHandler, can, select } from './core.js';
import './ops.js';
import './admin.js';

const NAV = [
  ['Veröffentlichung', [['overview', '/', 'Übersicht'], ['hosts', '/hosts', 'Hosts'], ['certs', '/certs', 'Zertifikate'],
    ['wildcards', '/wildcards', 'Wildcards'], ['dns', '/dns', 'DNS-Provider'], ['sites', '/sites', 'Sites']]],
  ['Schutz', [['waf', '/waf', 'WAF']]],
  ['Betrieb', [['jobs', '/jobs', 'Jobs'], ['render', '/render', 'Konfiguration', 'admin'], ['audit', '/audit', 'Audit-Log', 'admin'],
    ['settings', '/settings', 'Einstellungen']]],
  ['Zugang', [['clients', '/clients', 'Clients', 'admin'], ['tokens', '/tokens', 'API-Tokens', 'admin'], ['ca', '/ca', 'CA der API']]],
];

const root = document.getElementById('app');

// ── Darstellung: System, hell oder dunkel ──────────────────────────────────

function applyTheme(t) {
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
applyTheme(localStorage.getItem('nrp.theme'));

function themeSelect() {
  const sel = select('theme', localStorage.getItem('nrp.theme') || 'system', [['system', 'wie System'], ['light', 'hell'], ['dark', 'dunkel']]);
  sel.addEventListener('change', () => {
    localStorage.setItem('nrp.theme', sel.value);
    applyTheme(sel.value);
  });
  return h('label', { class: 'theme' }, 'Darstellung ', sel);
}

// ── Anmeldung ──────────────────────────────────────────────────────────────

function login(message) {
  clear(root);
  const err = h('div', { role: 'alert' }, message ? h('p', { class: 'msg msg-wait' }, message) : null);
  const tokenInput = h('input', { type: 'password', name: 'token', id: 'token', required: true, autocomplete: 'current-password', class: 'mono',
    placeholder: 'nrp_…' });
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault();
    clear(err);
    auth.set(tokenInput.value.trim());
    try {
      state.me = (await api('GET', '/me', { noAuthRedirect: true })).data;
      start();
    } catch (e) {
      auth.clear();
      append(err, h('p', { class: 'msg msg-bad' }, e.status === 401
        ? 'Token unbekannt, abgelaufen oder widerrufen. Auf diesem Listener sind nur Tokens gültig (NRP_API_TOKENS_ENABLED).'
        : e.message));
    }
  } },
  h('div', { class: 'field' }, h('label', { for: 'token' }, 'API-Token'), tokenInput,
    h('p', { class: 'hint' }, 'Erstellen mit: docker exec nrp nrp token create NAME --role admin')),
  h('div', { class: 'form-actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Anmelden')));
  append(root, h('main', { class: 'login' },
    h('div', { class: 'login-mark', 'aria-hidden': 'true' }, h('span', {}), h('span', {}), h('span', {})),
    h('h1', {}, 'NRP Reverse Proxy'),
    h('p', { class: 'lead' }, 'Anmelden mit einem API-Token. Das Token bleibt nur in diesem Browser-Tab gespeichert.'),
    err, form,
    h('details', { class: 'login-alt' }, h('summary', {}, 'Lieber mit Client-Zertifikat anmelden'),
      h('p', {}, 'Auf dem mTLS-Port (Standard 8443) meldet sich der Browser mit einem Client-Zertifikat an, ohne Token:'),
      h('ol', {},
        h('li', {}, 'Zertifikat ausstellen: ', h('code', { class: 'mono' }, 'docker exec nrp nrp client issue anna --role admin > anna.pem')),
        h('li', {}, 'In PKCS#12 umwandeln und im Browser importieren, dazu das CA-Zertifikat (', h('code', { class: 'mono' }, 'nrp ca show'), ') als vertrauenswürdig.'),
        h('li', {}, 'Die mTLS-Adresse dieses Servers mit /ui/ öffnen.')))));
  tokenInput.focus();
}

setUnauthorizedHandler(() => {
  auth.clear();
  state.me = null;
  login('Die Anmeldung ist nicht mehr gültig. Bitte erneut anmelden.');
});

// ── Gerüst ─────────────────────────────────────────────────────────────────

function shell() {
  clear(root);
  const links = {};
  const nav = h('nav', { class: 'rail', id: 'rail', 'aria-label': 'Hauptnavigation' },
    h('div', { class: 'brand' }, h('span', { class: 'brand-mark', 'aria-hidden': 'true' }, h('span', {}), h('span', {}), h('span', {})),
      h('span', {}, h('strong', {}, 'NRP'), h('span', { class: 'brand-sub' }, 'Reverse Proxy'))),
    NAV.map(([group, items]) => {
      const visible = items.filter(([, , , role]) => !role || can(role));
      if (!visible.length) return null;
      return h('div', { class: 'nav-group' }, h('h2', {}, group), h('ul', {}, visible.map(([key, path, label]) => {
        const a = h('a', { href: '#' + path }, label);
        links[key] = a;
        return h('li', {}, a);
      })));
    }),
    h('div', { class: 'rail-foot' },
      h('div', { class: 'who', title: state.me.id }, h('strong', {}, state.me.name || state.me.id), h('span', {}, `${state.me.role}, ${state.me.type === 'token' ? 'Token' : state.me.type === 'mtls' ? 'Client-Zertifikat' : state.me.type}`)),
      themeSelect(),
      state.me.type === 'token' ? h('button', { type: 'button', class: 'btn btn-small', onclick: () => { auth.clear(); state.me = null; login('Abgemeldet.'); } }, 'Abmelden') : null));
  const menu = h('button', { type: 'button', class: 'btn menu-toggle', 'aria-controls': 'rail', 'aria-expanded': 'false',
    onclick: () => {
      const open = nav.classList.toggle('open');
      menu.setAttribute('aria-expanded', String(open));
    } }, 'Menü');
  const main = h('main', { id: 'main', tabindex: '-1' });
  append(root, h('a', { class: 'skip', href: '#main', onclick: (e) => { e.preventDefault(); main.focus(); } }, 'Zum Inhalt'),
    h('div', { class: 'shell' }, h('div', { class: 'topbar' }, h('strong', {}, 'NRP'), menu), nav, main));
  const setNav = (key) => {
    for (const [k, a] of Object.entries(links)) {
      if (k === key) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    nav.classList.remove('open');
    menu.setAttribute('aria-expanded', 'false');
  };
  return { main, setNav };
}

let started = false;
function start() {
  const { main, setNav } = shell();
  render(main, setNav);
  if (!started) {
    window.addEventListener('hashchange', () => render(document.getElementById('main'), setNavRef.fn));
    started = true;
  }
  setNavRef.fn = setNav;
}
const setNavRef = { fn: () => {} };

(async () => {
  try {
    state.me = (await api('GET', '/me', { noAuthRedirect: true })).data;
    start();
  } catch (e) {
    if (e.status === 401) login();
    else {
      clear(root);
      append(root, h('main', { class: 'login' }, h('h1', {}, 'NRP Reverse Proxy'), h('p', { class: 'msg msg-bad' }, `Die API antwortet nicht: ${e.message}`)));
    }
  }
})();
