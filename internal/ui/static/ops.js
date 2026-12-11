// NRP WebUI – Veroeffentlichung: Uebersicht, Hosts, Zertifikate, Wildcards, DNS-Provider.
import {
  api, auth, get, enc, can, state, h, append, clear, fmt, chip, mono, route, go, reload, link, every, onLeave, pageHead, section, errorBox, note,
  button, busy, table, toast, dialog, confirm, field, input, select, check, textarea, values, orNull, secretBox,
} from './core.js';
import { statusColumns, latencyLines, sparkline, strip, rebucket, legend } from './charts.js';

// ── Gemeinsame Bausteine ───────────────────────────────────────────────────

export function upstreamText(u) {
  return `${u.scheme}://${u.address.includes(':') ? '[' + u.address + ']' : u.address}:${u.port}`;
}

// route: oeffentlicher Name, Verbindungslinie, Upstream – der Weg einer Anfrage.
function routeCell(host) {
  return h('div', { class: 'route' },
    link('/hosts/' + enc(host.fqdn), mono(host.fqdn, 'route-from')),
    h('span', { class: 'route-wire', 'aria-hidden': 'true' }),
    h('span', { class: 'route-to' }, mono(upstreamText(host.upstream)),
      host.upstream.site ? h('span', { class: 'via' }, ' über Site ', link('/sites/' + enc(host.upstream.site), host.upstream.site)) : null));
}

function certCell(c, fqdn) {
  if (!c) return h('span', { class: 'muted' }, 'keins');
  const days = Math.floor((new Date(c.not_after) - Date.now()) / 86400000);
  return h('span', { class: days < 14 ? 'warn-text' : '' }, fmt.date(c.not_after),
    c.name !== fqdn ? h('span', { class: 'muted' }, ' (', mono(c.name), ')') : null);
}

async function jobToast(job, what) {
  if (!job) return;
  toast(`${what}: Job ${job.id.slice(-6)} gestartet.`);
}

// ── Uebersicht ─────────────────────────────────────────────────────────────

route('/', 'overview', async (main) => {
  append(main, pageHead('Übersicht'));
  const body = h('div', {});
  main.append(body);
  const load = async () => {
    const [st, mon, hosts] = await Promise.all([get('/status'), get('/monitor'), get('/hosts?limit=500')]);
    state.status = st;
    clear(body);
    append(body, attention(st, mon, hosts.items), facts(st, mon), routes(hosts.items, mon));
    if (mon.global_events.length) append(body, section('nginx-Meldungen ohne Host', eventsTable(mon.global_events.slice(0, 15))));
  };
  await load();
  every(10000, () => load().catch(() => {}));
});

function attention(st, mon, hosts) {
  const items = [];
  const add = (kind, text, href) => items.push(h('li', { class: 'att-' + kind }, h('span', { class: 'att-icon', 'aria-hidden': 'true' }, kind === 'bad' ? '!' : '◷'),
    href ? link(href, text) : text));
  if (!st.nginx.running) add('bad', 'nginx läuft nicht.', null);
  if (st.render.last_error) add('bad', `Letzte Konfiguration wurde abgelehnt: ${st.render.last_error}`, '/render');
  if (st.render.pinned) add('wait', `Rollback aktiv (Generation ${st.render.generation}): Änderungen werden erst nach „Jetzt anwenden“ übernommen.`, '/render');
  for (const host of hosts.filter((x) => x.status === 'error')) add('bad', `${host.fqdn}: ${host.status_detail || 'Fehler'}`, '/hosts/' + enc(host.fqdn));
  const pending = hosts.filter((x) => x.status === 'pending_certificate');
  if (pending.length) add('wait', `${pending.length} Host(s) warten auf ein Zertifikat und werden noch nicht ausgeliefert.`, '/hosts');
  if (st.certificates.expiring_30d) add('wait', `${st.certificates.expiring_30d} Zertifikat(e) laufen in den nächsten 30 Tagen ab.`, '/certs');
  if (st.jobs.failed) add('bad', `${st.jobs.failed} Zertifikatsjob(s) sind fehlgeschlagen.`, '/jobs');
  if (st.wireguard.enabled && st.wireguard.sites_online < st.wireguard.sites_total) {
    add('bad', `${st.wireguard.sites_total - st.wireguard.sites_online} von ${st.wireguard.sites_total} Sites sind nicht verbunden.`, '/sites');
  }
  for (const m of mon.hosts) {
    const w = m.last_5m;
    const e5 = w.status['5xx'] || 0;
    if (w.requests >= 10 && e5 / w.requests >= 0.05) {
      add('bad', `${m.fqdn === '_' ? 'Unbekannte Namen' : m.fqdn}: ${fmt.pct(e5 / w.requests)} Serverfehler in den letzten 5 Minuten.`, m.known ? '/hosts/' + enc(m.fqdn) : null);
    }
  }
  return section('Braucht Aufmerksamkeit', items.length ? h('ul', { class: 'attention' }, items) : h('p', { class: 'calm' }, 'Keine offenen Punkte.'));
}

function facts(st, mon) {
  const perMin = mon.hosts.reduce((a, m) => a + m.last_5m.requests, 0) / 5;
  const fact = (label, value, extra) => h('div', { class: 'fact' }, h('div', { class: 'fact-label' }, label), h('div', { class: 'fact-value' }, value), extra);
  return h('section', { class: 'facts', 'aria-label': 'Zustand' },
    fact('nginx', st.nginx.running ? `läuft${st.nginx.version ? ', ' + st.nginx.version : ''}` : 'gestoppt'),
    mon.enabled
      ? fact('Aktive Verbindungen', mon.nginx ? fmt.num(mon.nginx.active) : '–',
        sparkline(mon.connections, { label: 'Aktive Verbindungen', value: (p) => p.active, time: (p) => p.t, height: 36 }))
      : fact('Monitoring', 'aus', h('div', { class: 'muted small' }, 'NRP_MONITOR_ENABLED')),
    mon.enabled ? fact('Anfragen pro Minute', fmt.dec(perMin), h('div', { class: 'muted small' }, 'Mittel der letzten 5 Minuten')) : null,
    ...systemFacts(mon, fact),
    fact('Hosts', `${st.hosts.active} aktiv`, h('div', { class: 'muted small' }, `${st.hosts.pending_certificate} wartend, ${st.hosts.error} mit Fehler`)),
    fact('Zertifikate', fmt.num(st.certificates.total), h('div', { class: 'muted small' }, st.certificates.next_expiry ? `nächster Ablauf ${fmt.date(st.certificates.next_expiry)}` : 'keins')),
    fact('WAF', { On: 'blockiert', DetectionOnly: 'nur erkennen', Off: 'aus' }[st.waf.mode], h('div', { class: 'muted small' }, `${st.waf.hosts} Host(s) geschützt`)),
    st.wireguard.enabled ? fact('Sites', `${st.wireguard.sites_online} von ${st.wireguard.sites_total} online`) : null,
  );
}

// systemFacts: Auslastung des gesamten Systems und des NRP-Containers.
function systemFacts(mon, fact) {
  const sys = mon.system;
  if (!sys) return [];
  const ctr = [];
  if (sys.container_cpu_percent != null) ctr.push(`${fmt.dec(sys.container_cpu_percent)} %`);
  const mem = [];
  if (sys.container_mem_used != null) mem.push(fmt.bytes(sys.container_mem_used) + (sys.container_mem_limit ? ` von ${fmt.bytes(sys.container_mem_limit)}` : ''));
  return [
    fact('CPU (System)', `${fmt.dec(sys.cpu_percent)} %`, [
      sparkline(mon.system_series, { label: 'CPU', value: (p) => p.cpu, time: (p) => p.t, height: 36, max: 100, format: (v) => fmt.dec(v) + ' %' }),
      h('div', { class: 'muted small' }, `${sys.cpus} Kerne, Last ${fmt.dec(sys.load1)}${ctr.length ? `, davon NRP ${ctr[0]}` : ''}`)]),
    fact('Arbeitsspeicher (System)', `${fmt.bytes(sys.mem_used)} von ${fmt.bytes(sys.mem_total)}`, [
      sparkline(mon.system_series, { label: 'Belegt', value: (p) => p.mem, time: (p) => p.t, height: 36, max: sys.mem_total, format: (v) => fmt.bytes(v) }),
      h('div', { class: 'muted small' }, mem.length ? `davon NRP ${mem[0]}` : `${fmt.pct(sys.mem_used / sys.mem_total)} belegt`)]),
  ];
}

function routes(hosts, mon) {
  const byName = Object.fromEntries(mon.hosts.map((m) => [m.fqdn, m]));
  const rows = hosts.map((x) => ({ host: x, m: byName[x.fqdn] }));
  const cols = [
    { label: 'Route', cell: (r) => routeCell(r.host) },
    { label: 'Status', cell: (r) => chip(r.host.status) },
  ];
  if (mon.enabled) {
    cols.push(
      { label: 'Anfragen/min', cls: 'num', cell: (r) => (r.m ? fmt.dec(r.m.last_5m.requests / 5) : '–') },
      { label: '5xx (60 min)', cls: 'num', cell: (r) => (r.m ? errShare(r.m.last_60m) : '–') },
      { label: 'p95', cls: 'num', cell: (r) => (r.m ? fmt.ms(r.m.last_5m.p95_ms) : '–') },
      { label: 'Letzte 60 Minuten', cell: (r) => (r.m ? strip(r.m.trend) : '') },
    );
  }
  const unknown = byName._;
  return section('Routen',
    mon.enabled ? legend([{ cls: 'seg-ok', label: 'ohne Fehler' }, { cls: 'seg-c4', label: '4xx' }, { cls: 'seg-c5', label: '5xx' }]) : null,
    table(cols, rows, { empty: 'Noch keine Hosts. Unter „Hosts“ einen anlegen.', onRow: (r) => go('/hosts/' + enc(r.host.fqdn)) }),
    unknown && unknown.total ? h('p', { class: 'muted small' },
      `Unbekannte Namen (Catch-All): ${fmt.num(unknown.last_60m.requests)} Anfragen in 60 Minuten, meist Scanner. `, link('/hosts/_', 'Details')) : null,
    mon.enabled ? null : note('Monitoring ist aus. Mit NRP_MONITOR_ENABLED=true (Standard bei NRP_UI_ENABLED=true) zeigt diese Seite Verkehr und Fehler je Host.'));
}

function errShare(w) {
  const e5 = w.status['5xx'] || 0;
  if (!w.requests) return h('span', { class: 'muted' }, '–');
  return h('span', { class: e5 / w.requests >= 0.05 ? 'bad-text' : '' }, fmt.pct(e5 / w.requests));
}

// ── Hosts ──────────────────────────────────────────────────────────────────

route('/hosts', 'hosts', async (main) => {
  const add = can('operator') ? button('Host anlegen', () => hostDialog(), { kind: 'primary' }) : null;
  append(main, pageHead('Hosts', add));
  const hosts = (await get('/hosts?limit=500')).items;
  append(main, table([
    { label: 'Route', cell: routeCell },
    { label: 'Port', cls: 'num', cell: (x) => x.external_port },
    { label: 'WebSockets', cell: (x) => (x.websockets ? 'ja' : 'nein') },
    { label: 'WAF', cell: (x) => (x.waf ? 'ja' : 'nein') },
    { label: 'Status', cell: (x) => chip(x.status) },
    { label: 'Zertifikat bis', cell: (x) => certCell(x.certificate, x.fqdn) },
  ], hosts, { empty: 'Noch keine Hosts.', onRow: (x) => go('/hosts/' + enc(x.fqdn)) }));
});

async function hostDialog(existing, etag) {
  const [settings, sites] = await Promise.all([get('/settings'), get('/sites').catch(() => ({ items: [] }))]);
  const x = existing || { upstream: { scheme: 'http', address: '', port: '' }, external_port: 443, websockets: false, waf: false };
  const customHsts = !!x.hsts;
  const hs = x.hsts || settings.hsts;
  const hstsBox = h('fieldset', { class: 'sub', disabled: !customHsts },
    field('max-age (Sekunden)', input('hsts_max_age', hs.max_age, { type: 'number', min: 0 })),
    check('hsts_sub', hs.include_subdomains, 'includeSubDomains'),
    check('hsts_preload', hs.preload, 'preload', 'Kaum rückgängig zu machen: Browser merken sich die Domain dauerhaft als HTTPS-only.'));
  const hstsToggle = check('hsts_custom', customHsts, 'Eigene HSTS-Werte statt der Einstellungen');
  hstsToggle.querySelector('input').addEventListener('change', (e) => { hstsBox.disabled = !e.target.checked; });
  const body = [
    existing ? null : field('Öffentlicher Name (FQDN)', input('fqdn', '', { required: true, mono: true, placeholder: 'app.example.com' })),
    h('div', { class: 'row row-upstream' },
      field('Schema', select('scheme', x.upstream.scheme, [['http', 'http'], ['https', 'https']])),
      field('Interne Adresse (IP oder Hostname)', input('address', x.upstream.address, { required: true, mono: true, placeholder: '192.168.1.10' })),
      field('Port', input('port', x.upstream.port, { type: 'number', min: 1, max: 65535, required: true, placeholder: '8080' }))),
    sites.items.length ? field('Über WireGuard-Site', select('site', x.upstream.site || '', [['', 'nein, direkt erreichbar'], ...sites.items.map((st) => [st.name, `${st.name} (${st.subnet})`])]),
      'Die Adresse muss dann im Netz der Site liegen.') : null,
    h('div', { class: 'row' },
      field('Externer Port', input('external_port', x.external_port, { type: 'number', min: 1, max: 65535 }), 'Andere als 443 zusätzlich in compose.yaml veröffentlichen.'),
      field('Max. Anfragegröße', input('client_max_body_size', x.client_max_body_size || '', { placeholder: `Standard: ${settings.client_max_body_size}`, mono: true }), 'z. B. 100M, 2g')),
    check('websockets', x.websockets, 'WebSockets durchreichen'),
    check('waf', x.waf, 'WAF (Coraza) für diesen Host', 'Ob blockiert oder nur erkannt wird, steht unter „WAF“.'),
    hstsToggle, hstsBox,
    field('Kontakt-E-Mail (optional)', input('acme_email', x.acme_email || '', { type: 'email' })),
  ];
  const result = await dialog({
    title: existing ? `${existing.fqdn} bearbeiten` : 'Host anlegen', body, wide: true,
    submitLabel: existing ? 'Speichern' : 'Anlegen',
    submit: async (form) => {
      const v = values(form);
      const doc = {
        upstream: { scheme: v.scheme, address: v.address, port: v.port, site: orNull(v.site) },
        external_port: v.external_port || 443, websockets: v.websockets, waf: v.waf,
        client_max_body_size: orNull(v.client_max_body_size), acme_email: orNull(v.acme_email),
        hsts: v.hsts_custom ? { max_age: v.hsts_max_age ?? 0, include_subdomains: v.hsts_sub, preload: v.hsts_preload } : null,
      };
      if (existing) return (await api('PATCH', '/hosts/' + enc(existing.fqdn), { body: doc, merge: true, etag })).data;
      doc.fqdn = v.fqdn;
      return (await api('POST', '/hosts', { body: doc })).data;
    },
  });
  if (!result) return;
  if (existing) {
    toast('Gespeichert.');
    reload();
  } else {
    await jobToast(result.job, 'Zertifikat');
    toast(`Host ${result.host.fqdn} angelegt.`);
    go('/hosts/' + enc(result.host.fqdn));
  }
}

route('/hosts/:fqdn', 'hosts', async (main, p) => {
  const fqdn = decodeURIComponent(p.fqdn).split('?')[0];
  if (fqdn === '_') return unknownPage(main);
  const { data: x, etag } = await api('GET', '/hosts/' + enc(fqdn));
  const actions = [];
  if (can('operator')) {
    actions.push(button('Bearbeiten', () => hostDialog(x, etag)));
    if (x.certificate && x.certificate.name === x.fqdn) {
      actions.push(button('Zertifikat erneuern', (ev) => busy(ev.currentTarget, async () => {
        const job = (await api('POST', `/certificates/${enc(x.fqdn)}/renew`)).data;
        jobToast(job, 'Erneuerung');
      })));
    }
    actions.push(button('Entfernen', () => deleteHost(x, etag), { kind: 'danger' }));
  }
  append(main, pageHead(x.fqdn, ...actions));
  main.querySelector('h1').classList.add('mono');
  const dl = (rows) => h('dl', { class: 'facts-list' }, rows.filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  append(main, h('div', { class: 'split' },
    section('Weiterleitung', dl([
      ['Status', [chip(x.status), x.status_detail ? h('div', { class: 'detail' }, x.status_detail) : null]],
      ['Upstream', mono(upstreamText(x.upstream))],
      x.upstream.site ? ['Über Site', link('/sites/' + enc(x.upstream.site), x.upstream.site)] : null,
      ['Externer Port', String(x.external_port)],
      ['WebSockets', x.websockets ? 'ja' : 'nein'],
      ['WAF', x.waf ? 'ja' : 'nein'],
      ['Max. Anfragegröße', x.client_max_body_size || 'Standard'],
      ['HSTS', x.hsts ? `max-age=${x.hsts.max_age}${x.hsts.include_subdomains ? ', includeSubDomains' : ''}${x.hsts.preload ? ', preload' : ''}` : 'Standard'],
      x.acme_email ? ['Kontakt', x.acme_email] : null,
    ])),
    section('Zertifikat', x.certificate ? dl([
      ['Name', link('/certs', mono(x.certificate.name))],
      ['Gültig bis', certCell(x.certificate, x.certificate.name)],
      ['Aussteller', x.certificate.issuer],
      x.certificate.name !== x.fqdn ? ['Hinweis', 'Wildcard-Zertifikat; erneuert wird es unter „Wildcards“.'] : null,
    ]) : h('p', { class: 'muted' }, x.status === 'pending_certificate' ? 'Wird ausgestellt. Der Host wird erst danach ausgeliefert.' : 'Kein Zertifikat.'))));
  await hostMonitor(main, fqdn);
  liveLog(main, fqdn);
});

async function deleteHost(x, etag) {
  const own = x.certificate && x.certificate.name === x.fqdn;
  const form = await confirm({
    title: `${x.fqdn} entfernen?`, label: 'Host entfernen',
    text: 'nginx liefert den Namen danach nicht mehr aus.',
    extra: own ? [check('keep_cert', false, 'Zertifikat behalten', 'Für ein späteres erneutes Anlegen ohne neue Ausstellung.'),
      check('revoke', false, 'Zertifikat bei der CA widerrufen')] : null,
  });
  if (!form) return;
  const v = values(form);
  const q = new URLSearchParams({ keep_cert: !!v.keep_cert, revoke: !!v.revoke });
  await api('DELETE', `/hosts/${enc(x.fqdn)}?${q}`, { etag });
  toast(`${x.fqdn} entfernt.`);
  go('/hosts');
}

// ── Monitoring eines Hosts ─────────────────────────────────────────────────

async function hostMonitor(main, fqdn, title = 'Monitoring') {
  const box = h('div', {});
  const range = { v: '60' };
  const switcher = h('div', { class: 'seg-switch', role: 'group', 'aria-label': 'Zeitraum' },
    [['60', '60 Minuten'], ['24', '24 Stunden']].map(([k, l]) => h('button', { type: 'button', class: 'btn btn-small', 'aria-pressed': String(k === range.v),
      onclick: (ev) => {
        range.v = k;
        for (const b of switcher.children) b.setAttribute('aria-pressed', String(b === ev.currentTarget));
        load();
      } }, l)));
  const sec = h('section', { class: 'block' }, h('div', { class: 'block-head' }, h('h2', {}, title), switcher), box);
  main.append(sec);
  const load = async () => {
    let m;
    try {
      m = await get('/monitor/hosts/' + enc(fqdn));
    } catch (e) {
      clear(box);
      append(box, e.status === 409 ? note('Monitoring ist aus (NRP_MONITOR_ENABLED).') : errorBox(e));
      return;
    }
    const day = range.v === '24';
    const w = day ? m.last_24h : m.last_60m;
    const buckets = day ? rebucket(m.fives, 3) : m.minutes;
    const minutes = day ? 1440 : 60;
    const e5 = w.status['5xx'] || 0, e4 = w.status['4xx'] || 0;
    const stat = (label, value, sub) => h('div', { class: 'stat' }, h('div', { class: 'stat-label' }, label), h('div', { class: 'stat-value' }, value), sub ? h('div', { class: 'stat-sub' }, sub) : null);
    // Aufgeklappte Tabellenansichten bleiben beim Aktualisieren offen.
    const opened = [...box.querySelectorAll('details')].map((d) => d.open);
    clear(box);
    append(box,
      h('div', { class: 'stats' },
        stat('Anfragen', fmt.num(w.requests), `${fmt.dec(w.requests / minutes)} pro Minute`),
        stat('Serverfehler (5xx)', w.requests ? fmt.pct(e5 / w.requests) : '–', `${fmt.num(e5)} Anfragen`),
        stat('Client-Fehler (4xx)', w.requests ? fmt.pct(e4 / w.requests) : '–', `${fmt.num(e4)} Anfragen`),
        stat('Antwortzeit p95', fmt.ms(w.p95_ms), `Median ${fmt.ms(w.p50_ms)}, p99 ${fmt.ms(w.p99_ms)}`),
        stat('Gleichzeitig (geschätzt)', fmt.dec(m.in_flight), 'Mittel der letzten 5 Minuten'),
        stat('WAF-Treffer', fmt.num(w.waf), `${fmt.num(w.waf_blocked)} blockiert`),
        stat('Fehlerlog', fmt.num(w.errors), 'Einträge von nginx'),
        stat('Datenmenge', fmt.bytes(w.bytes), `letzte Anfrage ${fmt.ago(m.last_request_at)}`)),
      h('h3', {}, day ? 'Anfragen je 15 Minuten' : 'Anfragen je Minute'),
      statusColumns(buckets, { step: day ? '15 Minuten' : 'Minute' }),
      h('div', { class: 'split' },
        h('div', {}, h('h3', {}, 'Antwortzeit'), latencyLines(buckets)),
        h('div', {}, h('h3', {}, 'Statuscodes'), codesTable(w))),
      h('h3', {}, 'Letzte Fehler und WAF-Treffer'), eventsTable(m.events));
    box.querySelectorAll('details').forEach((d, i) => { d.open = !!opened[i]; });
  };
  await load();
  every(10000, () => load().catch(() => {}));
}

const CODE_TEXT = {
  101: 'Protokollwechsel (WebSocket)', 200: 'OK', 201: 'Angelegt', 204: 'Kein Inhalt', 206: 'Teilinhalt', 301: 'Dauerhaft umgeleitet', 302: 'Umgeleitet',
  304: 'Nicht geändert', 307: 'Umgeleitet', 308: 'Dauerhaft umgeleitet', 400: 'Ungültige Anfrage', 401: 'Nicht angemeldet', 403: 'Verboten (auch WAF)',
  404: 'Nicht gefunden', 405: 'Methode nicht erlaubt', 408: 'Zeitüberschreitung (Client)', 413: 'Anfrage zu groß', 429: 'Zu viele Anfragen',
  499: 'Client hat abgebrochen', 500: 'Interner Fehler', 502: 'Bad Gateway: Upstream nicht erreichbar', 503: 'Nicht verfügbar', 504: 'Gateway Timeout: Upstream zu langsam',
};

function codesTable(w) {
  const rows = Object.entries(w.codes).map(([c, n]) => ({ c: Number(c), n })).sort((a, b) => b.n - a.n);
  return table([
    { label: 'Code', cell: (r) => h('span', { class: r.c >= 500 ? 'bad-text' : r.c >= 400 ? 'warn-text' : '' }, String(r.c)) },
    { label: 'Bedeutung', cell: (r) => CODE_TEXT[r.c] || '' },
    { label: 'Anzahl', cls: 'num', cell: (r) => fmt.num(r.n) },
    { label: 'Anteil', cls: 'num', cell: (r) => fmt.pct(r.n / w.requests) },
  ], rows, { empty: 'Keine Anfragen im Zeitraum.' });
}

const SOURCE = { access: 'Zugriff', error: 'Fehlerlog', waf: 'WAF' };
const LEVEL = { emerg: 'Notfall', alert: 'Alarm', crit: 'kritisch', error: 'Fehler', warn: 'Warnung', notice: 'Hinweis', info: 'Info',
  blocked: 'blockiert', detected: 'erkannt' };

function eventMessage(e) {
  if (e.source === 'access' && CODE_TEXT[e.status]) return `${e.status} ${CODE_TEXT[e.status]}`;
  return e.message;
}

export function eventsTable(events) {
  return table([
    { label: 'Zeit', cell: (e) => h('span', { title: fmt.dateTime(e.time) }, fmt.time(e.time)) },
    { label: 'Quelle', cell: (e) => SOURCE[e.source] },
    { label: 'Art', cell: (e) => (e.source === 'access' ? String(e.status) : LEVEL[e.level] || e.level || '') },
    { label: 'Anfrage', cell: (e) => (e.path ? mono(`${e.method || ''} ${e.path}`.trim(), 'wrap') : '') },
    { label: 'Client', cell: (e) => (e.client ? mono(e.client) : '') },
    { label: 'Meldung', cell: (e) => h('span', { class: 'wrap' }, eventMessage(e)) },
  ], events, { empty: 'Keine Fehler erfasst.' });
}

async function unknownPage(main) {
  append(main, pageHead('Unbekannte Namen'),
    h('p', { class: 'lead' }, 'Anfragen an Namen, für die kein Host konfiguriert ist. Sie landen im Catch-All (404 auf Port 80, TLS-Handshake abgelehnt auf 443). Meist sind das Scanner.'));
  await hostMonitor(main, '_', 'Verkehr');
  liveLog(main, '_');
}

// ── Live-Log eines Hosts (auf Wunsch eingeschaltet) ────────────────────────

const MAX_LINES = 500;

function liveLog(main, fqdn) {
  const out = h('div', { class: 'live-lines', role: 'log', tabindex: '0', 'aria-label': 'Live-Log' },
    h('div', { class: 'live-empty' }, 'Aus. „Live-Log starten“ zeigt jede neue Anfrage, jeden nginx-Fehler und jeden WAF-Treffer dieses Hosts.'));
  const stateEl = h('span', { class: 'live-state' }, 'aus');
  const src = select('src', '', [['', 'alle Quellen'], ['access', 'Zugriffe'], ['error', 'Fehlerlog'], ['waf', 'WAF']]);
  const minStatus = select('status', '', [['', 'alle Statuscodes'], ['400', 'ab 400'], ['500', 'nur 5xx']]);
  let ctrl = null;
  let lines = [];
  let paused = false;
  let lost = 0;
  const toggle = button('Live-Log starten', () => (ctrl ? stop() : start()), { kind: 'primary' });
  const pause = button('Anhalten', () => {
    paused = !paused;
    pause.textContent = paused ? 'Weiter' : 'Anhalten';
    if (!paused) redraw();
  });
  const clearBtn = button('Leeren', () => { lines = []; redraw(); });
  pause.disabled = true;

  const visible = (l) => (!src.value || l.source === src.value) &&
    (!minStatus.value || (l.status || (l.source === 'error' ? 500 : 0)) >= Number(minStatus.value));
  const row = (l) => {
    const st = l.status ? String(l.status) : '';
    const stCls = l.status >= 500 ? 'st-c5' : l.status >= 400 ? 'st-c4' : '';
    const t = new Date(l.time).toLocaleTimeString('de-DE');
    if (l.source === 'access') {
      return h('div', { class: 'live-line' }, h('span', {}, t), h('span', { class: 'live-src' }, 'Zugriff'), h('span', { class: stCls }, st),
        h('span', { title: l.path }, `${l.method || ''} ${l.path || ''}`), h('span', {}, fmt.ms(l.duration_ms || 0.0001)),
        h('span', {}, fmt.bytes(l.bytes)), h('span', {}, l.client || ''));
    }
    const lvBad = l.level === 'blocked' || ['error', 'crit', 'alert', 'emerg'].includes(l.level);
    return h('div', { class: 'live-line' }, h('span', {}, t), h('span', { class: 'live-src' }, l.source === 'waf' ? 'WAF' : 'Fehlerlog'),
      h('span', { class: lvBad ? 'lv-bad' : stCls }, st || LEVEL[l.level] || l.level || ''),
      h('span', { class: 'msg-col' }, [l.method && l.path ? `${l.method} ${l.path}: ` : '', l.message || '', l.client ? ` (${l.client})` : '']));
  };
  const atBottom = () => out.scrollHeight - out.scrollTop - out.clientHeight < 40;
  const redraw = () => {
    clear(out);
    const shown = lines.filter(visible);
    if (!shown.length) out.append(h('div', { class: 'live-empty' }, ctrl ? 'Wartet auf neue Zeilen …' : 'Keine Zeilen.'));
    for (const l of shown) out.append(row(l));
    out.scrollTop = out.scrollHeight;
  };
  const add = (l) => {
    lines.push(l);
    if (lines.length > MAX_LINES) lines = lines.slice(-MAX_LINES);
    if (paused || !visible(l)) return;
    const follow = atBottom();
    out.querySelector('.live-empty')?.remove();
    out.append(row(l));
    while (out.childElementCount > MAX_LINES) out.firstElementChild.remove();
    if (follow) out.scrollTop = out.scrollHeight;
  };
  const setState = (text, on) => { stateEl.textContent = text; stateEl.classList.toggle('on', !!on); };

  async function start() {
    ctrl = new AbortController();
    const signal = ctrl.signal;
    toggle.textContent = 'Live-Log beenden';
    pause.disabled = false;
    redraw();
    while (!signal.aborted) {
      try {
        const res = await fetch('/api/v1/monitor/hosts/' + enc(fqdn) + '/live', {
          headers: { Accept: 'text/event-stream', ...auth.headers() }, credentials: 'same-origin', cache: 'no-store', signal });
        if (!res.ok) {
          const p = await res.json().catch(() => null);
          setState((p && p.detail) || `HTTP ${res.status}`, false);
          if (res.status === 401 || res.status === 403 || res.status === 404 || res.status === 409) break;
        } else {
          setState(lost ? `läuft, ${lost} Zeilen übersprungen` : 'läuft', true);
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          let buf = '';
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let i;
            while ((i = buf.indexOf('\n\n')) >= 0) {
              const block = buf.slice(0, i);
              buf = buf.slice(i + 2);
              const ev = /^event: (.*)$/m.exec(block)?.[1];
              const data = /^data: (.*)$/m.exec(block)?.[1];
              if (ev === 'lost') { lost += Number(data) || 0; setState(`läuft, ${lost} Zeilen übersprungen (zu viel Verkehr)`, true); }
              else if (data) add(JSON.parse(data));
            }
          }
        }
      } catch (e) {
        if (signal.aborted) break;
        setState('Verbindung unterbrochen, neuer Versuch …', false);
      }
      if (!signal.aborted) await new Promise((r) => setTimeout(r, 2000));
    }
    if (ctrl && ctrl.signal === signal) stop();
  }

  function stop() {
    if (ctrl) ctrl.abort();
    ctrl = null;
    toggle.textContent = 'Live-Log starten';
    pause.disabled = true;
    paused = false;
    pause.textContent = 'Anhalten';
    if (!/HTTP|deaktiviert|nicht/.test(stateEl.textContent)) setState('aus', false);
  }

  src.addEventListener('change', redraw);
  minStatus.addEventListener('change', redraw);
  onLeave(() => { if (ctrl) ctrl.abort(); });
  main.append(h('section', { class: 'block' }, h('div', { class: 'block-head' }, h('h2', {}, 'Live-Log')),
    h('div', { class: 'live-head' }, toggle, pause, clearBtn, src, minStatus, stateEl), out,
    h('p', { class: 'hint' }, `Zeigt nur, was ab dem Start passiert, höchstens die letzten ${MAX_LINES} Zeilen. Nichts davon wird gespeichert.`)));
}

// ── Zertifikate ────────────────────────────────────────────────────────────

route('/certs', 'certs', async (main) => {
  append(main, pageHead('Zertifikate'),
    h('p', { class: 'lead' }, 'Ausgestellt per ACME und automatisch erneuert. Namen unter einer Zone mit DNS-Provider laufen über DNS-01, alle anderen über HTTP-01.'));
  const certs = (await get('/certificates')).items;
  append(main, table([
    { label: 'Name', cell: (c) => mono(c.fqdn) },
    { label: 'Namen im Zertifikat', cell: (c) => (c.names || []).join(', ') },
    { label: 'Gültig bis', cell: (c) => fmt.date(c.not_after) },
    { label: 'Tage', cls: 'num', cell: (c) => h('span', { class: c.days_left < 14 ? 'bad-text' : c.days_left < 30 ? 'warn-text' : '' }, String(c.days_left)) },
    { label: 'Erneuerung ab', cell: (c) => fmt.date(c.ari_renew_at) },
    { label: 'Aussteller', cell: (c) => c.issuer },
    { label: 'Quelle', cell: (c) => (c.source === 'acme' ? 'ACME' : 'importiert') },
    { label: '', cls: 'row-actions', cell: (c) => [
      button('Kette', () => showChain(c.fqdn), { kind: 'small' }),
      can('operator') ? button('Erneuern', (ev) => busy(ev.currentTarget, async () => jobToast((await api('POST', `/certificates/${enc(c.fqdn)}/renew`)).data, 'Erneuerung')), { kind: 'small' }) : null,
      can('admin') ? button('Entfernen', () => deleteCert(c), { kind: 'small-danger' }) : null,
    ] },
  ], certs, { empty: 'Noch keine Zertifikate.' }));
});

async function showChain(name) {
  const c = await get('/certificates/' + enc(name));
  dialog({ title: `Zertifikatskette ${name}`, wide: true, body: secretBox('PEM (ohne privaten Schlüssel)', c.chain_pem, name.replace('*', '_wildcard') + '.pem') });
}

async function deleteCert(c) {
  const form = await confirm({
    title: `Zertifikat ${c.fqdn} entfernen?`, label: 'Entfernen',
    text: 'Hosts, die es nutzen, werden bis zur neuen Ausstellung nicht ausgeliefert.',
    extra: check('revoke', false, 'Bei der CA widerrufen'),
  });
  if (!form) return;
  const revoke = values(form).revoke;
  await api('DELETE', `/certificates/${enc(c.fqdn)}?revoke=${revoke}`);
  toast(revoke ? 'Widerruf gestartet.' : 'Zertifikat entfernt.');
  reload();
}

// ── Wildcards ──────────────────────────────────────────────────────────────

route('/wildcards', 'wildcards', async (main) => {
  const add = can('operator') ? button('Wildcard anfordern', () => wildcardDialog(), { kind: 'primary' }) : null;
  append(main, pageHead('Wildcards', add),
    h('p', { class: 'lead' }, 'Ein Wildcard-Zertifikat (*.example.com) gilt für alle Hosts genau eine Ebene darunter und für example.com selbst. Diese Hosts brauchen kein eigenes Zertifikat. Ausgestellt wird per DNS-01; die Zone braucht einen DNS-Provider.'));
  const list = (await get('/wildcards')).items;
  append(main, table([
    { label: 'Name', cell: (w) => mono(w.name) },
    { label: 'Mit Domain selbst', cell: (w) => (w.include_apex ? 'ja' : 'nein') },
    { label: 'DNS-Provider', cell: (w) => (w.dns_provider ? link('/dns', w.dns_provider) : h('span', { class: 'bad-text' }, 'keiner')) },
    { label: 'Status', cell: (w) => [chip(w.status), w.status_detail ? h('div', { class: 'detail' }, w.status_detail) : null] },
    { label: 'Gültig bis', cell: (w) => (w.certificate ? fmt.date(w.certificate.not_after) : '–') },
    { label: 'Hosts', cell: (w) => (w.hosts.length ? w.hosts.map((x, i) => [i ? ', ' : '', link('/hosts/' + enc(x), mono(x))]) : h('span', { class: 'muted' }, 'keine')) },
    { label: '', cls: 'row-actions', cell: (w) => can('operator') ? [
      w.certificate ? button('Erneuern', (ev) => busy(ev.currentTarget, async () => jobToast((await api('POST', `/certificates/${enc(w.name)}/renew`)).data, 'Erneuerung')), { kind: 'small' }) : null,
      button('Entfernen', () => deleteWildcard(w), { kind: 'small-danger' }),
    ] : null },
  ], list, { empty: 'Keine Wildcards angefordert.' }));
});

async function wildcardDialog() {
  const providers = (await get('/dns-providers')).items;
  const res = await dialog({
    title: 'Wildcard-Zertifikat anfordern', submitLabel: 'Anfordern',
    body: [
      field('Domain', input('name', '', { required: true, mono: true, placeholder: 'example.com' }), 'Ergibt *.example.com.'),
      check('include_apex', true, 'Die Domain selbst (example.com) ins Zertifikat aufnehmen'),
      providers.length ? h('p', { class: 'hint' }, 'Zonen mit DNS-Provider: ', providers.flatMap((p) => p.zones).join(', '))
        : note('Noch kein DNS-Provider eingetragen. Ohne ihn ist keine Ausstellung möglich.', 'wait'),
    ],
    submit: async (form) => {
      const v = values(form);
      return (await api('POST', '/wildcards', { body: { name: v.name, include_apex: v.include_apex } })).data;
    },
  });
  if (!res) return;
  jobToast(res.job, 'Ausstellung');
  reload();
}

async function deleteWildcard(w) {
  const form = await confirm({
    title: `${w.name} entfernen?`, label: 'Wildcard entfernen',
    text: w.hosts.length ? `${w.hosts.length} Host(s) erhalten eigene Zertifikate und sind bis dahin nicht erreichbar: ${w.hosts.join(', ')}.` : 'Kein Host nutzt das Zertifikat.',
    extra: w.certificate ? check('revoke', false, 'Zertifikat bei der CA widerrufen') : null,
  });
  if (!form) return;
  await api('DELETE', `/wildcards/${enc(w.name)}?revoke=${!!values(form).revoke}`);
  toast(`${w.name} entfernt.`);
  reload();
}

// ── DNS-Provider ───────────────────────────────────────────────────────────

route('/dns', 'dns', async (main) => {
  const [kinds, list] = await Promise.all([get('/dns-provider-kinds'), get('/dns-providers')]);
  const kindOf = Object.fromEntries(kinds.items.map((k) => [k.name, k]));
  const add = can('admin') ? button('DNS-Provider eintragen', () => providerDialog(kinds.items), { kind: 'primary' }) : null;
  append(main, pageHead('DNS-Provider', add),
    h('p', { class: 'lead' }, 'Zugangsdaten für die DNS-01-Challenge. Zertifikate unter den Zonen eines Eintrags werden per DNS-01 ausgestellt, auch für Hosts ohne öffentlichen Port 80. Zugangsdaten werden verschlüsselt gespeichert und nie angezeigt.'));
  append(main, table([
    { label: 'Name', cell: (p) => p.name },
    { label: 'Provider', cell: (p) => kindOf[p.provider]?.title || p.provider },
    { label: 'Zonen', cell: (p) => p.zones.map((z, i) => [i ? ', ' : '', mono(z)]) },
    { label: 'Einstellungen', cell: (p) => Object.entries(p.config).map(([k, v]) => `${k}=${v}`).join(', ') || h('span', { class: 'muted' }, '–') },
    { label: 'Zugangsdaten', cell: (p) => p.secrets_set.join(', ') || h('span', { class: 'muted' }, 'keine') },
    { label: '', cls: 'row-actions', cell: (p) => can('admin') ? [
      button('Bearbeiten', () => providerDialog(kinds.items, p), { kind: 'small' }),
      button('Entfernen', () => deleteProvider(p), { kind: 'small-danger' }),
    ] : null },
  ], list.items, { empty: 'Noch keine DNS-Provider. Ohne sie läuft alles über HTTP-01.' }));
});

async function providerDialog(kinds, existing) {
  let etag;
  if (existing) etag = (await api('GET', '/dns-providers/' + enc(existing.name))).etag;
  const fieldsBox = h('div', {});
  const renderFields = (kindName) => {
    clear(fieldsBox);
    const k = kinds.find((x) => x.name === kindName);
    for (const f of k.fields) {
      const label = f.name + (f.required ? '' : ' (optional)');
      if (f.secret) {
        const set = existing && existing.secrets_set.includes(f.name);
        append(fieldsBox, field(label, input('secret:' + f.name, '', { type: 'password', autocomplete: 'new-password', placeholder: set ? 'gesetzt – leer lassen, um es zu behalten' : '' }), f.description),
          set && !f.required ? check('clear:' + f.name, false, `${f.name} entfernen`) : null);
      } else if (f.enum) {
        append(fieldsBox, field(label, select('config:' + f.name, existing?.config[f.name] ?? f.default ?? '', [['', f.default ? `Standard (${f.default})` : '–'], ...f.enum.map((e) => [e, e])]), f.description));
      } else {
        append(fieldsBox, field(label, input('config:' + f.name, existing?.config[f.name] ?? '', { mono: true }), f.description));
      }
    }
  };
  const kindSelect = select('provider', existing?.provider || kinds[0].name, kinds.map((k) => [k.name, k.title]));
  kindSelect.disabled = !!existing;
  kindSelect.addEventListener('change', () => renderFields(kindSelect.value));
  renderFields(kindSelect.value);
  const ok = await dialog({
    title: existing ? `DNS-Provider ${existing.name} bearbeiten` : 'DNS-Provider eintragen', wide: true,
    submitLabel: existing ? 'Speichern' : 'Eintragen',
    body: [
      existing ? null : field('Name', input('name', '', { required: true, pattern: '[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?', placeholder: 'ionos' }), 'Kleinbuchstaben, Ziffern, Bindestrich.'),
      field('Provider', kindSelect),
      field('Zonen', textarea('zones', (existing?.zones || []).join('\n'), { rows: 3, placeholder: 'example.com' }), 'Eine Zone pro Zeile, so wie sie beim Provider heißt.'),
      fieldsBox,
    ],
    submit: async (form) => {
      const v = values(form);
      const zones = v.zones.split(/[\s,]+/).filter(Boolean);
      const config = {}, secrets = {};
      for (const [k, val] of Object.entries(v)) {
        if (k.startsWith('config:')) config[k.slice(7)] = val;
        if (k.startsWith('secret:') && val) secrets[k.slice(7)] = val;
        if (k.startsWith('clear:') && val) secrets[k.slice(6)] = null;
      }
      if (!existing) {
        for (const k of Object.keys(config)) if (!config[k]) delete config[k];
        return api('POST', '/dns-providers', { body: { name: v.name, provider: v.provider, zones, config, secrets } });
      }
      for (const k of Object.keys(config)) if (!config[k]) config[k] = null;
      return api('PATCH', '/dns-providers/' + enc(existing.name), { body: { zones, config, secrets }, merge: true, etag });
    },
  });
  if (!ok) return;
  toast(existing ? 'Gespeichert.' : 'DNS-Provider eingetragen.');
  reload();
}

async function deleteProvider(p) {
  const form = await confirm({ title: `DNS-Provider ${p.name} entfernen?`, label: 'Entfernen',
    text: `Zertifikate unter ${p.zones.join(', ')} laufen danach wieder über HTTP-01. Wildcards dieser Zonen müssen vorher entfernt werden.` });
  if (!form) return;
  await api('DELETE', '/dns-providers/' + enc(p.name), { etag: '*' });
  toast(`${p.name} entfernt.`);
  reload();
}
