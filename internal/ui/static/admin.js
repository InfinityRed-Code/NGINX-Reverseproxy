// NRP WebUI – Sites, WAF, Betrieb (Jobs, Konfiguration, Audit, Einstellungen) und Zugang.
import {
  api, get, enc, can, h, append, clear, fmt, chip, mono, route, go, reload, link, every, pageHead, section, errorBox, note,
  button, busy, table, toast, dialog, confirm, field, input, select, check, textarea, values, orNull, secretBox, download, copy,
} from './core.js';
import { upstreamText } from './ops.js';

const dl = (rows) => h('dl', { class: 'facts-list' }, rows.filter(Boolean).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
const adminOnly = (main, title) => {
  append(main, pageHead(title), note('Diese Seite ist der Rolle admin vorbehalten.'));
};

// ── Sites (WireGuard) ──────────────────────────────────────────────────────

route('/sites', 'sites', async (main) => {
  const add = can('admin') ? button('Site anlegen', () => siteDialog(), { kind: 'primary' }) : null;
  append(main, pageHead('Sites', add),
    h('p', { class: 'lead' }, 'Standorte, die per WireGuard-Tunnel angebunden sind. Hosts können ihren Upstream über eine Site erreichen, ohne dass dort ein Port offen ist.'));
  const st = await get('/status');
  if (!st.wireguard.enabled) append(main, note('WireGuard ist aus (NRP_WIREGUARD_ENABLED=false). Sites lassen sich anlegen, verbinden sich aber erst, wenn WireGuard aktiv ist.', 'wait'));
  const sites = (await get('/sites')).items;
  append(main, table([
    { label: 'Name', cell: (x) => link('/sites/' + enc(x.name), x.name) },
    { label: 'Tunnelnetz', cell: (x) => mono(x.subnet) },
    { label: 'Connector', cell: (x) => mono(x.connector_ip) },
    { label: 'LAN', cell: (x) => (x.lan_cidr ? mono(x.lan_cidr) : h('span', { class: 'muted' }, '–')) },
    { label: 'Status', cell: (x) => (x.enabled ? chip(x.status) : chip('disabled')) },
    { label: 'Zuletzt gesehen', cell: (x) => fmt.ago(x.last_seen_at) },
  ], sites, { empty: 'Keine Sites.', onRow: (x) => go('/sites/' + enc(x.name)) }));
});

async function siteDialog() {
  const res = await dialog({
    title: 'Site anlegen', submitLabel: 'Anlegen', wide: true,
    body: [
      field('Name', input('name', '', { required: true, pattern: '[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?', placeholder: 'home' }), 'Kleinbuchstaben, Ziffern, Bindestrich.'),
      h('div', { class: 'row' },
        field('Interne Dienste (geschätzt)', input('targets', '', { type: 'number', min: 1, placeholder: '6' }), 'Bestimmt die Größe des Tunnelnetzes (/30 bis /24).'),
        field('oder Präfix', input('subnet_prefix', '', { type: 'number', min: 16, max: 30, placeholder: '28' }))),
      field('LAN hinter der Site (optional)', input('lan_cidr', '', { mono: true, placeholder: '192.168.1.0/24' }), 'Upstreams in diesem Netz werden über den Connector geroutet.'),
      field('Betriebssystem des Connectors', select('os_hint', '', [['', 'automatisch erkennen'], ['debian', 'Debian'], ['ubuntu', 'Ubuntu'], ['alpine', 'Alpine']])),
      field('Kontakt (optional)', input('email', '', { type: 'email' })),
      field('Notiz (optional)', textarea('notes', '', { rows: 2, mono: false })),
    ],
    submit: async (form) => {
      const v = values(form);
      const body = { name: v.name, lan_cidr: orNull(v.lan_cidr), os_hint: orNull(v.os_hint), email: orNull(v.email), notes: orNull(v.notes) };
      if (v.targets) body.targets = v.targets;
      if (v.subnet_prefix) body.subnet_prefix = v.subnet_prefix;
      return (await api('POST', '/sites', { body })).data;
    },
  });
  if (res) go('/sites/' + enc(res.name));
}

route('/sites/:name', 'sites', async (main, p) => {
  const name = decodeURIComponent(p.name);
  const { data: x, etag } = await api('GET', `/sites/${enc(name)}?live=true`);
  const hosts = (await get('/hosts?limit=500')).items.filter((hst) => hst.upstream.site === name);
  const actions = can('admin') ? [
    button('Install-Script', () => installScript(x)),
    button('Public Key setzen', () => pubkeyDialog(x)),
    button('Bearbeiten', () => siteEdit(x, etag)),
    button('PSK erneuern', () => rotatePsk(x)),
    button('Löschen', () => deleteSite(x, etag), { kind: 'danger' }),
  ] : [];
  append(main, pageHead('Site ' + x.name, ...actions));
  const live = x.live;
  append(main, h('div', { class: 'split' },
    section('Tunnel', dl([
      ['Status', x.enabled ? chip(x.status) : chip('disabled')],
      ['Tunnelnetz', mono(x.subnet)],
      ['Connector-IP', mono(x.connector_ip)],
      x.lan_cidr ? ['LAN', mono(x.lan_cidr)] : null,
      ['Public Key', x.public_key ? mono(x.public_key, 'wrap') : h('span', { class: 'warn-text' }, 'fehlt: Install-Script auf dem Connector ausführen und den ausgegebenen Key setzen')],
      ['PSK', x.has_psk ? 'gesetzt' : 'keiner'],
      x.os_hint ? ['Betriebssystem', x.os_hint] : null,
      x.email ? ['Kontakt', x.email] : null,
      x.notes ? ['Notiz', x.notes] : null,
    ])),
    section('Verbindung', live ? dl([
      ['Online', live.online ? 'ja' : 'nein'],
      ['Letzter Handshake', live.last_handshake ? `${fmt.dateTime(live.last_handshake)} (${fmt.ago(live.last_handshake)})` : 'nie'],
      live.endpoint ? ['Endpoint', mono(live.endpoint)] : null,
      ['Empfangen', fmt.bytes(live.rx_bytes)],
      ['Gesendet', fmt.bytes(live.tx_bytes)],
    ]) : h('p', { class: 'muted' }, 'Keine Live-Daten (WireGuard aus oder Site noch nicht verbunden).'))));
  append(main, section('Hosts über diese Site', table([
    { label: 'Name', cell: (hst) => link('/hosts/' + enc(hst.fqdn), mono(hst.fqdn)) },
    { label: 'Upstream', cell: (hst) => mono(upstreamText(hst.upstream)) },
    { label: 'Status', cell: (hst) => chip(hst.status) },
  ], hosts, { empty: 'Noch kein Host nutzt diese Site.' })));
});

async function installScript(x) {
  const ok = await dialog({
    title: `Install-Script für ${x.name}`, submitLabel: 'Herunterladen',
    body: [h('p', {}, 'Das Script richtet WireGuard auf dem Connector ein. Es enthält den Pre-Shared Key: nur über einen sicheren Weg übertragen.'),
      field('Betriebssystem', select('os', x.os_hint || 'auto', [['auto', 'automatisch erkennen'], ['debian', 'Debian'], ['ubuntu', 'Ubuntu'], ['alpine', 'Alpine']]))],
    submit: async (form) => {
      const text = (await api('GET', `/sites/${enc(x.name)}/install-script?os=${values(form).os}`)).data;
      download(`install-${x.name}.sh`, text, 'text/x-shellscript');
    },
  });
  if (ok) toast('Install-Script gespeichert.');
}

async function pubkeyDialog(x) {
  const ok = await dialog({
    title: `Public Key für ${x.name}`, submitLabel: 'Speichern',
    body: field('Public Key des Connectors', input('public_key', x.public_key || '', { required: true, mono: true }), 'Ausgabe des Install-Scripts (44 Zeichen, Base64).'),
    submit: (form) => api('PUT', `/sites/${enc(x.name)}/public-key`, { body: { public_key: values(form).public_key } }),
  });
  if (ok) { toast('Public Key gespeichert.'); reload(); }
}

async function siteEdit(x, etag) {
  const ok = await dialog({
    title: `Site ${x.name} bearbeiten`, submitLabel: 'Speichern', wide: true,
    body: [
      check('enabled', x.enabled, 'Aktiv', 'Deaktiviert trennt den Tunnel, die Konfiguration bleibt.'),
      field('LAN hinter der Site', input('lan_cidr', x.lan_cidr || '', { mono: true })),
      field('Betriebssystem', select('os_hint', x.os_hint || '', [['', '–'], ['debian', 'Debian'], ['ubuntu', 'Ubuntu'], ['alpine', 'Alpine']])),
      field('Kontakt', input('email', x.email || '', { type: 'email' })),
      field('Notiz', textarea('notes', x.notes || '', { rows: 2, mono: false })),
    ],
    submit: (form) => {
      const v = values(form);
      return api('PATCH', '/sites/' + enc(x.name), { merge: true, etag, body: { enabled: v.enabled, lan_cidr: orNull(v.lan_cidr), os_hint: orNull(v.os_hint), email: orNull(v.email), notes: orNull(v.notes) } });
    },
  });
  if (ok) { toast('Gespeichert.'); reload(); }
}

async function rotatePsk(x) {
  if (!await confirm({ title: `PSK für ${x.name} erneuern?`, label: 'PSK erneuern',
    text: 'Der Tunnel bricht ab, bis das neue Install-Script auf dem Connector ausgeführt wurde.' })) return;
  await api('POST', `/sites/${enc(x.name)}/rotate-psk`);
  toast('Neuer PSK erzeugt. Jetzt das Install-Script erneut herunterladen und ausführen.');
  reload();
}

async function deleteSite(x, etag) {
  const form = await confirm({ title: `Site ${x.name} löschen?`, label: 'Site löschen',
    text: 'Der WireGuard-Peer wird entfernt. Hosts, die diese Site nutzen, müssen vorher geändert oder entfernt werden.',
    extra: check('keep_config', false, 'Eintrag behalten (deaktiviert)', 'Nur der WireGuard-Peer entfällt; die Site lässt sich später wieder aktivieren.') });
  if (!form) return;
  await api('DELETE', `/sites/${enc(x.name)}?keep_config=${!!values(form).keep_config}`, { etag });
  toast(`Site ${x.name} gelöscht.`);
  go('/sites');
}

// ── WAF ────────────────────────────────────────────────────────────────────

route('/waf', 'waf', async (main) => {
  const w = await get('/waf');
  append(main, pageHead('WAF'),
    h('p', { class: 'lead' }, `Coraza mit OWASP Core Rule Set ${w.crs_version}. Der Modus gilt global; welche Hosts geschützt sind, steht beim Host.`));
  const modes = [
    ['On', 'Blockieren', 'Erkannte Angriffe werden mit 403 abgewiesen.'],
    ['DetectionOnly', 'Nur erkennen', 'Treffer werden protokolliert, Anfragen aber durchgelassen. Zum Einführen und Prüfen auf Fehlalarme.'],
    ['Off', 'Aus', 'Keine Prüfung, auch nicht bei Hosts mit WAF.'],
  ];
  const admin = can('admin');
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault();
    const v = values(form);
    await busy(form.querySelector('[type=submit]'), async () => {
      await api('PUT', '/waf', { body: { mode: v.mode, overrides: form.elements.overrides.value } });
      toast('WAF-Einstellungen gespeichert. Sie gelten nach der Prüfung durch nginx.');
    });
  } },
  h('fieldset', { class: 'choices', disabled: !admin }, h('legend', {}, 'Modus'),
    modes.map(([v, l, d]) => h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'mode', value: v, checked: w.mode === v }),
      h('span', {}, h('strong', {}, l), h('span', { class: 'hint' }, d))))),
  field('Eigene Regeln und Ausnahmen', textarea('overrides', w.overrides, { rows: 14 }),
    'Vor den CRS-Regeln, z. B. Paranoia Level. Nach der Zeile „# nrp:after-rules“ folgt, was nach den Regeln gilt, z. B. SecRuleRemoveById. Fehlerhafte Regeln lehnt nrpd ab; die alte Konfiguration bleibt aktiv.'),
  admin ? h('div', { class: 'form-actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Speichern')) : null);
  if (!admin) form.elements.overrides.readOnly = true;
  append(main, section(null, form),
    section('Geschützte Hosts', w.hosts.length ? h('ul', { class: 'plain' }, w.hosts.map((x) => h('li', {}, link('/hosts/' + enc(x), mono(x))))) : h('p', { class: 'muted' }, 'Kein Host hat die WAF aktiviert.')));
});

// ── Jobs ───────────────────────────────────────────────────────────────────

const KIND = { cert_issue: 'Ausstellung', cert_renew: 'Erneuerung', cert_revoke: 'Widerruf' };

route('/jobs', 'jobs', async (main) => {
  const filter = select('status', '', [['', 'alle'], ['queued', 'wartend'], ['running', 'laufend'], ['succeeded', 'erledigt'], ['failed', 'fehlgeschlagen']]);
  append(main, pageHead('Jobs', h('label', { class: 'inline' }, 'Status ', filter)),
    h('p', { class: 'lead' }, 'Lang laufende Aktionen: Ausstellung, Erneuerung und Widerruf von Zertifikaten. Fehlgeschlagene Versuche werden mit wachsendem Abstand wiederholt.'));
  const box = h('div', {});
  main.append(box);
  const load = async () => {
    const list = (await get('/jobs?limit=100' + (filter.value ? '&status=' + filter.value : ''))).items;
    clear(box);
    append(box, table([
      { label: 'Erstellt', cell: (j) => h('span', { title: fmt.dateTime(j.created_at) }, fmt.ago(j.created_at)) },
      { label: 'Art', cell: (j) => KIND[j.kind] || j.kind },
      { label: 'Ressource', cell: (j) => mono(j.resource) },
      { label: 'Status', cell: (j) => chip(j.status) },
      { label: 'Versuche', cls: 'num', cell: (j) => String(j.attempts) },
      { label: 'Von', cell: (j) => j.created_by },
      { label: 'Fehler', cell: (j) => (j.error ? h('span', { class: 'wrap' }, j.error) : '') },
    ], list, { empty: 'Keine Jobs.' }));
  };
  filter.addEventListener('change', load);
  await load();
  every(5000, () => load().catch(() => {}));
});

// ── Konfiguration (Render) ─────────────────────────────────────────────────

route('/render', 'render', async (main) => {
  if (!can('admin')) return adminOnly(main, 'Konfiguration');
  const apply = button('Jetzt anwenden', (ev) => busy(ev.currentTarget, async () => {
    const r = (await api('POST', '/render/reconcile')).data;
    toast(r.error ? `Abgelehnt: ${r.error}` : r.changed ? `Generation ${r.generation} angewendet${r.reloaded ? ', nginx neu geladen' : ''}.` : 'Keine Änderung.', r.error ? 'bad' : 'good');
    reload();
  }), { kind: 'primary', title: 'Aus der Datenbank rendern, mit nginx -t prüfen und neu laden; hebt einen Rollback auf.' });
  append(main, pageHead('Konfiguration', apply),
    h('p', { class: 'lead' }, 'nrpd rendert die nginx-Konfiguration aus der Datenbank, prüft sie mit nginx -t und schaltet erst dann um. Die letzten zehn Generationen bleiben für einen Rollback erhalten.'));
  const [st, gens, cur] = await Promise.all([get('/status'), get('/render/generations'), get('/render/current').catch(() => null)]);
  if (st.render.pinned) append(main, note(`Rollback aktiv: Generation ${st.render.generation} ist festgehalten. „Jetzt anwenden“ übernimmt wieder den Stand der Datenbank.`, 'wait'));
  if (st.render.last_error) append(main, h('div', { class: 'msg msg-bad' }, h('strong', {}, 'Letzte Konfiguration abgelehnt: '), h('pre', { class: 'mono' }, st.render.last_error)));
  append(main, section('Generationen', table([
    { label: 'Nr.', cls: 'num', cell: (g) => String(g.id) },
    { label: 'Status', cell: (g) => [chip(g.status), g.current ? h('span', { class: 'tag' }, 'aktiv') : null] },
    { label: 'Erstellt', cell: (g) => fmt.dateTime(g.created_at) },
    { label: 'Inhalt', cell: (g) => mono(g.content_sha256.slice(0, 12)) },
    { label: 'nginx -t', cell: (g) => (g.nginx_test_output ? h('details', {}, h('summary', {}, 'Ausgabe'), h('pre', { class: 'mono' }, g.nginx_test_output)) : '') },
    { label: '', cls: 'row-actions', cell: (g) => (g.available && !g.current && g.status !== 'rejected'
      ? button('Zurückschalten', () => rollback(g), { kind: 'small' }) : null) },
  ], gens.items, { empty: 'Noch keine Generation.' })));
  if (!cur || !Object.keys(cur.files).length) {
    append(main, section('Aktive Generation', h('p', { class: 'muted' }, 'nginx hat noch keine Konfiguration von nrpd geladen. „Jetzt anwenden“ rendert sie aus der Datenbank.')));
  } else {
    const names = Object.keys(cur.files).sort();
    const view = h('pre', { class: 'mono code' });
    const pick = select('file', names[0], names.map((n) => [n, n]));
    const show = () => { view.textContent = cur.files[pick.value] || ''; };
    pick.addEventListener('change', show);
    show();
    append(main, section(`Aktive Generation ${cur.generation}`, h('div', { class: 'toolbar' }, field('Datei', pick), button('Kopieren', () => copy(view.textContent))), view));
  }
});

async function rollback(g) {
  if (!await confirm({ title: `Auf Generation ${g.id} zurückschalten?`, label: 'Zurückschalten', danger: false,
    text: 'nginx lädt sofort die ältere Konfiguration. Weitere Änderungen werden erst nach „Jetzt anwenden“ wirksam.' })) return;
  await api('POST', '/render/rollback', { body: { generation: g.id } });
  toast(`Generation ${g.id} aktiv.`);
  reload();
}

// ── Audit-Log ──────────────────────────────────────────────────────────────

route('/audit', 'audit', async (main) => {
  if (!can('admin')) return adminOnly(main, 'Audit-Log');
  const verify = button('Kette prüfen', (ev) => busy(ev.currentTarget, async () => {
    const r = await get('/audit/verify');
    toast(r.ok ? `Hash-Kette intakt (${fmt.num(r.entries)} Einträge).` : `Hash-Kette unterbrochen bei Eintrag ${r.broken_at_seq}: ${r.error}`, r.ok ? 'good' : 'bad');
  }));
  append(main, pageHead('Audit-Log', verify),
    h('p', { class: 'lead' }, 'Jede Änderung, auch abgelehnte und fehlgeschlagene, mit Hash-Kette gegen nachträgliche Manipulation. Aufräumen geht nur lokal: docker exec nrp nrp audit prune --before 90d'));
  const f = h('form', { class: 'toolbar', onsubmit: (ev) => { ev.preventDefault(); load(true); } },
    field('Zeitraum', select('since', '86400', [['3600', 'letzte Stunde'], ['86400', 'letzte 24 Stunden'], ['604800', 'letzte 7 Tage'], ['2592000', 'letzte 30 Tage'], ['', 'alles']])),
    field('Wer', input('actor', '', { placeholder: 'z. B. anna' })),
    field('Ressource', input('resource', '', { placeholder: 'z. B. app.example.com', mono: true })),
    h('button', { type: 'submit', class: 'btn' }, 'Filtern'));
  const box = h('div', {});
  const more = button('Ältere laden', () => load(false));
  more.hidden = true;
  append(main, f, box, h('div', { class: 'form-actions' }, more));
  let cursor = null;
  let rows = [];
  const load = async (fresh) => {
    const v = values(f);
    const q = new URLSearchParams({ limit: '50' });
    if (v.since) q.set('since', new Date(Date.now() - Number(v.since) * 1000).toISOString());
    if (v.actor) q.set('actor', v.actor);
    if (v.resource) q.set('resource', v.resource);
    if (!fresh && cursor) q.set('cursor', cursor);
    const page = await get('/audit?' + q);
    rows = fresh ? page.items : rows.concat(page.items);
    cursor = page.next_cursor;
    more.hidden = !cursor;
    clear(box);
    append(box, table([
      { label: 'Nr.', cls: 'num', cell: (e) => String(e.seq) },
      { label: 'Zeit', cell: (e) => fmt.dateTime(e.ts) },
      { label: 'Wer', cell: (e) => `${e.actor_id} (${e.actor_type})` },
      { label: 'Aktion', cell: (e) => mono(e.action) },
      { label: 'Ressource', cell: (e) => (e.resource_id ? mono(e.resource_id, 'wrap') : e.resource_type) },
      { label: 'Ergebnis', cell: (e) => [chip(e.result), e.error ? h('div', { class: 'detail' }, e.error) : null] },
      { label: '', cls: 'row-actions', cell: (e) => button('Details', () => auditDetail(e), { kind: 'small' }) },
    ], rows, { empty: 'Keine Einträge im Zeitraum.' }));
  };
  await load(true);
});

function auditDetail(e) {
  const json = (v) => h('pre', { class: 'mono code' }, JSON.stringify(v, null, 2));
  dialog({ title: `Audit-Eintrag ${e.seq}`, wide: true, body: [
    dl([['Zeit', fmt.dateTime(e.ts)], ['Wer', `${e.actor_id} (${e.actor_type})`], e.actor_fingerprint ? ['Fingerprint', mono(e.actor_fingerprint, 'wrap')] : null,
      e.source_ip ? ['Quell-IP', mono(e.source_ip)] : null, ['Aktion', mono(e.action)], ['Ressource', `${e.resource_type} ${e.resource_id || ''}`],
      ['Ergebnis', chip(e.result)], e.error ? ['Fehler', e.error] : null, ['Anfrage-ID', mono(e.request_id)], ['Hash', mono(e.hash, 'wrap')]]),
    e.before ? [h('h3', {}, 'Vorher'), json(e.before)] : null,
    e.after ? [h('h3', {}, 'Nachher'), json(e.after)] : null,
  ] });
}

// ── Einstellungen ──────────────────────────────────────────────────────────

route('/settings', 'settings', async (main) => {
  const { data: st } = await api('GET', '/settings');
  const admin = can('admin');
  append(main, pageHead('Einstellungen'),
    h('p', { class: 'lead' }, 'Standardwerte für alle Hosts. Ein Host mit eigenem Wert behält diesen.'));
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault();
    const v = values(form);
    await busy(form.querySelector('[type=submit]'), async () => {
      await api('PATCH', '/settings', { merge: true, body: {
        acme_email: orNull(v.acme_email), client_max_body_size: v.client_max_body_size,
        hsts: { max_age: v.hsts_max_age ?? 0, include_subdomains: v.hsts_sub, preload: v.hsts_preload } } });
      toast('Einstellungen gespeichert.');
    });
  } },
  h('fieldset', { disabled: !admin },
    field('Max. Anfragegröße', input('client_max_body_size', st.client_max_body_size, { mono: true, required: true }), 'z. B. 100M oder 2g; nginx client_max_body_size.'),
    field('Kontakt für ACME (optional)', input('acme_email', st.acme_email || '', { type: 'email' }), 'Wird beim nächsten Neustart von nrpd für neue ACME-Accounts verwendet.'),
    h('h3', {}, 'HSTS'),
    field('max-age (Sekunden)', input('hsts_max_age', st.hsts.max_age, { type: 'number', min: 0 }), '31536000 = ein Jahr; 0 schaltet HSTS ab.'),
    check('hsts_sub', st.hsts.include_subdomains, 'includeSubDomains'),
    check('hsts_preload', st.hsts.preload, 'preload', 'Kaum rückgängig zu machen. Erfordert max-age ≥ 31536000 und includeSubDomains.')),
  admin ? h('div', { class: 'form-actions' }, h('button', { type: 'submit', class: 'btn btn-primary' }, 'Speichern')) : null);
  append(main, section(null, form),
    section('Nur lokal möglich',
      h('p', {}, 'Diese Aktionen sind aus Sicherheitsgründen auf den Container beschränkt und nicht über das Netz erreichbar:'),
      h('dl', { class: 'facts-list' },
        h('dt', {}, 'Datenbank-Backup'), h('dd', {}, mono('docker exec nrp nrp backup')),
        h('dt', {}, 'Audit-Log aufräumen'), h('dd', {}, mono('docker exec nrp nrp audit prune --before 90d')),
        h('dt', {}, 'Notfallzugriff'), h('dd', {}, mono('docker exec -it nrp nrp --offline status')))));
});

// ── Zugang: Clients, Tokens, CA ────────────────────────────────────────────

const ROLES = [['viewer', 'viewer – nur lesen'], ['operator', 'operator – Hosts und Zertifikate'], ['admin', 'admin – alles']];

route('/clients', 'clients', async (main) => {
  if (!can('admin')) return adminOnly(main, 'Clients');
  append(main, pageHead('Clients', button('Client-Zertifikat ausstellen', () => issueClient(), { kind: 'primary' })),
    h('p', { class: 'lead' }, 'Client-Zertifikate der internen CA für die API, die CLI im Remote-Modus und dieses WebUI. Die Rolle steht nicht im Zertifikat, sondern hier.'));
  const list = (await get('/clients')).items;
  append(main, table([
    { label: 'Name', cell: (c) => c.name },
    { label: 'Rolle', cell: (c) => c.role },
    { label: 'Gültig bis', cell: (c) => fmt.date(c.not_after) },
    { label: 'Status', cell: (c) => (c.disabled ? chip('revoked') : chip('active')) },
    { label: 'Zuletzt genutzt', cell: (c) => fmt.ago(c.last_used_at) },
    { label: 'Fingerprint', cell: (c) => mono(c.cert_sha256.slice(0, 16)) },
    { label: '', cls: 'row-actions', cell: (c) => c.disabled ? button('Löschen', () => revokeClient(c, true), { kind: 'small-danger' }) : [
      button('Erneuern', () => renewClient(c), { kind: 'small' }),
      button('Widerrufen', () => revokeClient(c, false), { kind: 'small-danger' }),
    ] },
  ], list, { empty: 'Keine Clients.' }));
});

function csrField() {
  return field('CSR (optional, empfohlen)', textarea('csr_pem', '', { rows: 5, placeholder: '-----BEGIN CERTIFICATE REQUEST-----' }),
    'Mit CSR bleibt der private Schlüssel bei dir. Ohne CSR erzeugt nrpd das Schlüsselpaar und zeigt es einmalig an.');
}

function issuedView(r) {
  const n = r.client.name;
  return [
    h('p', {}, r.key_pem ? 'Schlüssel und Zertifikat werden nur jetzt angezeigt. Für den Browser in eine PKCS#12-Datei umwandeln:' : 'Zertifikat ausgestellt.'),
    r.key_pem ? h('pre', { class: 'mono code' }, `openssl pkcs12 -export -in ${n}.crt -inkey ${n}.key -certfile nrp-ca.crt -out ${n}.p12`) : null,
    secretBox('Zertifikat', r.cert_pem, `${n}.crt`),
    r.key_pem ? secretBox('Privater Schlüssel', r.key_pem, `${n}.key`) : null,
    secretBox('CA-Zertifikat', r.ca_pem, 'nrp-ca.crt'),
  ];
}

async function issueClient() {
  const r = await dialog({
    title: 'Client-Zertifikat ausstellen', submitLabel: 'Ausstellen', wide: true,
    body: [
      h('div', { class: 'row' }, field('Name', input('name', '', { required: true, placeholder: 'anna' })), field('Rolle', select('role', 'viewer', ROLES)),
        field('Laufzeit (Tage)', input('days', 90, { type: 'number', min: 1, max: 397 }))),
      csrField(),
    ],
    submit: async (form) => {
      const v = values(form);
      return (await api('POST', '/clients', { body: { name: v.name, role: v.role, days: v.days, csr_pem: orNull(v.csr_pem) } })).data;
    },
  });
  if (!r) return;
  await dialog({ title: `Client ${r.client.name} ausgestellt`, wide: true, body: issuedView(r) });
  reload();
}

async function renewClient(c) {
  const r = await dialog({
    title: `Zertifikat für ${c.name} erneuern`, submitLabel: 'Erneuern', wide: true,
    body: [h('p', {}, 'Das bisherige Zertifikat wird sofort ungültig.'), field('Laufzeit (Tage)', input('days', 90, { type: 'number', min: 1, max: 397 })), csrField()],
    submit: async (form) => {
      const v = values(form);
      return (await api('POST', `/clients/${enc(c.name)}/renew`, { body: { days: v.days, csr_pem: orNull(v.csr_pem) } })).data;
    },
  });
  if (!r) return;
  await dialog({ title: `Client ${c.name} erneuert`, wide: true, body: issuedView(r) });
  reload();
}

async function revokeClient(c, purge) {
  if (!await confirm({ title: purge ? `${c.name} löschen?` : `${c.name} widerrufen?`, label: purge ? 'Löschen' : 'Widerrufen',
    text: purge ? 'Der Eintrag wird entfernt, der Name ist danach wieder frei.' : 'Das Zertifikat wird sofort abgewiesen. Der Eintrag bleibt zur Nachvollziehbarkeit erhalten.' })) return;
  await api('DELETE', `/clients/${enc(c.name)}?purge=${purge}`);
  toast(purge ? 'Gelöscht.' : 'Widerrufen.');
  reload();
}

route('/tokens', 'tokens', async (main) => {
  if (!can('admin')) return adminOnly(main, 'API-Tokens');
  append(main, pageHead('API-Tokens', button('Token erstellen', () => createToken(), { kind: 'primary' })),
    h('p', { class: 'lead' }, 'Bearer-Tokens für Skripte und die Anmeldung im WebUI ohne Client-Zertifikat. Sie gelten nur auf dem Token-Listener (NRP_API_TOKENS_ENABLED, NRP_API_TOKEN_LISTEN).'));
  const list = (await get('/tokens')).items;
  append(main, table([
    { label: 'ID', cell: (t) => mono(t.id) },
    { label: 'Name', cell: (t) => t.name },
    { label: 'Rolle', cell: (t) => t.role },
    { label: 'Gültig bis', cell: (t) => fmt.date(t.expires_at) },
    { label: 'Status', cell: (t) => (t.disabled ? chip('revoked') : chip('active')) },
    { label: 'Zuletzt genutzt', cell: (t) => fmt.ago(t.last_used_at) },
    { label: '', cls: 'row-actions', cell: (t) => (t.disabled ? null : button('Widerrufen', () => revokeToken(t), { kind: 'small-danger' })) },
  ], list, { empty: 'Keine Tokens.' }));
});

async function createToken() {
  const r = await dialog({
    title: 'Token erstellen', submitLabel: 'Erstellen',
    body: h('div', { class: 'row' }, field('Name', input('name', '', { required: true, placeholder: 'backup-skript' })), field('Rolle', select('role', 'viewer', ROLES)),
      field('Laufzeit (Tage)', input('expires_in_days', 90, { type: 'number', min: 1, max: 365 }))),
    submit: async (form) => {
      const v = values(form);
      return (await api('POST', '/tokens', { body: { name: v.name, role: v.role, expires_in_days: v.expires_in_days } })).data;
    },
  });
  if (!r) return;
  await dialog({ title: `Token ${r.token.name}`, wide: true, body: [h('p', {}, 'Das Token wird nur jetzt angezeigt.'), secretBox('Token', r.secret)] });
  reload();
}

async function revokeToken(t) {
  if (!await confirm({ title: `Token ${t.name} widerrufen?`, label: 'Widerrufen', text: 'Anfragen mit diesem Token werden sofort abgewiesen.' })) return;
  await api('DELETE', '/tokens/' + enc(t.id));
  toast('Widerrufen.');
  reload();
}

route('/ca', 'ca', async (main) => {
  const ca = await get('/ca');
  append(main, pageHead('CA der API'),
    h('p', { class: 'lead' }, 'Mit diesem Zertifikat prüfen CLI und Browser den API-Server. Im Browser als vertrauenswürdige Stelle importieren, damit die Verbindung ohne Warnung aufgebaut wird.'),
    secretBox('CA-Zertifikat', ca.ca_pem, 'nrp-ca.crt'));
});
