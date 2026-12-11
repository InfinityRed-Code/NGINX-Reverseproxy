// NRP WebUI – Diagramme als SVG. Farben kommen ausschliesslich aus CSS-Klassen
// (Palette in app.css, validiert fuer hell und dunkel). Jede Grafik hat eine
// Legende (ab zwei Reihen), Tooltips und eine Tabellenansicht.
import { h, s, clear, fmt } from './core.js';

// Statusklassen von unten nach oben gestapelt.
export const CLASSES = [
  { key: 'ok', label: '2xx erfolgreich', of: (st) => (st['2xx'] || 0) },
  { key: 'redir', label: '1xx/3xx Upgrade, Weiterleitung', of: (st) => (st['1xx'] || 0) + (st['3xx'] || 0) },
  { key: 'c4', label: '4xx Client-Fehler', of: (st) => st['4xx'] || 0 },
  { key: 'c5', label: '5xx Server-Fehler', of: (st) => st['5xx'] || 0 },
];

export function legend(items) {
  return h('ul', { class: 'legend' }, items.map((it) => h('li', {}, h('span', { class: 'swatch ' + it.cls, 'aria-hidden': 'true' }), it.label)));
}

function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

function tooltip(host) {
  const tip = h('div', { class: 'tip', role: 'tooltip', hidden: true });
  host.append(tip);
  return {
    show(x, y, lines) {
      clear(tip);
      for (const [i, l] of lines.entries()) tip.append(h('div', { class: i === 0 ? 'tip-head' : 'tip-row' }, l));
      tip.hidden = false;
      const w = host.clientWidth;
      tip.style.left = Math.min(Math.max(x + 12, 0), w - tip.offsetWidth - 4) + 'px';
      tip.style.top = Math.max(y - tip.offsetHeight - 8, 0) + 'px';
    },
    hide() { tip.hidden = true; },
  };
}

// drawOnResize zeichnet neu, sobald sich die Breite aendert.
function drawOnResize(box, draw) {
  let last = 0;
  const ro = new ResizeObserver(() => {
    const w = Math.floor(box.clientWidth);
    if (w && w !== last) { last = w; draw(w); }
  });
  ro.observe(box);
  return box;
}

const pad = { l: 44, r: 12, t: 8, b: 22 };

function yAxis(svg, w, ih, max, fmtTick) {
  for (const f of [0, 0.5, 1]) {
    const y = pad.t + ih - f * ih;
    svg.append(s('line', { x1: pad.l, x2: w - pad.r, y1: y, y2: y, class: f === 0 ? 'axis' : 'grid' }));
    svg.append(s('text', { x: pad.l - 6, y: y + 4, class: 'tick', 'text-anchor': 'end' }, fmtTick(max * f)));
  }
}

function xTicks(svg, times, x, ih, every) {
  times.forEach((t, i) => {
    if (i % every !== 0) return;
    svg.append(s('text', { x: x(i), y: pad.t + ih + 16, class: 'tick', 'text-anchor': 'middle' }, fmt.time(t)));
  });
}

// statusColumns: Anfragen je Zeitabschnitt, gestapelt nach Statusklasse.
export function statusColumns(buckets, { step = 'Minute', height = 200 } = {}) {
  const box = h('div', { class: 'chart' });
  const wrap = h('figure', { class: 'figure' },
    legend(CLASSES.map((c) => ({ cls: 'seg-' + c.key, label: c.label }))), box, tableView(buckets, step));
  const draw = (w) => {
    clear(box);
    const ih = height - pad.t - pad.b;
    const iw = w - pad.l - pad.r;
    const n = buckets.length;
    const slot = iw / n;
    const cw = Math.max(1, Math.min(24, slot - 2));
    const totals = buckets.map((b) => b.requests);
    const max = niceMax(Math.max(...totals, 1));
    const svg = s('svg', { width: w, height, viewBox: `0 0 ${w} ${height}`, role: 'img',
      'aria-label': `Anfragen je ${step} nach Statusklasse, Maximum ${fmt.num(Math.max(...totals))}` });
    yAxis(svg, w, ih, max, (v) => fmt.compact(v));
    const x = (i) => pad.l + slot * i + slot / 2;
    const tip = tooltip(box);
    buckets.forEach((b, i) => {
      let y = pad.t + ih;
      const parts = CLASSES.map((c) => ({ c, v: c.of(b.status) })).filter((p) => p.v > 0);
      parts.forEach((p, j) => {
        const hgt = (p.v / max) * ih;
        // 2 px Flaechenluecke unter jedem Segment ausser dem untersten.
        const gap = j > 0 ? Math.min(2, hgt / 2) : 0;
        const top = j === parts.length - 1;
        const r = top ? Math.min(4, cw / 3, hgt - gap) : 0;
        const y0 = y - hgt;
        const segH = Math.max(hgt - gap, 0.5);
        svg.append(s('path', { class: 'seg-' + p.c.key, d: roundTop(x(i) - cw / 2, y0, cw, segH, r) }));
        y -= hgt;
      });
      // Trefferflaeche: volle Hoehe und Breite des Abschnitts
      svg.append(s('rect', { x: pad.l + slot * i, y: pad.t, width: slot, height: ih, class: 'hit',
        onmousemove: (ev) => tip.show(ev.offsetX, ev.offsetY, [
          `${fmt.time(b.t)}: ${fmt.num(b.requests)} Anfragen`,
          ...CLASSES.map((c) => `${c.label}: ${fmt.num(c.of(b.status))}`),
          b.waf ? `WAF-Treffer: ${fmt.num(b.waf)}` : null,
          b.errors ? `Fehlerlog: ${fmt.num(b.errors)}` : null,
        ].filter(Boolean)),
        onmouseleave: () => tip.hide() }));
    });
    xTicks(svg, buckets.map((b) => b.t), x, ih, Math.ceil(n / 6));
    box.append(svg);
  };
  drawOnResize(box, draw);
  return wrap;
}

function roundTop(x, y, w, hgt, r) {
  if (r <= 0) return `M${x},${y}h${w}v${hgt}h${-w}z`;
  return `M${x},${y + hgt}v${-(hgt - r)}a${r},${r} 0 0 1 ${r},${-r}h${w - 2 * r}a${r},${r} 0 0 1 ${r},${r}v${hgt - r}z`;
}

function tableView(buckets, step) {
  const rows = buckets.filter((b) => b.requests > 0);
  return h('details', { class: 'table-view' }, h('summary', {}, 'Werte als Tabelle'),
    rows.length
      ? h('div', { class: 'table-scroll' }, h('table', { class: 'data compact' },
        h('thead', {}, h('tr', {}, h('th', {}, step), h('th', { class: 'num' }, 'Anfragen'),
          CLASSES.map((c) => h('th', { class: 'num' }, c.label.split(' ')[0])), h('th', { class: 'num' }, 'Ø'), h('th', { class: 'num' }, 'p95'))),
        h('tbody', {}, rows.map((b) => h('tr', {}, h('td', {}, fmt.time(b.t)), h('td', { class: 'num' }, fmt.num(b.requests)),
          CLASSES.map((c) => h('td', { class: 'num' }, fmt.num(c.of(b.status)))),
          h('td', { class: 'num' }, fmt.ms(b.avg_ms)), h('td', { class: 'num' }, fmt.ms(b.p95_ms)))))))
      : h('p', { class: 'muted' }, 'Keine Anfragen im Zeitraum.'));
}

// latencyLines: mittlere Dauer und p95 je Abschnitt (eine Achse, Millisekunden).
export function latencyLines(buckets, { height = 160 } = {}) {
  const series = [
    { key: 'p95', label: 'p95 (95 % schneller)', cls: 'line-a', of: (b) => b.p95_ms },
    { key: 'avg', label: 'Mittelwert', cls: 'line-b', of: (b) => b.avg_ms },
  ];
  const box = h('div', { class: 'chart' });
  const wrap = h('figure', { class: 'figure' }, legend(series.map((x) => ({ cls: 'swatch-' + x.cls, label: x.label }))), box);
  const draw = (w) => {
    clear(box);
    const ih = height - pad.t - pad.b;
    const iw = w - pad.l - pad.r;
    const n = buckets.length;
    const vals = buckets.flatMap((b) => series.map((x) => x.of(b)));
    const max = niceMax(Math.min(Math.max(...vals, 1), 20000));
    const x = (i) => pad.l + (iw * (i + 0.5)) / n;
    const y = (v) => pad.t + ih - (Math.min(v, max) / max) * ih;
    const svg = s('svg', { width: w, height, viewBox: `0 0 ${w} ${height}`, role: 'img', 'aria-label': 'Antwortzeit je Abschnitt: p95 und Mittelwert' });
    yAxis(svg, w, ih, max, (v) => fmt.ms(v) === '–' ? '0' : fmt.ms(v));
    for (const sr of series) {
      // Luecken (keine Anfragen) unterbrechen die Linie statt sie auf 0 zu ziehen.
      let d = '';
      let pen = false;
      buckets.forEach((b, i) => {
        if (!b.requests) { pen = false; return; }
        d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${y(sr.of(b)).toFixed(1)}`;
        pen = true;
      });
      if (d) svg.append(s('path', { d, class: 'line ' + sr.cls }));
    }
    const cross = s('line', { y1: pad.t, y2: pad.t + ih, class: 'crosshair', visibility: 'hidden' });
    svg.append(cross);
    const tip = tooltip(box);
    svg.append(s('rect', { x: pad.l, y: pad.t, width: iw, height: ih, class: 'hit',
      onmousemove: (ev) => {
        const i = Math.max(0, Math.min(n - 1, Math.floor(((ev.offsetX - pad.l) / iw) * n)));
        const b = buckets[i];
        cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i)); cross.setAttribute('visibility', 'visible');
        tip.show(ev.offsetX, ev.offsetY, b.requests
          ? [fmt.time(b.t), ...series.map((sr) => `${sr.label}: ${fmt.ms(sr.of(b))}`)]
          : [fmt.time(b.t), 'keine Anfragen']);
      },
      onmouseleave: () => { tip.hide(); cross.setAttribute('visibility', 'hidden'); } }));
    xTicks(svg, buckets.map((b) => b.t), x, ih, Math.ceil(n / 6));
    box.append(svg);
  };
  drawOnResize(box, draw);
  return wrap;
}

// sparkline: eine Reihe (z. B. aktive Verbindungen), Linie mit Flaechen-Hauch.
export function sparkline(points, { height = 56, label, value = (p) => p.v, time = (p) => p.t, max: fixedMax, format = (v) => fmt.num(v) } = {}) {
  const box = h('div', { class: 'chart spark' });
  const draw = (w) => {
    clear(box);
    if (points.length < 2) {
      box.append(h('p', { class: 'muted small' }, 'Noch keine Messwerte.'));
      return;
    }
    const max = fixedMax || niceMax(Math.max(...points.map(value), 1));
    const x = (i) => 2 + ((w - 4) * i) / (points.length - 1);
    const y = (v) => 4 + (height - 8) * (1 - v / max);
    const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(value(p)).toFixed(1)}`).join('');
    const svg = s('svg', { width: w, height, viewBox: `0 0 ${w} ${height}`, role: 'img', 'aria-label': label },
      s('path', { d: `${line}L${x(points.length - 1)},${height - 4}L${x(0)},${height - 4}z`, class: 'area' }),
      s('path', { d: line, class: 'line line-a' }));
    const dot = s('circle', { r: 4, class: 'dot', visibility: 'hidden' });
    svg.append(dot);
    const tip = tooltip(box);
    svg.append(s('rect', { x: 0, y: 0, width: w, height, class: 'hit',
      onmousemove: (ev) => {
        const i = Math.round(((ev.offsetX - 2) / (w - 4)) * (points.length - 1));
        const p = points[Math.max(0, Math.min(points.length - 1, i))];
        dot.setAttribute('cx', x(points.indexOf(p))); dot.setAttribute('cy', y(value(p))); dot.setAttribute('visibility', 'visible');
        tip.show(ev.offsetX, ev.offsetY, [fmt.time(time(p)), `${label}: ${format(value(p))}`]);
      },
      onmouseleave: () => { tip.hide(); dot.setAttribute('visibility', 'hidden'); } }));
    box.append(svg);
  };
  drawOnResize(box, draw);
  return box;
}

// strip: 60-Minuten-Verkehrsleiste einer Route (Mikro-Saeulen, ohne Achsen).
export function strip(trend, { width = 150, height = 24 } = {}) {
  const n = trend.requests.length;
  const max = Math.max(...trend.requests, 1);
  const slot = width / n;
  const cw = Math.max(1, slot - 1);
  const total = trend.requests.reduce((a, b) => a + b, 0);
  const c5 = trend.server_errors.reduce((a, b) => a + b, 0);
  const c4 = trend.client_errors.reduce((a, b) => a + b, 0);
  const svg = s('svg', { width, height, viewBox: `0 0 ${width} ${height}`, class: 'strip', role: 'img',
    'aria-label': `Letzte 60 Minuten: ${fmt.num(total)} Anfragen, ${fmt.num(c4)} mit 4xx, ${fmt.num(c5)} mit 5xx` });
  svg.append(s('line', { x1: 0, x2: width, y1: height - 0.5, y2: height - 0.5, class: 'axis' }));
  trend.requests.forEach((r, i) => {
    if (!r) return;
    const e5 = trend.server_errors[i], e4 = trend.client_errors[i];
    const full = Math.max(2, (r / max) * (height - 2));
    let y = height - 1;
    for (const [v, cls] of [[r - e4 - e5, 'seg-ok'], [e4, 'seg-c4'], [e5, 'seg-c5']]) {
      if (v <= 0) continue;
      const hh = Math.max(1, (v / r) * full);
      svg.append(s('rect', { x: i * slot, y: y - hh, width: cw, height: hh, class: cls }));
      y -= hh;
    }
  });
  svg.append(s('title', {}, `Letzte 60 Minuten: ${fmt.num(total)} Anfragen, davon ${fmt.num(c4)} mit 4xx und ${fmt.num(c5)} mit 5xx`));
  return svg;
}

// rebucket fasst n aufeinanderfolgende Abschnitte zusammen (24 h: 5 -> 15 min).
export function rebucket(buckets, n) {
  const out = [];
  for (let i = 0; i < buckets.length; i += n) {
    const part = buckets.slice(i, i + n);
    const req = part.reduce((a, b) => a + b.requests, 0);
    const status = {};
    for (const b of part) for (const [k, v] of Object.entries(b.status)) status[k] = (status[k] || 0) + v;
    out.push({
      t: part[0].t, requests: req, status,
      avg_ms: req ? part.reduce((a, b) => a + b.avg_ms * b.requests, 0) / req : 0,
      p95_ms: Math.max(...part.map((b) => b.p95_ms)),
      waf: part.reduce((a, b) => a + b.waf, 0), errors: part.reduce((a, b) => a + b.errors, 0),
    });
  }
  return out;
}
