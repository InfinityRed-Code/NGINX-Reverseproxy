// Package monitor sammelt Kennzahlen je Host: Zugriffe und Fehler kommen von
// nginx per syslog ueber einen Unix-Socket, WAF-Treffer aus dem Coraza-Audit-Log,
// Verbindungen aus stub_status. Alles liegt nur im Speicher und beginnt nach
// einem Neustart von nrpd neu.
package monitor

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// TagAccess und TagError sind die syslog-Tags aus dem gerenderten nginx-Config.
	TagAccess = "nrp_access"
	TagError  = "nrp_error"
	// Unknown sammelt Anfragen an den Catch-All-Server (unbekannte Namen).
	Unknown = "_"

	minuteSlots = 60  // 1 Stunde in Minuten
	fiveSlots   = 288 // 24 Stunden in 5-Minuten-Schritten
	recentMax   = 50
	sampleSlots = 360 // stub_status alle 10 s fuer 1 Stunde
)

// LatencyBounds sind die oberen Grenzen der Latenz-Eimer in Sekunden; der
// letzte Eimer nimmt alles darueber auf.
var LatencyBounds = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Bucket ist ein Zeitabschnitt mit Zaehlern.
type Bucket struct {
	Start    time.Time
	Requests int64
	Classes  [5]int64 // 1xx bis 5xx
	Codes    map[int]int64
	DurSum   float64 // Sekunden
	Hist     [12]int64
	Bytes    int64
	WAF      int64 // WAF-Treffer
	Blocked  int64 // davon blockiert
	Errors   int64 // Eintraege im nginx-Fehlerlog
}

func (b *Bucket) merge(o *Bucket) {
	b.Requests += o.Requests
	for i := range b.Classes {
		b.Classes[i] += o.Classes[i]
	}
	for c, n := range o.Codes {
		if b.Codes == nil {
			b.Codes = map[int]int64{}
		}
		b.Codes[c] += n
	}
	b.DurSum += o.DurSum
	for i := range b.Hist {
		b.Hist[i] += o.Hist[i]
	}
	b.Bytes += o.Bytes
	b.WAF += o.WAF
	b.Blocked += o.Blocked
	b.Errors += o.Errors
}

// Percentile schaetzt ein Quantil (0..1) aus dem Histogramm, in Millisekunden:
// linear innerhalb des Eimers, in dem das Quantil liegt.
func (b *Bucket) Percentile(q float64) float64 {
	var n int64
	for _, c := range b.Hist {
		n += c
	}
	if n == 0 {
		return 0
	}
	want := q * float64(n)
	var seen int64
	for i, c := range b.Hist {
		if c == 0 {
			continue
		}
		if float64(seen+c) >= want {
			lo := 0.0
			if i > 0 {
				lo = LatencyBounds[i-1]
			}
			hi := lo * 2 // offener letzter Eimer
			if i < len(LatencyBounds) {
				hi = LatencyBounds[i]
			}
			frac := (want - float64(seen)) / float64(c)
			return (lo + (hi-lo)*max(frac, 0)) * 1000
		}
		seen += c
	}
	return LatencyBounds[len(LatencyBounds)-1] * 2000
}

// AvgMs ist die mittlere Dauer in Millisekunden.
func (b *Bucket) AvgMs() float64 {
	if b.Requests == 0 {
		return 0
	}
	return b.DurSum / float64(b.Requests) * 1000
}

// Event ist ein Fehler oder WAF-Treffer, der einem Host zugeordnet ist.
type Event struct {
	Time    time.Time
	Source  string // access, error, waf
	Level   string // Fehlerlog: error, warn, crit ...; WAF: blocked, detected
	Status  int
	Method  string
	Path    string
	Client  string
	Message string
}

type host struct {
	minutes [minuteSlots]Bucket
	fives   [fiveSlots]Bucket
	total   int64
	last    time.Time
	recent  []Event
}

func slot(b *Bucket, start time.Time) *Bucket {
	if !b.Start.Equal(start) {
		*b = Bucket{Start: start}
	}
	return b
}

func (h *host) buckets(now time.Time) (*Bucket, *Bucket) {
	m := now.Truncate(time.Minute)
	f := now.Truncate(5 * time.Minute)
	return slot(&h.minutes[(m.Unix()/60)%minuteSlots], m), slot(&h.fives[(f.Unix()/300)%fiveSlots], f)
}

func (h *host) event(e Event) {
	if len(h.recent) == recentMax {
		copy(h.recent, h.recent[1:])
		h.recent = h.recent[:recentMax-1]
	}
	h.recent = append(h.recent, e)
}

// Sample ist ein Messpunkt von stub_status.
type Sample struct {
	Time    time.Time
	Active  int64
	Reading int64
	Writing int64
	Waiting int64
}

// NginxStatus ist die letzte Antwort von stub_status.
type NginxStatus struct {
	Sample
	Accepts  int64
	Handled  int64
	Requests int64
}

// Monitor haelt alle Zaehler. Die Methoden sind nebenlaeufig nutzbar.
type Monitor struct {
	mu      sync.Mutex
	now     func() time.Time
	start   time.Time
	hosts   map[string]*host
	global  []Event // Fehlerlog-Eintraege ohne Host
	dropped int64
	nginx   *NginxStatus
	samples []Sample
	system  []SystemSample
	subs    map[*subscriber]struct{}
}

func New() *Monitor {
	return NewWithClock(time.Now)
}

// NewWithClock ist fuer Tests: now liefert die aktuelle Zeit.
func NewWithClock(now func() time.Time) *Monitor {
	return &Monitor{now: now, start: now(), hosts: map[string]*host{}, subs: map[*subscriber]struct{}{}}
}

func (m *Monitor) host(name string) *host {
	h := m.hosts[name]
	if h == nil {
		h = &host{}
		m.hosts[name] = h
	}
	return h
}

// Handle verarbeitet eine syslog-Nachricht von nginx (Zugriff oder Fehler).
func (m *Monitor) Handle(msg []byte) {
	s := string(msg)
	if _, rest, ok := strings.Cut(s, TagAccess+": "); ok {
		m.access([]byte(rest))
		return
	}
	if _, rest, ok := strings.Cut(s, TagError+": "); ok {
		m.errorLine(rest)
		return
	}
	m.mu.Lock()
	m.dropped++
	m.mu.Unlock()
}

type accessLine struct {
	T  float64 `json:"t"`
	H  string  `json:"h"`
	S  int     `json:"s"`
	RT float64 `json:"rt"`
	B  int64   `json:"b"`
	M  string  `json:"m"`
	U  string  `json:"u"`
	A  string  `json:"a"`
}

func (m *Monitor) access(raw []byte) {
	var l accessLine
	if err := json.Unmarshal(raw, &l); err != nil {
		m.mu.Lock()
		m.dropped++
		m.mu.Unlock()
		return
	}
	if l.H == "" { // Anfrage vor der Auswahl eines Server-Blocks abgewiesen
		l.H = Unknown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	h := m.host(l.H)
	mb, fb := h.buckets(now)
	for _, b := range []*Bucket{mb, fb} {
		b.Requests++
		if c := l.S / 100; c >= 1 && c <= 5 {
			b.Classes[c-1]++
		}
		if b.Codes == nil {
			b.Codes = map[int]int64{}
		}
		b.Codes[l.S]++
		b.DurSum += l.RT
		b.Hist[sort.SearchFloat64s(LatencyBounds, l.RT)]++
		b.Bytes += l.B
	}
	h.total++
	h.last = now
	m.publish(LogLine{Time: now, Host: l.H, Source: "access", Status: l.S, Method: l.M, Path: l.U, Client: l.A,
		DurationMs: l.RT * 1000, Bytes: l.B})
	if l.S >= 500 {
		h.event(Event{Time: now, Source: "access", Status: l.S, Method: l.M, Path: l.U, Client: l.A,
			Message: strconv.Itoa(l.S) + " " + statusText(l.S)})
	}
}

var (
	reLevel   = regexp.MustCompile(`\[(debug|info|notice|warn|error|crit|alert|emerg)\]`)
	reServer  = regexp.MustCompile(`, server: ([^,\s]+)`)
	reClient  = regexp.MustCompile(`, client: ([^,\s]+)`)
	reRequest = regexp.MustCompile(`, request: "(\S+) (\S+)`)
	reMessage = regexp.MustCompile(`\d+#\d+: (?:\*\d+ )?(.*?)(?:, client: |$)`)
)

func (m *Monitor) errorLine(line string) {
	line = strings.TrimSpace(line)
	e := Event{Source: "error"}
	if s := reLevel.FindStringSubmatch(line); s != nil {
		e.Level = s[1]
	}
	if s := reClient.FindStringSubmatch(line); s != nil {
		e.Client = s[1]
	}
	if s := reRequest.FindStringSubmatch(line); s != nil {
		e.Method, e.Path = s[1], s[2]
	}
	e.Message = line
	if s := reMessage.FindStringSubmatch(line); s != nil && s[1] != "" {
		e.Message = s[1]
	}
	// Zuordnung nur ueber den Server-Block (server:), nicht ueber den Host-Header,
	// den der Client frei setzen kann. Ohne Server-Block: globale Meldung.
	name := ""
	if s := reServer.FindStringSubmatch(line); s != nil {
		name = s[1]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e.Time = m.now()
	if name == "" {
		if len(m.global) == recentMax {
			m.global = m.global[1:]
		}
		m.global = append(m.global, e)
		return
	}
	h := m.host(name)
	mb, fb := h.buckets(e.Time)
	mb.Errors++
	fb.Errors++
	h.event(e)
	m.publish(LogLine{Time: e.Time, Host: name, Source: "error", Level: e.Level, Method: e.Method, Path: e.Path, Client: e.Client, Message: e.Message})
}

// HandleWAF verarbeitet eine Zeile des Coraza-Audit-Logs (JSON).
func (m *Monitor) HandleWAF(line []byte) {
	var doc map[string]any
	if json.Unmarshal(line, &doc) != nil {
		return
	}
	tx, _ := doc["transaction"].(map[string]any)
	if tx == nil {
		return
	}
	req, _ := tx["request"].(map[string]any)
	e := Event{Source: "waf", Level: "detected"}
	name := ""
	if req != nil {
		e.Method, _ = req["method"].(string)
		e.Path, _ = req["uri"].(string)
		if p, _, ok := strings.Cut(e.Path, "?"); ok {
			e.Path = p
		}
		if hdrs, ok := req["headers"].(map[string]any); ok {
			for k, v := range hdrs {
				if strings.EqualFold(k, "host") {
					name = firstString(v)
				}
			}
		}
	}
	if resp, ok := tx["response"].(map[string]any); ok {
		if s, ok := resp["status"].(float64); ok {
			e.Status = int(s)
		}
	}
	e.Client, _ = tx["client_ip"].(string)
	blocked, _ := tx["is_interrupted"].(bool)
	if blocked {
		e.Level = "blocked"
	}
	e.Message = wafMessage(doc["messages"])
	name = strings.ToLower(name)
	if h, _, ok := strings.Cut(name, ":"); ok && !strings.Contains(name, "]") {
		name = h
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Der Host-Header ist frei waehlbar: nur Namen zaehlen, die nginx schon
	// gemeldet hat (server_name), sonst koennte ein Client beliebig viele anlegen.
	if _, known := m.hosts[name]; !known {
		name = Unknown
	}
	e.Time = m.now()
	h := m.host(name)
	mb, fb := h.buckets(e.Time)
	for _, b := range []*Bucket{mb, fb} {
		b.WAF++
		if blocked {
			b.Blocked++
		}
	}
	h.event(e)
	m.publish(LogLine{Time: e.Time, Host: name, Source: "waf", Level: e.Level, Status: e.Status, Method: e.Method, Path: e.Path,
		Client: e.Client, Message: e.Message})
}

func firstString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		if len(t) > 0 {
			s, _ := t[0].(string)
			return s
		}
	}
	return ""
}

// Auswertungsregeln des CRS (Anomalie-Summen) sind keine eigentliche Ursache.
var scoreRules = map[int]bool{949110: true, 959100: true, 980130: true, 980170: true}

func wafMessage(v any) string {
	msgs, _ := v.([]any)
	var ids []string
	primary := ""
	for _, raw := range msgs {
		msg, _ := raw.(map[string]any)
		data, _ := msg["data"].(map[string]any)
		id := 0
		if f, ok := data["id"].(float64); ok {
			id = int(f)
		}
		text, _ := data["msg"].(string)
		if text == "" {
			text, _ = msg["message"].(string)
		}
		if id != 0 {
			ids = append(ids, strconv.Itoa(id))
		}
		if primary == "" && !scoreRules[id] && text != "" {
			primary = text
			if id != 0 {
				primary = strconv.Itoa(id) + " " + text
			}
		}
	}
	if primary == "" && len(ids) > 0 {
		primary = "Regeln " + strings.Join(ids, ", ")
	} else if len(ids) > 1 {
		primary += " (Regeln " + strings.Join(ids, ", ") + ")"
	}
	if primary == "" {
		primary = "WAF-Treffer"
	}
	return primary
}

func statusText(code int) string {
	switch code {
	case 500:
		return "Internal Server Error"
	case 502:
		return "Bad Gateway (Upstream nicht erreichbar oder ungueltige Antwort)"
	case 503:
		return "Service Unavailable"
	case 504:
		return "Gateway Timeout (Upstream antwortet nicht rechtzeitig)"
	}
	return "Serverfehler"
}

// SetNginx speichert eine stub_status-Antwort.
func (m *Monitor) SetNginx(s NginxStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nginx = &s
	if len(m.samples) == sampleSlots {
		copy(m.samples, m.samples[1:])
		m.samples = m.samples[:sampleSlots-1]
	}
	m.samples = append(m.samples, s.Sample)
}

// ── Auswertung ──────────────────────────────────────────────────────────────

// Stats ist die Auswertung eines Hosts.
type Stats struct {
	Name     string
	Total    int64
	Last     time.Time
	Last1m   Bucket
	Last5m   Bucket
	Last60m  Bucket
	Last24h  Bucket
	Trend    []Bucket // 60 Minuten, aelteste zuerst (auch in der Uebersicht)
	Minutes  []Bucket // 60, aelteste zuerst, leere Minuten mit Nullen
	Fives    []Bucket // 288, aelteste zuerst
	Recent   []Event  // neueste zuerst
	InFlight float64  // geschaetzt: Summe der Anfragedauer / Zeitraum (5 min)
}

// Overview ist der Gesamtzustand.
type Overview struct {
	Since   time.Time
	Dropped int64
	Nginx   *NginxStatus
	Samples []Sample
	System  []SystemSample
	Global  []Event
	Hosts   map[string]Stats
}

func window(ring []Bucket, step time.Duration, n int, now time.Time) []Bucket {
	out := make([]Bucket, n)
	end := now.Truncate(step)
	for i := range n {
		start := end.Add(-time.Duration(n-1-i) * step)
		out[i] = Bucket{Start: start}
		b := &ring[(start.Unix()/int64(step/time.Second))%int64(len(ring))]
		if b.Start.Equal(start) {
			out[i].merge(b)
		}
	}
	return out
}

func sum(bs []Bucket) Bucket {
	var out Bucket
	for i := range bs {
		out.merge(&bs[i])
	}
	return out
}

func (m *Monitor) stats(name string, h *host, now time.Time, detail bool) Stats {
	mins := window(h.minutes[:], time.Minute, minuteSlots, now)
	fives := window(h.fives[:], 5*time.Minute, fiveSlots, now)
	s := Stats{Name: name, Total: h.total, Last: h.last, Last1m: sum(mins[minuteSlots-1:]), Last5m: sum(mins[minuteSlots-5:]),
		Last60m: sum(mins), Last24h: sum(fives)}
	// Little: mittlere Zahl gleichzeitiger Anfragen = Summe der Dauer / Zeitraum.
	span := now.Sub(mins[minuteSlots-5].Start).Seconds()
	if since := now.Sub(m.start).Seconds(); since < span {
		span = since
	}
	if span > 0 {
		s.InFlight = s.Last5m.DurSum / span
	}
	s.Trend = mins
	if detail {
		s.Minutes, s.Fives = mins, fives
		for i := len(h.recent) - 1; i >= 0; i-- {
			s.Recent = append(s.Recent, h.recent[i])
		}
	}
	return s
}

// Snapshot liefert die Auswertung aller Hosts (ohne Zeitreihen).
func (m *Monitor) Snapshot() Overview {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	o := Overview{Since: m.start, Dropped: m.dropped, Hosts: map[string]Stats{}, Samples: append([]Sample(nil), m.samples...),
		System: append([]SystemSample(nil), m.system...)}
	if m.nginx != nil {
		n := *m.nginx
		o.Nginx = &n
	}
	for i := len(m.global) - 1; i >= 0; i-- {
		o.Global = append(o.Global, m.global[i])
	}
	for name, h := range m.hosts {
		o.Hosts[name] = m.stats(name, h, now, false)
	}
	return o
}

// Host liefert die Auswertung eines Hosts mit Zeitreihen und letzten Ereignissen.
func (m *Monitor) Host(name string) Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.hosts[name]
	if h == nil {
		h = &host{}
	}
	return m.stats(name, h, m.now(), true)
}

// Since ist der Start der Erfassung.
func (m *Monitor) Since() time.Time { return m.start }

// ── Live-Ansicht ────────────────────────────────────────────────────────────

// LogLine ist eine Zeile der Live-Ansicht eines Hosts.
type LogLine struct {
	Time       time.Time
	Host       string
	Source     string // access, error, waf
	Status     int
	Method     string
	Path       string
	Client     string
	DurationMs float64
	Bytes      int64
	Level      string
	Message    string
}

type subscriber struct {
	host string
	ch   chan LogLine
	lost int64 // unter m.mu
}

// Subscribe liefert neue Zeilen eines Hosts, bis cancel aufgerufen wird. Ist
// der Empfaenger zu langsam, werden Zeilen verworfen und in lost gezaehlt.
func (m *Monitor) Subscribe(host string, buffer int) (lines <-chan LogLine, lost func() int64, cancel func()) {
	sub := &subscriber{host: host, ch: make(chan LogLine, buffer)}
	m.mu.Lock()
	m.subs[sub] = struct{}{}
	m.mu.Unlock()
	lost = func() int64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		return sub.lost
	}
	cancel = func() {
		m.mu.Lock()
		delete(m.subs, sub)
		m.mu.Unlock()
	}
	return sub.ch, lost, cancel
}

// publish verteilt eine Zeile; m.mu ist gehalten. Blockiert nie.
func (m *Monitor) publish(l LogLine) {
	for sub := range m.subs {
		if sub.host != l.Host {
			continue
		}
		select {
		case sub.ch <- l:
		default:
			sub.lost++
		}
	}
}
