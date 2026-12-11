package monitor

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func newClock() *clock               { return &clock{t: time.Date(2026, 12, 11, 10, 0, 30, 0, time.UTC)} }
func access(host string, status int, rt float64) []byte {
	return fmt.Appendf(nil, `<190>Dec 11 10:00:30 %s: {"t":1765447230.123,"h":"%s","s":%d,"rt":%g,"ut":"0.010","b":512,"m":"GET","u":"/x","a":"203.0.113.9"}`,
		TagAccess, host, status, rt)
}

func TestAccessAndWindows(t *testing.T) {
	c := newClock()
	m := NewWithClock(c.now)
	for range 8 {
		m.Handle(access("app.example.com", 200, 0.02))
	}
	m.Handle(access("app.example.com", 404, 0.001))
	m.Handle(access("app.example.com", 502, 3))
	c.add(2 * time.Minute)
	m.Handle(access("app.example.com", 200, 0.02))

	s := m.Host("app.example.com")
	if s.Total != 11 || s.Last1m.Requests != 1 || s.Last5m.Requests != 11 || s.Last60m.Requests != 11 || s.Last24h.Requests != 11 {
		t.Fatalf("Zaehler: total=%d 1m=%d 5m=%d 60m=%d 24h=%d", s.Total, s.Last1m.Requests, s.Last5m.Requests, s.Last60m.Requests, s.Last24h.Requests)
	}
	if s.Last60m.Classes != [5]int64{0, 9, 0, 1, 1} || s.Last60m.Codes[200] != 9 || s.Last60m.Codes[502] != 1 {
		t.Errorf("Statusklassen %v, Codes %v", s.Last60m.Classes, s.Last60m.Codes)
	}
	if len(s.Minutes) != 60 || s.Minutes[59].Requests != 1 || s.Minutes[57].Requests != 10 {
		t.Errorf("Minutenreihe: letzte %d, vorletzte-1 %d", s.Minutes[59].Requests, s.Minutes[57].Requests)
	}
	// Interpoliert innerhalb des Eimers: p50 liegt im Eimer 10-25 ms, p99 im Eimer 2,5-5 s.
	if p := s.Last60m.Percentile(0.5); p <= 10 || p > 25 {
		t.Errorf("p50 = %v ms, erwartet 10..25", p)
	}
	if p := s.Last60m.Percentile(0.99); p <= 2500 || p > 5000 {
		t.Errorf("p99 = %v ms, erwartet 2500..5000", p)
	}
	if len(s.Recent) != 1 || s.Recent[0].Status != 502 || s.Recent[0].Path != "/x" || s.Recent[0].Client != "203.0.113.9" {
		t.Errorf("Ereignisse: %+v", s.Recent)
	}
	if s.InFlight <= 0 {
		t.Errorf("geschaetzte gleichzeitige Anfragen: %v", s.InFlight)
	}

	// Nach mehr als einer Stunde ist die Minutenreihe leer, die 24-h-Reihe nicht.
	c.add(90 * time.Minute)
	s = m.Host("app.example.com")
	if s.Last60m.Requests != 0 || s.Last24h.Requests != 11 || s.Total != 11 {
		t.Errorf("nach 90 min: 60m=%d 24h=%d", s.Last60m.Requests, s.Last24h.Requests)
	}
	c.add(25 * time.Hour)
	if s = m.Host("app.example.com"); s.Last24h.Requests != 0 {
		t.Errorf("nach 25 h: 24h=%d", s.Last24h.Requests)
	}

	m.Handle([]byte("<190>Dec 11 10:00:30 nrp_access: {kaputt"))
	m.Handle([]byte("irgendwas"))
	if o := m.Snapshot(); o.Dropped != 2 {
		t.Errorf("verworfen: %d", o.Dropped)
	}
}

func TestErrorLog(t *testing.T) {
	m := New()
	m.Handle([]byte(`<187>Dec 11 10:00:31 nrp_error: 2026/12/11 10:00:31 [error] 31#31: *7 connect() failed (111: Connection refused) while connecting to upstream, client: 10.0.0.5, server: app.example.com, request: "POST /api/login HTTP/1.1", upstream: "http://192.168.1.10:8080/api/login", host: "app.example.com"`))
	m.Handle([]byte(`<187>Dec 11 10:00:32 nrp_error: 2026/12/11 10:00:32 [warn] 31#31: *9 client sent invalid header, client: 10.0.0.6, server: _, request: "GET / HTTP/1.1", host: "evil.example"`))
	m.Handle([]byte(`<187>Dec 11 10:00:33 nrp_error: 2026/12/11 10:00:33 [notice] 1#1: signal process started`))

	s := m.Host("app.example.com")
	if s.Last1m.Errors != 1 || len(s.Recent) != 1 {
		t.Fatalf("Fehler fuer app: %d, Ereignisse %+v", s.Last1m.Errors, s.Recent)
	}
	e := s.Recent[0]
	if e.Level != "error" || e.Method != "POST" || e.Path != "/api/login" || e.Client != "10.0.0.5" ||
		e.Message != "connect() failed (111: Connection refused) while connecting to upstream" {
		t.Errorf("Ereignis: %+v", e)
	}
	// server: _ zaehlt unter den unbekannten Namen, nicht unter dem (gefaelschten) Host-Header.
	if m.Host(Unknown).Last1m.Errors != 1 || m.Host("evil.example").Last1m.Errors != 0 {
		t.Error("Zuordnung ueber den Host-Header")
	}
	if o := m.Snapshot(); len(o.Global) != 1 || o.Global[0].Level != "notice" || o.Global[0].Message != "signal process started" {
		t.Errorf("globale Meldungen: %+v", o.Global)
	}
}

const wafLine = `{"transaction":{"timestamp":"2026/12/11 10:00:34","unix_timestamp":1765447234000000000,"id":"abc","client_ip":"198.51.100.7","client_port":51000,"host_ip":"10.0.0.10","host_port":443,"server_id":"","request":{"method":"GET","protocol":"HTTP/2.0","uri":"/?q=%3Cscript%3E","http_version":"2.0","headers":{"host":["app.example.com"],"user-agent":["curl/8"]},"body":"","files":null},"response":{"protocol":"","status":403,"headers":{},"body":""},"producer":{"connector":"coraza-nginx","version":"","server":"","rule_engine":"On","stopwatch":"","rulesets":["OWASP_CRS/4.30.0"]},"highest_severity":"","is_interrupted":true},"messages":[{"actionset":"","message":"XSS Attack Detected via libinjection","data":{"file":"REQUEST-941-APPLICATION-ATTACK-XSS.conf","line":55,"id":941100,"rev":"","msg":"XSS Attack Detected via libinjection","data":"","severity":2,"ver":"OWASP_CRS/4.30.0","maturity":0,"accuracy":0,"tags":["attack-xss"],"raw":""}},{"actionset":"","message":"Inbound Anomaly Score Exceeded","data":{"id":949110,"msg":"Inbound Anomaly Score Exceeded (Total Score: 5)"}}]}`

func TestWAF(t *testing.T) {
	m := New()
	m.HandleWAF([]byte(wafLine)) // Host noch unbekannt: zaehlt unter "_"
	if m.Host(Unknown).Last1m.WAF != 1 || m.Host("app.example.com").Last1m.WAF != 0 {
		t.Fatal("unbekannter Host-Header wurde einem eigenen Eintrag zugeordnet")
	}
	m.Handle(access("app.example.com", 403, 0.001))
	m.HandleWAF([]byte(wafLine))
	s := m.Host("app.example.com")
	if s.Last1m.WAF != 1 || s.Last1m.Blocked != 1 || len(s.Recent) != 1 {
		t.Fatalf("WAF fuer app: %+v %+v", s.Last1m, s.Recent)
	}
	e := s.Recent[0]
	if e.Source != "waf" || e.Level != "blocked" || e.Status != 403 || e.Path != "/" || e.Client != "198.51.100.7" ||
		e.Message != "941100 XSS Attack Detected via libinjection (Regeln 941100, 949110)" {
		t.Errorf("WAF-Ereignis: %+v", e)
	}
	m.HandleWAF([]byte("kein json"))
}

func TestParseStatus(t *testing.T) {
	s, err := ParseStatus("Active connections: 3 \nserver accepts handled requests\n 10 10 31 \nReading: 0 Writing: 1 Waiting: 2 \n")
	if err != nil || s.Active != 3 || s.Accepts != 10 || s.Requests != 31 || s.Writing != 1 || s.Waiting != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := ParseStatus("nope"); err == nil {
		t.Error("ungueltige Ausgabe akzeptiert")
	}
}

func TestRecentIsBounded(t *testing.T) {
	m := New()
	for range recentMax + 20 {
		m.Handle(access("app.example.com", 500, 0.1))
	}
	if s := m.Host("app.example.com"); len(s.Recent) != recentMax {
		t.Errorf("%d Ereignisse, erwartet %d", len(s.Recent), recentMax)
	}
}

func TestListenAndTail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unixgram gibt es unter Windows nicht")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "m.sock")
	if len(sock) > 100 {
		sock = filepath.Join(os.TempDir(), fmt.Sprintf("nrp-mon-%d.sock", os.Getpid()))
	}
	logf := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(logf, []byte(wafLine+"\n"), 0o600); err != nil { // Altes wird nicht gelesen
		t.Fatal(err)
	}
	m := New()
	ctx := t.Context()
	go func() { _ = m.Listen(ctx, sock) }()
	go m.TailWAF(ctx, logf, 20*time.Millisecond)
	waitFor(t, func() bool { _, err := os.Stat(sock); return err == nil })
	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(access("app.example.com", 200, 0.01)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Host("app.example.com").Total == 1 })
	time.Sleep(50 * time.Millisecond)

	f, err := os.OpenFile(logf, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	half := len(wafLine) / 2
	_, _ = f.WriteString(wafLine[:half]) // halbe Zeile: erst bei Zeilenende verarbeiten
	time.Sleep(60 * time.Millisecond)
	_, _ = f.WriteString(wafLine[half:] + "\n")
	f.Close()
	waitFor(t, func() bool { return m.Host("app.example.com").Last1m.WAF == 1 })

	// Rotation: neue Datei unter demselben Namen.
	if err := os.Rename(logf, logf+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logf, []byte(wafLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return m.Host("app.example.com").Last1m.WAF == 2 })
	if s := m.Host(Unknown); s.Last1m.WAF != 0 {
		t.Errorf("alte Eintraege wurden gelesen: %d", s.Last1m.WAF)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("Bedingung nicht erfuellt")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMessageWithoutRuleID(t *testing.T) {
	if got := wafMessage(nil); got != "WAF-Treffer" {
		t.Error(got)
	}
	if !strings.Contains(wafMessage([]any{map[string]any{"message": "custom"}}), "custom") {
		t.Error("Text ohne Regel-ID")
	}
}
