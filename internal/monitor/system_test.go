package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSystemSampler(t *testing.T) {
	dir := t.TempDir()
	p := SystemPaths{Proc: filepath.Join(dir, "proc"), Cgroup: filepath.Join(dir, "cg")}
	writeFiles(t, dir, map[string]string{
		"proc/stat":         "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 50 0 50 350 50 0 0 0 0 0\ncpu1 50 0 50 350 50 0 0 0 0 0\nintr 1 2 3\n",
		"proc/meminfo":      "MemTotal:        8000000 kB\nMemFree:         1000000 kB\nMemAvailable:    6000000 kB\n",
		"proc/loadavg":      "0.52 0.40 0.31 1/234 5678\n",
		"cg/cpu.stat":       "usage_usec 1000000\nuser_usec 600000\n",
		"cg/memory.current": "300000000\n",
		"cg/memory.stat":    "anon 200000000\ninactive_file 100000000\n",
		"cg/memory.max":     "max\n",
	})
	s := &SystemSampler{Paths: p}
	t0 := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	first, err := s.Sample(t0)
	if err != nil {
		t.Fatal(err)
	}
	if first.CPUs != 2 || first.CPUPercent != 0 || first.MemTotal != 8000000*1024 || first.MemUsed != 2000000*1024 ||
		first.Load1 != 0.52 || first.CtrCPUPercent != nil || *first.CtrMemUsed != 200000000 || first.CtrMemLimit != nil {
		t.Fatalf("erste Messung: %+v", first)
	}
	// 10 s spaeter: 1000 Ticks mehr, davon 250 Leerlauf -> 75 %; Container 5 s CPU auf 2 Kernen in 10 s -> 25 %.
	writeFiles(t, dir, map[string]string{
		"proc/stat":     "cpu  500 0 450 900 150 0 0 0 0 0\ncpu0 1 1 1 1 1\ncpu1 1 1 1 1 1\n",
		"cg/cpu.stat":   "usage_usec 6000000\n",
		"cg/memory.max": "536870912\n",
	})
	second, err := s.Sample(t0.Add(10 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if second.CPUPercent != 75 || second.CtrCPUPercent == nil || *second.CtrCPUPercent != 25 || second.CtrMemLimit == nil || *second.CtrMemLimit != 536870912 {
		t.Fatalf("zweite Messung: cpu=%v ctr=%v limit=%v", second.CPUPercent, second.CtrCPUPercent, second.CtrMemLimit)
	}
	// Ohne cgroup: Host-Werte trotzdem.
	s2 := &SystemSampler{Paths: SystemPaths{Proc: p.Proc, Cgroup: filepath.Join(dir, "fehlt")}}
	if v, err := s2.Sample(t0); err != nil || v.CtrMemUsed != nil || v.MemTotal == 0 {
		t.Errorf("ohne cgroup: %+v %v", v, err)
	}
	if _, err := (&SystemSampler{Paths: SystemPaths{Proc: filepath.Join(dir, "fehlt")}}).Sample(t0); err == nil {
		t.Error("ohne /proc muss die Messung scheitern")
	}

	m := New()
	for range sampleSlots + 5 {
		m.SetSystem(second)
	}
	if o := m.Snapshot(); len(o.System) != sampleSlots {
		t.Errorf("%d Messpunkte, erwartet %d", len(o.System), sampleSlots)
	}
}

func TestSubscribe(t *testing.T) {
	m := New()
	lines, lost, cancel := m.Subscribe("app.example.com", 2)
	m.Handle(access("other.example.com", 200, 0.01))
	m.Handle(access("app.example.com", 404, 0.012))
	m.Handle([]byte(`<187>Dec 11 10:00:31 nrp_error: 2026/12/11 10:00:31 [error] 31#31: *7 upstream timed out, client: 10.0.0.5, server: app.example.com, request: "GET / HTTP/1.1"`))
	m.Handle(access("app.example.com", 200, 0.01)) // Puffer voll
	a, b := <-lines, <-lines
	if a.Source != "access" || a.Status != 404 || a.DurationMs != 12 || a.Path != "/x" || b.Source != "error" || b.Level != "error" {
		t.Fatalf("Zeilen: %+v %+v", a, b)
	}
	if lost() != 1 {
		t.Errorf("verworfen: %d", lost())
	}
	cancel()
	m.Handle(access("app.example.com", 200, 0.01))
	select {
	case l := <-lines:
		t.Errorf("nach cancel noch Zeile: %+v", l)
	default:
	}
}
