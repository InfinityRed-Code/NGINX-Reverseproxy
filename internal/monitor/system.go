package monitor

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SystemSample ist ein Messpunkt der Auslastung. Host-Werte stammen aus /proc
// (im Container: der Kernel des Docker-Hosts bzw. der Docker-Desktop-VM),
// Container-Werte aus der cgroup v2 von nrp.
type SystemSample struct {
	Time       time.Time
	CPUs       int
	CPUPercent float64 // Host, 0..100
	Load1      float64
	Load5      float64
	Load15     float64
	MemTotal   int64 // Bytes
	MemUsed    int64 // MemTotal - MemAvailable
	// Container (nil-Werte: keine cgroup v2 lesbar)
	CtrCPUPercent *float64 // Anteil an der gesamten CPU-Leistung des Hosts, 0..100
	CtrMemUsed    *int64   // ohne inaktiven Datei-Cache (wie docker stats)
	CtrMemLimit   *int64   // nil = keine Grenze
}

// SystemPaths sind die Quellen; in Tests ersetzbar.
type SystemPaths struct {
	Proc   string // /proc
	Cgroup string // /sys/fs/cgroup
}

type cpuTimes struct{ total, idle uint64 }

// readProcStat liest die Gesamtzeile "cpu" und zaehlt die Kerne.
func readProcStat(path string) (cpuTimes, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return cpuTimes{}, 0, err
	}
	defer f.Close()
	var t cpuTimes
	cpus := 0
	found := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		if fields[0] != "cpu" {
			cpus++
			continue
		}
		found = true
		// user nice system idle iowait irq softirq steal (guest ist in user enthalten)
		for i, v := range fields[1:] {
			if i >= 8 {
				break
			}
			n, _ := strconv.ParseUint(v, 10, 64)
			t.total += n
			if i == 3 || i == 4 { // idle, iowait
				t.idle += n
			}
		}
	}
	if !found {
		return t, cpus, errors.New("/proc/stat: keine cpu-Zeile")
	}
	return t, cpus, sc.Err()
}

func readKeyValues(path string) (map[string]int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]int64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(strings.Replace(sc.Text(), ":", " ", 1))
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 2 && fields[2] == "kB" {
			n *= 1024
		}
		out[fields[0]] = n
	}
	return out, sc.Err()
}

func readInt(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

// SystemSampler berechnet Auslastungen aus der Differenz zweier Messungen.
type SystemSampler struct {
	Paths   SystemPaths
	prevCPU cpuTimes
	prevCtr int64 // usage_usec
	prevAt  time.Time
}

// Sample misst einmal. Der erste Aufruf liefert noch keine CPU-Werte (0).
func (s *SystemSampler) Sample(now time.Time) (SystemSample, error) {
	out := SystemSample{Time: now}
	cpu, cpus, err := readProcStat(filepath.Join(s.Paths.Proc, "stat"))
	if err != nil {
		return out, err
	}
	out.CPUs = cpus
	mem, err := readKeyValues(filepath.Join(s.Paths.Proc, "meminfo"))
	if err != nil {
		return out, err
	}
	out.MemTotal = mem["MemTotal"]
	out.MemUsed = out.MemTotal - mem["MemAvailable"]
	if b, err := os.ReadFile(filepath.Join(s.Paths.Proc, "loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 3 {
			out.Load1, _ = strconv.ParseFloat(f[0], 64)
			out.Load5, _ = strconv.ParseFloat(f[1], 64)
			out.Load15, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	if s.prevCPU.total > 0 && cpu.total > s.prevCPU.total {
		dt := float64(cpu.total - s.prevCPU.total)
		di := float64(cpu.idle - s.prevCPU.idle)
		out.CPUPercent = clamp((dt-di)/dt*100, 0, 100)
	}
	// Container: cgroup v2
	if st, err := readKeyValues(filepath.Join(s.Paths.Cgroup, "cpu.stat")); err == nil {
		usage := st["usage_usec"]
		if !s.prevAt.IsZero() && s.prevCtr > 0 && usage >= s.prevCtr && cpus > 0 {
			elapsed := float64(now.Sub(s.prevAt).Microseconds())
			if elapsed > 0 {
				p := clamp(float64(usage-s.prevCtr)/(elapsed*float64(cpus))*100, 0, 100)
				out.CtrCPUPercent = &p
			}
		}
		s.prevCtr = usage
	}
	if cur, ok := readInt(filepath.Join(s.Paths.Cgroup, "memory.current")); ok {
		if ms, err := readKeyValues(filepath.Join(s.Paths.Cgroup, "memory.stat")); err == nil {
			cur -= ms["inactive_file"]
		}
		cur = max(cur, 0)
		out.CtrMemUsed = &cur
		if lim, ok := readInt(filepath.Join(s.Paths.Cgroup, "memory.max")); ok { // "max" = keine Grenze
			out.CtrMemLimit = &lim
		}
	}
	s.prevCPU, s.prevAt = cpu, now
	return out, nil
}

func clamp(v, lo, hi float64) float64 { return min(max(v, lo), hi) }

// SetSystem speichert einen Messpunkt (letzte Stunde).
func (m *Monitor) SetSystem(s SystemSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.system) == sampleSlots {
		copy(m.system, m.system[1:])
		m.system = m.system[:sampleSlots-1]
	}
	m.system = append(m.system, s)
}

// SampleSystem misst alle every die Auslastung. Ohne /proc (z. B. Windows) endet es still.
func (m *Monitor) SampleSystem(ctx context.Context, p SystemPaths, every time.Duration) {
	s := &SystemSampler{Paths: p}
	if _, err := s.Sample(m.now()); err != nil {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if v, err := s.Sample(m.now()); err == nil {
			m.SetSystem(v)
		}
	}
}
