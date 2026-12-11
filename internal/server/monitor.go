package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/apigen"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/auth"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/monitor"
)

// ── Identitaet und Provider-Felder (fuer das WebUI) ─────────────────────────

func (s *Server) GetMe(w http.ResponseWriter, r *http.Request) {
	id := identity(r)
	name := id.ID
	if id.Type == auth.TypeToken {
		if t, err := s.d.Store.Read().GetToken(r.Context(), id.ID); err == nil {
			name = t.Name
		}
	}
	writeJSON(w, http.StatusOK, apigen.Me{Type: id.Type, Id: id.ID, Name: name, Role: apigen.Role(id.Role)})
}

func (s *Server) ListDnsProviderKinds(w http.ResponseWriter, r *http.Request) {
	out := apigen.DnsProviderKindList{Items: []apigen.DnsProviderKindInfo{}}
	for _, k := range dnsprov.Kinds() {
		info := apigen.DnsProviderKindInfo{Name: apigen.DnsProviderKind(k.Name), Title: k.Title, Fields: []apigen.DnsProviderField{}}
		for _, f := range k.Fields {
			field := apigen.DnsProviderField{Name: f.Name, Secret: f.Secret, Required: f.Required, Description: &f.Description}
			if len(f.Enum) > 0 {
				field.Enum = &f.Enum
			}
			if f.Default != "" {
				field.Default = &f.Default
			}
			info.Fields = append(info.Fields, field)
		}
		out.Items = append(out.Items, info)
	}
	writeJSON(w, http.StatusOK, out)
}

// ── Monitoring ──────────────────────────────────────────────────────────────

func windowAPI(b monitor.Bucket) apigen.MonitorWindow {
	out := apigen.MonitorWindow{Requests: b.Requests, Status: apigen.Counts{}, Codes: apigen.Counts{},
		AvgMs: float32(b.AvgMs()), P50Ms: float32(b.Percentile(0.5)), P95Ms: float32(b.Percentile(0.95)),
		P99Ms: float32(b.Percentile(0.99)), Bytes: b.Bytes, Waf: b.WAF, WafBlocked: b.Blocked, Errors: b.Errors}
	for i, n := range b.Classes {
		out.Status[strconv.Itoa(i+1)+"xx"] = n
	}
	for c, n := range b.Codes {
		out.Codes[strconv.Itoa(c)] = n
	}
	return out
}

func bucketsAPI(bs []monitor.Bucket) []apigen.MonitorBucket {
	out := make([]apigen.MonitorBucket, len(bs))
	for i, b := range bs {
		st := apigen.Counts{}
		for j, n := range b.Classes {
			st[strconv.Itoa(j+1)+"xx"] = n
		}
		out[i] = apigen.MonitorBucket{T: b.Start, Requests: b.Requests, Status: st, AvgMs: float32(b.AvgMs()),
			P95Ms: float32(b.Percentile(0.95)), Bytes: b.Bytes, Waf: b.WAF, Errors: b.Errors}
	}
	return out
}

func eventsAPI(es []monitor.Event) []apigen.MonitorEvent {
	out := make([]apigen.MonitorEvent, 0, len(es))
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, e := range es {
		ev := apigen.MonitorEvent{Time: e.Time, Source: apigen.MonitorEventSource(e.Source), Message: e.Message,
			Level: opt(e.Level), Method: opt(e.Method), Path: opt(e.Path), Client: opt(e.Client)}
		if e.Status != 0 {
			st := e.Status
			ev.Status = &st
		}
		out = append(out, ev)
	}
	return out
}

func summaryAPI(st monitor.Stats, known bool) apigen.HostMonitorSummary {
	out := apigen.HostMonitorSummary{Fqdn: st.Name, Known: known, Total: st.Total, InFlight: float32(st.InFlight),
		Last1m: windowAPI(st.Last1m), Last5m: windowAPI(st.Last5m), Last60m: windowAPI(st.Last60m),
		Trend: apigen.MonitorTrend{Requests: []int64{}, ClientErrors: []int64{}, ServerErrors: []int64{}}}
	for _, b := range st.Trend {
		out.Trend.Requests = append(out.Trend.Requests, b.Requests)
		out.Trend.ClientErrors = append(out.Trend.ClientErrors, b.Classes[3])
		out.Trend.ServerErrors = append(out.Trend.ServerErrors, b.Classes[4])
	}
	if !st.Last.IsZero() {
		t := st.Last
		out.LastRequestAt = &t
	}
	return out
}

func (s *Server) GetMonitor(w http.ResponseWriter, r *http.Request) {
	out := apigen.MonitorOverview{Enabled: s.d.Monitor != nil, Connections: []apigen.ConnSample{},
		GlobalEvents: []apigen.MonitorEvent{}, Hosts: []apigen.HostMonitorSummary{}, SystemSeries: []apigen.SystemPoint{}}
	if s.d.Monitor == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	hosts, err := s.d.Store.Read().ListHosts(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	snap := s.d.Monitor.Snapshot()
	since := snap.Since
	out.Since, out.Dropped, out.GlobalEvents = &since, snap.Dropped, eventsAPI(snap.Global)
	if n := snap.Nginx; n != nil {
		out.Nginx = &apigen.NginxStatus{Time: n.Time, Active: n.Active, Reading: n.Reading, Writing: n.Writing,
			Waiting: n.Waiting, Accepts: n.Accepts, Handled: n.Handled, Requests: n.Requests}
	}
	out.SystemSeries = []apigen.SystemPoint{}
	for _, x := range snap.System {
		out.SystemSeries = append(out.SystemSeries, apigen.SystemPoint{T: x.Time, Cpu: x.CPUPercent, Mem: x.MemUsed,
			CtrCpu: x.CtrCPUPercent, CtrMem: x.CtrMemUsed})
	}
	if n := len(snap.System); n > 0 {
		x := snap.System[n-1]
		out.System = &apigen.SystemStatus{Time: x.Time, Cpus: x.CPUs, CpuPercent: x.CPUPercent, Load1: x.Load1, Load5: x.Load5,
			Load15: x.Load15, MemTotal: x.MemTotal, MemUsed: x.MemUsed, ContainerCpuPercent: x.CtrCPUPercent,
			ContainerMemUsed: x.CtrMemUsed, ContainerMemLimit: x.CtrMemLimit}
	}
	for _, c := range snap.Samples {
		out.Connections = append(out.Connections, apigen.ConnSample{T: c.Time, Active: c.Active, Reading: c.Reading,
			Writing: c.Writing, Waiting: c.Waiting})
	}
	// Alle konfigurierten Hosts (auch ohne Verkehr), dazu unbekannte Namen.
	for _, h := range hosts {
		st, ok := snap.Hosts[h.Fqdn]
		if !ok {
			st = s.d.Monitor.Host(h.Fqdn) // leere Reihen mit Zeitachse
		}
		out.Hosts = append(out.Hosts, summaryAPI(st, true))
	}
	if st, ok := snap.Hosts[monitor.Unknown]; ok {
		out.Hosts = append(out.Hosts, summaryAPI(st, false))
	}
	sort.SliceStable(out.Hosts, func(i, j int) bool { return out.Hosts[i].Fqdn < out.Hosts[j].Fqdn })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) GetHostMonitor(w http.ResponseWriter, r *http.Request, fqdn apigen.Fqdn) {
	if s.d.Monitor == nil {
		s.writeError(w, r, errf(http.StatusConflict, "Monitoring ist deaktiviert (NRP_MONITOR_ENABLED=false)"))
		return
	}
	known := false
	if fqdn != monitor.Unknown {
		fqdn = domain.NormalizeFQDN(fqdn)
		if _, err := s.d.Store.Read().GetHost(r.Context(), fqdn); isNoRows(err) {
			s.writeError(w, r, notFound("Host", fqdn))
			return
		} else if err != nil {
			s.writeError(w, r, err)
			return
		}
		known = true
	}
	st := s.d.Monitor.Host(fqdn)
	sum := summaryAPI(st, known)
	writeJSON(w, http.StatusOK, apigen.HostMonitor{Fqdn: sum.Fqdn, Known: known, Total: sum.Total, LastRequestAt: sum.LastRequestAt,
		InFlight: sum.InFlight, Last1m: sum.Last1m, Last5m: sum.Last5m, Last60m: sum.Last60m, Last24h: windowAPI(st.Last24h),
		Minutes: bucketsAPI(st.Minutes), Fives: bucketsAPI(st.Fives), Events: eventsAPI(st.Recent)})
}

// GetHostMonitorLive liefert neue Zeilen eines Hosts als Server-Sent Events.
func (s *Server) GetHostMonitorLive(w http.ResponseWriter, r *http.Request, fqdn apigen.Fqdn) {
	if s.d.Monitor == nil {
		s.writeError(w, r, errf(http.StatusConflict, "Monitoring ist deaktiviert (NRP_MONITOR_ENABLED=false)"))
		return
	}
	if fqdn != monitor.Unknown {
		fqdn = domain.NormalizeFQDN(fqdn)
		if _, err := s.d.Store.Read().GetHost(r.Context(), fqdn); isNoRows(err) {
			s.writeError(w, r, notFound("Host", fqdn))
			return
		} else if err != nil {
			s.writeError(w, r, err)
			return
		}
	}
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	lines, lost, cancel := s.d.Monitor.Subscribe(fqdn, 512)
	defer cancel()
	// Die Schreibfrist des Servers (WriteTimeout) gilt je Schreibvorgang neu.
	send := func(chunk string) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprint(w, chunk); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send(": nrp live " + fqdn + "\n\n") {
		return
	}
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	var reported int64
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.streams:
			return
		case <-ping.C:
			msg := ": ping\n\n"
			if n := lost(); n > reported {
				msg = fmt.Sprintf("event: lost\ndata: %d\n\n", n-reported)
				reported = n
			}
			if !send(msg) {
				return
			}
		case l := <-lines:
			b, _ := json.Marshal(logLineAPI(l))
			if !send("data: " + string(b) + "\n\n") {
				return
			}
		}
	}
}

func logLineAPI(l monitor.LogLine) apigen.MonitorLogLine {
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	out := apigen.MonitorLogLine{Time: l.Time, Source: apigen.MonitorLogLineSource(l.Source), Method: opt(l.Method), Path: opt(l.Path),
		Client: opt(l.Client), Level: opt(l.Level), Message: opt(l.Message)}
	if l.Status != 0 {
		st := l.Status
		out.Status = &st
	}
	if l.Source == "access" {
		d, b := l.DurationMs, l.Bytes
		out.DurationMs, out.Bytes = &d, &b
	}
	return out
}
