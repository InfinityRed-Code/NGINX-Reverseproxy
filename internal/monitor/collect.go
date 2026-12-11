package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Paths sind die Ein- und Ausgaenge des Monitorings.
type Paths struct {
	// Socket empfaengt syslog-Datagramme von nginx (Zugriffe und Fehler).
	Socket string
	// StatusSocket ist der Unix-Socket des stub_status-Servers von nginx.
	StatusSocket string
	// WAFLog ist das Coraza-Audit-Log (JSON, eine Transaktion pro Zeile).
	WAFLog string
	// System: Quellen fuer CPU und Arbeitsspeicher.
	System SystemPaths
}

// Run startet Empfang, WAF-Mitlesen und stub_status-Abfrage bis ctx endet.
func (m *Monitor) Run(ctx context.Context, p Paths, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	go func() {
		if err := m.Listen(ctx, p.Socket); err != nil && ctx.Err() == nil {
			log.Error("Monitoring: syslog-Socket", "path", p.Socket, "error", err)
		}
	}()
	go m.TailWAF(ctx, p.WAFLog, 2*time.Second)
	go m.SampleSystem(ctx, p.System, 10*time.Second)
	m.SampleNginx(ctx, p.StatusSocket, 10*time.Second)
}

// Listen empfaengt syslog-Datagramme von nginx auf einem Unix-Socket.
func (m *Monitor) Listen(ctx context.Context, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	_ = os.Remove(path)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer os.Remove(path)
	// Die nginx-Worker laufen als Benutzer nginx und muessen schreiben duerfen.
	mode := os.FileMode(0o666)
	if g, err := user.LookupGroup("nginx"); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil && os.Chown(path, -1, gid) == nil {
			mode = 0o660
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		conn.Close()
		return err
	}
	go func() { <-ctx.Done(); conn.Close() }()
	buf := make([]byte, 16<<10)
	for {
		n, _, err := conn.ReadFromUnix(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		m.Handle(buf[:n])
	}
}

// TailWAF liest neu angehaengte Zeilen des Coraza-Audit-Logs. Beim Start wird
// nur Neues gelesen; Rotation (neue Datei) und Kuerzen werden erkannt.
func (m *Monitor) TailWAF(ctx context.Context, path string, every time.Duration) {
	var f *os.File
	var rd *bufio.Reader
	var offset int64
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	open := func(fromStart bool) {
		if f != nil {
			f.Close()
			f = nil
		}
		nf, err := os.Open(path)
		if err != nil {
			return
		}
		offset = 0
		if !fromStart {
			if offset, err = nf.Seek(0, io.SeekEnd); err != nil {
				nf.Close()
				return
			}
		}
		f, rd = nf, bufio.NewReaderSize(nf, 64<<10)
	}
	open(false)
	tick := time.NewTicker(every)
	defer tick.Stop()
	var partial []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if f == nil {
			open(true)
			if f == nil {
				continue
			}
		}
		// Rotation: der Pfad zeigt auf eine andere Datei; Kuerzung: kleiner als gelesen.
		if st, err := os.Stat(path); err == nil {
			cur, _ := f.Stat()
			if cur == nil || !os.SameFile(st, cur) || st.Size() < offset {
				m.drainWAF(rd, &offset, &partial) // Rest der alten Datei
				open(true)
				partial = nil
				if f == nil {
					continue
				}
			}
		}
		m.drainWAF(rd, &offset, &partial)
	}
}

func (m *Monitor) drainWAF(rd *bufio.Reader, offset *int64, partial *[]byte) {
	if rd == nil {
		return
	}
	for {
		line, err := rd.ReadBytes('\n')
		*offset += int64(len(line))
		if len(line) > 0 && line[len(line)-1] == '\n' {
			full := append(*partial, line...)
			*partial = nil
			if len(full) <= 1<<20 { // ueberlange Eintraege (Request-Bodies) verwerfen
				m.HandleWAF(full)
			}
		} else if len(line) > 0 {
			*partial = append(*partial, line...)
		}
		if err != nil {
			return
		}
	}
}

// SampleNginx fragt stub_status ueber den Unix-Socket von nginx ab.
func (m *Monitor) SampleNginx(ctx context.Context, socket string, every time.Duration) {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}}}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if s, err := FetchStatus(ctx, client); err == nil {
			s.Time = m.now()
			m.SetNginx(s)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// FetchStatus liest stub_status ueber den angegebenen Client.
func FetchStatus(ctx context.Context, client *http.Client) (NginxStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://nginx/stub_status", nil)
	if err != nil {
		return NginxStatus{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return NginxStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return NginxStatus{}, fmt.Errorf("stub_status: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return NginxStatus{}, err
	}
	return ParseStatus(string(body))
}

// ParseStatus liest die Textausgabe von stub_status:
//
//	Active connections: 2
//	server accepts handled requests
//	 10 10 31
//	Reading: 0 Writing: 1 Waiting: 1
func ParseStatus(s string) (NginxStatus, error) {
	var st NginxStatus
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) < 4 {
		return st, errors.New("stub_status: unerwartetes Format")
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(lines[0]), "Active connections: %d", &st.Active); err != nil {
		return st, fmt.Errorf("stub_status: %w", err)
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(lines[2]), "%d %d %d", &st.Accepts, &st.Handled, &st.Requests); err != nil {
		return st, fmt.Errorf("stub_status: %w", err)
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(lines[3]), "Reading: %d Writing: %d Waiting: %d", &st.Reading, &st.Writing, &st.Waiting); err != nil {
		return st, fmt.Errorf("stub_status: %w", err)
	}
	return st, nil
}
