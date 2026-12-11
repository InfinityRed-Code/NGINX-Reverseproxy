package acme_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/acme"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/jobs"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/testutil"
)

type fakeIssuer struct {
	t        *testing.T
	mu       sync.Mutex
	failures map[string]int // verbleibende Fehlversuche je FQDN
	issued   map[string]int
	revoked  []string
	renewAt  *time.Time
	active   int
	maxPar   int
	requests []acme.Request
}

func (f *fakeIssuer) Obtain(_ context.Context, req acme.Request) (*acme.Issued, error) {
	fqdn := req.Name
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.active++
	f.maxPar = max(f.maxPar, f.active)
	fail := f.failures[fqdn] > 0
	if fail {
		f.failures[fqdn]--
	}
	f.mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	if fail {
		return nil, errors.New("acme: urn:ietf:params:acme:error:connection")
	}
	f.issued[fqdn]++
	chain, key := testutil.SelfSigned(f.t, fqdn, time.Now().Add(90*24*time.Hour))
	return &acme.Issued{ChainPEM: chain, KeyPEM: key}, nil
}

func (f *fakeIssuer) Revoke(_ context.Context, chain string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, chain)
	return nil
}

func (f *fakeIssuer) RenewAt(context.Context, string) (*time.Time, error) { return f.renewAt, nil }

type env struct {
	st     *store.Store
	svc    *acme.Service
	iss    *fakeIssuer
	runner *jobs.Runner
	change chan struct{}
}

func newEnv(t *testing.T) (*env, context.Context) {
	st, box := testutil.Store(t), testutil.Box(t)
	e := &env{st: st, iss: &fakeIssuer{t: t, failures: map[string]int{}, issued: map[string]int{}}, change: make(chan struct{}, 64)}
	e.runner = jobs.NewRunner(st, 4, nil)
	e.runner.Backoff = func(int64) time.Duration { return 10 * time.Millisecond }
	e.runner.Tick = 20 * time.Millisecond
	e.svc = &acme.Service{Store: st, Box: box, Issuer: e.iss, Notify: e.runner.Notify, OnChange: func() { e.change <- struct{}{} }}
	e.runner.Handle(jobs.CertIssue, e.svc.HandleIssue)
	e.runner.Handle(jobs.CertRenew, e.svc.HandleIssue)
	e.runner.Handle(jobs.CertRevoke, e.svc.HandleRevoke)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.runner.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return e, ctx
}

func (e *env) addHost(t *testing.T, ctx context.Context, fqdn string, enqueue bool) string {
	var id string
	err := e.st.Write(ctx, func(q *dbq.Queries) error {
		now := store.Now()
		if err := q.InsertHost(ctx, dbq.InsertHostParams{Fqdn: fqdn, UpstreamScheme: "http", UpstreamAddress: "10.0.0.1",
			UpstreamPort: 80, ExternalPort: 443, Status: domain.HostPending, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if enqueue {
			j, err := jobs.Enqueue(ctx, q, jobs.CertIssue, fqdn, "test")
			id = j.ID
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.runner.Notify()
	return id
}

func (e *env) waitJob(t *testing.T, ctx context.Context, id, want string) dbq.Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		j, err := e.st.Read().GetJob(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == want {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("Job %s: Status %s (Fehler %v), erwartet %s", id, j.Status, j.Error, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestIssueStoresEncryptedCertificate(t *testing.T) {
	e, ctx := newEnv(t)
	ari := time.Now().Add(60 * 24 * time.Hour)
	e.iss.renewAt = &ari
	id := e.addHost(t, ctx, "app.example.com", true)
	e.waitJob(t, ctx, id, jobs.Succeeded)

	cert, err := e.st.Read().GetCertificate(ctx, "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Source != "acme" || cert.Issuer != "NRP Test" || cert.AriRenewAt == nil {
		t.Fatalf("Zertifikat: %+v", cert)
	}
	key, err := e.svc.Box.Open(cert.KeyEnc)
	if err != nil || len(key) == 0 || string(cert.KeyEnc) == string(key) {
		t.Fatal("Schluessel liegt nicht verschluesselt in der DB")
	}
	if !acme.RenewalTime(cert).Equal(store.ParseTime(*cert.AriRenewAt)) {
		t.Error("ARI-Zeitpunkt wird nicht bevorzugt")
	}
	h, _ := e.st.Read().GetHost(ctx, "app.example.com")
	if h.Status != domain.HostActive {
		t.Errorf("Host-Status %s", h.Status)
	}
	select {
	case <-e.change:
	case <-time.After(time.Second):
		t.Error("Reconcile wurde nach der Ausstellung nicht angestossen")
	}
	last, _ := e.st.Read().LastAuditEntry(ctx)
	if last.Action != "certificate.issue" || last.ActorType != "system" {
		t.Errorf("Audit: %+v", last)
	}
}

func TestRetryWithBackoffAndHostError(t *testing.T) {
	e, ctx := newEnv(t)
	e.iss.failures["flaky.example.com"] = 2
	id := e.addHost(t, ctx, "flaky.example.com", true)
	j := e.waitJob(t, ctx, id, jobs.Succeeded)
	if j.Attempts != 3 {
		t.Errorf("%d Versuche, erwartet 3", j.Attempts)
	}

	e.iss.failures["dead.example.com"] = 1000
	id = e.addHost(t, ctx, "dead.example.com", true)
	j = e.waitJob(t, ctx, id, jobs.Failed)
	if j.Attempts != jobs.MaxAttempts || j.Error == nil {
		t.Errorf("endgueltig fehlgeschlagen nach %d Versuchen (%v)", j.Attempts, j.Error)
	}
	h, _ := e.st.Read().GetHost(ctx, "dead.example.com")
	if h.Status != domain.HostError || h.StatusDetail == nil || (*h.StatusDetail)[:5] != "ACME:" {
		t.Errorf("Host nach ACME-Fehler: %s %v", h.Status, h.StatusDetail)
	}
}

func TestWorkerPoolRunsInParallelWithLockPerFQDN(t *testing.T) {
	e, ctx := newEnv(t)
	var ids []string
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		ids = append(ids, e.addHost(t, ctx, n+".example.com", true))
	}
	// Zwei Jobs fuer denselben Namen duerfen nie gleichzeitig laufen.
	var dup string
	_ = e.st.Write(ctx, func(q *dbq.Queries) error {
		j, err := jobs.Enqueue(ctx, q, jobs.CertRenew, "a.example.com", "test")
		dup = j.ID
		return err
	})
	e.runner.Notify()
	for _, id := range append(ids, dup) {
		e.waitJob(t, ctx, id, jobs.Succeeded)
	}
	e.iss.mu.Lock()
	defer e.iss.mu.Unlock()
	if e.iss.maxPar < 2 || e.iss.maxPar > 4 {
		t.Errorf("maximale Parallelitaet %d, erwartet 2..4 (Worker-Pool mit 4)", e.iss.maxPar)
	}
	if e.iss.issued["a.example.com"] != 2 {
		t.Errorf("a.example.com %d-mal ausgestellt, erwartet 2", e.iss.issued["a.example.com"])
	}
}

func TestScheduleRenewalsAndRevoke(t *testing.T) {
	e, ctx := newEnv(t)
	// due: Zertifikat laeuft bald ab; fresh: gerade ausgestellt; missing: Host ohne Zertifikat.
	for _, n := range []string{"due.example.com", "fresh.example.com", "missing.example.com"} {
		e.addHost(t, ctx, n, false)
	}
	err := e.st.Write(ctx, func(q *dbq.Queries) error {
		chain, key := testutil.SelfSigned(t, "due.example.com", time.Now().Add(10*time.Minute))
		if _, err := acme.StoreCertificate(ctx, q, e.svc.Box, "due.example.com", chain, key, "imported", nil); err != nil {
			return err
		}
		chain, key = testutil.SelfSigned(t, "fresh.example.com", time.Now().Add(90*24*time.Hour))
		_, err := acme.StoreCertificate(ctx, q, e.svc.Box, "fresh.example.com", chain, key, "acme", nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Schedule(ctx); err != nil { // zweiter Lauf darf nichts doppelt einreihen
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		all, _ := e.st.Read().ListJobs(ctx, dbq.ListJobsParams{Lim: 50})
		done := 0
		kinds := map[string]string{}
		for _, j := range all {
			kinds[j.Resource] = j.Kind
			if j.Status == jobs.Succeeded {
				done++
			}
		}
		if len(all) == 2 && done == 2 {
			if kinds["due.example.com"] != jobs.CertRenew || kinds["missing.example.com"] != jobs.CertIssue {
				t.Fatalf("eingereihte Jobs: %v", kinds)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Jobs: %+v", all)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Das importierte Zertifikat wurde per ACME ersetzt.
	if c, _ := e.st.Read().GetCertificate(ctx, "due.example.com"); c.Source != "acme" {
		t.Errorf("importiertes Zertifikat nicht ersetzt: %s", c.Source)
	}

	var id string
	_ = e.st.Write(ctx, func(q *dbq.Queries) error {
		j, err := jobs.Enqueue(ctx, q, jobs.CertRevoke, "fresh.example.com", "test")
		id = j.ID
		return err
	})
	e.runner.Notify()
	e.waitJob(t, ctx, id, jobs.Succeeded)
	if _, err := e.st.Read().GetCertificate(ctx, "fresh.example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Error("widerrufenes Zertifikat wurde nicht entfernt")
	}
	if len(e.iss.revoked) != 1 {
		t.Errorf("%d Widerrufe bei der CA", len(e.iss.revoked))
	}
}

func TestStoreCertificateRejectsWrongName(t *testing.T) {
	st, box := testutil.Store(t), testutil.Box(t)
	ctx := context.Background()
	chain, key := testutil.SelfSigned(t, "other.example.com", time.Now().Add(time.Hour))
	err := st.Write(ctx, func(q *dbq.Queries) error {
		_, err := acme.StoreCertificate(ctx, q, box, "app.example.com", chain, key, "imported", nil)
		return err
	})
	if err == nil {
		t.Fatal("Zertifikat fuer einen anderen Namen wurde gespeichert")
	}
}

// addDNS traegt einen DNS-Provider mit Zonen direkt in die DB ein.
func (e *env) addDNS(t *testing.T, ctx context.Context, name, kind string, sec map[string]string, zones ...string) {
	t.Helper()
	err := e.st.Write(ctx, func(q *dbq.Queries) error {
		enc, err := dnsprov.Seal(e.svc.Box, sec)
		if err != nil {
			return err
		}
		now := store.Now()
		if err := q.InsertDNSProvider(ctx, dbq.InsertDNSProviderParams{Name: name, Provider: kind, ConfigJson: "{}",
			SecretsEnc: enc, CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		for _, z := range zones {
			if err := q.InsertDNSZone(ctx, dbq.InsertDNSZoneParams{Zone: z, Provider: name}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (e *env) addWildcard(t *testing.T, ctx context.Context, name string, apex bool) string {
	t.Helper()
	var id string
	err := e.st.Write(ctx, func(q *dbq.Queries) error {
		now := store.Now()
		a := int64(0)
		if apex {
			a = 1
		}
		if err := q.InsertWildcard(ctx, dbq.InsertWildcardParams{Name: name, IncludeApex: a, Status: domain.HostPending,
			CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		j, err := jobs.Enqueue(ctx, q, jobs.CertIssue, name, "test")
		id = j.ID
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	e.runner.Notify()
	return id
}

func (e *env) request(t *testing.T, name string) acme.Request {
	t.Helper()
	e.iss.mu.Lock()
	defer e.iss.mu.Unlock()
	for _, r := range e.iss.requests {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("keine Ausstellung fuer %s", name)
	return acme.Request{}
}

func TestChallengeFollowsDNSZones(t *testing.T) {
	e, ctx := newEnv(t)
	e.addDNS(t, ctx, "cf", "cloudflare", map[string]string{"api_token": "tok"}, "example.com")
	e.addDNS(t, ctx, "ionos", "ionos", map[string]string{"api_key": "pre.key"}, "intern.example.com")
	for _, n := range []string{"app.example.com", "db.intern.example.com", "app.example.org"} {
		e.waitJob(t, ctx, e.addHost(t, ctx, n, true), jobs.Succeeded)
	}
	if r := e.request(t, "app.example.com"); r.DNS == nil || r.DNS.Provider != "cf" || r.DNS.Kind != "cloudflare" ||
		r.DNS.Secrets["api_token"] != "tok" || len(r.Domains) != 1 {
		t.Errorf("app.example.com: %+v %+v", r, r.DNS)
	}
	// Die laengste Zone gewinnt.
	if r := e.request(t, "db.intern.example.com"); r.DNS == nil || r.DNS.Provider != "ionos" {
		t.Errorf("db.intern.example.com: %+v", r.DNS)
	}
	if r := e.request(t, "app.example.org"); r.DNS != nil || r.Challenge() != "http-01" {
		t.Errorf("app.example.org sollte HTTP-01 nutzen: %+v", r.DNS)
	}
	last, _ := e.st.Read().LastAuditEntry(ctx)
	if last.AfterJson == nil || !strings.Contains(*last.AfterJson, `"challenge"`) {
		t.Errorf("Challenge fehlt im Audit: %v", last.AfterJson)
	}
}

func TestWildcardIssueActivatesCoveredHosts(t *testing.T) {
	e, ctx := newEnv(t)
	e.addDNS(t, ctx, "cf", "cloudflare", map[string]string{"api_token": "tok"}, "example.com")
	// Hosts unter dem Wildcard warten (pending, ein frueherer ACME-Fehler) bzw. liegen ausserhalb.
	e.addHost(t, ctx, "app.example.com", false)
	e.addHost(t, ctx, "old.example.com", false)
	e.addHost(t, ctx, "deep.a.example.com", false)
	_ = e.st.Write(ctx, func(q *dbq.Queries) error {
		d := "ACME: timeout"
		return q.SetHostStatus(ctx, dbq.SetHostStatusParams{Status: domain.HostError, StatusDetail: &d, Fqdn: "old.example.com"})
	})
	id := e.addWildcard(t, ctx, "*.example.com", true)
	e.waitJob(t, ctx, id, jobs.Succeeded)

	r := e.request(t, "*.example.com")
	if r.DNS == nil || r.DNS.Provider != "cf" || strings.Join(r.Domains, ",") != "*.example.com,example.com" {
		t.Fatalf("Wildcard-Ausstellung: %+v", r)
	}
	q := e.st.Read()
	if w, _ := q.GetWildcard(ctx, "*.example.com"); w.Status != domain.HostActive {
		t.Errorf("Wildcard-Status %s", w.Status)
	}
	for fqdn, want := range map[string]string{"app.example.com": domain.HostActive, "old.example.com": domain.HostActive,
		"deep.a.example.com": domain.HostPending} {
		if h, _ := q.GetHost(ctx, fqdn); h.Status != want {
			t.Errorf("%s: Status %s, erwartet %s", fqdn, h.Status, want)
		}
	}
	if c, err := q.GetCertificate(ctx, "*.example.com"); err != nil || c.Source != "acme" {
		t.Fatalf("Wildcard-Zertifikat: %+v %v", c, err)
	}

	// Schedule: nur der Host ausserhalb braucht ein eigenes Zertifikat.
	if err := e.svc.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	all, _ := q.ListJobs(ctx, dbq.ListJobsParams{Lim: 50})
	var queued []string
	for _, j := range all {
		if j.ID != id {
			queued = append(queued, j.Resource)
			e.waitJob(t, ctx, j.ID, jobs.Succeeded)
		}
	}
	if strings.Join(queued, ",") != "deep.a.example.com" {
		t.Errorf("eingereiht: %v", queued)
	}
	// Ein Job fuer einen abgedeckten Host stellt nichts aus.
	e.waitJob(t, ctx, e.enqueue(t, ctx, jobs.CertIssue, "app.example.com"), jobs.Succeeded)
	e.iss.mu.Lock()
	defer e.iss.mu.Unlock()
	if n := e.iss.issued["app.example.com"]; n != 0 {
		t.Errorf("abgedeckter Host hat %d eigene(s) Zertifikat(e) erhalten", n)
	}
}

func TestWildcardWithoutDNSProviderFails(t *testing.T) {
	e, ctx := newEnv(t)
	id := e.addWildcard(t, ctx, "*.example.net", false)
	j := e.waitJob(t, ctx, id, jobs.Failed)
	if j.Error == nil || !strings.Contains(*j.Error, "DNS-Provider") {
		t.Errorf("Fehler: %v", j.Error)
	}
	w, _ := e.st.Read().GetWildcard(ctx, "*.example.net")
	if w.Status != domain.HostError || w.StatusDetail == nil || !strings.HasPrefix(*w.StatusDetail, "ACME: ") {
		t.Errorf("Wildcard nach Fehler: %s %v", w.Status, w.StatusDetail)
	}
	e.iss.mu.Lock()
	defer e.iss.mu.Unlock()
	if len(e.iss.requests) != 0 {
		t.Error("ohne DNS-Provider darf keine Ausstellung starten")
	}
}

func (e *env) enqueue(t *testing.T, ctx context.Context, kind, resource string) string {
	t.Helper()
	var id string
	if err := e.st.Write(ctx, func(q *dbq.Queries) error {
		j, err := jobs.Enqueue(ctx, q, kind, resource, "test")
		id = j.ID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.runner.Notify()
	return id
}
