// Package acme stellt Zertifikate per ACME aus (HTTP-01, fuer Zonen mit
// DNS-Provider und fuer Wildcards DNS-01), erneuert sie nach ARI und legt sie
// verschluesselt in der Datenbank ab.
package acme

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/audit"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/jobs"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/secrets"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
)

type Issued struct {
	ChainPEM string
	KeyPEM   string
}

// Request beschreibt eine Ausstellung.
type Request struct {
	// Name ist die Ressource: ein FQDN oder ein Wildcard (*.example.com).
	Name    string
	Domains []string
	// DNS ist gesetzt, wenn die Challenge per DNS-01 laeuft; sonst HTTP-01.
	DNS *DNSChallenge
}

// DNSChallenge enthaelt den DNS-Provider samt entschluesselten Zugangsdaten.
type DNSChallenge struct {
	Provider string
	Kind     string
	Config   map[string]string
	Secrets  map[string]string
}

// Challenge beschreibt die Challenge fuer Audit und Logs.
func (r Request) Challenge() string {
	if r.DNS != nil {
		return "dns-01 (" + r.DNS.Provider + ")"
	}
	return "http-01"
}

// Issuer kapselt die ACME-CA (lego; in Tests ein Fake).
type Issuer interface {
	Obtain(ctx context.Context, req Request) (*Issued, error)
	Revoke(ctx context.Context, chainPEM string) error
	RenewAt(ctx context.Context, chainPEM string) (*time.Time, error)
}

type Service struct {
	Store  *store.Store
	Box    *secrets.Box
	Issuer Issuer
	Log    *slog.Logger
	// OnChange wird nach geaenderten Zertifikaten aufgerufen (Reconcile).
	OnChange func()
	// Notify weckt den Job-Runner.
	Notify func()
}

// ParseLeaf liest das Blatt-Zertifikat einer PEM-Kette.
func ParseLeaf(chainPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(chainPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("keine PEM-Zertifikatskette")
	}
	return x509.ParseCertificate(block.Bytes)
}

// StoreCertificate validiert Kette und Schluessel und speichert sie (Schluessel verschluesselt).
func StoreCertificate(ctx context.Context, q *dbq.Queries, box *secrets.Box, fqdn, chainPEM, keyPEM, source string, renewAt *time.Time) (*x509.Certificate, error) {
	leaf, err := ParseLeaf(chainPEM)
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(fqdn); err != nil {
		return nil, fmt.Errorf("Zertifikat gilt nicht fuer %s: %w", fqdn, err)
	}
	if block, _ := pem.Decode([]byte(keyPEM)); block == nil {
		return nil, errors.New("kein PEM-Schluessel")
	}
	enc, err := box.Seal([]byte(keyPEM))
	if err != nil {
		return nil, err
	}
	issuer := leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	var ari *string
	if renewAt != nil {
		s := store.FormatTime(*renewAt)
		ari = &s
	}
	return leaf, q.UpsertCertificate(ctx, dbq.UpsertCertificateParams{
		Fqdn: fqdn, ChainPem: chainPEM, KeyEnc: enc, NotBefore: store.FormatTime(leaf.NotBefore),
		NotAfter: store.FormatTime(leaf.NotAfter), AriRenewAt: ari, Issuer: issuer, Source: source, UpdatedAt: store.Now(),
	})
}

// RenewalTime: ARI-Zeitpunkt, sonst wenn ein Drittel der Laufzeit uebrig ist.
func RenewalTime(c dbq.Certificate) time.Time {
	if c.AriRenewAt != nil {
		if t := store.ParseTime(*c.AriRenewAt); !t.IsZero() {
			return t
		}
	}
	nb, na := store.ParseTime(c.NotBefore), store.ParseTime(c.NotAfter)
	return na.Add(-na.Sub(nb) / 3)
}

// request bestimmt Namen und Challenge einer Ausstellung: DNS-01, wenn ein
// DNS-Provider fuer die Zone eingetragen ist, sonst HTTP-01. Wildcards gehen
// nur per DNS-01.
func (s *Service) request(ctx context.Context, q *dbq.Queries, name string, includeApex bool) (Request, error) {
	req := Request{Name: name, Domains: []string{name}}
	if domain.IsWildcard(name) && includeApex {
		req.Domains = append(req.Domains, domain.WildcardBase(name))
	}
	zones, err := q.ListDNSZones(ctx)
	if err != nil {
		return req, err
	}
	z, ok := dnsprov.ZoneFor(name, zones)
	if !ok {
		if domain.IsWildcard(name) {
			return req, fmt.Errorf("kein DNS-Provider fuer %s: Wildcard-Zertifikate brauchen DNS-01 (nrp dns add NAME --provider ... --zone %s)",
				name, domain.WildcardBase(name))
		}
		return req, nil
	}
	p, err := q.GetDNSProvider(ctx, z.Provider)
	if err != nil {
		return req, err
	}
	cfg, sec, err := dnsprov.Load(p, s.Box)
	if err != nil {
		return req, err
	}
	req.DNS = &DNSChallenge{Provider: p.Name, Kind: p.Provider, Config: cfg, Secrets: sec}
	return req, nil
}

func (s *Service) system(ctx context.Context, q *dbq.Queries, action, fqdn string, after any, runErr error) (dbq.AuditLog, error) {
	e := audit.Entry{RequestID: "system", ActorType: audit.ActorSystem, ActorID: "nrpd", Action: action,
		ResourceType: "certificate", ResourceID: fqdn, After: after}
	if runErr != nil {
		e.Result, e.Error = audit.Failed, runErr.Error()
	}
	return audit.Append(ctx, q, e)
}

// HandleIssue bearbeitet cert_issue und cert_renew fuer Hosts und Wildcards.
func (s *Service) HandleIssue(ctx context.Context, job dbq.Job) error {
	name := job.Resource
	q := s.Store.Read()
	includeApex := false
	if domain.IsWildcard(name) {
		w, err := q.GetWildcard(ctx, name)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // Wildcard wurde inzwischen entfernt
		} else if err != nil {
			return err
		}
		includeApex = w.IncludeApex != 0
	} else {
		if _, err := q.GetHost(ctx, name); errors.Is(err, sql.ErrNoRows) {
			return nil // Host wurde inzwischen geloescht
		} else if err != nil {
			return err
		}
		ws, err := q.ListWildcards(ctx)
		if err != nil {
			return err
		}
		if _, covered := store.CoveringWildcard(ws, name); covered {
			return nil // nutzt das Wildcard-Zertifikat
		}
	}
	action := "certificate.issue"
	if job.Kind == jobs.CertRenew {
		action = "certificate.renew"
	}
	req, err := s.request(ctx, q, name, includeApex)
	if err != nil {
		s.fail(ctx, action, name, err)
		return err
	}
	issued, err := s.Issuer.Obtain(ctx, req)
	if err != nil {
		s.fail(ctx, action, name, err)
		return err
	}
	renewAt, ariErr := s.Issuer.RenewAt(ctx, issued.ChainPEM)
	if ariErr != nil {
		s.Log.Warn("ARI-Abfrage fehlgeschlagen", "name", name, "error", ariErr)
	}
	var row dbq.AuditLog
	err = s.Store.Write(ctx, func(q *dbq.Queries) error {
		leaf, err := StoreCertificate(ctx, q, s.Box, name, issued.ChainPEM, issued.KeyPEM, "acme", renewAt)
		if err != nil {
			return err
		}
		if domain.IsWildcard(name) {
			if err := s.activateWildcard(ctx, q, name); err != nil {
				return err
			}
		} else if err := q.SetHostStatus(ctx, dbq.SetHostStatusParams{Status: domain.HostActive, Fqdn: name}); err != nil {
			return err
		}
		row, err = s.system(ctx, q, action, name, map[string]any{"not_after": store.FormatTime(leaf.NotAfter),
			"issuer": leaf.Issuer.CommonName, "serial": leaf.SerialNumber.Text(16), "domains": req.Domains,
			"challenge": req.Challenge()}, nil)
		return err
	})
	if err != nil {
		s.fail(ctx, action, name, err)
		return err
	}
	audit.Emit(row)
	if s.OnChange != nil {
		s.OnChange()
	}
	return nil
}

// activateWildcard setzt den Wildcard und die Hosts darunter auf active. Hosts
// in Quarantaene (abgelehnte nginx-Konfiguration) bleiben unveraendert.
func (s *Service) activateWildcard(ctx context.Context, q *dbq.Queries, name string) error {
	now := store.Now()
	if err := q.SetWildcardStatus(ctx, dbq.SetWildcardStatusParams{Status: domain.HostActive, UpdatedAt: now, Name: name}); err != nil {
		return err
	}
	w, err := q.GetWildcard(ctx, name)
	if err != nil {
		return err
	}
	hosts, err := q.ListHosts(ctx)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if !domain.WildcardCovers(w.Name, w.IncludeApex != 0, h.Fqdn) {
			continue
		}
		acmeErr := h.Status == domain.HostError && h.StatusDetail != nil && strings.HasPrefix(*h.StatusDetail, acmeErrorPrefix)
		if h.Status == domain.HostPending || acmeErr {
			if err := q.SetHostStatus(ctx, dbq.SetHostStatusParams{Status: domain.HostActive, Fqdn: h.Fqdn}); err != nil {
				return err
			}
		}
	}
	return nil
}

const acmeErrorPrefix = "ACME: "

// fail protokolliert den Fehlschlag; ein Host oder Wildcard ohne Zertifikat
// erhaelt den Status error.
func (s *Service) fail(ctx context.Context, action, name string, runErr error) {
	if ctx.Err() != nil {
		return
	}
	var row dbq.AuditLog
	err := s.Store.Write(ctx, func(q *dbq.Queries) error {
		if _, err := q.GetCertificate(ctx, name); errors.Is(err, sql.ErrNoRows) {
			detail := acmeErrorPrefix + runErr.Error()
			if domain.IsWildcard(name) {
				err = q.SetWildcardStatus(ctx, dbq.SetWildcardStatusParams{Status: domain.HostError, StatusDetail: &detail,
					UpdatedAt: store.Now(), Name: name})
			} else {
				err = q.SetHostStatus(ctx, dbq.SetHostStatusParams{Status: domain.HostError, StatusDetail: &detail, Fqdn: name})
			}
			if err != nil {
				return err
			}
		}
		var err error
		row, err = s.system(ctx, q, action, name, nil, runErr)
		return err
	})
	if err == nil {
		audit.Emit(row)
	}
}

// HandleRevoke widerruft ein Zertifikat bei der CA und entfernt es.
func (s *Service) HandleRevoke(ctx context.Context, job dbq.Job) error {
	fqdn := job.Resource
	cert, err := s.Store.Read().GetCertificate(ctx, fqdn)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if cert.Source == "acme" {
		if err := s.Issuer.Revoke(ctx, cert.ChainPem); err != nil {
			s.fail(ctx, "certificate.revoke", fqdn, err)
			return err
		}
	}
	var row dbq.AuditLog
	err = s.Store.Write(ctx, func(q *dbq.Queries) error {
		if _, err := q.DeleteCertificate(ctx, fqdn); err != nil {
			return err
		}
		row, err = s.system(ctx, q, "certificate.revoke", fqdn, map[string]any{"source": cert.Source}, nil)
		return err
	})
	if err != nil {
		return err
	}
	audit.Emit(row)
	if s.OnChange != nil {
		s.OnChange()
	}
	return nil
}

// Schedule reiht faellige Erneuerungen und fehlende Ausstellungen ein: fuer
// jeden Wildcard und jeden Host, den kein Wildcard abdeckt.
func (s *Service) Schedule(ctx context.Context) error {
	q := s.Store.Read()
	ws, err := q.ListWildcards(ctx)
	if err != nil {
		return err
	}
	hosts, err := q.ListHosts(ctx)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(ws)+len(hosts))
	for _, w := range ws {
		names = append(names, w.Name)
	}
	for _, h := range hosts {
		if _, covered := store.CoveringWildcard(ws, h.Fqdn); !covered {
			names = append(names, h.Fqdn)
		}
	}
	queued := false
	for _, name := range names {
		kind := ""
		cert, err := q.GetCertificate(ctx, name)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			kind = jobs.CertIssue
		case err != nil:
			return err
		case !time.Now().Before(RenewalTime(cert)):
			kind = jobs.CertRenew
		default:
			continue
		}
		err = s.Store.Write(ctx, func(q *dbq.Queries) error {
			for _, k := range []string{jobs.CertIssue, jobs.CertRenew} {
				if open, err := jobs.HasOpen(ctx, q, k, name); err != nil || open {
					return err
				}
			}
			_, err := jobs.Enqueue(ctx, q, kind, name, "system:nrpd")
			queued = queued || err == nil
			return err
		})
		if err != nil {
			return err
		}
	}
	if queued && s.Notify != nil {
		s.Notify()
	}
	return nil
}

// RefreshARI aktualisiert den vorgeschlagenen Erneuerungszeitpunkt aller ACME-Zertifikate.
func (s *Service) RefreshARI(ctx context.Context) {
	certs, err := s.Store.Read().ListCertificates(ctx)
	if err != nil {
		return
	}
	for _, c := range certs {
		if c.Source != "acme" || ctx.Err() != nil {
			continue
		}
		t, err := s.Issuer.RenewAt(ctx, c.ChainPem)
		if err != nil || t == nil {
			continue
		}
		ts := store.FormatTime(*t)
		if c.AriRenewAt != nil && *c.AriRenewAt == ts {
			continue
		}
		_ = s.Store.Write(ctx, func(q *dbq.Queries) error {
			return q.SetCertificateRenewAt(ctx, dbq.SetCertificateRenewAtParams{AriRenewAt: &ts, Fqdn: c.Fqdn})
		})
	}
}

// Run plant beim Start und danach taeglich (mit Jitter) Erneuerungen ein.
func (s *Service) Run(ctx context.Context) {
	wait := 20 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.RefreshARI(ctx)
		if err := s.Schedule(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("Erneuerungen planen", "error", err)
		}
		_ = s.Store.Write(ctx, func(q *dbq.Queries) error {
			return q.PruneJobs(ctx, pruneBefore())
		})
		wait = 24*time.Hour + time.Duration(rand.Int64N(int64(time.Hour)))
	}
}

func pruneBefore() *string {
	s := store.FormatTime(time.Now().Add(-30 * 24 * time.Hour))
	return &s
}
