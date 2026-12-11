package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/apigen"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/jobs"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
)

// ── DNS-Provider ────────────────────────────────────────────────────────────

func zonesOf(all []dbq.DnsZone, provider string) []string {
	out := []string{}
	for _, z := range all {
		if z.Provider == provider {
			out = append(out, z.Zone)
		}
	}
	return out
}

// dnsProviderAPI liefert die Sicht ohne Zugangsdaten (nur deren Namen).
func (s *Server) dnsProviderAPI(p dbq.DnsProvider, zones []dbq.DnsZone) (apigen.DnsProvider, error) {
	cfg, sec, err := dnsprov.Load(p, s.d.Box)
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	return apigen.DnsProvider{Name: p.Name, Provider: apigen.DnsProviderKind(p.Provider), Zones: zonesOf(zones, p.Name),
		Config: cfg, SecretsSet: dnsprov.Keys(sec), Version: p.Version,
		CreatedAt: store.ParseTime(p.CreatedAt), UpdatedAt: store.ParseTime(p.UpdatedAt)}, nil
}

// normalizeZones prueft die Zonen, entfernt Doppelte und sortiert.
func normalizeZones(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errf(http.StatusBadRequest, "mindestens eine Zone angeben")
	}
	var out []string
	for _, z := range in {
		z = domain.NormalizeFQDN(z)
		if err := domain.ValidateZone(z); err != nil {
			return nil, badRequest(err)
		}
		if !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	sort.Strings(out)
	return out, nil
}

// nonEmpty liefert die Eintraege mit Wert (getrimmt).
func nonEmpty(m *map[string]string) map[string]string {
	out := map[string]string{}
	if m == nil {
		return out
	}
	for k, v := range *m {
		if v = strings.TrimSpace(v); v != "" {
			out[k] = v
		}
	}
	return out
}

// saveDNSProvider prueft die Eingabe und schreibt Provider und Zonen. old ist
// nil beim Anlegen.
func (s *Server) saveDNSProvider(t *tx, in apigen.DnsProviderInput, old *dbq.DnsProvider) (apigen.DnsProvider, error) {
	kind := string(in.Provider)
	cfg, sec := nonEmpty(in.Config), nonEmpty(in.Secrets)
	if err := dnsprov.Validate(kind, cfg, sec); err != nil {
		return apigen.DnsProvider{}, badRequest(err)
	}
	zones, err := normalizeZones(in.Zones)
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	all, err := t.q.ListDNSZones(t.ctx)
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	for _, z := range all {
		if slices.Contains(zones, z.Zone) && z.Provider != in.Name {
			return apigen.DnsProvider{}, errf(http.StatusConflict, "Zone %s gehoert bereits zum DNS-Provider %s", z.Zone, z.Provider)
		}
	}
	cfgJSON, _ := json.Marshal(cfg)
	secEnc, err := dnsprov.Seal(s.d.Box, sec)
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	now := store.Now()
	if old == nil {
		err = t.q.InsertDNSProvider(t.ctx, dbq.InsertDNSProviderParams{Name: in.Name, Provider: kind, ConfigJson: string(cfgJSON),
			SecretsEnc: secEnc, CreatedAt: now, UpdatedAt: now})
	} else {
		var n int64
		n, err = t.q.UpdateDNSProvider(t.ctx, dbq.UpdateDNSProviderParams{ConfigJson: string(cfgJSON), SecretsEnc: secEnc,
			UpdatedAt: now, Name: in.Name, Version: old.Version})
		if err == nil && n == 0 {
			return apigen.DnsProvider{}, errf(http.StatusPreconditionFailed, "DNS-Provider wurde zwischenzeitlich geaendert")
		}
		if err == nil {
			err = t.q.DeleteDNSZones(t.ctx, in.Name)
		}
	}
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	for _, z := range zones {
		if err := t.q.InsertDNSZone(t.ctx, dbq.InsertDNSZoneParams{Zone: z, Provider: in.Name}); err != nil {
			return apigen.DnsProvider{}, err
		}
	}
	if err := checkWildcardZones(t); err != nil {
		return apigen.DnsProvider{}, err
	}
	p, err := t.q.GetDNSProvider(t.ctx, in.Name)
	if err != nil {
		return apigen.DnsProvider{}, err
	}
	if all, err = t.q.ListDNSZones(t.ctx); err != nil {
		return apigen.DnsProvider{}, err
	}
	return s.dnsProviderAPI(p, all)
}

// checkWildcardZones stellt sicher, dass jeder Wildcard noch einen DNS-Provider hat.
func checkWildcardZones(t *tx) error {
	ws, err := t.q.ListWildcards(t.ctx)
	if err != nil {
		return err
	}
	zones, err := t.q.ListDNSZones(t.ctx)
	if err != nil {
		return err
	}
	for _, w := range ws {
		if _, ok := dnsprov.ZoneFor(w.Name, zones); !ok {
			return errf(http.StatusConflict, "Wildcard %s braucht einen DNS-Provider fuer seine Zone (zuerst 'nrp wildcard remove %s')", w.Name, w.Name)
		}
	}
	return nil
}

func (s *Server) ListDnsProviders(w http.ResponseWriter, r *http.Request) {
	q := s.d.Store.Read()
	ps, err := q.ListDNSProviders(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	zones, err := q.ListDNSZones(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := apigen.DnsProviderList{Items: []apigen.DnsProvider{}}
	for _, p := range ps {
		v, err := s.dnsProviderAPI(p, zones)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		out.Items = append(out.Items, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) GetDnsProvider(w http.ResponseWriter, r *http.Request, name apigen.Name) {
	q := s.d.Store.Read()
	p, err := q.GetDNSProvider(r.Context(), name)
	if isNoRows(err) {
		s.writeError(w, r, notFound("DNS-Provider", name))
		return
	} else if err != nil {
		s.writeError(w, r, err)
		return
	}
	zones, err := q.ListDNSZones(r.Context())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out, err := s.dnsProviderAPI(p, zones)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(out.Version))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) CreateDnsProvider(w http.ResponseWriter, r *http.Request) {
	var in apigen.DnsProviderInput
	if err := decode(r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	var out apigen.DnsProvider
	ok := s.mutate(w, r, "dns_provider.create", "dns_provider", in.Name, func(t *tx) error {
		if err := domain.ValidateDNSProviderName(in.Name); err != nil {
			return badRequest(err)
		}
		if _, err := t.q.GetDNSProvider(t.ctx, in.Name); err == nil {
			return errf(http.StatusConflict, "DNS-Provider %s existiert bereits", in.Name)
		} else if !isNoRows(err) {
			return err
		}
		var err error
		if out, err = s.saveDNSProvider(t, in, nil); err != nil {
			return err
		}
		return t.audit("dns_provider.create", "dns_provider", in.Name, nil, out)
	})
	if ok {
		w.Header().Set("ETag", etag(out.Version))
		w.Header().Set("Location", BasePath+"/dns-providers/"+in.Name)
		writeJSON(w, http.StatusCreated, out)
	}
}

func (s *Server) PatchDnsProvider(w http.ResponseWriter, r *http.Request, name apigen.Name, params apigen.PatchDnsProviderParams) {
	var patch map[string]json.RawMessage
	if err := decode(r, &patch); err != nil {
		s.writeError(w, r, err)
		return
	}
	// Zugangsdaten sind nicht Teil der lesbaren Form und werden separat gemischt.
	var secPatch map[string]*string
	if raw, ok := patch["secrets"]; ok {
		if string(raw) != "null" {
			if err := json.Unmarshal(raw, &secPatch); err != nil {
				s.writeError(w, r, errf(http.StatusBadRequest, "secrets: %v", err))
				return
			}
		}
		delete(patch, "secrets")
	}
	var out apigen.DnsProvider
	ok := s.mutate(w, r, "dns_provider.update", "dns_provider", name, func(t *tx) error {
		old, err := t.q.GetDNSProvider(t.ctx, name)
		if isNoRows(err) {
			return notFound("DNS-Provider", name)
		} else if err != nil {
			return err
		}
		if err := checkIfMatch(params.IfMatch, old.Version); err != nil {
			return err
		}
		zones, err := t.q.ListDNSZones(t.ctx)
		if err != nil {
			return err
		}
		before, err := s.dnsProviderAPI(old, zones)
		if err != nil {
			return err
		}
		_, sec, err := dnsprov.Load(old, s.d.Box)
		if err != nil {
			return err
		}
		base, _ := json.Marshal(apigen.DnsProviderInput{Name: old.Name, Provider: before.Provider, Zones: before.Zones, Config: &before.Config})
		p, _ := json.Marshal(patch)
		merged, err := mergePatch(base, p)
		if err != nil {
			return badRequest(err)
		}
		var in apigen.DnsProviderInput
		if err := strictUnmarshal(merged, &in); err != nil {
			return badRequest(err)
		}
		if in.Name != old.Name {
			return errf(http.StatusBadRequest, "name kann nicht geaendert werden")
		}
		if string(in.Provider) != old.Provider {
			return errf(http.StatusBadRequest, "provider kann nicht geaendert werden (neuen Eintrag anlegen)")
		}
		var changed []string
		for k, v := range secPatch {
			if v == nil || *v == "" {
				delete(sec, k)
			} else {
				sec[k] = *v
			}
			changed = append(changed, k)
		}
		sort.Strings(changed)
		in.Secrets = &sec
		if out, err = s.saveDNSProvider(t, in, &old); err != nil {
			return err
		}
		return t.audit("dns_provider.update", "dns_provider", name, before, map[string]any{"provider": out, "secrets_changed": changed})
	})
	if ok {
		w.Header().Set("ETag", etag(out.Version))
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) DeleteDnsProvider(w http.ResponseWriter, r *http.Request, name apigen.Name, params apigen.DeleteDnsProviderParams) {
	ok := s.mutate(w, r, "dns_provider.delete", "dns_provider", name, func(t *tx) error {
		old, err := t.q.GetDNSProvider(t.ctx, name)
		if isNoRows(err) {
			return notFound("DNS-Provider", name)
		} else if err != nil {
			return err
		}
		if err := checkIfMatch(params.IfMatch, old.Version); err != nil {
			return err
		}
		zones, err := t.q.ListDNSZones(t.ctx)
		if err != nil {
			return err
		}
		before, err := s.dnsProviderAPI(old, zones)
		if err != nil {
			return err
		}
		if n, err := t.q.DeleteDNSProvider(t.ctx, dbq.DeleteDNSProviderParams{Name: name, Version: old.Version}); err != nil {
			return err
		} else if n == 0 {
			return errf(http.StatusPreconditionFailed, "DNS-Provider wurde zwischenzeitlich geaendert")
		}
		if err := checkWildcardZones(t); err != nil {
			return err
		}
		return t.audit("dns_provider.delete", "dns_provider", name, before, nil)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

// ── Wildcards ───────────────────────────────────────────────────────────────

func certSummary(c dbq.Certificate) *apigen.CertificateSummary {
	return &apigen.CertificateSummary{Name: c.Fqdn, NotAfter: store.ParseTime(c.NotAfter), Issuer: c.Issuer}
}

func wildcardAPI(w dbq.Wildcard, certs store.CertState, hosts []dbq.Host, zones []dbq.DnsZone) apigen.Wildcard {
	out := apigen.Wildcard{Name: w.Name, IncludeApex: w.IncludeApex != 0, Status: apigen.WildcardStatus(w.Status),
		StatusDetail: w.StatusDetail, Hosts: []string{}, CreatedAt: store.ParseTime(w.CreatedAt), UpdatedAt: store.ParseTime(w.UpdatedAt)}
	if z, ok := dnsprov.ZoneFor(w.Name, zones); ok {
		out.DnsProvider = &z.Provider
	}
	if c, ok := certs.Certs[w.Name]; ok {
		out.Certificate = certSummary(c)
	}
	for _, h := range hosts {
		if cw, ok := store.CoveringWildcard(certs.Wildcards, h.Fqdn); ok && cw.Name == w.Name {
			out.Hosts = append(out.Hosts, h.Fqdn)
		}
	}
	return out
}

// wildcardViews liefert die API-Sicht aller (oder der genannten) Wildcards.
func wildcardViews(ctx context.Context, q *dbq.Queries, names ...string) ([]apigen.Wildcard, error) {
	certs, err := store.LoadCertState(ctx, q)
	if err != nil {
		return nil, err
	}
	hosts, err := q.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	zones, err := q.ListDNSZones(ctx)
	if err != nil {
		return nil, err
	}
	var out []apigen.Wildcard
	for _, w := range certs.Wildcards {
		if len(names) == 0 || slices.Contains(names, w.Name) {
			out = append(out, wildcardAPI(w, certs, hosts, zones))
		}
	}
	return out, nil
}

func (s *Server) ListWildcards(w http.ResponseWriter, r *http.Request) {
	views, err := wildcardViews(r.Context(), s.d.Store.Read())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, apigen.WildcardList{Items: append([]apigen.Wildcard{}, views...)})
}

func (s *Server) GetWildcard(w http.ResponseWriter, r *http.Request, name string) {
	name = domain.NormalizeWildcard(name)
	views, err := wildcardViews(r.Context(), s.d.Store.Read(), name)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if len(views) == 0 {
		s.writeError(w, r, notFound("Wildcard", name))
		return
	}
	writeJSON(w, http.StatusOK, views[0])
}

func (s *Server) CreateWildcard(w http.ResponseWriter, r *http.Request, _ apigen.CreateWildcardParams) {
	var in apigen.WildcardInput
	if err := decode(r, &in); err != nil {
		s.writeError(w, r, err)
		return
	}
	name := domain.NormalizeWildcard(in.Name)
	var out apigen.WildcardCreated
	var job *dbq.Job
	ok := s.mutate(w, r, "wildcard.create", "wildcard", name, func(t *tx) error {
		if err := domain.ValidateWildcard(name); err != nil {
			return badRequest(err)
		}
		zones, err := t.q.ListDNSZones(t.ctx)
		if err != nil {
			return err
		}
		if _, ok := dnsprov.ZoneFor(name, zones); !ok {
			return errf(http.StatusConflict, "kein DNS-Provider fuer %s: Wildcard-Zertifikate brauchen DNS-01 (zuerst 'nrp dns add NAME --provider ... --zone %s')",
				name, domain.WildcardBase(name))
		}
		if _, err := t.q.GetWildcard(t.ctx, name); err == nil {
			return errf(http.StatusConflict, "Wildcard %s existiert bereits", name)
		} else if !isNoRows(err) {
			return err
		}
		now := store.Now()
		row := dbq.InsertWildcardParams{Name: name, IncludeApex: b2i(in.IncludeApex == nil || *in.IncludeApex),
			Status: domain.HostPending, CreatedAt: now, UpdatedAt: now}
		if c, err := t.q.GetCertificate(t.ctx, name); err == nil && store.ParseTime(c.NotAfter).After(time.Now()) {
			row.Status = domain.HostActive
		}
		if err := t.q.InsertWildcard(t.ctx, row); err != nil {
			return err
		}
		if row.Status == domain.HostPending {
			j, err := jobs.Enqueue(t.ctx, t.q, jobs.CertIssue, name, t.base.ActorType+":"+t.base.ActorID)
			if err != nil {
				return err
			}
			job = &j
		}
		views, err := wildcardViews(t.ctx, t.q, name)
		if err != nil {
			return err
		}
		out.Wildcard = views[0]
		return t.audit("wildcard.create", "wildcard", name, nil, out.Wildcard)
	})
	if !ok {
		return
	}
	w.Header().Set("Location", BasePath+"/wildcards/"+name)
	if job != nil {
		j := jobAPI(*job)
		out.Job = &j
		w.Header().Set("Location", BasePath+"/jobs/"+job.ID)
		s.d.JobNotify()
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) DeleteWildcard(w http.ResponseWriter, r *http.Request, name string, params apigen.DeleteWildcardParams) {
	name = domain.NormalizeWildcard(name)
	var revokeJob *dbq.Job
	notify := false
	ok := s.mutate(w, r, "wildcard.delete", "wildcard", name, func(t *tx) error {
		views, err := wildcardViews(t.ctx, t.q, name)
		if err != nil {
			return err
		}
		if len(views) == 0 {
			return notFound("Wildcard", name)
		}
		before := views[0]
		if _, err := t.q.DeleteWildcard(t.ctx, name); err != nil {
			return err
		}
		actor := t.base.ActorType + ":" + t.base.ActorID
		if flag(params.Revoke) && before.Certificate != nil {
			j, err := jobs.Enqueue(t.ctx, t.q, jobs.CertRevoke, name, actor)
			if err != nil {
				return err
			}
			revokeJob = &j
		} else if _, err := t.q.DeleteCertificate(t.ctx, name); err != nil {
			return err
		}
		// Hosts darunter brauchen wieder ein eigenes Zertifikat.
		certs, err := store.LoadCertState(t.ctx, t.q)
		if err != nil {
			return err
		}
		var reissue []string
		for _, fqdn := range before.Hosts {
			if c, ok := certs.For(fqdn); ok && store.ParseTime(c.NotAfter).After(time.Now()) {
				continue
			}
			detail := "Wildcard-Zertifikat " + name + " entfernt"
			if err := t.q.SetHostStatus(t.ctx, dbq.SetHostStatusParams{Status: domain.HostPending, StatusDetail: &detail, Fqdn: fqdn}); err != nil {
				return err
			}
			if _, covered := store.CoveringWildcard(certs.Wildcards, fqdn); covered {
				continue // ein anderer Wildcard uebernimmt
			}
			if open, err := jobs.HasOpen(t.ctx, t.q, jobs.CertIssue, fqdn); err != nil {
				return err
			} else if !open {
				if _, err := jobs.Enqueue(t.ctx, t.q, jobs.CertIssue, fqdn, actor); err != nil {
					return err
				}
				reissue = append(reissue, fqdn)
			}
		}
		notify = revokeJob != nil || len(reissue) > 0
		return t.audit("wildcard.delete", "wildcard", name, before, map[string]any{"revoke": flag(params.Revoke), "reissue": reissue})
	})
	if !ok {
		return
	}
	if notify {
		s.d.JobNotify()
	}
	if revokeJob != nil {
		w.Header().Set("Location", BasePath+"/jobs/"+revokeJob.ID)
		writeJSON(w, http.StatusAccepted, jobAPI(*revokeJob))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
