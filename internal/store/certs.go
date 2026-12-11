package store

import (
	"context"
	"time"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
)

// CoveringWildcard liefert das angeforderte Wildcard-Zertifikat, das fqdn abdeckt.
func CoveringWildcard(ws []dbq.Wildcard, fqdn string) (dbq.Wildcard, bool) {
	for _, w := range ws {
		if domain.WildcardCovers(w.Name, w.IncludeApex != 0, fqdn) {
			return w, true
		}
	}
	return dbq.Wildcard{}, false
}

// EffectiveCert waehlt das Zertifikat eines Hosts: das Wildcard-Zertifikat,
// wenn eines angefordert ist, den Host abdeckt und noch gilt, sonst das eigene
// (auch wenn es abgelaufen ist; das prueft der Aufrufer).
func EffectiveCert(fqdn string, ws []dbq.Wildcard, certs map[string]dbq.Certificate, now time.Time) (dbq.Certificate, bool) {
	if w, ok := CoveringWildcard(ws, fqdn); ok {
		if c, ok := certs[w.Name]; ok && ParseTime(c.NotAfter).After(now) {
			return c, true
		}
	}
	c, ok := certs[fqdn]
	return c, ok
}

// CertState ist ein Schnappschuss von Zertifikaten und Wildcards fuer EffectiveCert.
type CertState struct {
	Wildcards []dbq.Wildcard
	Certs     map[string]dbq.Certificate
}

// LoadCertState liest alle Zertifikate und Wildcards.
func LoadCertState(ctx context.Context, q *dbq.Queries) (CertState, error) {
	ws, err := q.ListWildcards(ctx)
	if err != nil {
		return CertState{}, err
	}
	certs, err := q.ListCertificates(ctx)
	if err != nil {
		return CertState{}, err
	}
	s := CertState{Wildcards: ws, Certs: make(map[string]dbq.Certificate, len(certs))}
	for _, c := range certs {
		s.Certs[c.Fqdn] = c
	}
	return s, nil
}

// For liefert das Zertifikat, das der Host fqdn nutzt.
func (s CertState) For(fqdn string) (dbq.Certificate, bool) {
	return EffectiveCert(fqdn, s.Wildcards, s.Certs, time.Now())
}
