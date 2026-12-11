// Package dnsprov beschreibt die unterstuetzten DNS-Provider fuer die
// ACME-DNS-01-Challenge, prueft ihre Konfiguration und baut daraus
// lego-Provider. Nicht geheime Felder sind ueber die API lesbar, geheime
// Felder liegen nur verschluesselt in der Datenbank.
package dnsprov

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/azuredns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/ionos"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/domain"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/secrets"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
)

const (
	IONOS      = "ionos"
	Cloudflare = "cloudflare"
	Azure      = "azure"

	AzureClientSecret    = "client_secret"
	AzureManagedIdentity = "managed_identity"

	maxValueLen = 4096
)

// Field ist ein Konfigurationsfeld eines Providers.
type Field struct {
	Name        string
	Secret      bool
	Required    bool
	Enum        []string
	Default     string
	Description string
}

// Kind ist ein unterstuetzter Provider.
type Kind struct {
	Name   string
	Title  string
	Fields []Field
}

var kinds = []Kind{
	{Name: Azure, Title: "Azure DNS", Fields: []Field{
		{Name: "auth_method", Enum: []string{AzureClientSecret, AzureManagedIdentity}, Default: AzureClientSecret,
			Description: "Anmeldung: Service Principal (client_secret) oder Managed Identity der Azure-VM"},
		{Name: "tenant_id", Description: "Tenant-ID (Pflicht bei client_secret)"},
		{Name: "client_id", Description: "Client-ID der App-Registrierung (Pflicht bei client_secret)"},
		{Name: "client_secret", Secret: true, Description: "Client-Secret der App-Registrierung (Pflicht bei client_secret)"},
		{Name: "subscription_id", Description: "Subscription der DNS-Zonen (optional, schraenkt die Suche ein)"},
		{Name: "resource_group", Description: "Ressourcengruppe der DNS-Zonen (optional, schraenkt die Suche ein)"},
		{Name: "environment", Enum: []string{"public", "china", "usgovernment"}, Default: "public", Description: "Azure-Cloud"},
		{Name: "private_zone", Enum: []string{"true", "false"}, Default: "false", Description: "Private DNS-Zone statt oeffentlicher Zone"},
	}},
	{Name: Cloudflare, Title: "Cloudflare", Fields: []Field{
		{Name: "api_token", Secret: true, Required: true, Description: "API-Token mit Zone:DNS:Edit"},
		{Name: "zone_token", Secret: true, Description: "Optionales Token mit Zone:Zone:Read, falls api_token die Zonen nicht lesen darf"},
	}},
	{Name: IONOS, Title: "IONOS", Fields: []Field{
		{Name: "api_key", Secret: true, Required: true, Description: "API-Key aus developer.hosting.ionos.de im Format <praefix>.<geheimnis>"},
	}},
}

// Kinds liefert alle Provider, sortiert nach Name.
func Kinds() []Kind { return kinds }

// Names liefert die Namen aller Provider.
func Names() []string {
	out := make([]string, len(kinds))
	for i, k := range kinds {
		out[i] = k.Name
	}
	return out
}

// Lookup liefert den Provider mit diesem Namen.
func Lookup(name string) (Kind, bool) {
	for _, k := range kinds {
		if k.Name == name {
			return k, true
		}
	}
	return Kind{}, false
}

func (k Kind) field(name string) (Field, bool) {
	for _, f := range k.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

func (k Kind) names(secret bool) []string {
	var out []string
	for _, f := range k.Fields {
		if f.Secret == secret {
			out = append(out, f.Name)
		}
	}
	return out
}

// Validate prueft Konfiguration und Zugangsdaten eines Providers vollstaendig.
func Validate(kind string, cfg, sec map[string]string) error {
	k, ok := Lookup(kind)
	if !ok {
		return fmt.Errorf("unbekannter DNS-Provider %q (%s)", kind, strings.Join(Names(), ", "))
	}
	check := func(values map[string]string, secret bool) error {
		for name, v := range values {
			f, ok := k.field(name)
			if !ok || f.Secret != secret {
				what, allowed := "config", k.names(false)
				if secret {
					what, allowed = "secrets", k.names(true)
				}
				return fmt.Errorf("%s: unbekanntes Feld %s.%s (erlaubt: %s)", kind, what, name, strings.Join(allowed, ", "))
			}
			if len(v) > maxValueLen || strings.ContainsAny(v, "\r\n\x00") {
				return fmt.Errorf("%s: ungueltiger Wert fuer %s", kind, name)
			}
			if len(f.Enum) > 0 && !slices.Contains(f.Enum, v) {
				return fmt.Errorf("%s: %s muss einer der Werte %s sein", kind, name, strings.Join(f.Enum, ", "))
			}
		}
		return nil
	}
	if err := check(cfg, false); err != nil {
		return err
	}
	if err := check(sec, true); err != nil {
		return err
	}
	value := func(name string) string {
		if v := cfg[name]; v != "" {
			return v
		}
		return sec[name]
	}
	var missing []string
	for _, f := range k.Fields {
		if f.Required && value(f.Name) == "" {
			missing = append(missing, f.Name)
		}
	}
	if kind == Azure && valueOr(cfg, "auth_method", AzureClientSecret) == AzureClientSecret {
		for _, n := range []string{"tenant_id", "client_id", "client_secret"} {
			if value(n) == "" {
				missing = append(missing, n)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s: Pflichtfeld(er) fehlen: %s", kind, strings.Join(missing, ", "))
	}
	return nil
}

func valueOr(m map[string]string, key, def string) string {
	if v := m[key]; v != "" {
		return v
	}
	return def
}

// New baut den lego-Provider. Ohne Netzwerkzugriff, ausser bei Azure (Zonensuche).
func New(kind string, cfg, sec map[string]string) (challenge.Provider, error) {
	if err := Validate(kind, cfg, sec); err != nil {
		return nil, err
	}
	switch kind {
	case IONOS:
		c := ionos.NewDefaultConfig()
		c.APIKey = sec["api_key"]
		return ionos.NewDNSProviderConfig(c)
	case Cloudflare:
		c := cloudflare.NewDefaultConfig()
		c.AuthToken, c.ZoneToken = sec["api_token"], sec["zone_token"]
		return cloudflare.NewDNSProviderConfig(c)
	case Azure:
		c := azuredns.NewDefaultConfig()
		c.SubscriptionID, c.ResourceGroup = cfg["subscription_id"], cfg["resource_group"]
		c.PrivateZone = cfg["private_zone"] == "true"
		switch cfg["environment"] {
		case "china":
			c.Environment = cloud.AzureChina
		case "usgovernment":
			c.Environment = cloud.AzureGovernment
		default:
			c.Environment = cloud.AzurePublic
		}
		if valueOr(cfg, "auth_method", AzureClientSecret) == AzureManagedIdentity {
			c.AuthMethod, c.AuthMSITimeout = "msi", 2*time.Second
		} else {
			// "env" nimmt bei gesetzten Werten den Client-Secret-Credential.
			c.AuthMethod = "env"
			c.TenantID, c.ClientID, c.ClientSecret = cfg["tenant_id"], cfg["client_id"], sec["client_secret"]
		}
		return azuredns.NewDNSProviderConfig(c)
	}
	return nil, fmt.Errorf("unbekannter DNS-Provider %q", kind)
}

// Load liest Konfiguration und (entschluesselt) Zugangsdaten eines Eintrags.
func Load(p dbq.DnsProvider, box *secrets.Box) (cfg, sec map[string]string, err error) {
	cfg, sec = map[string]string{}, map[string]string{}
	if err := json.Unmarshal([]byte(p.ConfigJson), &cfg); err != nil {
		return nil, nil, fmt.Errorf("DNS-Provider %s: Konfiguration: %w", p.Name, err)
	}
	if len(p.SecretsEnc) > 0 {
		raw, err := box.Open(p.SecretsEnc)
		if err != nil {
			return nil, nil, fmt.Errorf("DNS-Provider %s: Zugangsdaten: %w", p.Name, err)
		}
		if err := json.Unmarshal(raw, &sec); err != nil {
			return nil, nil, fmt.Errorf("DNS-Provider %s: Zugangsdaten: %w", p.Name, err)
		}
	}
	return cfg, sec, nil
}

// Seal verschluesselt die Zugangsdaten (nil, wenn keine vorhanden sind).
func Seal(box *secrets.Box, sec map[string]string) ([]byte, error) {
	if len(sec) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(sec)
	if err != nil {
		return nil, err
	}
	return box.Seal(raw)
}

// Keys liefert die gesetzten Schluessel einer Map, sortiert (fuer secrets_set).
func Keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ZoneFor liefert die laengste Zone, unter der name liegt (FQDN oder *.zone).
func ZoneFor(name string, zones []dbq.DnsZone) (dbq.DnsZone, bool) {
	var best dbq.DnsZone
	found := false
	for _, z := range zones {
		if domain.InZone(name, z.Zone) && len(z.Zone) > len(best.Zone) {
			best, found = z, true
		}
	}
	return best, found
}
