package dnsprov_test

import (
	"strings"
	"testing"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/store/dbq"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/testutil"
)

func TestValidate(t *testing.T) {
	m := func(kv ...string) map[string]string {
		out := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	cases := []struct {
		kind     string
		cfg, sec map[string]string
		err      string // leer = gueltig
	}{
		{"ionos", nil, m("api_key", "pre.secret"), ""},
		{"ionos", nil, nil, "api_key"},
		{"ionos", m("api_key", "pre.secret"), nil, "unbekanntes Feld config.api_key"},
		{"cloudflare", nil, m("api_token", "t"), ""},
		{"cloudflare", nil, m("api_token", "t", "zone_token", "z"), ""},
		{"cloudflare", nil, m("api_key", "x"), "unbekanntes Feld secrets.api_key"},
		{"azure", m("tenant_id", "t", "client_id", "c"), m("client_secret", "s"), ""},
		{"azure", m("tenant_id", "t"), m("client_secret", "s"), "client_id"},
		{"azure", m("auth_method", "managed_identity", "subscription_id", "sub"), nil, ""},
		{"azure", m("auth_method", "password"), nil, "auth_method muss"},
		{"azure", m("auth_method", "managed_identity", "environment", "mars"), nil, "environment muss"},
		{"azure", m("auth_method", "managed_identity"), m("tenant_id", "t"), "unbekanntes Feld secrets.tenant_id"},
		{"route53", nil, nil, "unbekannter DNS-Provider"},
		{"ionos", nil, m("api_key", "a\nb"), "ungueltiger Wert"},
	}
	for _, c := range cases {
		err := dnsprov.Validate(c.kind, c.cfg, c.sec)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s %v %v: %v", c.kind, c.cfg, c.sec, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s %v %v: Fehler %v, erwartet %q", c.kind, c.cfg, c.sec, err, c.err)
		}
	}
}

func TestNewWithoutNetwork(t *testing.T) {
	if _, err := dnsprov.New("ionos", nil, map[string]string{"api_key": "pre.secret"}); err != nil {
		t.Errorf("ionos: %v", err)
	}
	if _, err := dnsprov.New("cloudflare", nil, map[string]string{"api_token": "token"}); err != nil {
		t.Errorf("cloudflare: %v", err)
	}
	if _, err := dnsprov.New("cloudflare", nil, nil); err == nil {
		t.Error("cloudflare ohne Token akzeptiert")
	}
}

func TestZoneFor(t *testing.T) {
	zones := []dbq.DnsZone{{Zone: "example.com", Provider: "a"}, {Zone: "intern.example.com", Provider: "b"}, {Zone: "example.org", Provider: "c"}}
	for name, want := range map[string]string{
		"app.example.com":           "a",
		"*.example.com":             "a",
		"example.com":               "a",
		"x.intern.example.com":      "b",
		"*.intern.example.com":      "b",
		"intern.example.com":        "b",
		"www.example.org":           "c",
		"badexample.com":            "",
		"*.example.net":             "",
		"app.notintern.example.com": "a",
	} {
		z, ok := dnsprov.ZoneFor(name, zones)
		if got := map[bool]string{true: z.Provider}[ok]; got != want {
			t.Errorf("ZoneFor(%s) = %q, erwartet %q", name, got, want)
		}
	}
}

func TestSealLoad(t *testing.T) {
	box := testutil.Box(t)
	enc, err := dnsprov.Seal(box, map[string]string{"api_token": "geheim"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enc), "geheim") {
		t.Fatal("Zugangsdaten im Klartext")
	}
	cfg, sec, err := dnsprov.Load(dbq.DnsProvider{Name: "cf", ConfigJson: `{"x":"y"}`, SecretsEnc: enc}, box)
	if err != nil || cfg["x"] != "y" || sec["api_token"] != "geheim" {
		t.Fatalf("Load: %v %v %v", cfg, sec, err)
	}
	if enc, _ := dnsprov.Seal(box, nil); enc != nil {
		t.Error("leere Zugangsdaten sollten nil ergeben")
	}
	if got := dnsprov.Keys(map[string]string{"b": "1", "a": "2", "c": ""}); strings.Join(got, ",") != "a,b" {
		t.Errorf("Keys = %v", got)
	}
}
