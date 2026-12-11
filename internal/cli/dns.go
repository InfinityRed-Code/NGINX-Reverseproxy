package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/apigen"
	"github.com/SoftENGINE-IT/NGINX-Reverseproxy/internal/dnsprov"
)

// ── DNS-Provider ────────────────────────────────────────────────────────────

func flagName(field string) string { return strings.ReplaceAll(field, "_", "-") }

// dnsFieldFlags registriert je Feld aller Provider ein Flag (--api-key, --tenant-id, ...).
func dnsFieldFlags(cmd *cobra.Command, values map[string]*string) {
	seen := map[string]bool{}
	for _, k := range dnsprov.Kinds() {
		for _, f := range k.Fields {
			if seen[f.Name] {
				continue
			}
			seen[f.Name] = true
			v := new(string)
			values[f.Name] = v
			usage := f.Description + " [" + k.Name
			for _, other := range dnsprov.Kinds() {
				if other.Name != k.Name && hasField(other, f.Name) {
					usage += ", " + other.Name
				}
			}
			usage += "]"
			if len(f.Enum) > 0 {
				usage += " (" + strings.Join(f.Enum, ", ") + ")"
			}
			if f.Secret {
				usage += "; geheim, '-' liest von stdin"
			}
			cmd.Flags().StringVar(v, flagName(f.Name), "", usage)
		}
	}
}

func hasField(k dnsprov.Kind, name string) bool {
	for _, f := range k.Fields {
		if f.Name == name {
			return true
		}
	}
	return false
}

func dnsProvidersHelp() string {
	var b strings.Builder
	b.WriteString("Unterstuetzte Provider und Felder:\n")
	for _, k := range dnsprov.Kinds() {
		fmt.Fprintf(&b, "\n  %s (%s)\n", k.Name, k.Title)
		for _, f := range k.Fields {
			tag := ""
			switch {
			case f.Required:
				tag = " (Pflicht)"
			case f.Default != "":
				tag = " (Standard: " + f.Default + ")"
			}
			secret := ""
			if f.Secret {
				secret = ", geheim"
			}
			fmt.Fprintf(&b, "    --%-18s %s%s%s\n", flagName(f.Name), f.Description, tag, secret)
		}
	}
	return b.String()
}

// readSecret liest einen geheimen Wert: '-' von stdin, sonst wie angegeben.
func (a *app) readSecret(label, v string) (string, error) {
	if v != "-" {
		return v, nil
	}
	if f, ok := a.in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprintf(a.errOut, "%s: ", label)
		raw, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.errOut)
		return strings.TrimSpace(string(raw)), err
	}
	// Byteweise bis zum Zeilenende: mehrere Werte nacheinander von stdin.
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := a.in.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			line = append(line, buf[0])
		}
		if err != nil {
			if len(line) == 0 {
				return "", fmt.Errorf("%s: nichts auf stdin", label)
			}
			break
		}
	}
	return strings.TrimSpace(string(line)), nil
}

// dnsValues teilt die gesetzten Flags in config und secrets des Providers auf.
// Ein leerer Wert (nur bei set) entfernt das Feld.
func (a *app) dnsValues(cmd *cobra.Command, kind string, values map[string]*string) (cfg, sec map[string]*string, err error) {
	k, ok := dnsprov.Lookup(kind)
	if !ok {
		return nil, nil, fmt.Errorf("unbekannter Provider %q (%s)", kind, strings.Join(dnsprov.Names(), ", "))
	}
	for name := range values {
		if cmd.Flags().Changed(flagName(name)) && !hasField(k, name) {
			return nil, nil, fmt.Errorf("--%s gibt es fuer %s nicht\n\n%s", flagName(name), kind, dnsProvidersHelp())
		}
	}
	cfg, sec = map[string]*string{}, map[string]*string{}
	// In der Reihenfolge der Felder, damit mehrere '-' stdin vorhersehbar lesen.
	for _, f := range k.Fields {
		v := values[f.Name]
		if v == nil || !cmd.Flags().Changed(flagName(f.Name)) {
			continue
		}
		var val *string
		if *v != "" {
			val = v
		}
		if !f.Secret {
			cfg[f.Name] = val
			continue
		}
		if val != nil {
			s, err := a.readSecret(f.Name, *val)
			if err != nil {
				return nil, nil, err
			}
			val = &s
		}
		sec[f.Name] = val
	}
	return cfg, sec, nil
}

func (a *app) printDNSProvider(p apigen.DnsProvider) error {
	return a.print(p, func(w *tabwriter.Writer) {
		fmt.Fprintf(w, "Name:\t%s\nProvider:\t%s\nZonen:\t%s\n", p.Name, p.Provider, strings.Join(p.Zones, ", "))
		keys := make([]string, 0, len(p.Config))
		for k := range p.Config {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "%s:\t%s\n", k, p.Config[k])
		}
		fmt.Fprintf(w, "Zugangsdaten:\t%s\nVersion:\t%d\n", str(ptr(strings.Join(p.SecretsSet, ", ")), "-"), p.Version)
	})
}

func (a *app) dnsCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "dns", Short: "DNS-Provider fuer ACME-DNS-01 (Wildcards, Hosts ohne Port 80)",
		Long: "Zertifikate unter einer hier eingetragenen Zone werden per DNS-01 ausgestellt, alle anderen per HTTP-01.\n" +
			"Wildcard-Zertifikate (nrp wildcard add) brauchen immer einen DNS-Provider.\n\n" + dnsProvidersHelp()}

	list := &cobra.Command{
		Use: "list", Aliases: []string{"ls"}, Short: "DNS-Provider auflisten", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.api()
			if err != nil {
				return err
			}
			l, _, err := do[apigen.DnsProviderList](c.ListDnsProviders(ctxOf(cmd)))
			if err != nil {
				return err
			}
			return a.print(l.Items, func(w *tabwriter.Writer) {
				if len(l.Items) == 0 {
					fmt.Fprintln(w, "Keine DNS-Provider eingetragen.")
					return
				}
				fmt.Fprintln(w, "NAME\tPROVIDER\tZONEN\tZUGANGSDATEN")
				for _, p := range l.Items {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Provider, strings.Join(p.Zones, ", "), strings.Join(p.SecretsSet, ", "))
				}
			})
		},
	}
	show := &cobra.Command{
		Use: "show NAME", Short: "DNS-Provider anzeigen (ohne Zugangsdaten)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.api()
			if err != nil {
				return err
			}
			p, _, err := do[apigen.DnsProvider](c.GetDnsProvider(ctxOf(cmd), args[0]))
			if err != nil {
				return err
			}
			return a.printDNSProvider(*p)
		},
	}

	var provider string
	var zones []string
	addValues := map[string]*string{}
	add := &cobra.Command{
		Use:   "add NAME --provider ionos|cloudflare|azure --zone ZONE...",
		Short: "DNS-Provider eintragen",
		Long:  "Geheime Werte mit '-' von stdin lesen (bzw. verdeckt abfragen), damit sie nicht in der Shell-History landen.\n\n" + dnsProvidersHelp(),
		Example: "  nrp dns add ionos --provider ionos --zone example.com --api-key -\n" +
			"  nrp dns add cf --provider cloudflare --zone example.org --zone example.net --api-token -\n" +
			"  nrp dns add azure --provider azure --zone example.de --tenant-id T --client-id C --client-secret - --subscription-id S",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, sec, err := a.dnsValues(cmd, provider, addValues)
			if err != nil {
				return err
			}
			// Fehlende Pflicht-Zugangsdaten verdeckt abfragen.
			k, _ := dnsprov.Lookup(provider)
			for _, f := range k.Fields {
				if f.Secret && f.Required && sec[f.Name] == nil {
					v, err := a.readSecretPrompt(f.Name)
					if err != nil {
						return err
					}
					sec[f.Name] = &v
				}
			}
			in := apigen.DnsProviderInput{Name: args[0], Provider: apigen.DnsProviderKind(provider), Zones: zones,
				Config: ptr(flatten(cfg)), Secrets: ptr(flatten(sec))}
			c, err := a.api()
			if err != nil {
				return err
			}
			p, _, err := do[apigen.DnsProvider](c.CreateDnsProvider(ctxOf(cmd), in))
			if err != nil {
				return err
			}
			return a.printDNSProvider(*p)
		},
	}
	add.Flags().StringVar(&provider, "provider", "", strings.Join(dnsprov.Names(), ", "))
	add.Flags().StringSliceVar(&zones, "zone", nil, "DNS-Zone beim Provider (mehrfach oder kommagetrennt)")
	_ = add.MarkFlagRequired("provider")
	_ = add.MarkFlagRequired("zone")
	dnsFieldFlags(add, addValues)

	var setZones []string
	setValues := map[string]*string{}
	set := &cobra.Command{
		Use:   "set NAME [--zone ZONE...] [--FELD WERT...]",
		Short: "DNS-Provider aendern (--zone ersetzt die Zonen; leerer Wert entfernt ein Feld)",
		Long:  dnsProvidersHelp(),
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := ctxOf(cmd)
			c, err := a.api()
			if err != nil {
				return err
			}
			cur, hdr, err := do[apigen.DnsProvider](c.GetDnsProvider(ctx, args[0]))
			if err != nil {
				return err
			}
			cfg, sec, err := a.dnsValues(cmd, string(cur.Provider), setValues)
			if err != nil {
				return err
			}
			patch := map[string]any{}
			if cmd.Flags().Changed("zone") {
				patch["zones"] = setZones
			}
			if len(cfg) > 0 {
				patch["config"] = cfg
			}
			if len(sec) > 0 {
				patch["secrets"] = sec
			}
			if len(patch) == 0 {
				return errors.New("keine Aenderung angegeben")
			}
			p, _, err := do[apigen.DnsProvider](c.PatchDnsProviderWithApplicationMergePatchPlusJSONBody(ctx, args[0],
				&apigen.PatchDnsProviderParams{IfMatch: ptr(hdr.Get("ETag"))}, patch))
			if err != nil {
				return err
			}
			return a.printDNSProvider(*p)
		},
	}
	set.Flags().StringSliceVar(&setZones, "zone", nil, "Zonen ersetzen (mehrfach oder kommagetrennt)")
	dnsFieldFlags(set, setValues)

	rm := &cobra.Command{
		Use: "remove NAME", Aliases: []string{"rm"}, Short: "DNS-Provider entfernen (Hosts der Zonen nutzen danach HTTP-01)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := ctxOf(cmd)
			c, err := a.api()
			if err != nil {
				return err
			}
			_, hdr, err := do[apigen.DnsProvider](c.GetDnsProvider(ctx, args[0]))
			if err != nil {
				return err
			}
			if _, _, err := readResp(c.DeleteDnsProvider(ctx, args[0], &apigen.DeleteDnsProviderParams{IfMatch: ptr(hdr.Get("ETag"))})); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "DNS-Provider %s entfernt.\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(list, show, add, set, rm)
	return cmd
}

// readSecretPrompt fragt einen fehlenden geheimen Wert ab (verdeckt, wenn TTY).
func (a *app) readSecretPrompt(name string) (string, error) {
	if !a.isTTY() {
		return "", fmt.Errorf("--%s fehlt ('-' liest von stdin)", flagName(name))
	}
	return a.readSecret(name, "-")
}

func flatten(m map[string]*string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if v != nil {
			out[k] = *v
		}
	}
	return out
}

// ── Wildcards ───────────────────────────────────────────────────────────────

func (a *app) printWildcard(wc apigen.Wildcard) error {
	return a.print(wc, func(w *tabwriter.Writer) {
		fmt.Fprintf(w, "Name:\t%s\nMit Domain selbst:\t%s\nDNS-Provider:\t%s\nStatus:\t%s\n", wc.Name, yesNo(wc.IncludeApex),
			str(wc.DnsProvider, "- (keiner, nrp dns add)"), wc.Status)
		if wc.StatusDetail != nil {
			fmt.Fprintf(w, "Detail:\t%s\n", *wc.StatusDetail)
		}
		if wc.Certificate != nil {
			fmt.Fprintf(w, "Zertifikat:\tbis %s (%s)\n", ts(&wc.Certificate.NotAfter), wc.Certificate.Issuer)
		}
		fmt.Fprintf(w, "Hosts:\t%s\n", str(ptr(strings.Join(wc.Hosts, ", ")), "-"))
	})
}

func (a *app) wildcardCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "wildcard", Short: "Wildcard-Zertifikate (*.example.com) per DNS-01",
		Long: "Ein Wildcard-Zertifikat deckt alle Hosts genau eine Ebene unter der Domain ab (und die Domain selbst).\n" +
			"Diese Hosts nutzen es automatisch und erhalten kein eigenes Zertifikat. Voraussetzung: nrp dns add fuer die Zone."}
	list := &cobra.Command{
		Use: "list", Aliases: []string{"ls"}, Short: "Wildcards auflisten", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.api()
			if err != nil {
				return err
			}
			l, _, err := do[apigen.WildcardList](c.ListWildcards(ctxOf(cmd)))
			if err != nil {
				return err
			}
			return a.print(l.Items, func(w *tabwriter.Writer) {
				if len(l.Items) == 0 {
					fmt.Fprintln(w, "Keine Wildcards angefordert.")
					return
				}
				fmt.Fprintln(w, "NAME\tDNS-PROVIDER\tSTATUS\tZERTIFIKAT BIS\tHOSTS")
				for _, wc := range l.Items {
					until := "-"
					if wc.Certificate != nil {
						until = wc.Certificate.NotAfter.Local().Format("2006-01-02")
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", wc.Name, str(wc.DnsProvider, "-"), wc.Status, until, len(wc.Hosts))
				}
			})
		},
	}
	show := &cobra.Command{
		Use: "show NAME", Short: "Wildcard anzeigen", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.api()
			if err != nil {
				return err
			}
			wc, _, err := do[apigen.Wildcard](c.GetWildcard(ctxOf(cmd), args[0]))
			if err != nil {
				return err
			}
			return a.printWildcard(*wc)
		},
	}
	var noApex, wait bool
	var waitTimeout time.Duration
	add := &cobra.Command{
		Use: "add DOMAIN", Short: "Wildcard-Zertifikat anfordern ('*.example.com' oder 'example.com')", Args: cobra.ExactArgs(1),
		Example: "  nrp wildcard add example.com --wait",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.api()
			if err != nil {
				return err
			}
			res, _, err := do[apigen.WildcardCreated](c.CreateWildcard(ctxOf(cmd), nil,
				apigen.WildcardInput{Name: args[0], IncludeApex: ptr(!noApex)}))
			if err != nil {
				return err
			}
			if wait && res.Job != nil {
				if _, err := a.waitJob(ctxOf(cmd), res.Job.Id, waitTimeout); err != nil {
					return err
				}
				wc, _, err := do[apigen.Wildcard](c.GetWildcard(ctxOf(cmd), res.Wildcard.Name))
				if err != nil {
					return err
				}
				return a.printWildcard(*wc)
			}
			return a.printWildcard(res.Wildcard)
		},
	}
	add.Flags().BoolVar(&noApex, "no-apex", false, "Die Domain selbst nicht ins Zertifikat aufnehmen")
	add.Flags().BoolVar(&wait, "wait", false, "Auf das Zertifikat warten")
	add.Flags().DurationVar(&waitTimeout, "wait-timeout", 20*time.Minute, "Maximale Wartezeit fuer --wait (DNS-Propagation dauert)")

	var revoke, yes bool
	rm := &cobra.Command{
		Use: "remove DOMAIN", Aliases: []string{"rm"}, Short: "Wildcard entfernen; Hosts darunter erhalten eigene Zertifikate", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := ctxOf(cmd)
			c, err := a.api()
			if err != nil {
				return err
			}
			wc, _, err := do[apigen.Wildcard](c.GetWildcard(ctx, args[0]))
			if err != nil {
				return err
			}
			if len(wc.Hosts) > 0 {
				if err := a.confirm(fmt.Sprintf("%d Host(s) (%s) sind ohne TLS, bis ihre eigenen Zertifikate ausgestellt sind. Fortfahren?",
					len(wc.Hosts), strings.Join(wc.Hosts, ", ")), yes); err != nil {
					return err
				}
			}
			if _, _, err := readResp(c.DeleteWildcard(ctx, wc.Name, &apigen.DeleteWildcardParams{Revoke: &revoke})); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Wildcard %s entfernt%s.\n", wc.Name, map[bool]string{true: " (Widerruf laeuft als Job)"}[revoke])
			return nil
		},
	}
	rm.Flags().BoolVar(&revoke, "revoke", false, "Zertifikat bei der CA widerrufen")
	rm.Flags().BoolVarP(&yes, "yes", "y", false, "Ohne Rueckfrage")
	cmd.AddCommand(list, show, add, rm)
	return cmd
}
