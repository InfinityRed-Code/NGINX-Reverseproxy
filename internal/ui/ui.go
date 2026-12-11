// Package ui enthaelt das optionale WebUI (NRP_UI_ENABLED): statische Dateien
// ohne Build-Schritt, eingebettet ins Binary. Es spricht nur die REST-API.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static
var static embed.FS

// ContentSecurityPolicy erlaubt nur eigene Skripte, Styles und API-Aufrufe.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Handler liefert die Dateien aus (Pfade relativ zu /ui/).
func Handler() http.Handler {
	sub, err := fs.Sub(static, "static")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		// Eingebettete Dateien haben kein Aenderungsdatum: nach einem Update neu laden.
		h.Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
}
