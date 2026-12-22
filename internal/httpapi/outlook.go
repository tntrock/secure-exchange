package httpapi

import (
	"bytes"
	_ "embed"
	"encoding/xml"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/webui"
)

// The Outlook add-in: a manifest the mail administrator installs, and the pane Outlook shows next to a message
// being written. The pane signs in with an API token, as Outlook frames it and the session cookie stays out of there.

// outlookCSP lets Outlook on the web frame the pane, and the pane load Microsoft's office.js, which has to come
// from there. Nothing else on the site gets either.
const outlookCSP = "default-src 'self'; script-src 'self' https://officeapis.public.onecdn.static.microsoft; img-src 'self' data:; " +
	"frame-ancestors https://outlook.office.com https://outlook.office365.com https://outlook.cloud.microsoft https://outlook.live.com; " +
	"base-uri 'none'; form-action 'self'; object-src 'none'"

//go:embed outlook_manifest.xml
var outlookManifestXML string

func (s *server) outlookPane(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", outlookCSP)
	w.Header().Set("Cache-Control", "no-cache")
	page := r.Clone(r.Context())
	page.URL.Path = "/outlook.html"
	webui.Handler().ServeHTTP(w, page)
}

func (s *server) outlookManifest(w http.ResponseWriter, _ *http.Request) {
	var base bytes.Buffer
	_ = xml.EscapeText(&base, []byte(s.OutlookURL)) // a Buffer does not fail
	// the id tells add-ins apart: the same for every download from this site, another for every other site
	id := uuid.NewSHA1(uuid.NameSpaceURL, []byte(s.OutlookURL+"/outlook"))
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="secure-exchange-outlook.xml"`)
	_, _ = strings.NewReplacer("{{BASE}}", base.String(), "{{ID}}", id.String()).WriteString(w, outlookManifestXML)
}
