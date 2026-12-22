package httpapi

import (
	"strings"
	"testing"
)

func TestSendReport(t *testing.T) {
	e := newEnv(t)
	e.admin(t)
	e.user(t, "ann@x.com")
	e.loginAs(t, "ann@x.com", "")
	wantStatus(t, e, "POST", "/api/admin/report", nil, 403, "")
	e.loginAs(t, "adm@x.com", "")
	wantStatus(t, e, "POST", "/api/admin/report", nil, 204, "")
	if m := e.lastMail(t, "adm@x.com"); !strings.Contains(m.Subject, "usage report") {
		t.Fatal(m.Subject)
	}
}
