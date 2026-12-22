package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/incident"
)

func (e *env) incident(t *testing.T, q incident.Query) incident.Report {
	t.Helper()
	resp, b := e.do(t, "POST", "/api/admin/incident", q)
	var r incident.Report
	if err := json.Unmarshal(b, &r); resp.StatusCode != 200 || err != nil {
		t.Fatal(resp.StatusCode, string(b), err)
	}
	return r
}

func TestIncident(t *testing.T) {
	e := newEnv(t)
	e.admin(t)
	ann, bob := e.user(t, "ann@x.com"), e.user(t, "bob@x.com")
	plan, other := e.putFile(t, ann.ID, "Plan 2026.txt", []byte("the plan")), e.putFile(t, bob.ID, "other.txt", []byte("zz"))
	e.loginAs(t, "bob@x.com", "")
	otherShare, _ := e.recipShare(t, true, []uuid.UUID{other}, "leak@y.com", "else@y.com")
	e.loginAs(t, "ann@x.com", "")
	share, tok := e.recipShare(t, true, []uuid.UUID{plan}, "leak@y.com", "good@y.com")
	wantStatus(t, e, "POST", "/api/admin/incident", incident.Query{Person: "leak@y.com"}, 403, "")
	wantStatus(t, e, "POST", "/api/admin/incident/contain", map[string]any{"shares": []string{share}}, 403, "")
	e.recipVerify(t, tok, "leak@y.com")
	wantStatus(t, e, "GET", "/api/s/"+tok+"/files/"+plan.String()+"/content", nil, 200, "")

	e.loginAs(t, "adm@x.com", "")
	for _, q := range []incident.Query{{}, {Person: "a@x.com", IP: "1.1.1.1"}, {IP: "10.0.0.0/8"}, {File: "ab"}} {
		wantStatus(t, e, "POST", "/api/admin/incident", q, 400, "")
	}

	r := e.incident(t, incident.Query{Person: " Leak@Y.com "})
	if len(r.Shares) != 2 || len(r.Accounts) != 0 || len(r.Events) == 0 || r.Truncated {
		t.Fatalf("%+v", r)
	}
	r = e.incident(t, incident.Query{File: "plan 2026"})
	if len(r.Files) != 1 || r.Files[0].ID != plan || len(r.Shares) != 1 || r.Shares[0].ID.String() != share || !r.Shares[0].Active || r.Shares[0].OwnerEmail != "ann@x.com" {
		t.Fatalf("%+v", r)
	}
	if rc := r.Shares[0].Recipients; len(rc) != 2 || rc[0].Email != "good@y.com" || rc[0].DownloadedAt != nil || rc[1].DownloadedAt == nil {
		t.Fatalf("%+v", rc)
	}
	if len(r.Accounts) != 1 || r.Accounts[0].Email != "ann@x.com" || r.Accounts[0].Sessions != 1 {
		t.Fatalf("%+v", r.Accounts)
	}
	found := false
	for _, ev := range r.Events {
		found = found || ev.Action == audit.ActDownload && ev.Actor == "leak@y.com" && ev.File == "Plan 2026.txt"
	}
	if !found {
		t.Fatalf("%+v", r.Events)
	}
	if r = e.incident(t, incident.Query{File: plan.String()}); len(r.Files) != 1 {
		t.Fatalf("%+v", r.Files)
	}
	ip := r.Events[0].IP
	if r = e.incident(t, incident.Query{IP: ip}); len(r.Accounts) != 3 || len(r.Shares) != 2 {
		t.Fatalf("%+v", r)
	}
	if r = e.incident(t, incident.Query{IP: "192.0.2.1"}); len(r.Accounts)+len(r.Shares)+len(r.Events) != 0 {
		t.Fatalf("%+v", r)
	}
	if ev := e.auditActions(t, audit.ActIncidentLookup); len(ev) != 5 {
		t.Fatal(len(ev))
	}

	// take one person off everywhere: the others keep their access
	wantStatus(t, e, "POST", "/api/admin/incident/contain", map[string]any{"email": "LEAK@y.com"}, 204, "")
	if ev := e.auditActions(t, audit.ActShareRecipientRevoke); len(ev) != 2 {
		t.Fatal(len(ev))
	}
	wantStatus(t, e, "GET", "/api/s/"+tok+"/files/"+plan.String()+"/content", nil, 401, "")
	if r = e.incident(t, incident.Query{Person: "leak@y.com"}); len(r.Shares) != 2 || !r.Shares[0].Active {
		t.Fatalf("%+v", r.Shares)
	}

	// revoke one share and sign Ann out; an unknown id does not stop the rest
	in := map[string]any{"shares": []string{uuid.NewString(), share}, "accounts": []string{uuid.NewString(), ann.ID.String()}}
	for range 2 { // repeatable
		wantStatus(t, e, "POST", "/api/admin/incident/contain", in, 204, "")
	}
	r = e.incident(t, incident.Query{Person: "ann@x.com"})
	if len(r.Accounts) != 1 || r.Accounts[0].Sessions != 0 || len(r.Shares) != 1 || r.Shares[0].Active {
		t.Fatalf("%+v", r)
	}
	if r = e.incident(t, incident.Query{Person: "bob@x.com"}); r.Accounts[0].Sessions != 1 || r.Shares[0].ID.String() != otherShare || !r.Shares[0].Active {
		t.Fatalf("a bystander was cut off: %+v", r)
	}
	if ev := e.auditActions(t, audit.ActUserSignout); len(ev) != 2 || ev[0].Event.TargetID != ann.ID.String() {
		t.Fatalf("%+v", ev)
	}
	many := make([]uuid.UUID, maxContain+1)
	wantStatus(t, e, "POST", "/api/admin/incident/contain", map[string]any{"shares": many}, 400, "")
}
