package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/tntrock/secure-exchange/internal/audit"
)

func TestHandoverEndpoints(t *testing.T) {
	e := newEnv(t)
	e.admin(t)
	ann, bob := e.user(t, "ann@x.com"), e.user(t, "bob@x.com")
	file := e.putFile(t, ann.ID, "plan.txt", []byte("the plan")).String()
	base := "/api/admin/users/" + ann.ID.String()
	body := map[string]string{"to": bob.ID.String()}

	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", base+"/holdings", nil, 403, "")
	wantStatus(t, e, "POST", base+"/handover", body, 403, "")
	wantStatus(t, e, "GET", "/api/files/"+file+"/content", nil, 404, "")

	e.loginAs(t, "adm@x.com", "")
	wantStatus(t, e, "POST", base+"/handover", body, 409, "")
	wantStatus(t, e, "POST", base+"/disable", nil, 204, "")
	_, b := e.do(t, "GET", base+"/holdings", nil)
	var h map[string]int64
	if err := json.Unmarshal(b, &h); err != nil || h["files"] != 1 || h["bytes"] != 8 {
		t.Fatal(string(b), err)
	}
	wantStatus(t, e, "POST", base+"/handover", map[string]string{"to": ann.ID.String()}, 422, "")
	wantStatus(t, e, "POST", base+"/handover", body, 204, "")
	ev := e.auditActions(t, audit.ActUserHandover)
	if len(ev) != 1 || ev[0].Event.TargetID != ann.ID.String() || ev[0].Event.Detail["to"] != bob.ID.String() {
		t.Fatalf("%+v", ev)
	}

	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", "/api/files/"+file+"/content", nil, 200, "the plan")
}
