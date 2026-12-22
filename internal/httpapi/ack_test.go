package httpapi

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
)

func TestAckGate(t *testing.T) {
	e := newEnv(t)
	e.admin(t)
	ann := e.user(t, "ann@x.com")
	e.user(t, "bob@x.com")
	secret := e.mkVendor(t, "ven@v.com")
	f := e.putFile(t, ann.ID, "=plan.txt", []byte("the plan"))
	e.loginAs(t, "ann@x.com", "")
	resp, b := e.do(t, "POST", "/api/shares", map[string]any{"file_ids": []uuid.UUID{f}, "emails": []string{"r@y.com"}, "vendor_ids": []uuid.UUID{e.vendorID(t, "ven@v.com")},
		"allow_download": true, "expires_at": time.Now().Add(48 * time.Hour).Format(time.RFC3339), "ack_text": "Keep it secret"})
	var sh struct {
		ID      string `json:"id"`
		AckText string `json:"ack_text"`
	}
	if json.Unmarshal(b, &sh) != nil || resp.StatusCode != 201 || sh.AckText != "Keep it secret" {
		t.Fatal(resp.StatusCode, string(b))
	}
	tok := shareLinkRE.FindStringSubmatch(e.lastMail(t, "r@y.com").Body)[1]
	csvPath := "/api/shares/" + sh.ID + "/acks.csv"

	// base is the share as the signed-in recipient or vendor reaches it, list the address of its file list
	try := func(base, list string) {
		t.Helper()
		_, b := e.get(t, list)
		if s := string(b); !strings.Contains(s, `"ack_text":"Keep it secret"`) || strings.Contains(s, "plan.txt") {
			t.Fatal(s)
		}
		file := base + "/files/" + f.String()
		for _, p := range []string{"/content", "/preview", "/preview/pages/1", "/preview/video.m3u8", "/preview/segments/0"} {
			wantStatus(t, e, "GET", file+p, nil, 403, `{"error":"ack_required"}`+"\n")
		}
		for range 2 {
			if resp, b := e.do(t, "POST", base+"/ack", nil); resp.StatusCode != 200 || !strings.Contains(string(b), "plan.txt") || strings.Contains(string(b), "ack_text") {
				t.Fatal(resp.StatusCode, string(b))
			}
		}
		wantStatus(t, e, "GET", file+"/content", nil, 200, "the plan")
	}
	wantStatus(t, e, "POST", "/api/s/"+tok+"/ack", nil, 401, "")
	e.recipVerify(t, tok, "r@y.com")
	try("/api/s/"+tok, "/api/s/"+tok+"/files")
	rows := func(path string) [][]string {
		t.Helper()
		resp, b := e.get(t, path)
		out, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\xef\xbb\xbf"))).ReadAll()
		if resp.StatusCode != 200 || err != nil {
			t.Fatal(resp.StatusCode, err)
		}
		return out
	}
	if r := rows(csvPath); len(r) != 3 || r[1][0] != "r@y.com" || r[1][1] == "" || r[1][2] == "" || r[1][4] != "'=plan.txt" || r[1][5] != "Keep it secret" || r[2][1] != "" {
		t.Fatalf("%q", r)
	}

	e.loginAs(t, "ven@v.com", secret)
	try("/api/vendor/shares/"+sh.ID, "/api/vendor/shares/"+sh.ID)
	wantStatus(t, e, "GET", csvPath, nil, 403, "")
	if ev := e.auditActions(t, audit.ActShareAck); len(ev) != 2 || ev[0].Event.ActorType != "vendor" || ev[1].Event.ActorType != "recipient" || ev[0].Event.TargetID != sh.ID {
		t.Fatalf("%+v", ev)
	}

	e.loginAs(t, "bob@x.com", "")
	wantStatus(t, e, "GET", csvPath, nil, 404, "")
	wantStatus(t, e, "GET", "/api/admin"+strings.TrimPrefix(csvPath, "/api"), nil, 403, "")
	e.loginAs(t, "adm@x.com", "")
	if r := rows("/api/admin" + strings.TrimPrefix(csvPath, "/api")); r[2][1] == "" {
		t.Fatalf("%q", r)
	}
}
