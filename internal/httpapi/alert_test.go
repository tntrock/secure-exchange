package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
)

func TestAlertRoutes(t *testing.T) {
	e := newEnv(t)
	e.user(t, "a@x.com")
	id := uuid.NewString()
	e.exec(t, `INSERT INTO alerts (id, kind, subject, count) VALUES ($1, 'logins_ip', '10.0.0.1', 31)`, id)
	e.login(t, "a@x.com", pw)
	for _, x := range [][2]string{{"GET", "/api/admin/alerts"}, {"POST", "/api/admin/alerts/" + id + "/ack"}} {
		if resp, _ := e.do(t, x[0], x[1], nil); resp.StatusCode != 403 {
			t.Fatal("staff:", x, resp.StatusCode)
		}
	}
	e.adminLogin(t)
	if resp, b := e.do(t, "GET", "/api/admin/alerts", nil); resp.StatusCode != 200 || !strings.Contains(string(b), `"open":1`) || !strings.Contains(string(b), id) {
		t.Fatal(resp.StatusCode, string(b))
	}
	for path, want := range map[string]int{"nope": 404, uuid.NewString(): 404, id: 204} {
		if resp, _ := e.do(t, "POST", "/api/admin/alerts/"+path+"/ack", nil); resp.StatusCode != want {
			t.Error(path, resp.StatusCode)
		}
	}
	if ev := e.auditOne(t, audit.ActAlertAck); ev.TargetID != id {
		t.Fatalf("%+v", ev)
	}
	if _, b := e.do(t, "GET", "/api/admin/alerts", nil); !strings.Contains(string(b), `"open":0`) || strings.Contains(string(b), id) {
		t.Fatal(string(b))
	}
	if _, b := e.do(t, "GET", "/api/admin/alerts?all=1", nil); !strings.Contains(string(b), id) {
		t.Fatal(string(b))
	}
	if _, err := e.pool.Exec(context.Background(), `ALTER TABLE alerts RENAME TO alerts_broken`); err != nil {
		t.Fatal(err)
	}
	if resp, _ := e.do(t, "GET", "/api/admin/alerts", nil); resp.StatusCode != 500 {
		t.Fatal(resp.StatusCode)
	}
	if resp, _ := e.do(t, "POST", "/api/admin/alerts/"+id+"/ack", nil); resp.StatusCode != 500 {
		t.Fatal(resp.StatusCode)
	}
}
