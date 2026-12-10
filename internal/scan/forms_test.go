package scan

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

// formFile turns a pending file into a form attachment on a submitted response of a new form.
func (e *env) formFile(t *testing.T, plain []byte) (fileID, formID uuid.UUID) {
	t.Helper()
	fileID, formID = e.file(t, plain), uuid.New()
	rid, qid := uuid.New(), uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO forms (id, owner_id, token_hash, token_sealed, title, mode, fields, expires_at, max_responses)
			VALUES ($1,$2,'\x02','\x02','T','listed','[]', now() + interval '1 day', 5)`, []any{formID, e.owner}},
		{`INSERT INTO form_respondents (id, form_id, email) VALUES ($1,$2,'resp@example.org')`, []any{qid, formID}},
		{`INSERT INTO form_responses (id, form_id, respondent_id, status, ip, user_agent) VALUES ($1,$2,$3,'submitted','','')`, []any{rid, formID, qid}},
		{`UPDATE files SET request_id = NULL, uploader_id = NULL, form_response_id = $2, form_field = 'f_x' WHERE id = $1`, []any{fileID, rid}},
	} {
		if _, err := e.pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	return fileID, formID
}

func TestScanFormAttachmentCleanSendsNoMail(t *testing.T) {
	f := newFakeClamd(t, "stream: OK")
	e := newEnv(t, f.addr)
	id, _ := e.formFile(t, []byte("hello"))
	e.run(t)
	if s, _ := e.status(t, id); s != "clean" {
		t.Fatal(s)
	}
	if to, _ := e.mails(t); len(to) != 0 { // the response notice already covers it
		t.Fatal(to)
	}
}

func TestScanFormAttachmentInfectedLinksTheForm(t *testing.T) {
	f := newFakeClamd(t, "stream: Eicar FOUND")
	e := newEnv(t, f.addr)
	id, formID := e.formFile(t, []byte("evil"))
	e.run(t)
	if s, _ := e.status(t, id); s != "infected" {
		t.Fatal(s)
	}
	to, bodies := e.mails(t)
	if len(to) != 1 || !strings.Contains(bodies[0], "https://sx.example/forms/"+formID.String()) || !strings.Contains(bodies[0], "resp@example.org") {
		t.Fatal(to, bodies)
	}
}
