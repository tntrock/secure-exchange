package share

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAcknowledge(t *testing.T) {
	e, ctx := setup(t), context.Background()
	sh, tok := e.newShare(t, func(in *CreateInput) { in.AckText = "  NDA  " }, "b@y.com", "c@y.com")
	if sh.AckText != "NDA" {
		t.Fatalf("%q", sh.AckText)
	}
	sess, a, err := e.svc.VerifyCode(ctx, tok, "b@y.com", e.code(t, tok, "b@y.com"), ip1, "ua")
	if err != nil || !a.NeedsAck {
		t.Fatal(a, err)
	}
	auth := func() *Access {
		t.Helper()
		a, err := e.svc.Authorize(ctx, sess, ip1)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a = auth()
	for _, want := range []bool{true, false} { // the second click adds nothing
		if added, err := e.svc.Acknowledge(ctx, a, "192.0.2.1", "ua"); err != nil || added != want || a.NeedsAck {
			t.Fatal(added, err)
		}
	}
	if auth().NeedsAck {
		t.Fatal("asked again")
	}

	// a file added later was not covered; taking one away needs nothing new
	extra := e.file(t, e.owner, false)
	if _, err := e.pool.Exec(ctx, `INSERT INTO share_files VALUES ($1, $2)`, sh.ID, extra); err != nil {
		t.Fatal(err)
	}
	a = auth()
	if !a.NeedsAck {
		t.Fatal("a new file slipped through")
	}
	if _, err := e.svc.Acknowledge(ctx, a, "192.0.2.9", "ua2"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `DELETE FROM share_files WHERE file_id = $1`, extra); err != nil {
		t.Fatal(err)
	}
	if auth().NeedsAck {
		t.Fatal("asked again after a removal")
	}

	acks, err := e.svc.Acks(ctx, sh.ID)
	if err != nil || len(acks) != 3 {
		t.Fatalf("%+v %v", acks, err)
	}
	if k := acks[1]; k.Email != "b@y.com" || k.At == nil || k.IP != "192.0.2.9" || k.UserAgent != "ua2" || len(k.Files) != 2 {
		t.Fatalf("%+v", k)
	}
	if k := acks[2]; k.Email != "c@y.com" || k.At != nil {
		t.Fatalf("%+v", k)
	}
	got, err := e.svc.Get(ctx, e.owner.ID, sh.ID)
	if err != nil || got.Recipients[0].AckedAt == nil || got.Recipients[1].AckedAt != nil {
		t.Fatalf("%+v %v", got, err)
	}

	in := e.input(t)
	in.Emails, in.AckText = []string{"b@y.com"}, strings.Repeat("字", maxMessage+1)
	var ve *ValidationError
	if _, err := e.svc.Create(ctx, e.owner, in); !errors.As(err, &ve) || ve.Field != "ack_text" {
		t.Fatal(err)
	}
	// a share without a text never asks
	_, tok = e.newShare(t, nil, "d@y.com")
	if _, a, err := e.svc.VerifyCode(ctx, tok, "d@y.com", e.code(t, tok, "d@y.com"), ip1, "ua"); err != nil || a.NeedsAck {
		t.Fatal(a, err)
	}
}
