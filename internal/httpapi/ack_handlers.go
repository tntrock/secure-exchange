package httpapi

import (
	"encoding/csv"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
)

// acked refuses a recipient who still has to agree to the share's text. requireRecipient and requireVendorShare
// put it in front of everything; only the file list (which then names no file) and acknowledge go without.
func acked(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if accessFrom(r.Context()).NeedsAck {
			writeJSON(w, http.StatusForbidden, errBody("ack_required"))
			return
		}
		next(w, r)
	}
}

func (s *server) requireRecipient(next http.HandlerFunc) http.Handler {
	return s.recipientSession(acked(next))
}

func (s *server) requireVendorShare(next http.HandlerFunc) http.Handler {
	return s.vendorShareSession(acked(next))
}

// acknowledge records the recipient's agreement and answers with the file list.
func (s *server) acknowledge(w http.ResponseWriter, r *http.Request) {
	a := accessFrom(r.Context())
	added, err := s.Shares.Acknowledge(r.Context(), a, s.ip(r), UserAgent(r))
	if err != nil {
		recipientErr(w, err)
		return
	}
	if added {
		ev := audit.Event{ActorType: "recipient", ActorID: a.Recipient.ID.String(), Action: audit.ActShareAck, TargetType: "share", TargetID: a.Share.ID.String(), Result: "ok"}
		if a.Recipient.VendorID != nil {
			ev.ActorType, ev.ActorID = "vendor", a.Recipient.VendorID.String()
		}
		s.record(r, ev)
	}
	s.listRecipientFiles(w, r)
}

// exportAcks downloads who agreed to the share's text, when and from where.
func (s *server) exportAcks(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "id")
		if !ok {
			return
		}
		u := auth.UserFrom(r.Context())
		get := s.Shares.AdminGet
		if !admin {
			get = s.ownShare(u.ID)
		}
		sh, err := get(r.Context(), id)
		if err != nil {
			shareErr(w, err)
			return
		}
		rows, err := s.Shares.Acks(r.Context(), id)
		if err != nil {
			slog.Error("acks", "err", err)
			shareErr(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="acknowledgements-`+id.String()+`.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "\xef\xbb\xbf") // makes Excel read the file as UTF-8
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"recipient", "confirmed_at", "ip", "user_agent", "files", "text"})
		for _, k := range rows {
			at := ""
			if k.At != nil {
				at = k.At.UTC().Format(time.RFC3339)
			}
			_ = cw.Write([]string{csvCell(k.Email), at, csvCell(k.IP), csvCell(k.UserAgent), csvCell(strings.Join(k.Files, "; ")), csvCell(sh.AckText)})
		}
		cw.Flush() // a client that left has nothing more to be told
	}
}
