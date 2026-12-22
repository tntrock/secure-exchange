package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/tntrock/secure-exchange/internal/auth"
)

// sendReport mails the calling administrator the figures of this month so far.
func (s *server) sendReport(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if !s.accountLimit.allow("report:" + u.ID.String()) {
		tooMany(w)
		return
	}
	if err := s.Reports.SendTo(r.Context(), u.Email); err != nil {
		slog.Error("report", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
