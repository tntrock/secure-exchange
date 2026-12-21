package httpapi

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/tntrock/secure-exchange/internal/alert"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
)

// listAlerts answers the open alerts (?all=1: dealt-with ones too) and the open count the menu shows.
func (s *server) listAlerts(w http.ResponseWriter, r *http.Request) {
	list, open, err := s.Alerts.List(r.Context(), r.URL.Query().Get("all") == "1")
	if err != nil {
		slog.Error("alerts", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	out := make([]map[string]any, len(list))
	for i := range list {
		a := &list[i]
		out[i] = map[string]any{"id": a.ID, "kind": a.Kind, "subject": a.Subject, "label": a.Label, "ip": a.IP, "count": a.Count,
			"created_at": ts(&a.CreatedAt), "last_at": ts(&a.LastAt), "acked_at": ts(a.AckedAt), "acked_by": a.AckedBy}
	}
	writeJSON(w, http.StatusOK, map[string]any{"open": open, "alerts": out})
}

func (s *server) ackAlert(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	err := s.Alerts.Ack(r.Context(), id, u.ID)
	if errors.Is(err, alert.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	if err != nil {
		slog.Error("alerts", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActAlertAck, TargetType: "alert", TargetID: id.String(), Result: "ok"})
	w.WriteHeader(http.StatusNoContent)
}
