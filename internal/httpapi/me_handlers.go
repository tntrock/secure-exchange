package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/tntrock/secure-exchange/internal/account"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
)

func (s *server) getNotifyPrefs(w http.ResponseWriter, r *http.Request) {
	p, err := s.Users.NotifyPrefs(r.Context(), auth.UserFrom(r.Context()).ID)
	if err != nil {
		slog.Error("notify prefs", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *server) setNotifyPrefs(w http.ResponseWriter, r *http.Request) {
	var raw struct { // pointers: a missing field must be told from false
		FirstOpen *bool `json:"first_open"`
		Download  *bool `json:"download"`
		Upload    *bool `json:"upload"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&raw); err != nil || raw.FirstOpen == nil || raw.Download == nil || raw.Upload == nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	u := auth.UserFrom(r.Context())
	p := auth.NotifyPrefs{FirstOpen: *raw.FirstOpen, Download: *raw.Download, Upload: *raw.Upload}
	if err := s.Users.SetNotifyPrefs(r.Context(), u.ID, p); err != nil {
		slog.Error("notify prefs", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActNotifyPrefs, TargetType: "user", TargetID: u.ID.String(), Result: "ok",
		Detail: map[string]any{"first_open": p.FirstOpen, "download": p.Download, "upload": p.Upload}})
	w.WriteHeader(http.StatusNoContent)
}

// changePassword lets a local account of any role replace its own password.
func (s *server) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, Password string }
	if !readJSON(w, r, &in) {
		return
	}
	u := auth.UserFrom(r.Context())
	if u.Role == "vendor" { // the same networks as for signing in
		rl, err := s.Rules.Get(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, errBody("internal"))
			return
		}
		if !rl.IPAllowed(s.addr(r)) {
			writeJSON(w, http.StatusForbidden, errBody("ip_denied"))
			return
		}
	}
	if !s.accountLimit.allow("password:" + u.ID.String()) { // a borrowed session must not guess the password
		tooMany(w)
		return
	}
	token, _, _ := s.session(r)
	err := s.Accounts.ChangePassword(r.Context(), u, token, in.Current, in.Password)
	if errors.Is(err, account.ErrBadPassword) {
		s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActUserPassword, TargetType: "user", TargetID: u.ID.String(), Result: "fail"})
	}
	if err != nil {
		accountErr(w, err)
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActUserPassword, TargetType: "user", TargetID: u.ID.String(), Result: "ok"})
	w.WriteHeader(http.StatusNoContent)
}
