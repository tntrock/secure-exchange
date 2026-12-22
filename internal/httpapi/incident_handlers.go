package httpapi

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/account"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/incident"
	"github.com/tntrock/secure-exchange/internal/share"
)

// maxContain caps the shares and accounts of one containment.
const maxContain = 200

// incidentLookup reports what a person, file or IP address touched. The query is a body, not a URL, so
// addresses stay out of access logs.
func (s *server) incidentLookup(w http.ResponseWriter, r *http.Request) {
	var q incident.Query
	if !readJSON(w, r, &q) {
		return
	}
	kind, value, err := q.Kind()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad_query"))
		return
	}
	rep, err := incident.Find(r.Context(), s.Pool, q)
	if err != nil {
		slog.Error("incident lookup", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	s.record(r, audit.Event{ActorID: auth.UserFrom(r.Context()).ID.String(), Action: audit.ActIncidentLookup,
		TargetType: "incident", Result: "ok", Detail: map[string]any{"by": kind, "query": value}})
	writeJSON(w, http.StatusOK, rep)
}

// incidentContain revokes shares, ends shared spaces, takes one address off every share and out of every space, and
// signs accounts out. Every step is
// idempotent, so after an error the same request can be sent again. Unknown ids are skipped: gone is contained.
func (s *server) incidentContain(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Shares   []uuid.UUID `json:"shares"`
		Accounts []uuid.UUID `json:"accounts"`
		Spaces   []uuid.UUID `json:"workspaces"`
		Email    string      `json:"email"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if len(in.Shares) > maxContain || len(in.Accounts) > maxContain || len(in.Spaces) > maxContain {
		writeJSON(w, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	u, ctx := auth.UserFrom(r.Context()), r.Context()
	fail := func(err error) {
		slog.Error("incident contain", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
	}
	for _, id := range in.Shares {
		sh, err := s.Shares.AdminGet(ctx, id)
		if errors.Is(err, share.ErrNotFound) {
			continue
		}
		if err == nil {
			err = s.Shares.AdminRevoke(ctx, id)
		}
		if err != nil {
			fail(err)
			return
		}
		s.record(r, s.shareEvent(u, audit.ActShareRevoke, id, map[string]any{"owner_id": sh.OwnerID, "admin": true, "incident": true}))
	}
	for _, id := range in.Spaces {
		ended, err := s.Workspaces.AdminEnd(ctx, id)
		if err != nil {
			fail(err)
			return
		}
		if ended {
			s.recordSpace(r, id, audit.ActWorkspaceEnd, map[string]any{"admin": true, "incident": true})
		}
	}
	if in.Email != "" {
		ids, err := s.Shares.RevokeEmail(ctx, in.Email)
		if err != nil {
			fail(err)
			return
		}
		for _, id := range ids {
			s.record(r, s.shareEvent(u, audit.ActShareRecipientRevoke, id, map[string]any{"email": in.Email, "admin": true, "incident": true}))
		}
		if ids, err = s.Workspaces.RemoveEverywhere(ctx, in.Email); err != nil {
			fail(err)
			return
		}
		for _, id := range ids {
			s.recordSpace(r, id, audit.ActWorkspaceMemberRemove, map[string]any{"email": in.Email, "admin": true, "incident": true})
		}
	}
	for _, id := range in.Accounts {
		err := s.Accounts.SignOut(ctx, id)
		if errors.Is(err, account.ErrNotFound) {
			continue
		}
		if err != nil {
			fail(err)
			return
		}
		ev := vendorEvent(u, audit.ActUserSignout, id)
		ev.Detail = map[string]any{"incident": true}
		s.record(r, ev)
	}
	w.WriteHeader(http.StatusNoContent)
}
