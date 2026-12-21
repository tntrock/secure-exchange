package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/tntrock/secure-exchange/internal/apitoken"
	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
)

// withToken serves cookie sessions through session as before, and requests with "Authorization: Bearer" through
// next when the token carries scope. Only routes wrapped here accept tokens at all; every other route keeps
// answering 401 to them.
func (s *server) withToken(scope string, session http.Handler, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, secret, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			session.ServeHTTP(w, r)
			return
		}
		t, u, err := s.tokenUser(r, strings.TrimSpace(secret))
		if err != nil {
			slog.Error("api token", "err", err)
			writeJSON(w, http.StatusInternalServerError, errBody("internal"))
			return
		}
		if t == nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
			return
		}
		if !t.Allows(scope) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing_scope", "scope": scope})
			return
		}
		if err := s.Tokens.Used(r.Context(), t, s.ip(r)); err != nil {
			slog.Error("api token used", "err", err)
		}
		ctx := audit.WithToken(auth.WithUser(r.Context(), u), t.ID.String())
		next(w, r.WithContext(ctx))
	})
}

// userOrToken is requireUser that also takes an API token with scope.
func (s *server) userOrToken(scope string, next http.HandlerFunc) http.Handler {
	return s.withToken(scope, s.requireUser(next), next)
}

// tokenUser resolves secret to a usable token and its Active staff or admin user; a nil token means refused.
func (s *server) tokenUser(r *http.Request, secret string) (*apitoken.Token, *auth.User, error) {
	if s.Tokens == nil {
		return nil, nil, nil
	}
	ctx := r.Context()
	t, err := s.Tokens.Lookup(ctx, secret)
	if errors.Is(err, apitoken.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	u, err := s.Users.ByID(ctx, t.UserID)
	if err != nil {
		return nil, nil, err // the FK means the user exists
	}
	if ok, err := s.Tokens.Usable(ctx, t, u); err != nil || !ok {
		return nil, nil, err
	}
	switch u.AuthSource {
	case "ldap":
		u = s.recheck(r, credential{
			claim: func(ctx context.Context, every time.Duration) (bool, error) {
				return s.Tokens.ClaimCheck(ctx, t, every)
			},
			end: func(reason string, all bool) {
				if all { // gone from the directory: sessions and tokens go too
					s.endSession(r, "", u, reason, true)
					return
				}
				// the directory did not answer: refuse now, ask again next time; scripts keep their token
				if err := s.Tokens.Unclaim(context.WithoutCancel(ctx), t); err != nil {
					slog.Error("api token recheck", "err", err)
				}
			},
		}, u)
	case "oidc":
		if s.OIDC == nil {
			return nil, nil, nil
		}
	}
	if u == nil || !u.Active(time.Now()) || u.Role != "staff" && u.Role != "admin" {
		return nil, nil, nil
	}
	return t, u, nil
}

func tokenJSON(t *apitoken.Token) map[string]any {
	return map[string]any{"id": t.ID, "name": t.Name, "scopes": t.Scopes, "created_at": ts(&t.CreatedAt), "expires_at": ts(&t.ExpiresAt),
		"expired": !t.ExpiresAt.After(time.Now()), "last_used_at": ts(t.LastUsedAt), "last_ip": t.LastIP}
}

func (s *server) listTokens(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	limit, err := s.Tokens.MaxDays(r.Context(), u)
	if err != nil {
		tokenErr(w, err)
		return
	}
	list, err := s.Tokens.List(r.Context(), u)
	if err != nil {
		tokenErr(w, err)
		return
	}
	out := make([]map[string]any, len(list))
	for i := range list {
		out[i] = tokenJSON(&list[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"max_days": limit, "scopes": apitoken.Scopes, "tokens": out})
}

func (s *server) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
		Days   int      `json:"days"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	u := auth.UserFrom(r.Context())
	secret, t, err := s.Tokens.Create(r.Context(), u, in.Name, in.Scopes, in.Days)
	if err != nil {
		tokenErr(w, err)
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActTokenCreate, TargetType: "token", TargetID: t.ID.String(), Result: "ok",
		Detail: map[string]any{"name": t.Name, "scopes": t.Scopes, "expires_at": ts(&t.ExpiresAt)}})
	m := tokenJSON(t)
	m["token"] = secret // the only time it is ever shown
	writeJSON(w, http.StatusCreated, m)
}

func (s *server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Tokens.Delete(r.Context(), u.ID, id); err != nil {
		tokenErr(w, err)
		return
	}
	s.record(r, audit.Event{ActorID: u.ID.String(), Action: audit.ActTokenDelete, TargetType: "token", TargetID: id.String(), Result: "ok"})
	w.WriteHeader(http.StatusNoContent)
}

func tokenErr(w http.ResponseWriter, err error) {
	var ve *apitoken.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "validation", "field": ve.Field, "code": ve.Code})
	case errors.Is(err, apitoken.ErrOff):
		writeJSON(w, http.StatusForbidden, errBody("tokens_off"))
	case errors.Is(err, apitoken.ErrTooMany):
		writeJSON(w, http.StatusConflict, errBody("too_many_tokens"))
	case errors.Is(err, apitoken.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
	default:
		slog.Error("api tokens", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
	}
}
