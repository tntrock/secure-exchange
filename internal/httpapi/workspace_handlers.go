package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/share"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

func workspaceErr(w http.ResponseWriter, err error) {
	var ve *workspace.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "validation", "field": ve.Field, "code": ve.Code})
	case errors.Is(err, workspace.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
	case errors.Is(err, workspace.ErrForbidden):
		writeJSON(w, http.StatusForbidden, errBody("forbidden"))
	case errors.Is(err, workspace.ErrEnded):
		writeJSON(w, http.StatusGone, errBody("ended"))
	case errors.Is(err, workspace.ErrBlocked):
		writeJSON(w, http.StatusForbidden, errBody("domain_blocked"))
	default:
		if !errors.Is(err, context.Canceled) {
			slog.Error("workspace", "err", err)
		}
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
	}
}

// requireSpaceUser admits every signed-in account. Vendors also have to come from an allowed external address:
// the gate in external goes by path, and staff use the same paths here.
func (s *server) requireSpaceUser(next http.HandlerFunc) http.Handler {
	return s.requireAccount(func(w http.ResponseWriter, r *http.Request) {
		if auth.UserFrom(r.Context()).Role == "vendor" {
			rl, err := s.Rules.Get(r.Context())
			if err != nil {
				workspaceErr(w, err)
				return
			}
			if !rl.IPAllowed(s.addr(r)) {
				writeJSON(w, http.StatusForbidden, errBody("ip_denied"))
				return
			}
		}
		next(w, r)
	})
}

// requireMember needs a signed-in member of space {ws}, looked up again on every request.
func (s *server) requireMember(next func(http.ResponseWriter, *http.Request, *workspace.Access)) http.Handler {
	return s.requireSpaceUser(func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "ws")
		if !ok {
			return
		}
		a, err := s.Workspaces.Open(r.Context(), auth.UserFrom(r.Context()), id)
		if err != nil {
			workspaceErr(w, err)
			return
		}
		next(w, r, a)
	})
}

func actorType(u *auth.User) string {
	if u.Role == "vendor" {
		return "vendor"
	}
	return "user"
}

func (s *server) recordSpace(r *http.Request, id uuid.UUID, action string, detail map[string]any) {
	u := auth.UserFrom(r.Context())
	s.record(r, audit.Event{ActorType: actorType(u), ActorID: u.ID.String(), Action: action, TargetType: "workspace", TargetID: id.String(), Result: "ok", Detail: detail})
}

func (s *server) recordSpaceFile(r *http.Request, a *workspace.Access, action string, file uuid.UUID, detail map[string]any) {
	detail["workspace_id"] = a.ID.String()
	s.record(r, audit.Event{ActorType: actorType(a.User), ActorID: a.User.ID.String(), Action: action, TargetType: "file", TargetID: file.String(), Result: "ok", Detail: detail})
}

func (s *server) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	rl, err := s.Rules.Get(r.Context())
	if err != nil {
		workspaceErr(w, err)
		return
	}
	list := []workspace.Workspace{}
	if u.Role != "vendor" || rl.DomainAllowed(u.Email) {
		if list, err = s.Workspaces.List(r.Context(), u); err != nil {
			workspaceErr(w, err)
			return
		}
	}
	out := map[string]any{"workspaces": list, "can_create": workspace.CanCreate(rl, u)}
	if u.Role != "vendor" {
		out["max_days"] = rl.WorkspaceMaxDays
	}
	writeJSON(w, http.StatusOK, out)
}

type workspaceBody struct {
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	AllowDownload bool      `json:"allow_download"`
	Watermark     bool      `json:"watermark"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func (b workspaceBody) detail() map[string]any {
	return map[string]any{"name": b.Name, "allow_download": b.AllowDownload, "watermark": b.Watermark, "expires_at": ts(&b.ExpiresAt)}
}

func (s *server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var in workspaceBody
	if !readJSONMax(w, r, &in, 16<<10) {
		return
	}
	id, err := s.Workspaces.Create(r.Context(), auth.UserFrom(r.Context()), workspace.Input(in))
	if err != nil {
		workspaceErr(w, err)
		return
	}
	s.recordSpace(r, id, audit.ActWorkspaceCreate, in.detail())
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *server) getWorkspace(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	members, err := s.Workspaces.Members(r.Context(), a)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspace": a.Workspace, "members": members, "me": a.User.ID,
		"can_write": a.CanWrite(), "can_manage": a.CanManage(), "can_download": a.Download, "marked": a.Marked})
}

func (s *server) updateWorkspace(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	var in workspaceBody
	if !readJSONMax(w, r, &in, 16<<10) {
		return
	}
	if err := s.Workspaces.Update(r.Context(), a, workspace.Input(in)); err != nil {
		workspaceErr(w, err)
		return
	}
	s.recordSpace(r, a.ID, audit.ActWorkspaceUpdate, in.detail())
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) endWorkspace(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	if err := s.Workspaces.End(r.Context(), a); err != nil {
		workspaceErr(w, err)
		return
	}
	s.recordSpace(r, a.ID, audit.ActWorkspaceEnd, map[string]any{"name": a.Name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) deleteWorkspace(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	keys, err := s.Workspaces.Close(r.Context(), a)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	s.removeBlobs(r.Context(), keys)
	for id := range keys {
		s.recordSpaceFile(r, a, audit.ActDelete, id, map[string]any{})
	}
	s.recordSpace(r, a.ID, audit.ActWorkspaceDelete, map[string]any{"name": a.Name, "files": len(keys)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) setSpaceNotify(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	var in struct{ On bool }
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.Workspaces.SetNotify(r.Context(), a, in.On); err != nil {
		workspaceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) adminListWorkspaces(w http.ResponseWriter, r *http.Request) {
	list, err := s.Workspaces.All(r.Context())
	if err != nil {
		workspaceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *server) adminEndWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	ended, err := s.Workspaces.AdminEnd(r.Context(), id)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	if ended {
		s.recordSpace(r, id, audit.ActWorkspaceEnd, map[string]any{"admin": true})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) setMember(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	var in struct{ Email, Role string }
	if !readJSON(w, r, &in) {
		return
	}
	user, err := s.Workspaces.SetMember(r.Context(), a, in.Email, in.Role)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	s.recordSpace(r, a.ID, audit.ActWorkspaceMember, map[string]any{"user_id": user, "role": in.Role})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) removeMember(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	user, ok := pathUUID(w, r, "user")
	if !ok {
		return
	}
	if err := s.Workspaces.RemoveMember(r.Context(), a, user); err != nil {
		workspaceErr(w, err)
		return
	}
	s.recordSpace(r, a.ID, audit.ActWorkspaceMemberRemove, map[string]any{"user_id": user})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) listSpaceFiles(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	files, err := s.Workspaces.Files(r.Context(), a)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *server) listSpaceVersions(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	id, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	files, err := s.Workspaces.Versions(r.Context(), a, id)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *server) replaceSpaceFile(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	id, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	var in struct {
		With uuid.UUID `json:"with"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if ok, err := s.Workspaces.CanReplace(r.Context(), a, in.With); err != nil || !ok {
		if err == nil {
			err = workspace.ErrForbidden
		}
		workspaceErr(w, err)
		return
	}
	done, err := s.Shares.Replace(r.Context(), a.OwnerID, &a.ID, id, in.With)
	if errors.Is(err, share.ErrNotCurrent) {
		writeJSON(w, http.StatusConflict, errBody("not_current"))
		return
	}
	if err != nil {
		shareErr(w, err)
		return
	}
	s.recordSpaceFile(r, a, audit.ActFileReplace, id, map[string]any{"new_file_id": in.With, "version": done.Version})
	writeJSON(w, http.StatusOK, map[string]any{"version": done.Version, "shares": 0})
}

func (s *server) tagSpaceFile(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	id, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	var in struct{ Tags []string }
	if !readJSON(w, r, &in) {
		return
	}
	tags, err := s.Workspaces.SetTags(r.Context(), a, id, in.Tags)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": tags})
}

func (s *server) deleteSpaceFile(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	id, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	keys, err := s.Workspaces.Delete(r.Context(), a, id)
	if err != nil {
		workspaceErr(w, err)
		return
	}
	s.removeBlobs(r.Context(), keys)
	for id := range keys {
		s.recordSpaceFile(r, a, audit.ActDelete, id, map[string]any{})
	}
	w.WriteHeader(http.StatusNoContent)
}

// spaceGrant is a's access to the files of its space.
func (s *server) spaceGrant(r *http.Request, a *workspace.Access) *grant {
	c, _ := r.Cookie(cookieName) // requireMember admitted it
	return &grant{files: a.Granted(), source: a.ID, detail: "workspace_id",
		email: a.User.Email, actorType: actorType(a.User), actorID: a.User.ID.String(),
		allowDownload: a.Download, watermark: a.Marked,
		who: preview.Who{Workspace: &a.ID, User: &a.User.ID}, sessionHash: a.ViewKey(auth.TokenHash(c.Value))}
}

func (s *server) downloadSpaceFile(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	s.grantedDownload(w, r, s.spaceGrant(r, a))
}

// uploadToSpace passes tus requests for space {ws} on, for as long as the caller may add files to it.
func (s *server) uploadToSpace(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
	if !a.CanWrite() {
		writeJSON(w, http.StatusForbidden, errBody("forbidden"))
		return
	}
	s.Uploads.ServeHTTP(w, r.WithContext(workspace.WithAccess(r.Context(), a)))
}
