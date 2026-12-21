package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/forms"
)

const (
	formCookieName = "sx_form"
	// maxFormBody caps a submission (spec §6.1); a definition from staff gets the same cap.
	maxFormBody = 256 << 10
)

func formErr(w http.ResponseWriter, err error) {
	var ve *forms.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "validation", "field": ve.Field, "code": ve.Code})
	case errors.Is(err, forms.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
	case errors.Is(err, forms.ErrGone):
		writeJSON(w, http.StatusGone, errBody("gone"))
	case errors.Is(err, forms.ErrFull):
		writeJSON(w, http.StatusGone, errBody("form_full"))
	case errors.Is(err, forms.ErrAlreadySent):
		writeJSON(w, http.StatusConflict, errBody("already_submitted"))
	case errors.Is(err, forms.ErrLocked):
		writeJSON(w, http.StatusConflict, errBody("fields_locked"))
	case errors.Is(err, forms.ErrPublicOff):
		writeJSON(w, http.StatusForbidden, errBody("public_forms_off"))
	case errors.Is(err, forms.ErrBadCode):
		writeJSON(w, http.StatusUnauthorized, errBody("invalid_code"))
	case errors.Is(err, forms.ErrUnauthorized):
		writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
	default:
		slog.Error("forms", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
	}
}

func formEvent(u *auth.User, action string, id uuid.UUID) audit.Event {
	return audit.Event{ActorID: u.ID.String(), Action: action, TargetType: "form", TargetID: id.String(), Result: "ok"}
}

// formIn is the body staff send to create or update a form.
type formIn struct {
	Title        string        `json:"title"`
	Description  string        `json:"description"`
	Mode         string        `json:"mode"`
	Emails       []string      `json:"emails"`
	Fields       []forms.Field `json:"fields"`
	ExpiresAt    time.Time     `json:"expires_at"`
	MaxResponses int           `json:"max_responses"`
	Notify       string        `json:"notify"`
}

func (in formIn) input() forms.Input {
	return forms.Input{Title: in.Title, Description: in.Description, Mode: in.Mode, Emails: in.Emails, Fields: in.Fields,
		ExpiresAt: in.ExpiresAt, MaxResponses: in.MaxResponses, Notify: in.Notify}
}

func formBase(f *forms.Form) map[string]any {
	return map[string]any{"id": f.ID, "title": f.Title, "mode": f.Mode, "created_at": ts(&f.CreatedAt), "expires_at": ts(&f.ExpiresAt),
		"closed": f.ClosedAt != nil, "expired": !f.ExpiresAt.After(time.Now()), "response_count": f.ResponseCount,
		"max_responses": f.MaxResponses, "respondent_count": f.RespondentCount}
}

func formDetail(f *forms.Form) map[string]any {
	m := formBase(f)
	m["url"], m["description"], m["fields"], m["notify"] = f.URL, f.Description, f.Fields, f.Notify
	m["updated_at"] = ts(&f.UpdatedAt)
	rs := make([]map[string]any, len(f.Respondents))
	for i, r := range f.Respondents {
		rs[i] = map[string]any{"id": r.ID, "email": r.Email, "first_opened_at": ts(r.FirstOpenedAt), "submitted_at": ts(r.SubmittedAt)}
	}
	m["respondents"] = rs
	return m
}

func (s *server) createForm(w http.ResponseWriter, r *http.Request) {
	var in formIn
	if !readJSONMax(w, r, &in, maxFormBody) {
		return
	}
	u := auth.UserFrom(r.Context())
	f, err := s.Forms.Create(r.Context(), u, in.input())
	if err != nil {
		formErr(w, err)
		return
	}
	s.record(r, formEvent(u, audit.ActFormCreate, f.ID))
	writeJSON(w, http.StatusCreated, formDetail(f))
}

func (s *server) updateForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in formIn
	if !readJSONMax(w, r, &in, maxFormBody) {
		return
	}
	u := auth.UserFrom(r.Context())
	f, err := s.Forms.Update(r.Context(), u, id, in.input())
	if err != nil {
		formErr(w, err)
		return
	}
	s.record(r, formEvent(u, audit.ActFormUpdate, f.ID))
	writeJSON(w, http.StatusOK, formDetail(f))
}

func (s *server) listForms(w http.ResponseWriter, r *http.Request) {
	fs, err := s.Forms.List(r.Context(), auth.UserFrom(r.Context()).ID)
	if err != nil {
		formErr(w, err)
		return
	}
	out := make([]map[string]any, len(fs))
	for i := range fs {
		out[i] = formBase(&fs[i])
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	f, err := s.Forms.Get(r.Context(), auth.UserFrom(r.Context()).ID, id)
	if err != nil {
		formErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, formDetail(f))
}

func (s *server) closeForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Forms.Close(r.Context(), u.ID, id); err != nil {
		formErr(w, err)
		return
	}
	s.record(r, formEvent(u, audit.ActFormClose, id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) deleteForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Forms.Delete(r.Context(), u.ID, id); err != nil {
		formErr(w, err)
		return
	}
	s.record(r, formEvent(u, audit.ActFormDelete, id))
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) copyForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	var in struct {
		Suffix string `json:"suffix"` // the page sends " (copy)" in the user's language
	}
	if !readJSON(w, r, &in) {
		return
	}
	u := auth.UserFrom(r.Context())
	f, err := s.Forms.Copy(r.Context(), u, id, Truncate(in.Suffix, 40))
	if err != nil {
		formErr(w, err)
		return
	}
	ev := formEvent(u, audit.ActFormCopy, f.ID)
	ev.Detail = map[string]any{"from": id.String()}
	s.record(r, ev)
	writeJSON(w, http.StatusCreated, formDetail(f))
}

func attachmentsJSON(as []forms.Attachment) []map[string]any {
	out := make([]map[string]any, len(as))
	for i, a := range as {
		out[i] = map[string]any{"id": a.ID, "field": a.Field, "name": a.Name, "size": a.Size, "scan_status": a.ScanStatus,
			"saved": a.Saved, "deleted": a.Deleted}
	}
	return out
}

// owner is the caller's id for staff routes and nil for admin routes.
func (s *server) formOwner(r *http.Request, admin bool) *uuid.UUID {
	if admin {
		return nil
	}
	id := auth.UserFrom(r.Context()).ID
	return &id
}

func (s *server) listResponses(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "id")
		if !ok {
			return
		}
		rs, err := s.Forms.Responses(r.Context(), id, s.formOwner(r, admin))
		if err != nil {
			formErr(w, err)
			return
		}
		out := make([]map[string]any, len(rs))
		for i, x := range rs {
			out[i] = map[string]any{"id": x.ID, "submitted_at": ts(&x.SubmittedAt), "respondent": x.Respondent, "ip": x.IP,
				"attachments": attachmentsJSON(x.Attachments)}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *server) getResponse(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "id")
		if !ok {
			return
		}
		rid, ok := pathUUID(w, r, "rid")
		if !ok {
			return
		}
		_, x, err := s.Forms.GetResponse(r.Context(), id, rid, s.formOwner(r, admin))
		if err != nil {
			formErr(w, err)
			return
		}
		ev := formEvent(auth.UserFrom(r.Context()), audit.ActFormResponseView, id)
		ev.Detail = map[string]any{"response_id": rid.String(), "admin": admin}
		s.record(r, ev)
		writeJSON(w, http.StatusOK, map[string]any{"id": x.ID, "submitted_at": ts(&x.SubmittedAt), "respondent": x.Respondent, "ip": x.IP,
			"answers": x.Answers, "attachments": attachmentsJSON(x.Attachments)})
	}
}

func (s *server) deleteResponse(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	rid, ok := pathUUID(w, r, "rid")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Forms.DeleteResponse(r.Context(), id, rid, &u.ID); err != nil {
		formErr(w, err)
		return
	}
	ev := formEvent(u, audit.ActFormResponseDelete, id)
	ev.Detail = map[string]any{"response_id": rid.String()}
	s.record(r, ev)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) saveFormFile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	rid, ok := pathUUID(w, r, "rid")
	if !ok {
		return
	}
	fid, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Forms.SaveAttachment(r.Context(), id, rid, fid, u.ID); err != nil {
		formErr(w, err)
		return
	}
	ev := formEvent(u, audit.ActFormFileSave, id)
	ev.Detail = map[string]any{"response_id": rid.String(), "file_id": fid.String()}
	s.record(r, ev)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) formSummary(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "id")
		if !ok {
			return
		}
		_, n, sums, err := s.Forms.Summary(r.Context(), id, s.formOwner(r, admin))
		if err != nil {
			formErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"responses": n, "fields": sums})
	}
}

func (s *server) exportForm(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := pathUUID(w, r, "id")
		if !ok {
			return
		}
		var buf bytes.Buffer // built in full first, so a failure is still a JSON error and not half a file
		_, n, err := s.Forms.Export(r.Context(), id, s.formOwner(r, admin), &buf)
		if err != nil {
			formErr(w, err)
			return
		}
		ev := formEvent(auth.UserFrom(r.Context()), audit.ActFormExport, id)
		ev.Detail = map[string]any{"responses": n, "admin": admin}
		s.record(r, ev)
		// the name is ours, never the title (no header injection)
		name := fmt.Sprintf("form-%s-%s.csv", id, time.Now().UTC().Format("20060102"))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		w.Write(buf.Bytes())
	}
}

func (s *server) adminListForms(w http.ResponseWriter, r *http.Request) {
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	fs, err := s.Forms.AdminList(r.Context(), Truncate(r.URL.Query().Get("q"), 200), offset)
	if err != nil {
		formErr(w, err)
		return
	}
	out := make([]map[string]any, len(fs))
	for i := range fs {
		out[i] = formBase(&fs[i])
		out[i]["owner_email"] = fs[i].OwnerEmail
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) adminGetForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	f, err := s.Forms.AdminGet(r.Context(), id)
	if err != nil {
		formErr(w, err)
		return
	}
	ev := formEvent(auth.UserFrom(r.Context()), audit.ActFormAdminView, id)
	ev.Detail = map[string]any{"owner_id": f.OwnerID.String(), "admin": true}
	s.record(r, ev)
	m := formDetail(f)
	m["owner_email"] = f.OwnerEmail
	writeJSON(w, http.StatusOK, m)
}

func (s *server) adminCloseForm(w http.ResponseWriter, r *http.Request) {
	id, ok := pathUUID(w, r, "id")
	if !ok {
		return
	}
	if err := s.Forms.AdminClose(r.Context(), id); err != nil {
		formErr(w, err)
		return
	}
	ev := formEvent(auth.UserFrom(r.Context()), audit.ActFormClose, id)
	ev.Detail = map[string]any{"admin": true}
	s.record(r, ev)
	w.WriteHeader(http.StatusNoContent)
}

// --- respondents (no staff login) ---

// formLanding is what the fill-in page needs before a session: the definition only (staff text, shown as plain text).
func (s *server) formLanding(w http.ResponseWriter, r *http.Request) {
	f, rl, err := s.Forms.Landing(r.Context(), r.PathValue("token"))
	if err != nil {
		formErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.formPublic(f, forms.FilesAllowed(f, rl), rl.UploadExts))
}

func (s *server) formPublic(f *forms.Form, filesOK bool, siteExts []string) map[string]any {
	fields := make([]map[string]any, len(f.Fields))
	for i, fd := range f.Fields {
		m := map[string]any{"id": fd.ID, "type": fd.Type, "label": fd.Label, "help": fd.Help, "required": fd.Required}
		switch fd.Type {
		case forms.TypeSingleChoice, forms.TypeMultiChoice:
			m["options"] = fd.Options
		case forms.TypeShortText, forms.TypeLongText:
			m["max_len"] = fd.MaxLen
		case forms.TypeNumber:
			m["min"], m["max"] = fd.Min, fd.Max
		case forms.TypeFile:
			exts, none := fd.AllowedExts(siteExts)
			m["max_files"], m["max_bytes"], m["exts"], m["disabled"] = fd.MaxFiles, fd.MaxBytes, exts, none || !filesOK
			if !filesOK {
				m["required"] = false
			}
		}
		fields[i] = m
	}
	return map[string]any{"title": f.Title, "description": f.Description, "mode": f.Mode, "owner_name": f.OwnerName,
		"expires_at": ts(&f.ExpiresAt), "fields": fields}
}

func (s *server) setFormCookie(w http.ResponseWriter, token, session string, f *forms.Form) {
	maxAge := min(int(time.Until(f.ExpiresAt).Seconds()), int((24 * time.Hour).Seconds()))
	http.SetCookie(w, &http.Cookie{Name: formCookieName, Value: session, Path: "/api/f/" + token, MaxAge: max(maxAge, 1),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func respondentLabel(a *forms.Access) string {
	if a.Respondent != nil {
		return a.Respondent.Email
	}
	return "public"
}

func (s *server) formCode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	token, email := r.PathValue("token"), recipientEmail(in.Email)
	if !s.codeLimit.allow(tokenKey(token) + email) {
		tooMany(w)
		return
	}
	f, _, err := s.Forms.Landing(r.Context(), token)
	if err != nil {
		formErr(w, err)
		return
	}
	sent, err := s.Forms.RequestCode(r.Context(), token, email)
	if err != nil {
		formErr(w, err)
		return
	}
	result := "ok"
	if !sent {
		result = "ignored"
	}
	s.record(r, audit.Event{ActorType: "respondent", ActorID: email, Action: audit.ActFormOTPRequest, TargetType: "form", TargetID: f.ID.String(), Result: result})
	writeJSON(w, http.StatusOK, map[string]bool{"sent": true})
}

func (s *server) formVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	token, email := r.PathValue("token"), recipientEmail(in.Email)
	f, _, err := s.Forms.Landing(r.Context(), token)
	if err != nil {
		formErr(w, err)
		return
	}
	session, a, err := s.Forms.VerifyCode(r.Context(), token, email, in.Code, s.addr(r), UserAgent(r))
	ev := audit.Event{ActorType: "respondent", ActorID: email, Action: audit.ActFormOTPVerify, TargetType: "form", TargetID: f.ID.String(), Result: "ok"}
	if errors.Is(err, forms.ErrBadCode) {
		ev.Result, ev.Detail = "fail", map[string]any{"reason": "invalid_code"}
	}
	if err == nil || ev.Result == "fail" {
		s.record(r, ev)
	}
	if err != nil {
		formErr(w, err)
		return
	}
	s.setFormCookie(w, token, session, a.Form)
	s.writeFormSession(w, r, a)
}

// formOpen starts an anonymous session on a public form.
func (s *server) formOpen(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	session, a, err := s.Forms.OpenPublic(r.Context(), token, s.addr(r), UserAgent(r))
	if err != nil {
		formErr(w, err)
		return
	}
	s.record(r, audit.Event{ActorType: "respondent", ActorID: "public", Action: audit.ActFormOpen, TargetType: "form", TargetID: a.Form.ID.String(), Result: "ok"})
	s.setFormCookie(w, token, session, a.Form)
	s.writeFormSession(w, r, a)
}

// writeFormSession answers with the session's state: already submitted (listed), and the draft's attachments.
func (s *server) writeFormSession(w http.ResponseWriter, r *http.Request, a *forms.Access) {
	files, err := s.Forms.DraftFiles(r.Context(), a)
	if err != nil {
		formErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"submitted": a.Submitted(), "listed": a.Respondent != nil,
		"files": attachmentsJSON(files)})
}

func (s *server) formSession(w http.ResponseWriter, r *http.Request) {
	s.writeFormSession(w, r, forms.AccessFrom(r.Context()))
}

func (s *server) formRemoveFile(w http.ResponseWriter, r *http.Request) {
	fid, ok := pathUUID(w, r, "fid")
	if !ok {
		return
	}
	if err := s.Forms.RemoveAttachment(r.Context(), forms.AccessFrom(r.Context()), fid); err != nil {
		formErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) formSubmit(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "application/json" && ct != "application/json; charset=utf-8" {
		writeJSON(w, http.StatusUnsupportedMediaType, errBody("bad_request"))
		return
	}
	var in struct {
		Answers map[string]json.RawMessage `json:"answers"`
		Website string                     `json:"website"` // honeypot: a hidden input people never fill, naive bots do
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFormBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	a := forms.AccessFrom(r.Context())
	if in.Website != "" { // honeypot: look like success, store nothing
		s.record(r, audit.Event{ActorType: "respondent", ActorID: respondentLabel(a), Action: audit.ActFormSubmit, TargetType: "form",
			TargetID: a.Form.ID.String(), Result: "ignored", Detail: map[string]any{"reason": "honeypot"}})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	id, err := s.Forms.Submit(r.Context(), a, in.Answers, s.ip(r), UserAgent(r))
	ev := audit.Event{ActorType: "respondent", ActorID: respondentLabel(a), Action: audit.ActFormSubmit, TargetType: "form", TargetID: a.Form.ID.String(), Result: "ok"}
	var ve *forms.ValidationError
	switch {
	case err == nil:
		ev.Detail = map[string]any{"response_id": id.String()}
	case errors.As(err, &ve):
		ev.Result, ev.Detail = "fail", map[string]any{"reason": "validation", "field": ve.Field, "code": ve.Code} // never the value
	default:
		ev.Result = "fail"
	}
	s.record(r, ev)
	if err != nil {
		formErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) // the page never echoes what was sent
}

func (s *server) formLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(formCookieName); err == nil && c.Value != "" {
		if err := s.Forms.Logout(r.Context(), c.Value); err != nil {
			formErr(w, err)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: formCookieName, Value: "", Path: "/api/f/" + r.PathValue("token"), MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// requireRespondent needs a live session for the form named by {token}.
func (s *server) requireRespondent(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(formCookieName)
		if err != nil || c.Value == "" {
			writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
			return
		}
		a, err := s.Forms.Authorize(r.Context(), c.Value, r.PathValue("token"))
		if err != nil {
			formErr(w, err)
			return
		}
		next(w, r.WithContext(forms.WithAccess(r.Context(), a)))
	})
}

// submitLimited caps submissions per client per form (spec §7: 10 an hour).
func (s *server) submitLimited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.submitLimit.allow(s.rateKey(r) + "|" + tokenKey(r.PathValue("token"))) {
			tooMany(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}
