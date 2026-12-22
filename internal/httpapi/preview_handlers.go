package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"log/slog"
	"math"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/preview"
	"github.com/tntrock/secure-exchange/internal/workspace"
)

// previewHandler serves one view of fileID; a is nil for the owner (no watermark, no trace).
type previewHandler func(w http.ResponseWriter, r *http.Request, fileID uuid.UUID, g *grant)

func (s *server) previewRoutes(mux *http.ServeMux) {
	own := func(h previewHandler) http.Handler {
		return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
			if f, ok := s.ownCleanFile(w, r); ok {
				viewHeaders(w)
				h(w, r, f.id, nil)
			}
		})
	}
	// shared serves a share's file to whoever guard admits (an emailed recipient or a vendor account)
	shared := func(guard func(http.HandlerFunc) http.Handler) func(previewHandler) http.Handler {
		return func(h previewHandler) http.Handler {
			inner := guard(func(w http.ResponseWriter, r *http.Request) {
				g := s.shareGrant(accessFrom(r.Context()))
				if f, ok := s.grantedFile(w, r, g); ok {
					viewHeaders(w)
					h(w, r, f.id, g)
				}
			})
			return noHead(inner)
		}
	}
	// admin views any live, scan-clean file, always watermarked with the admin's identity (mark); there is no download route
	admin := func(h previewHandler) http.Handler {
		return noHead(s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
			f, ok := s.liveFile(w, r, nil)
			if !ok {
				return
			}
			if code, _ := scanRefusal(f.scan); code != 0 {
				writeJSON(w, http.StatusNotFound, errBody("not_found"))
				return
			}
			viewHeaders(w)
			h(w, r.WithContext(context.WithValue(r.Context(), adminViewerKey{}, auth.UserFrom(r.Context()))), f.id, nil)
		}))
	}
	recip, vendorShare := shared(s.requireRecipient), shared(s.requireVendorShare)
	space := func(h previewHandler) http.Handler {
		return noHead(s.requireMember(func(w http.ResponseWriter, r *http.Request, a *workspace.Access) {
			g := s.spaceGrant(r, a)
			if f, ok := s.grantedFile(w, r, g); ok {
				viewHeaders(w)
				h(w, r, f.id, g)
			}
		}))
	}
	for prefix, wrap := range map[string]func(previewHandler) http.Handler{"/api/files/{id}": own, "/api/s/{token}/files/{fid}": recip,
		"/api/vendor/shares/{id}/files/{fid}": vendorShare, "/api/workspaces/{ws}/files/{fid}": space, "/api/admin/files/{id}": admin} {
		mux.Handle("GET "+prefix+"/preview", wrap(s.previewStatus))
		mux.Handle("GET "+prefix+"/preview/pages/{n}", wrap(s.previewPage))
		mux.Handle("GET "+prefix+"/preview/video.m3u8", wrap(s.previewPlaylist))
		mux.Handle("GET "+prefix+"/preview/segments/{seg}", wrap(s.previewSegment))
	}
}

// noHead refuses HEAD: it would trace, audit and burn like a GET while showing nothing.
func noHead(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeJSON(w, http.StatusMethodNotAllowed, errBody("method_not_allowed"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// adminViewerKey carries the admin whose view is being served (nil g means owner otherwise).
type adminViewerKey struct{}

func adminViewer(r *http.Request) *auth.User {
	u, _ := r.Context().Value(adminViewerKey{}).(*auth.User)
	return u
}

func viewHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", "inline")
}

func (s *server) previewStatus(w http.ResponseWriter, r *http.Request, fid uuid.UUID, _ *grant) {
	s.auditAdminView(r, fid, true) // every opening
	p, err := preview.GetStatus(r.Context(), s.Pool, fid)
	if errors.Is(err, preview.ErrNoPreview) {
		writeJSON(w, http.StatusOK, map[string]string{"kind": string(preview.KindNone), "status": string(preview.StatusUnsupported)})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": p.Kind, "status": p.Status, "page_count": p.PageCount,
		"width": p.Width, "height": p.Height, "duration_ms": p.DurationMs})
}

// ready loads a ready preview of one of kinds; otherwise it writes 404 or 409 and returns false.
func (s *server) ready(w http.ResponseWriter, r *http.Request, fid uuid.UUID, kinds ...preview.Kind) (*preview.Preview, bool) {
	p, err := preview.GetStatus(r.Context(), s.Pool, fid)
	switch {
	case errors.Is(err, preview.ErrNoPreview):
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return nil, false
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, errBody("internal"))
		return nil, false
	case p.Status != preview.StatusReady:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "preview_not_ready", "status": p.Status})
		return nil, false
	}
	for _, k := range kinds {
		if p.Kind == k {
			return p, true
		}
	}
	writeJSON(w, http.StatusNotFound, errBody("not_found"))
	return nil, false
}

// index parses a non-negative item number; otherwise it writes 404.
func index(w http.ResponseWriter, s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return 0, false
	}
	return n, true
}

// mark returns the recipient's (or, for an admin view, the admin's) watermark for fid (ok=false: don't draw one). It records the
// (session, file) trace on first use, and the file.view audit entry when the trace is new;
// unwatermarked views are traced too, whichever item comes first (a client may skip item 0), so file.view
// has one dedupe: watermark=false still creates a trace code, it is just never drawn.
func (s *server) mark(r *http.Request, g *grant, fid uuid.UUID) (preview.Mark, bool, error) {
	if v := adminViewer(r); v != nil && g == nil {
		return preview.Mark{Email: v.Email, IP: s.ip(r), At: time.Now().UTC(), Code: "ADMIN"}, true, nil
	}
	if g == nil {
		return preview.Mark{}, false, nil
	}
	ip := s.ip(r)
	code, created, err := preview.Trace(r.Context(), s.Pool, fid, g.who, g.sessionHash, ip)
	if err != nil {
		return preview.Mark{}, false, err
	}
	if created {
		ev := g.event()
		ev.Action, ev.TargetType, ev.TargetID, ev.Result = audit.ActFileView, "file", fid.String(), "ok"
		if g.watermark {
			ev.Detail["trace_code"] = code
		}
		s.record(r, ev)
	}
	return preview.Mark{Email: g.email, IP: ip, At: time.Now().UTC(), Code: code}, g.watermark, nil
}

// renderSlots bounds the page images decoded in memory at once (a 4096x4096 image is ~64 MB as RGBA, and
// drawing the watermark holds two), so parallel page requests cannot exhaust the container's memory.
// ponytail: per-process semaphore, like burnSlots
var renderSlots = make(chan struct{}, max(4, runtime.NumCPU()))

// renderWait is how long a request waits for a render slot before it gets 503 busy (a var for tests).
var renderWait = 10 * time.Second

// renderSlot takes a render slot, waiting up to wait; ok=false when none came free. release may be called more than once.
func renderSlot(ctx context.Context, wait time.Duration) (release func(), ok bool) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case renderSlots <- struct{}{}:
		return sync.OnceFunc(func() { <-renderSlots }), true
	case <-ctx.Done():
	case <-timer.C:
	}
	return nil, false
}

func (s *server) previewPage(w http.ResponseWriter, r *http.Request, fid uuid.UUID, g *grant) {
	p, ok := s.ready(w, r, fid, preview.KindPages, preview.KindImage)
	if !ok {
		return
	}
	s.auditAdminView(r, fid, false)
	n, ok := index(w, r.PathValue("n"))
	if !ok {
		return
	}
	kind := "page"
	if p.Kind == preview.KindImage {
		kind = "image"
	}
	if kind == "image" && n != 0 || kind == "page" && n >= p.PageCount {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	rs, _, err := preview.OpenItem(r.Context(), s.Pool, s.Store, s.Keys, fid, kind, n)
	if errors.Is(err, preview.ErrNoItem) {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	defer rs.Close()
	release, ok := renderSlot(r.Context(), renderWait)
	if !ok {
		w.Header().Set("Retry-After", "2")
		writeJSON(w, http.StatusServiceUnavailable, errBody("busy"))
		return
	}
	defer release()
	img, err := png.Decode(rs)
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	m, draw, err := s.mark(r, g, fid)
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	if draw {
		if img, err = preview.Apply(img, m); err != nil {
			s.viewErr(w, r, fid, err)
			return
		}
	}
	var buf bytes.Buffer
	if err := preview.EncodeJPEG(&buf, img); err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	release() // a slow reader must not hold the slot
	w.Header().Set("Content-Type", "image/jpeg")
	w.Write(buf.Bytes())
}

func (s *server) previewPlaylist(w http.ResponseWriter, r *http.Request, fid uuid.UUID, _ *grant) {
	if _, ok := s.ready(w, r, fid, preview.KindVideo); !ok {
		return
	}
	s.auditAdminView(r, fid, false)
	items, err := preview.ListItems(r.Context(), s.Pool, fid, "segment")
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	if len(items) == 0 {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	var maxMs int64
	var body strings.Builder
	for _, it := range items {
		maxMs = max(maxMs, it.DurationMs)
		fmt.Fprintf(&body, "#EXTINF:%.3f,\nsegments/%d.ts\n", float64(it.DurationMs)/1000, it.Idx)
	}
	w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
	fmt.Fprintf(w, "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:%d\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n%s#EXT-X-ENDLIST\n",
		int(math.Ceil(float64(maxMs)/1000)), body.String())
}

func (s *server) previewSegment(w http.ResponseWriter, r *http.Request, fid uuid.UUID, g *grant) {
	if _, ok := s.ready(w, r, fid, preview.KindVideo); !ok {
		return
	}
	s.auditAdminView(r, fid, false)
	seg, ok := strings.CutSuffix(r.PathValue("seg"), ".ts")
	if !ok {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	n, ok := index(w, seg)
	if !ok {
		return
	}
	rs, _, err := preview.OpenItem(r.Context(), s.Pool, s.Store, s.Keys, fid, "segment", n)
	if errors.Is(err, preview.ErrNoItem) {
		writeJSON(w, http.StatusNotFound, errBody("not_found"))
		return
	}
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	defer rs.Close()
	m, draw, err := s.mark(r, g, fid)
	if err != nil {
		s.viewErr(w, r, fid, err)
		return
	}
	w.Header().Set("Content-Type", "video/mp2t")
	if !draw {
		http.ServeContent(w, r, "", time.Time{}, rs)
		return
	}
	// buffered so a failed burn is a clean 500, not a truncated segment
	var buf bytes.Buffer
	if err := s.burnSegment(r.Context(), &buf, rs, m); err != nil {
		w.Header().Del("Content-Type")
		if errors.Is(err, errBusy) {
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusServiceUnavailable, errBody("busy"))
			return
		}
		s.viewErr(w, r, fid, err)
		return
	}
	w.Write(buf.Bytes())
}

func (s *server) viewErr(w http.ResponseWriter, r *http.Request, fid uuid.UUID, err error) {
	if !errors.Is(err, context.Canceled) {
		slog.Error("preview view", "route", r.Pattern, "file", fid, "err", err)
	}
	writeJSON(w, http.StatusInternalServerError, errBody("internal"))
}

// adminViewTTL is how long an admin's open of a file stays one audited view.
var adminViewTTL = 30 * time.Minute

// auditAdminView writes file.view for an admin viewing fid. always (the status route, one per opening) writes every
// time; page, playlist and segment fetches write only when this (admin session, file) was not audited within adminViewTTL.
// ponytail: the dedupe map is per instance, so several instances may write duplicate rows; move it to a DB table if that matters.
func (s *server) auditAdminView(r *http.Request, fid uuid.UUID, always bool) {
	v := adminViewer(r)
	if v == nil {
		return
	}
	c, _ := r.Cookie(cookieName) // present: requireAdmin passed
	key := string(auth.TokenHash(c.Value)) + fid.String()
	now := time.Now()
	s.adminViews.Lock()
	seen := now.Before(s.adminViews.at[key])
	if !seen || always {
		for k, exp := range s.adminViews.at { // prune
			if !now.Before(exp) {
				delete(s.adminViews.at, k)
			}
		}
		s.adminViews.at[key] = now.Add(adminViewTTL)
	}
	s.adminViews.Unlock()
	if seen && !always {
		return
	}
	s.record(r, audit.Event{ActorType: "user", ActorID: v.ID.String(), Action: audit.ActFileView, TargetType: "file", TargetID: fid.String(),
		Result: "ok", Detail: map[string]any{"admin": true}})
}
