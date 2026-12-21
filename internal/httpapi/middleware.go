package httpapi

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/tntrock/secure-exchange/internal/auth"
)

const cookieName = "sx_session"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		if strings.HasPrefix(r.URL.Path, "/api/") { // names, addresses, answers: never in a browser or proxy cache
			h.Set("Cache-Control", "private, no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ClientIP returns the peer address, or — only when the peer is a trusted proxy —
// the rightmost X-Forwarded-For entry that is not itself a trusted proxy.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(peer) {
		return peer.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break // garbage below a trusted hop: don't trust anything further left
		}
		if a = a.Unmap(); !isTrusted(a) {
			return a.String()
		}
	}
	return peer.String()
}

// limiterSweepAt is the smallest bucket count above which allow drops fully refilled buckets.
const limiterSweepAt = 10000

// limiter is a keyed token-bucket set.
// ponytail: 單機記憶體限流，多實例部署時改存 PostgreSQL
type limiter struct {
	mu    sync.Mutex
	m     map[string]*rate.Limiter
	sweep int // len(m) that triggers the next sweep
	r     rate.Limit
	burst int
}

func newLimiter(r rate.Limit, burst int) *limiter {
	return &limiter{m: map[string]*rate.Limiter{}, sweep: limiterSweepAt, r: r, burst: burst}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > l.sweep { // drop buckets that have fully refilled; they equal fresh ones
		for k, v := range l.m {
			if v.Tokens() >= float64(l.burst) {
				delete(l.m, k)
			}
		}
		l.sweep = max(limiterSweepAt, 2*len(l.m)) // amortised: a flood of live keys must not cost a full scan per call
	}
	lim, ok := l.m[key]
	if !ok {
		lim = rate.NewLimiter(l.r, l.burst)
		l.m[key] = lim
	}
	return lim.Allow()
}

func tooMany(w http.ResponseWriter) {
	writeJSON(w, http.StatusTooManyRequests, errBody("rate_limited"))
}

// rateLimit rejects with 429 once key(r) has used up its budget.
func rateLimit(key func(*http.Request) string, r rate.Limit, burst int) func(http.Handler) http.Handler {
	return rateLimitFn(key, r, burst, func(w http.ResponseWriter, _ *http.Request) { tooMany(w) })
}

// rateLimitFn is rateLimit with a custom denial (e.g. a redirect for browser-navigated routes).
func rateLimitFn(key func(*http.Request) string, r rate.Limit, burst int, deny http.HandlerFunc) func(http.Handler) http.Handler {
	l := newLimiter(r, burst)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !l.allow(key(req)) {
				deny(w, req)
				return
			}
			next.ServeHTTP(w, req)
		})
	}
}

// session returns the cookie token and its live session, or ok=false.
func (s *server) session(r *http.Request) (string, *auth.Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return "", nil, false
	}
	se, err := s.Sessions.Lookup(r.Context(), c.Value)
	if err != nil {
		return "", nil, false
	}
	return c.Value, se, true
}

// requireAccount needs a fully authenticated (MFA passed) session of an Active user of any role.
func (s *server) requireAccount(next http.HandlerFunc) http.Handler {
	return s.requireRole(next)
}

// requireUser is requireAccount restricted to staff and admin; vendors get 403.
func (s *server) requireUser(next http.HandlerFunc) http.Handler {
	return s.requireRole(next, "staff", "admin")
}

// requireVendor is requireAccount restricted to vendors; staff and admins get 403.
func (s *server) requireVendor(next http.HandlerFunc) http.Handler {
	return s.requireRole(next, "vendor")
}

// requireRole admits an Active user whose role is in roles (any role when empty).
func (s *server) requireRole(next http.HandlerFunc, roles ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, se, ok := s.session(r)
		if !ok || !se.MFAPassed {
			writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
			return
		}
		u, err := s.Users.ByID(r.Context(), se.UserID)
		if err == nil && u.AuthSource == "ldap" {
			u = s.recheck(r, s.sessionCredential(r, token, u), u)
		}
		if err == nil && u != nil && u.AuthSource == "oidc" && s.OIDC == nil { // OIDC turned off since the login
			s.endSession(r, token, u, "oidc_disabled", false)
			u = nil
		}
		if err != nil || u == nil || !u.Active(time.Now()) {
			writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
			return
		}
		if len(roles) > 0 && !slices.Contains(roles, u.Role) {
			writeJSON(w, http.StatusForbidden, errBody("forbidden"))
			return
		}
		next(w, r.WithContext(auth.WithUser(r.Context(), u)))
	})
}

// requireAdmin is requireUser plus role == "admin".
func (s *server) requireAdmin(next http.HandlerFunc) http.Handler {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if auth.UserFrom(r.Context()).Role != "admin" {
			writeJSON(w, http.StatusForbidden, errBody("forbidden"))
			return
		}
		next(w, r)
	})
}

// external refuses requests from outside the admin's external IP allow list on the routes meant for
// recipients, uploaders and vendors; staff routes are untouched.
func (s *server) external(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/s/") || strings.HasPrefix(p, "/api/r/") || strings.HasPrefix(p, "/api/f/") || strings.HasPrefix(p, "/api/vendor/") || strings.HasPrefix(p, "/api/invite/") {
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
		next.ServeHTTP(w, r)
	})
}
