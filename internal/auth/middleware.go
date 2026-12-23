package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// SessionCookieName matches Diptera v2 cookie name.
const SessionCookieName = "diptera_session"

type contextKey string

const (
	userContextKey    contextKey = "diptera_auth_user"
	sessionContextKey contextKey = "diptera_auth_session"
)

// UserFromContext retrieves the authenticated user attached by RequireAuth.
func UserFromContext(ctx context.Context) *User {
	if ctx == nil {
		return nil
	}
	u, _ := ctx.Value(userContextKey).(*User)
	return u
}

// SessionFromContext retrieves the authenticated session policy metadata attached by RequireAuth.
func SessionFromContext(ctx context.Context) *SessionInfo {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(sessionContextKey).(*SessionInfo)
	return s
}

// ExtractSessionToken reads the session token from Cookie or Authorization Bearer header.
func ExtractSessionToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
		return strings.TrimSpace(authHdr[7:])
	}
	return ""
}

// SetSessionCookie writes an HttpOnly SameSite=Lax cookie for the issued session token.
// When maxAgeSec == 0, MaxAge and Expires are omitted so the browser treats it as a session cookie
// that clears automatically when the browser closes.
func SetSessionCookie(w http.ResponseWriter, token string, maxAgeSec int, secure bool) {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	}
	if maxAgeSec > 0 {
		cookie.MaxAge = maxAgeSec
	}
	http.SetCookie(w, cookie)
}

// ClearSessionCookie expires the session cookie immediately.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

// RequireAuth enforces session authentication (or injects local admin if authEnabled=false).
func RequireAuth(store *Store, authEnabled bool, cookieSecure ...bool) func(http.Handler) http.Handler {
	secure := len(cookieSecure) > 0 && cookieSecure[0]
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !authEnabled {
				localAdmin := &User{
					ID:          "usr_local",
					Username:    "local-admin",
					DisplayName: "Local Admin",
					Role:        "admin",
					IsActive:    true,
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userContextKey, localAdmin)))
				return
			}

			tok := ExtractSessionToken(r)
			if tok == "" {
				writeAuthError(w, http.StatusUnauthorized, "Autentikasi diperlukan", "")
				return
			}
			touchLastSeen := !(r.Method == http.MethodGet && r.URL.Path == "/api/auth/me" && r.URL.Query().Get("passive") == "1")
			u, sess, err := store.AuthenticateSession(r.Context(), tok, touchLastSeen)
			if err != nil {
				ClearSessionCookie(w, secure)
				var apiErr *APIError
				if errors.As(err, &apiErr) {
					writeAuthError(w, apiErr.Status, apiErr.Message, apiErr.Code)
					return
				}
				writeAuthError(w, http.StatusUnauthorized, MsgSessionExpired, ErrCodeSessionExpired)
				return
			}
			ctx := context.WithValue(r.Context(), userContextKey, u)
			ctx = context.WithValue(ctx, sessionContextKey, sess)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAdmin restricts access to users with the admin role.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := UserFromContext(r.Context())
		if u == nil {
			writeAuthError(w, http.StatusUnauthorized, "Autentikasi diperlukan", "")
			return
		}
		if u.Role != "admin" {
			writeAuthError(w, http.StatusForbidden, "Hak akses Admin diperlukan", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeAuthError(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	payload := map[string]string{"error": msg}
	if code != "" {
		payload["code"] = code
	}
	_ = json.NewEncoder(w).Encode(payload)
}
