// TASK A4, A5, A6 — authentication, authorization and accounting middleware. YOURS.
package middleware

import (
	"errors"
	"net/http"
	"strings"

	"onprem_release/internal/auth"
	"onprem_release/internal/httpx"
	"onprem_release/internal/model"
	"onprem_release/internal/store"
)

// TASK A4 — AuthN.
//
// Read "Authorization: Bearer <token>", validate it with auth.ValidateToken, make sure
// the user STILL EXISTS (s.GetUserByID), put a model.UserContext into the request
// context (model.ContextWithUser), then call next. On any problem answer 401 with a
// generic message. The role must come from the database, not from the token.
func AuthN(s *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const bearerPrefix = "Bearer "
			authHeader := r.Header.Get("Authorization")
			if !strings.HasPrefix(authHeader, bearerPrefix) {
				httpx.Error(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			tokenStr := strings.TrimPrefix(authHeader, bearerPrefix)
			if tokenStr == "" || strings.ContainsAny(tokenStr, " \t\r\n") {
				httpx.Error(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			claims, err := auth.ValidateToken(tokenStr)
			if err != nil {
				httpx.Error(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			if s == nil {
				httpx.Error(w, http.StatusUnauthorized, "unauthorized")
				return
			}

			user, err := s.GetUserByID(r.Context(), claims.UserID)
			if errors.Is(err, store.ErrNotFound) {
				httpx.Error(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if err != nil {
				httpx.ServerError(w, err)
				return
			}

			ctx := model.ContextWithUser(r.Context(), model.UserContext{
				ID:       user.ID,
				Username: user.Username,
				Role:     user.Role,
			})
			if info := model.AuditInfoFromContext(ctx); info != nil {
				id := user.ID
				info.UserID = &id
				info.Username = user.Username
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
