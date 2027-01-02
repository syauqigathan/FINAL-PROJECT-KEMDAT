package middleware

import (
	"context"
	"log"
	"net/http"
	"time"

	"onprem_release/internal/httpx"
	"onprem_release/internal/model"
	"onprem_release/internal/store"
)

func truncateRunes(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen])
}

// TASK A6 — accounting.
//
// Audit is the OUTERMOST middleware of a route, so it also records denied requests
// (401, 403) and login attempts (including 429).
func Audit(s *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info := &model.AuditInfo{}
			ctx := model.ContextWithAuditInfo(r.Context(), info)
			rec := httpx.NewStatusRecorder(w)

			next.ServeHTTP(rec, r.WithContext(ctx))

			if s == nil {
				return
			}

			entry := model.AuditLog{
				UserID:     info.UserID,
				Username:   truncateRunes(info.Username, 50),
				Method:     truncateRunes(r.Method, 10),
				Path:       r.URL.Path,
				Query:      r.URL.RawQuery,
				StatusCode: rec.Status,
				IPAddress:  truncateRunes(httpx.ClientIP(r), 50),
				UserAgent:  r.UserAgent(),
			}

			auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()

			if err := s.InsertAuditLog(auditCtx, entry); err != nil {
				log.Printf("audit log insert failed: %v", err)
			}
		})
	}
}
