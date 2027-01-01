package handler

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"onprem_release/internal/auth"
	"onprem_release/internal/httpx"
	"onprem_release/internal/model"
	"onprem_release/internal/store"
)

// TASK A1 — login.
//
// POST /api/v1/login   {"username": "...", "password": "..."}
//
//  1. Read the body (httpx.DecodeJSON); a missing field -> 400.
//  2. Tell the audit middleware which username was attempted:
//       if info := model.AuditInfoFromContext(r.Context()); info != nil { info.Username = ... }
//  3. LOCKOUT: after 5 failed attempts in a row for a username, answer 429 for the next
//     15 minutes for that username, even with the correct password. A successful
//     login resets the counter. Check the lockout BEFORE checking the password.
//     A package-level variable is enough, for example:
//       var (mu sync.Mutex; fails = map[string]int{}; lockedUntil = map[string]time.Time{})
//     (the mutex is needed because every request runs in its own goroutine).
//     Count failures for unknown usernames too, otherwise 429 tells which names exist.
//  4. Find the user (h.Store.GetUserByUsername; store.ErrNotFound means unknown user).
//     An unknown user and a wrong password must give the SAME answer: 401
//     {"error": "invalid credentials"}, and should take about the same time
//     (hint: still run auth.CheckPassword against a dummy hash when the user does not exist).
//  5. On success: auth.GenerateToken(user, h.Cfg.JWTTTL), set info.UserID, answer 200 {"token": "..."}.
// Server errors: httpx.ServerError. Never put a password or a token in a log.
// Check: make run, then make check-api (the login, lockout and audit lines).

const (
	maxLoginFails   = 5
	lockoutDuration = 15 * time.Minute
)

var (
	loginMu          sync.Mutex
	loginFails       = map[string]int{}
	loginLockedUntil = map[string]time.Time{}
	dummyHash        string
)

// Generate a dummy hash for timing parity
func init() {
	if h, err := auth.HashPassword("dummy-timing-parity-secret"); err == nil {
		dummyHash = h
	}
}

func isLoginLocked(username string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()

	until, ok := loginLockedUntil[username]
	if !ok {
		return false
	}
	if time.Now().Before(until) {
		return true
	}
	delete(loginLockedUntil, username)
	delete(loginFails, username)
	return false
}

func recordLoginFailure(username string) {
	loginMu.Lock()
	defer loginMu.Unlock()

	loginFails[username]++
	if loginFails[username] >= maxLoginFails {
		loginLockedUntil[username] = time.Now().Add(lockoutDuration)
	}
}

func resetLoginFailures(username string) {
	loginMu.Lock()
	defer loginMu.Unlock()

	delete(loginFails, username)
	delete(loginLockedUntil, username)
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		httpx.Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Username == "" || req.Password == "" {
		httpx.Error(w, http.StatusBadRequest, "username and password are required")
		return
	}

	info := model.AuditInfoFromContext(r.Context())
	if info != nil {
		info.Username = req.Username
	}

	if isLoginLocked(req.Username) {
		httpx.Error(w, http.StatusTooManyRequests, "account temporarily locked. Try again later")
		return
	}

	user, err := h.Store.GetUserByUsername(r.Context(), req.Username)
	if errors.Is(err, store.ErrNotFound) {
		_ = auth.CheckPassword(req.Password, dummyHash)
		recordLoginFailure(req.Username)
		httpx.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err != nil {
		httpx.ServerError(w, err)
		return
	}

	if !auth.CheckPassword(req.Password, user.PasswordHash) {
		recordLoginFailure(req.Username)
		httpx.Error(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	token, err := auth.GenerateToken(user, h.Cfg.JWTTTL)
	if err != nil {
		httpx.ServerError(w, err)
		return
	}

	resetLoginFailures(req.Username)
	if info != nil {
		id := user.ID
		info.UserID = &id
		info.Username = user.Username
	}
	httpx.JSON(w, http.StatusOK, map[string]string{"token": token})
}
