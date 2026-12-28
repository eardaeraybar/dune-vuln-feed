package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dune/internal/account"
)

// signedIn returns the server's handler with a valid session cookie added to
// every request (all pages except sign-in require a user).
func signedIn(t *testing.T, s Server) http.Handler {
	t.Helper()
	if s.Accounts.DB == nil {
		s.Accounts = account.Store{DB: s.Store.DB}
	}
	if _, err := s.Accounts.CreateUser(t.Context(), "tester", "admin"); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatal(err)
	}
	var id int64
	if err := s.Accounts.DB.QueryRow(`UPDATE users SET must_change=0 WHERE username='tester' RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	tok, err := s.Accounts.CreateSession(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		h.ServeHTTP(w, r)
	})
}

// get performs a signed-in GET.
func get(t *testing.T, s Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	signedIn(t, s).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}
