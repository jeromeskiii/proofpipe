package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionCacheOverlayCannotPromoteStaticCookies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "server-issued-cookie", Path: "/"})
	}))
	defer srv.Close()
	s := &Session{Login: &Request{URL: srv.URL}}
	if err := s.Bootstrap(context.Background(), srv.Client(), time.Second); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"static-overlay-cookie", "server-issued-cookie"} {
		t.Run(value, func(t *testing.T) {
			e := &Environment{Dir: t.TempDir()}
			merged := MergeSessions(s, &Session{Cookies: map[string]string{"sid": value}})
			if merged.Cookies["sid"] != value {
				t.Fatal("overlay did not set the runtime cookie")
			}
			if err := e.SaveSession(merged); err != nil {
				t.Fatal(err)
			}
			cached := e.loadFreshSession()
			if cached == nil || len(cached.Cookies) != 0 {
				t.Fatal("static overlay inherited server-issued provenance")
			}
		})
	}
	// A header-only overlay must not discard existing harvested provenance.
	e := &Environment{Dir: t.TempDir()}
	merged := MergeSessions(s, &Session{Headers: map[string]string{"X-Visible": "visible"}})
	if err := e.SaveSession(merged); err != nil {
		t.Fatal(err)
	}
	if cached := e.loadFreshSession(); cached == nil || cached.Cookies["sid"] != "server-issued-cookie" {
		t.Fatal("unrelated overlay discarded harvested cookies")
	}
}

func TestSessionCacheRebuildsLegacyWithoutStaticSecrets(t *testing.T) {
	var loginCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginCalled.Store(true)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "fresh-server-cookie", Path: "/"})
	}))
	defer srv.Close()
	e := &Environment{
		Dir: t.TempDir(), BaseURL: srv.URL, Login: &Request{URL: srv.URL},
		Cookies: map[string]string{"static": "current-static-secret"},
	}
	legacy, err := json.Marshal(Session{
		Cookies:   map[string]string{"static": "legacy-static-secret", "sid": "legacy-sid"},
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.sessionPath(), legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := e.PrepareSession(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !loginCalled.Load() || s.Cookies["sid"] != "fresh-server-cookie" || s.Cookies["static"] != "current-static-secret" {
		t.Fatal("legacy cache was reused instead of authenticating fresh")
	}
	data, err := os.ReadFile(e.sessionPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "static-secret") || strings.Contains(string(data), "legacy-sid") {
		t.Fatal("rebuilt cache retained stale or static credentials")
	}
}
