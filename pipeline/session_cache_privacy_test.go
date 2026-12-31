package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionCacheExcludesStaticCookies(t *testing.T) {
	const secret = "synthetic-static-cookie"
	t.Setenv("PROOFPIPE_STATIC_CACHE_SECRET", secret)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "server-cookie", Path: "/"})
	}))
	defer srv.Close()
	dir := t.TempDir()
	writeEnvFile(t, dir, map[string]any{
		"base_url": srv.URL,
		"cookies":  map[string]string{"static": "${PROOFPIPE_STATIC_CACHE_SECRET}"},
		"login":    map[string]string{"url": srv.URL},
	})
	e, err := LoadEnvironment(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess, err := e.PrepareSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Cookies["static"] != secret || sess.Cookies["sid"] != "server-cookie" {
		t.Fatal("preparing the session lost runtime cookies")
	}
	assertCache := func() {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "session.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), secret) || strings.Contains(string(data), `"static"`) {
			t.Error("static environment cookie was persisted")
		}
		var cache Session
		if err := json.Unmarshal(data, &cache); err != nil {
			t.Fatal(err)
		}
		if cache.Cookies["sid"] != "server-cookie" || cache.UpdatedAt == "" {
			t.Error("harvested authentication state was not cached")
		}
		info, err := os.Stat(filepath.Join(dir, "session.json"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Error("session cache is not owner-only")
		}
	}
	assertCache()
	cached, err := e.PrepareSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || cached.Cookies["static"] != secret || cached.Cookies["sid"] != "server-cookie" {
		t.Fatal("cache reuse did not preserve runtime authentication")
	}
	if err := e.SaveSession(cached); err != nil {
		t.Fatal(err)
	}
	assertCache()
}

func TestSessionCacheTracksServerCookieProvenance(t *testing.T) {
	for _, value := range []string{"server-replacement", "same-static-value"} {
		t.Run(value, func(t *testing.T) {
			var expired atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ck := &http.Cookie{Name: "shared", Value: value, Path: "/"}
				if expired.Load() {
					ck.MaxAge = -1
				}
				http.SetCookie(w, ck)
			}))
			defer srv.Close()
			e := &Environment{Dir: t.TempDir(), Cookies: map[string]string{"shared": "same-static-value"}}
			s := &Session{Cookies: cloneStringMap(e.Cookies), Login: &Request{URL: srv.URL}}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.Bootstrap(ctx, srv.Client(), time.Second); err != nil {
				t.Fatal(err)
			}
			if err := e.SaveSession(cloneSession(s)); err != nil {
				t.Fatal(err)
			}
			cache := e.loadFreshSession()
			if cache == nil || cache.Cookies["shared"] != value {
				t.Fatal("server-issued same-name cookie was omitted")
			}
			expired.Store(true)
			if err := s.Bootstrap(ctx, srv.Client(), time.Second); err != nil {
				t.Fatal(err)
			}
			if err := e.SaveSession(s); err != nil {
				t.Fatal(err)
			}
			cache = e.loadFreshSession()
			if cache == nil || len(cache.Cookies) != 0 {
				t.Fatal("expired server cookie was retained")
			}
		})
	}
}

func TestSessionCacheRejectsLegacyUnprovenancedCookies(t *testing.T) {
	e := &Environment{Dir: t.TempDir(), SessionTTL: "1h"}
	legacy := Session{
		Cookies:   map[string]string{"static": "legacy-synthetic-secret"},
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.Marshal(&legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.sessionPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if e.loadFreshSession() != nil {
		t.Fatal("legacy cache was trusted without cookie provenance")
	}
}

func TestSessionCacheDoesNotPersistUntrackedCookies(t *testing.T) {
	e := &Environment{Dir: t.TempDir()}
	s := &Session{Cookies: map[string]string{"static": "synthetic-untracked-secret"}}
	if err := e.SaveSession(s); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(e.sessionPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "synthetic-untracked-secret") {
		t.Fatal("untracked cookie was persisted without a server issuing it")
	}
}
