package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"proofpipe/pipeline"
)

func TestVerifyFailOnUnverifiedExitCode(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.URL.Query().Get("q")))
	}))
	defer okSrv.Close()
	good := pipeline.Candidate{
		ID: "gate-good", Class: "xss", Point: "query:q",
		Request: pipeline.Request{Method: "GET", URL: okSrv.URL + "/?q=hello"},
		Hint:    map[string]string{"payload": "gate-probe"},
	}
	err := verifyStandalone(context.Background(), []pipeline.Candidate{good}, verifyOpts{
		out: t.TempDir(), workers: 1, timeout: 2 * time.Second, failOnUnverified: true,
	})
	if err != nil {
		t.Fatalf("verified candidate should pass gate: %v", err)
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("static body without payload"))
	}))
	defer badSrv.Close()
	bad := pipeline.Candidate{
		ID: "gate-bad", Class: "xss", Point: "query:q",
		Request: pipeline.Request{Method: "GET", URL: badSrv.URL + "/?q=hello"},
		Hint:    map[string]string{"payload": "gate-probe"},
	}
	if err := verifyStandalone(context.Background(), []pipeline.Candidate{bad}, verifyOpts{
		out: t.TempDir(), workers: 1, timeout: 2 * time.Second,
	}); err != nil {
		t.Fatalf("without fail flag unverified candidate should return nil: %v", err)
	}
	err = verifyStandalone(context.Background(), []pipeline.Candidate{bad}, verifyOpts{
		out: t.TempDir(), workers: 1, timeout: 2 * time.Second, failOnUnverified: true,
	})
	if err == nil {
		t.Fatal("expected unverified gate error")
	}
	if got := exitCode(err); got != 3 {
		t.Fatalf("exit code = %d, want 3 (err=%v)", got, err)
	}
}

func TestReplayFailOnOpenExitCode(t *testing.T) {
	var vulnerable atomic.Bool
	vulnerable.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if vulnerable.Load() && strings.Contains(q, "gate-probe") {
			_, _ = w.Write([]byte(q))
			return
		}
		_, _ = w.Write([]byte("clean"))
	}))
	defer srv.Close()
	cand := pipeline.Candidate{
		ID: "replay-gate", Class: "xss", Point: "query:q",
		Request: pipeline.Request{Method: "GET", URL: srv.URL + "/?q=hello"},
		Hint:    map[string]string{"payload": "gate-probe"},
	}
	runDir := t.TempDir()
	if _, err := pipeline.New(pipeline.Config{OutDir: runDir, Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []pipeline.Candidate{cand}); err != nil {
		t.Fatal(err)
	}

	// Still vulnerable: gate fails with exit 3.
	err := runReplay([]string{"--recipes", runDir, "--out", t.TempDir(), "--workers", "1", "--timeout", "2s", "--fail-on-open"})
	if err == nil {
		t.Fatal("expected replay gate failure for open proof")
	}
	if got := exitCode(err); got != 3 {
		t.Fatalf("exit code = %d, want 3 (err=%v)", got, err)
	}

	// Fix landed: gate passes.
	vulnerable.Store(false)
	err = runReplay([]string{"--recipes", runDir, "--out", t.TempDir(), "--workers", "1", "--timeout", "2s", "--fail-on-open"})
	if err != nil {
		t.Fatalf("fixed proof should pass replay gate: %v", err)
	}
}
