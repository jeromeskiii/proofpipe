package main

import (
	"context"
	"net/http"
	"net/http/httptest"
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
