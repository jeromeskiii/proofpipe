package pipeline

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestIsSandboxHost(t *testing.T) {
	cases := map[string]bool{
		"host.docker.internal":       true,
		"HOST.DOCKER.INTERNAL:8080":  true,
		"host.docker.internal:18100": true,
		" host.docker.internal ":     true,
		"127.0.0.1":                  false,
		"localhost":                  false,
		"host.docker.internal.evil":  false,
		"":                           false,
	}
	for in, want := range cases {
		if got := IsSandboxHost(in); got != want {
			t.Errorf("IsSandboxHost(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestMapSandboxHostURL(t *testing.T) {
	cases := map[string]string{
		"http://host.docker.internal:18100/search?q=widget": "http://127.0.0.1:18100/search?q=widget",
		"https://host.docker.internal/api":                  "https://127.0.0.1/api",
		"http://HOST.DOCKER.INTERNAL:9000/x":                "http://127.0.0.1:9000/x",
		"http://127.0.0.1:18100/search":                     "http://127.0.0.1:18100/search",
		"http://localhost:8080/":                            "http://localhost:8080/",
		"http://example.com/host.docker.internal":           "http://example.com/host.docker.internal",
		"":       "",
		"://bad": "://bad",
	}
	for in, want := range cases {
		if got := MapSandboxHostURL(in); got != want {
			t.Errorf("MapSandboxHostURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMapSandboxHostsRewritesRequestAndChain(t *testing.T) {
	c := &Candidate{
		Request: Request{Method: "GET", URL: "http://host.docker.internal:18100/greet?name=a"},
		Chain: []Step{
			{Request: Request{Method: "GET", URL: "http://example.com/x"}},
			{Request: Request{Method: "GET", URL: "http://host.docker.internal:18100/next"}},
		},
	}
	if !MapSandboxHosts(c) {
		t.Fatal("MapSandboxHosts = false, want true")
	}
	if c.Request.URL != "http://127.0.0.1:18100/greet?name=a" {
		t.Errorf("request URL = %q", c.Request.URL)
	}
	if c.Chain[0].Request.URL != "http://example.com/x" {
		t.Errorf("untouched chain URL = %q", c.Chain[0].Request.URL)
	}
	if c.Chain[1].Request.URL != "http://127.0.0.1:18100/next" {
		t.Errorf("chain URL = %q", c.Chain[1].Request.URL)
	}
	if MapSandboxHosts(c) {
		t.Error("MapSandboxHosts second call = true, want false")
	}
}

func TestNewHTTPClientMapsSandboxHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewHTTPClient(false, "")
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.Proxy = nil
	}
	resp, err := client.Get("http://host.docker.internal:" + u.Port() + "/health")
	if err != nil {
		t.Fatalf("GET host.docker.internal: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
