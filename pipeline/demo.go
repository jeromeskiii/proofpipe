package pipeline

import (
	"bufio"
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DemoTarget is a running local vulnerable web app used by the demo/tests.
type DemoTarget struct {
	BaseURL string
	cmd     *exec.Cmd
	stop    func()
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// StartDemoTarget launches the Python demo app and waits until it is healthy.
func StartDemoTarget(script string) (*DemoTarget, error) {
	if _, err := exec.LookPath("python3"); err != nil {
		return nil, fmt.Errorf("python3 not found: %w", err)
	}
	cmd := exec.Command("python3", "-u", script, "--port", "0")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(stdout)
	port := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "LISTENING ") {
			p, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "LISTENING ")))
			if err == nil && p > 0 {
				port = p
			}
			break
		}
	}
	// Drain remaining stdout so the child never blocks on its pipe.
	go func() {
		for scanner.Scan() {
		}
	}()
	if port == 0 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("demo app did not report a port; stderr: %s", stderr.String())
	}
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	ready := false
	for i := 0; i < 60; i++ {
		resp, err := client.Get(base + "/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("demo app not healthy on %s; stderr: %s", base, stderr.String())
	}
	var once sync.Once
	return &DemoTarget{
		BaseURL: base,
		cmd:     cmd,
		stop: func() {
			once.Do(func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				_ = cmd.Wait()
			})
		},
	}, nil
}

// Stop terminates the demo app.
func (t *DemoTarget) Stop() {
	if t != nil && t.stop != nil {
		t.stop()
	}
}

func demoURL(base, path string, params map[string]string) string {
	u := strings.TrimRight(base, "/") + path
	if len(params) == 0 {
		return u
	}
	vals := url.Values{}
	for k, v := range params {
		vals.Set(k, v)
	}
	return u + "?" + vals.Encode()
}

// DemoCandidates builds one candidate per supported web class against the
// demo target, including the captured baseline request for each.
func DemoCandidates(base string) []Candidate {
	base = strings.TrimRight(base, "/")
	return []Candidate{
		{
			ID:       "demo-sqli",
			Class:    "sqli",
			Title:    "SQL injection in item search",
			Severity: "high",
			Stack:    "python-sqlite",
			Point:    "query:q",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/search", map[string]string{"q": "widget"}),
			},
			Hint: map[string]string{"payload": "'"},
		},
		{
			ID:       "demo-sqli-boolean",
			Class:    "sqli",
			Title:    "Boolean-based blind SQL injection in item search",
			Severity: "high",
			Stack:    "python-sqlite",
			Point:    "query:q",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/search", map[string]string{"q": "widget"}),
			},
			Hint: map[string]string{"technique": "boolean"},
		},
		{
			ID:       "demo-sqli-time",
			Class:    "sqli",
			Title:    "Time-based blind SQL injection in item search",
			Severity: "high",
			Stack:    "python-sqlite",
			Point:    "query:q",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/search", map[string]string{"q": "widget"}),
			},
			Hint: map[string]string{"technique": "time", "dialect": "sqlite", "delay_ms": "500"},
		},
		{
			ID:       "demo-xss",
			Class:    "xss",
			Title:    "Reflected XSS in greeting page",
			Severity: "medium",
			Stack:    "python-http",
			Point:    "query:name",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/greet", map[string]string{"name": "alice"}),
			},
			Hint: map[string]string{"payload": `<svg/onload=alert(1)>`},
		},
		{
			ID:       "demo-ssrf",
			Class:    "ssrf",
			Title:    "Server-side request forgery in fetch endpoint",
			Severity: "high",
			Stack:    "python-http",
			Point:    "query:url",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/fetch", map[string]string{"url": base + "/health"}),
			},
		},
		{
			ID:       "demo-idor",
			Class:    "idor",
			Title:    "IDOR on invoice API",
			Severity: "high",
			Stack:    "python-sqlite",
			Point:    "query:id",
			Request: Request{
				Method:  "GET",
				URL:     demoURL(base, "/api/invoice", map[string]string{"id": "1"}),
				Headers: map[string]string{"X-User": "alice"},
			},
			Hint: map[string]string{"other_id": "2", "marker": "bob-private"},
		},
		{
			ID:       "demo-chain-idor",
			Class:    "idor",
			Title:    "Multi-step CSRF-gated IDOR on ticket API",
			Severity: "high",
			Stack:    "python-sqlite",
			Point:    "query:id",
			Chain: []Step{
				{
					Name: "fetch-token",
					Request: Request{
						Method: "GET",
						URL:    demoURL(base, "/ticket/form", nil),
					},
					Extract: []Extract{
						{Name: "token", Kind: "regex", Pattern: `name="csrf" value="([^"]+)"`},
					},
				},
				{
					Name: "fetch-ticket",
					Request: Request{
						Method: "GET",
						URL:    demoURL(base, "/ticket", map[string]string{"id": "1", "csrf": "{{token}}"}),
					},
				},
			},
			Hint: map[string]string{"other_id": "2", "marker": "bob-private"},
		},
		{
			ID:       "demo-auth-bypass",
			Class:    "auth_bypass",
			Title:    "Admin IP allowlist trusts X-Forwarded-For",
			Severity: "high",
			Stack:    "python-http",
			Point:    "header:X-Forwarded-For",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/admin", nil),
			},
			Hint: map[string]string{"payload": "127.0.0.1", "marker": "Admin Console"},
		},
		{
			ID:       "demo-rce",
			Class:    "rce",
			Title:    "Shell injection in ping host parameter",
			Severity: "critical",
			Stack:    "python-shell",
			Point:    "query:host",
			Request: Request{
				Method: "GET",
				URL:    demoURL(base, "/ping", map[string]string{"host": "127.0.0.1"}),
			},
			Hint: map[string]string{"payload": "127.0.0.1;id", "marker": "uid="},
		},
	}
}
