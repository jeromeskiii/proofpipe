package pipeline

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type customTestContract struct{}

func (customTestContract) Class() string { return "custom" }
func (customTestContract) Plan(c Candidate, ctx PlanContext) (ProofPlan, error) {
	pos, err := positiveChain(c, "probe-ok")
	if err != nil {
		return ProofPlan{}, err
	}
	neg, err := negativeChain(c)
	if err != nil {
		return ProofPlan{}, err
	}
	return ProofPlan{
		Positive:       pos,
		Negative:       neg,
		PositiveChecks: []Check{{Kind: CheckBodyContains, Value: "CUSTOM-OK"}},
		NegativeChecks: []Check{{Kind: CheckBodyNotContains, Value: "CUSTOM-OK"}},
		Payload:        "probe-ok",
	}, nil
}

type emptyClassContract struct{}

func (emptyClassContract) Class() string { return " " }
func (emptyClassContract) Plan(c Candidate, ctx PlanContext) (ProofPlan, error) {
	return ProofPlan{}, nil
}

func TestCustomContractRegistry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "probe-ok" {
			_, _ = w.Write([]byte("CUSTOM-OK"))
			return
		}
		_, _ = w.Write([]byte("original"))
	}))
	defer srv.Close()
	c := Candidate{
		ID: "custom-1", Class: "custom", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/?q=hello"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second, Contracts: []Contract{customTestContract{}}}).Run(context.Background(), []Candidate{c})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("custom contract tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}

	// Register after New also works; invalid contracts surface as errors.
	p := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second})
	if err := p.Register(customTestContract{}); err != nil {
		t.Fatal(err)
	}
	res, err = p.Run(context.Background(), []Candidate{c})
	if err != nil || res.Findings[0].Tier != TierVerified {
		t.Fatalf("registered contract run: err=%v finding=%+v", err, res)
	}
	if err := p.Register(nil); err == nil {
		t.Fatal("expected nil contract error")
	}
	if _, err := New(Config{OutDir: t.TempDir(), Contracts: []Contract{emptyClassContract{}}}).Run(context.Background(), []Candidate{c}); err == nil {
		t.Fatal("expected invalid config contract error from Run")
	}
}

func TestComparisonChecks(t *testing.T) {
	exec := &chainExecution{
		Evidence: []Evidence{
			{Step: "baseline", Response: Response{Status: 200, Headers: map[string]string{"X-Role": "guest"}, Body: "guest page"}},
			{Step: "target", Response: Response{Status: 200, Headers: map[string]string{"X-Role": "admin"}, Body: "admin secret"}},
			{Step: "same", Response: Response{Status: 200, Headers: map[string]string{"X-Role": "guest"}, Body: "guest page"}},
			{Step: "denied", Response: Response{Status: 403, Headers: map[string]string{}, Body: "guest page"}},
		},
		Final: Response{Status: 403, Headers: map[string]string{}, Body: "guest page"},
	}
	cases := []struct {
		name string
		ch   Check
		want bool
	}{
		{"response differs", Check{Kind: CheckResponseDiffersFrom, Step: "target", OtherStep: "baseline"}, true},
		{"response same", Check{Kind: CheckResponseDiffersFrom, Step: "same", OtherStep: "baseline"}, false},
		{"response equals", Check{Kind: CheckResponseEqualsFrom, Step: "same", OtherStep: "baseline"}, true},
		{"response equals fails", Check{Kind: CheckResponseEqualsFrom, Step: "target", OtherStep: "baseline"}, false},
		{"status differs", Check{Kind: CheckStatusDiffersFrom, Step: "denied", OtherStep: "baseline"}, true},
		{"status differs fails", Check{Kind: CheckStatusDiffersFrom, Step: "target", OtherStep: "baseline"}, false},
		{"status equals", Check{Kind: CheckStatusEqualsFrom, Step: "target", OtherStep: "baseline"}, true},
		{"status equals fails", Check{Kind: CheckStatusEqualsFrom, Step: "denied", OtherStep: "baseline"}, false},
		{"header differs", Check{Kind: CheckHeaderDiffersFrom, Target: "x-role", Step: "target", OtherStep: "baseline"}, true},
		{"header differs fails", Check{Kind: CheckHeaderDiffersFrom, Target: "X-Role", Step: "same", OtherStep: "baseline"}, false},
		{"header equals", Check{Kind: CheckHeaderEqualsFrom, Target: "X-Role", Step: "same", OtherStep: "baseline"}, true},
		{"header equals missing", Check{Kind: CheckHeaderEqualsFrom, Target: "X-Missing", Step: "same", OtherStep: "target"}, true},
		{"header differs missing", Check{Kind: CheckHeaderDiffersFrom, Target: "X-Missing", Step: "same", OtherStep: "target"}, false},
		{"header differs present vs missing", Check{Kind: CheckHeaderDiffersFrom, Target: "X-Role", Step: "target", OtherStep: "denied"}, true},
		{"header differs requires target", Check{Kind: CheckHeaderDiffersFrom, Step: "same", OtherStep: "target"}, false},
	}
	for _, tc := range cases {
		ok, detail := EvalChecks([]Check{tc.ch}, exec, nil, 0)
		if ok != tc.want {
			t.Errorf("%s: ok=%v detail=%q want %v", tc.name, ok, detail, tc.want)
		}
	}
}

func TestSSTIContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, "{{7*7}}", "49")
		q = strings.ReplaceAll(q, "${7*7}", "49")
		_, _ = w.Write([]byte("greeting=" + q))
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "ssti", Class: "ssti", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/?q=hello"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("ssti tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	cand2 := cand
	cand2.ID = "ssti-freemarker"
	cand2.Request.URL = srv.URL + "/?q=hello"
	cand2.Hint = map[string]string{"engine": "freemarker"}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand2})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("ssti freemarker tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
}

func TestNoSQLiContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "bad content type", http.StatusBadRequest)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if pw, ok := body["password"].(map[string]any); ok {
			if _, has := pw["$ne"]; has {
				_, _ = w.Write([]byte("welcome-admin"))
				return
			}
		}
		_, _ = w.Write([]byte("denied"))
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "nosqli", Class: "nosqli", Point: "json:password",
		Request: Request{
			Method:  "POST",
			URL:     srv.URL + "/login",
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    `{"username":"alice","password":"wrong"}`,
		},
		Hint: map[string]string{"marker": "welcome-admin"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("nosqli tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	// Negative evidence must restore the original JSON string value.
	for _, ev := range res.Findings[0].Evidence {
		if ev.Sequence == "neg_1" && ev.Step == "nosqli-probe" && !strings.Contains(ev.Request.Body, `"password":"wrong"`) {
			t.Fatalf("negative control did not restore original JSON body: %s", ev.Request.Body)
		}
	}
}

func TestStoredXSSContract(t *testing.T) {
	var mu sync.Mutex
	stateFile := filepath.Join(t.TempDir(), "stored.txt")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/notes":
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				note := r.Form.Get("note")
				_ = os.WriteFile(stateFile, []byte(note), 0600)
				_, _ = w.Write([]byte("saved"))
				return
			}
			data, _ := os.ReadFile(stateFile)
			_, _ = w.Write([]byte("<html>" + string(data) + "</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "stored-xss", Class: "stored_xss", Point: "body:note", TargetStep: "save",
		Chain: []Step{
			{
				Name: "save",
				Request: Request{
					Method:  "POST",
					URL:     srv.URL + "/notes",
					Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
					Body:    "note=hello",
				},
			},
			{Name: "view", Request: Request{Method: "GET", URL: srv.URL + "/notes"}},
		},
		Hint: map[string]string{
			"payload":       "<svg/onload=alert(1)>",
			"state_command": "cat " + stateFile,
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("stored_xss tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	// Missing state probe is a plan error for stored_xss.
	bad := cand
	bad.ID = "stored-xss-no-state"
	bad.Hint = map[string]string{"payload": "<svg/onload=alert(1)>"}
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{bad})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate || !strings.Contains(res.Findings[0].Reason, "hint.state_command") {
		t.Fatalf("stored_xss without state command: %+v", res.Findings[0])
	}
}

func TestXXEContract(t *testing.T) {
	systemRe := regexp.MustCompile(`SYSTEM "([^"]+)"`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		xmlBody := string(data)
		if m := systemRe.FindStringSubmatch(xmlBody); m != nil {
			resp, err := http.Get(m[1])
			if err == nil {
				_ = resp.Body.Close()
			}
			_, _ = w.Write([]byte("parsed with external entity"))
			return
		}
		_, _ = w.Write([]byte("parsed plain xml"))
	}))
	defer srv.Close()
	cand := Candidate{
		ID: "xxe", Class: "xxe", Point: "body",
		Request: Request{
			Method:  "POST",
			URL:     srv.URL + "/xml",
			Headers: map[string]string{"Content-Type": "application/xml"},
			Body:    `<?xml version="1.0"?><root><name>alice</name></root>`,
		},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("xxe tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	// Verify the injected DTD sits after the XML declaration and before root.
	pos := res.Findings[0].Evidence[0].Request.Body
	if strings.Index(pos, "<?xml") > strings.Index(pos, "<!DOCTYPE") || strings.Index(pos, "<!DOCTYPE") > strings.Index(pos, "<root") {
		t.Fatalf("xxe DTD placement wrong: %s", pos)
	}
}

func TestAuthzContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User") == "admin" {
			_, _ = w.Write([]byte("ADMIN SECRET"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied"))
	}))
	defer srv.Close()
	sess := &Session{Sessions: map[string]*Session{
		"guest": {Headers: map[string]string{"X-User": "guest"}},
		"admin": {Headers: map[string]string{"X-User": "admin"}},
	}}
	cand := Candidate{
		ID: "authz", Class: "authz", Point: "query:unused",
		Chain: []Step{
			{Name: "guest-view", Session: "guest", Request: Request{Method: "GET", URL: srv.URL + "/admin"}},
			{Name: "admin-view", Session: "admin", Request: Request{Method: "GET", URL: srv.URL + "/admin"}},
		},
		Hint: map[string]string{"marker": "ADMIN SECRET"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second, Session: sess}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierVerified {
		t.Fatalf("authz tier=%s reason=%s", res.Findings[0].Tier, res.Findings[0].Reason)
	}
	// Negative control targets the admin-view step using the baseline session.
	foundNeg := false
	for _, ev := range res.Findings[0].Evidence {
		if ev.Sequence == "neg_1" && ev.Step == "admin-view" {
			foundNeg = true
			if ev.Response.Status != http.StatusForbidden {
				t.Fatalf("authz negative control did not switch to baseline session: %+v", ev.Response)
			}
		}
	}
	if !foundNeg {
		t.Fatal("missing authz negative evidence")
	}
	// Same session on both steps cannot prove a cross-session differential.
	bad := cand
	bad.ID = "authz-same-session"
	bad.Chain = []Step{
		{Name: "a", Session: "guest", Request: Request{Method: "GET", URL: srv.URL + "/admin"}},
		{Name: "b", Session: "guest", Request: Request{Method: "GET", URL: srv.URL + "/admin"}},
	}
	bad.Hint = nil
	res, err = New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 3 * time.Second, Session: sess}).Run(context.Background(), []Candidate{bad})
	if err != nil {
		t.Fatal(err)
	}
	if res.Findings[0].Tier != TierCandidate || !strings.Contains(res.Findings[0].Reason, "different session profiles") {
		t.Fatalf("same-session authz: %+v", res.Findings[0])
	}
}

func TestXXEHelperWithEmptyBody(t *testing.T) {
	p, err := injectXXEDTD("", "http://cb.test/cb/t")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "<!DOCTYPE root") || !strings.Contains(p, "http://cb.test/cb/t") || !strings.HasSuffix(p, "<root/>") {
		t.Fatalf("unexpected empty-body XXE payload: %s", p)
	}
	if _, err := injectXXEDTD("<not-xml", "http://cb.test/cb/t"); err == nil {
		t.Fatal("expected invalid XML error")
	}
}
