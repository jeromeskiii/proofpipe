package pipeline

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSQLiBooleanProofAndReflection(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/bool", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "1=1"):
			_, _ = w.Write([]byte("row:widget"))
		case strings.Contains(q, "1=2"):
			_, _ = w.Write([]byte("no results"))
		default:
			_, _ = w.Write([]byte("row:widget"))
		}
	})
	mux.HandleFunc("/reflect-raw", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + r.URL.Query().Get("q") + "</html>"))
	})
	mux.HandleFunc("/reflect-html", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + html.EscapeString(r.URL.Query().Get("q")) + "</html>"))
	})
	mux.HandleFunc("/reflect-url", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>" + url.QueryEscape(r.URL.Query().Get("q")) + "</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mk := func(id, path string) Candidate {
		return Candidate{
			ID: id, Class: "sqli", Title: id, Point: "query:q",
			Request: Request{Method: "GET", URL: srv.URL + path + "?q=widget"},
			Hint:    map[string]string{"technique": "boolean"},
		}
	}
	cands := []Candidate{
		mk("bool", "/bool"),
		mk("reflect-raw", "/reflect-raw"),
		mk("reflect-html", "/reflect-html"),
		mk("reflect-url", "/reflect-url"),
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 4, Timeout: 2 * time.Second}).Run(context.Background(), cands)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Finding{}
	for _, f := range res.Findings {
		byID[f.ID] = f
	}
	if got := byID["bool"].Tier; got != TierVerified {
		t.Fatalf("boolean sqli: want verified, got %s (%s)", got, byID["bool"].Reason)
	}
	if got := byID["bool"]; len(got.Evidence) != 6 {
		t.Fatalf("boolean sqli: want 6 evidence records (2 steps x 3 attempts), got %d", len(got.Evidence))
	}
	if !strings.Contains(byID["bool"].Payload, "1=1") || !strings.Contains(byID["bool"].Payload, "1=2") {
		t.Fatalf("boolean payload missing derived probes: %q", byID["bool"].Payload)
	}
	for _, id := range []string{"reflect-raw", "reflect-html", "reflect-url"} {
		if got := byID[id].Tier; got != TierCandidate {
			t.Errorf("%s: reflection alone should not verify; got %s (%s)", id, got, byID[id].Reason)
		}
	}
}

func TestSQLiPlanBuilders(t *testing.T) {
	boolCand := Candidate{
		Class: "sqli", Point: "query:id",
		Request: Request{Method: "GET", URL: "http://example.test/item?id=7"},
		Hint:    map[string]string{"technique": "boolean"},
	}
	plan, err := planSQLi(boolCand)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Positive.Steps) != 2 || len(plan.Negative.Steps) != 2 {
		t.Fatalf("boolean plan should have 2 probe steps each: +%d -%d", len(plan.Positive.Steps), len(plan.Negative.Steps))
	}
	for i, want := range []string{"7 AND 1=1-- ", "7 AND 1=2-- "} {
		u, err := url.Parse(plan.Positive.Steps[i].Request.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("id"); got != want {
			t.Errorf("numeric boolean payload %d = %q, want %q", i, got, want)
		}
	}
	for i, step := range plan.Negative.Steps {
		u, err := url.Parse(step.Request.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("id"); got != "7" {
			t.Errorf("negative probe %d should stay baseline, got %q", i, got)
		}
	}
	if plan.PositiveChecks[2].Kind != CheckBodyDiffersFrom || plan.PositiveChecks[2].OtherStep != "sqli-bool-false" {
		t.Fatalf("boolean differential check missing: %+v", plan.PositiveChecks)
	}
	if plan.NegativeChecks[0].Kind != CheckBodyEqualsFrom {
		t.Fatalf("boolean negative check missing: %+v", plan.NegativeChecks)
	}

	customBool := Candidate{
		Class: "sqli", Point: "query:q",
		Request: Request{Method: "GET", URL: "http://example.test/search?q=widget"},
		Hint: map[string]string{
			"technique": "boolean", "quote": `"`, "comment": "#",
			"true_payload": "CUSTOM_TRUE", "false_payload": "CUSTOM_FALSE",
		},
	}
	plan, err = planSQLi(customBool)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(plan.Positive.Steps[0].Request.URL)
	if got := u.Query().Get("q"); got != "CUSTOM_TRUE" {
		t.Errorf("custom true payload = %q", got)
	}
	customBool.Hint = map[string]string{"technique": "boolean", "quote": `"`, "comment": "#"}
	plan, err = planSQLi(customBool)
	if err != nil {
		t.Fatal(err)
	}
	u, _ = url.Parse(plan.Positive.Steps[0].Request.URL)
	if got := u.Query().Get("q"); got != `widget" AND 1=1#` {
		t.Errorf("quote/comment override payload = %q", got)
	}

	dialects := []struct {
		dialect string
		want    string
	}{
		{"sqlite", "1 AND sleep(0.25)"},
		{"mysql", "1 AND SLEEP(0.25)"},
		{"postgres", "1 AND (SELECT 1 FROM pg_sleep(0.25)) = 1"},
		{"mssql", "1; WAITFOR DELAY '00:00:00.250'"},
		{"oracle", "1 AND DBMS_PIPE.RECEIVE_MESSAGE('proofpipe', 1) = 0"},
	}
	for _, tc := range dialects {
		cand := Candidate{
			Class: "sqli", Point: "query:id",
			Request: Request{Method: "GET", URL: "http://example.test/item?id=1"},
			Hint:    map[string]string{"technique": "time", "dialect": tc.dialect, "delay_ms": "250"},
		}
		plan, err := planSQLi(cand)
		if err != nil {
			t.Fatalf("%s plan: %v", tc.dialect, err)
		}
		if !strings.Contains(plan.Payload, tc.want) {
			t.Errorf("%s payload = %q, want substring %q", tc.dialect, plan.Payload, tc.want)
		}
		if len(plan.Positive.Steps) != 2 || plan.Positive.Steps[0].Name != "sqli-time-baseline" || plan.Positive.Steps[1].Name != "sqli-time-delay" {
			t.Errorf("%s step order wrong: %+v", tc.dialect, plan.Positive.Steps)
		}
		if len(plan.PositiveChecks) != 3 || plan.PositiveChecks[2].Kind != CheckDurationDeltaGte || plan.PositiveChecks[2].Value != "150" {
			t.Errorf("%s positive checks = %+v", tc.dialect, plan.PositiveChecks)
		}
		if len(plan.NegativeChecks) != 1 || plan.NegativeChecks[0].Kind != CheckDurationDeltaLt {
			t.Errorf("%s negative checks = %+v", tc.dialect, plan.NegativeChecks)
		}
	}

	customTime := Candidate{
		Class: "sqli", Point: "query:q",
		Request: Request{Method: "GET", URL: "http://example.test/search?q=widget"},
		Hint: map[string]string{
			"technique": "time", "time_payload": "widget' AND slow_udf()-- ",
			"delay_ms": "300", "delay_threshold_ms": "120",
		},
	}
	plan, err = planSQLi(customTime)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Payload != "widget' AND slow_udf()-- " || plan.PositiveChecks[2].Value != "120" {
		t.Fatalf("custom time payload/threshold not applied: %+v", plan)
	}
	if _, err := planSQLi(Candidate{
		Class: "sqli", Point: "query:q",
		Request: Request{Method: "GET", URL: "http://example.test/search?q=widget"},
		Hint:    map[string]string{"technique": "time"},
	}); err == nil {
		t.Fatal("expected time-based plan without dialect or time_payload to fail")
	}
}

func TestSQLiTimeProofAndNoDelay(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/time", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("q"), "sleep(") {
			time.Sleep(400 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/fast", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mk := func(id, path string) Candidate {
		return Candidate{
			ID: id, Class: "sqli", Title: id, Point: "query:q",
			Request: Request{Method: "GET", URL: srv.URL + path + "?q=widget"},
			Hint: map[string]string{
				"technique": "time", "dialect": "sqlite",
				"delay_ms": "400", "delay_threshold_ms": "150",
			},
		}
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 2, Timeout: 3 * time.Second}).Run(context.Background(), []Candidate{
		mk("time", "/time"),
		mk("fast", "/fast"),
	})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]Finding{}
	for _, f := range res.Findings {
		byID[f.ID] = f
	}
	if got := byID["time"]; got.Tier != TierVerified {
		t.Fatalf("time sqli: want verified, got %s (%s)", got.Tier, got.Reason)
	} else if len(got.Evidence) != 6 {
		t.Fatalf("time sqli: want 6 evidence records, got %d", len(got.Evidence))
	} else if !strings.Contains(got.Payload, "sleep(0.4)") {
		t.Fatalf("time payload = %q", got.Payload)
	}
	if got := byID["fast"].Tier; got != TierCandidate {
		t.Fatalf("no-delay endpoint should not verify time sqli, got %s (%s)", got, byID["fast"].Reason)
	}
}

func TestImportMapsSQLiTechniqueHints(t *testing.T) {
	raw := "GET /search?q=widget HTTP/1.1\nHost: target.test\n\n"
	c, err := CandidateFromRaw([]byte(raw), "https://target.test", ImportOptions{
		Class: "sqli", Point: "query:q", Technique: "time", Dialect: "postgres",
		DelayMS: "250", TruePayload: "T", FalsePayload: "F",
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"technique": "time", "dialect": "postgres", "delay_ms": "250",
		"true_payload": "T", "false_payload": "F",
	} {
		if got := c.Hint[k]; got != want {
			t.Errorf("hint %s = %q, want %q", k, got, want)
		}
	}
}

// The error check must key off database error text. A product name on its own
// ("Powered by SQLite", "MySQL") is not evidence of an injection, and matching
// it would make the negative control trip on the untouched baseline page.
func TestSQLiErrorPatternRequiresErrorContext(t *testing.T) {
	re, err := regexp.Compile(sqlErrorPattern)
	if err != nil {
		t.Fatalf("sqlErrorPattern does not compile: %v", err)
	}
	benign := []string{
		"<html><body>Search results</body><footer>Powered by SQLite</footer></html>",
		"Powered by MySQL",
		"MySQL 8.0 Community Server",
		"Running on PostgreSQL 14.2 (Ubuntu)",
		"ODBC driver 18.1 installed",
		"Server: MariaDB/10.6",
		"Postgres",
		"mysql",
		"sqlite3",
		"odbc",
		"SQL Server",
		"this page uses sql",
		"Documentation for the oracle",
		"<p>Connections</p><p>MySQL</p><p>Errors</p>",
	}
	for _, body := range benign {
		if re.MatchString(body) {
			t.Errorf("product name without error context matched the SQL error pattern: %q", body)
		}
	}
	errored := []string{
		`SQL error: unrecognized token: "'"`,
		`sqlite3.OperationalError: near "widget'": syntax error`,
		"SQLite3::SQLException: unrecognized token",
		"SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax",
		"ORA-01756: quoted string not properly terminated",
		`PG::SyntaxError: ERROR:  syntax error at or near "x"`,
		`PG::UndefinedColumn: ERROR:  column "x" does not exist`,
		"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
		"java.sql.SQLSyntaxErrorException: near \"x\"",
		"[Microsoft][ODBC SQL Server Driver][SQL Server]Incorrect syntax near 'x'",
		"SQLite Error: no such table: items",
		"MySQLSyntaxErrorException",
		"org.sqlite.SQLiteException",
		"SqliteError: near \"x\": syntax error",
		"SQLITE_ERROR: near \"x\"",
		"psycopg2.errors.SyntaxError: syntax error at or near \"x\"",
		"mysqli_sql_exception: syntax error",
		"mysql_fetch_array() expects parameter 1 to be resource, boolean given",
		"microsoft odbc driver error",
		"Microsoft SQL Server error 4060",
		"ORA-00933: SQL command not properly ended",
		"Unclosed quotation mark after the character string ''.",
		"Ambiguous column name 'x' in field list",
		`near "widget'": no such column: x`,
		`PSQLException: ERROR: unterminated quoted string at or near "x"`,
	}
	for _, body := range errored {
		if !re.MatchString(body) {
			t.Errorf("database error text did not match the SQL error pattern: %q", body)
		}
	}
}

// A real error-based SQLi must still verify when the baseline page advertises
// the database product in a footer: the control must not match the error
// pattern, otherwise the finding is demoted to "reproduced" forever.
func TestSQLiErrorProofVerifiesWithProductNameFooter(t *testing.T) {
	for _, footer := range []string{"Powered by SQLite", "Powered by MySQL", "Database: PostgreSQL"} {
		t.Run(footer, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := "<html><body>Search results</body><footer>" + footer + "</footer></html>"
				if strings.Contains(r.URL.Query().Get("q"), "'") {
					body = `<html><body>sqlite3.OperationalError: near "x": syntax error</body><footer>` + footer + `</footer></html>`
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			cand := Candidate{
				ID: "err", Class: "sqli", Title: "error sqli", Point: "query:q",
				Request: Request{Method: "GET", URL: srv.URL + "/search?q=widget"},
			}
			res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand})
			if err != nil {
				t.Fatal(err)
			}
			f := res.Findings[0]
			if f.Tier != TierVerified {
				t.Fatalf("error sqli with %q footer: want verified, got %s (%s)", footer, f.Tier, f.Reason)
			}
		})
	}
}

// The control still has teeth: when the baseline page always shows a database
// error, the effect is not caused by the injection and the finding must stay
// demoted to "reproduced".
func TestSQLiErrorProofDemotesConstantErrorPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`sqlite3.OperationalError: near "x": syntax error`))
	}))
	defer srv.Close()

	cand := Candidate{
		ID: "err", Class: "sqli", Title: "error sqli", Point: "query:q",
		Request: Request{Method: "GET", URL: srv.URL + "/search?q=widget"},
	}
	res, err := New(Config{OutDir: t.TempDir(), Workers: 1, Timeout: 2 * time.Second}).Run(context.Background(), []Candidate{cand})
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Tier != TierReproduced {
		t.Fatalf("constant error page should stay reproduced, got %s (%s)", f.Tier, f.Reason)
	}
}
