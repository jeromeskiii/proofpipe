package pipeline

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A signed request (SigV4, HMAC) breaks if the untouched parameters change
// spelling or order, so mutation must splice only the target value.
func TestQuerySplicePreservesEveryOtherByte(t *testing.T) {
	req := Request{Method: "GET", URL: "https://t.test/s?a=x%2Fy+z&b=2&c=%7E&d"}
	out, err := SetPoint(req, "query:b", "1 2&3", false)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://t.test/s?a=x%2Fy+z&b=1%202%263&c=%7E&d"
	if out.URL != want {
		t.Fatalf("got  %q\nwant %q", out.URL, want)
	}
}

// Every byte outside the target pair is identical, which is what a signature
// computed over the raw query cares about.
func TestQuerySpliceLeavesSignedBytesIdentical(t *testing.T) {
	original := "https://t.test/s?a=%2Fslash&b=plain&c=a+b&signature=deadbeef"
	req := Request{Method: "GET", URL: original}
	out, err := SetPoint(req, "query:b", "<svg/onload=1>", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"a=%2Fslash", "c=a+b", "signature=deadbeef"} {
		if !strings.Contains(out.URL, keep) {
			t.Errorf("untouched pair %q was rewritten: %s", keep, out.URL)
		}
	}
	if strings.Index(out.URL, "a=%2Fslash") > strings.Index(out.URL, "c=a+b") ||
		strings.Index(out.URL, "c=a+b") > strings.Index(out.URL, "signature=deadbeef") {
		t.Errorf("parameter order changed: %s", out.URL)
	}
}

// The negative control puts the captured bytes back, so a control replay is
// byte-identical to the original capture.
func TestControlRestoresRawQueryBytes(t *testing.T) {
	original := "https://t.test/s?flag&a=x%2Fy+z&b=%7E1"
	c := Candidate{Point: "query:a", Request: Request{Method: "GET", URL: original}}
	ctrl, err := baselineControlRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	if ctrl.URL != original {
		t.Fatalf("control not byte-identical\n got %q\nwant %q", ctrl.URL, original)
	}
}

func TestQueryRemoveDropsPairAndSeparator(t *testing.T) {
	cases := map[string]string{
		"https://t.test/s?a=1&b=2&c=3": "https://t.test/s?a=1&c=3",
		"https://t.test/s?a=1&b=2":     "https://t.test/s?a=1",
		"https://t.test/s?b=2":         "https://t.test/s",
	}
	for in, want := range cases {
		out, err := SetPoint(Request{Method: "GET", URL: in}, "query:b", "", true)
		if err != nil {
			t.Fatal(err)
		}
		if out.URL != want {
			t.Errorf("remove %q: got %q want %q", in, out.URL, want)
		}
	}
}

func TestQueryAppendsMissingPairAndKeepsFragment(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test/s?a=1#frag"}, "query:q", "x", false)
	wantURL := "https://t.test/s?a=1&q=x#frag"
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != wantURL {
		t.Fatalf("got %q want %q", out.URL, wantURL)
	}
}

func TestQueryDuplicateCollapsesLikeSet(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test/s?a=1&a=2&b=3"}, "query:a", "9", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://t.test/s?a=9&b=3" {
		t.Fatalf("got %q", out.URL)
	}
}

// Percent-encoded parameter names still match, so a captured `na%6De` is found
// by name.
func TestQueryMatchesPercentEncodedName(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test/s?na%6De=1&b=2"}, "query:name", "9", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://t.test/s?name=9&b=2" {
		t.Fatalf("got %q", out.URL)
	}
}

func TestFormBodySplicePreservesBytes(t *testing.T) {
	req := Request{
		Method:  "POST",
		URL:     "https://t.test/login",
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:    "user=a%2Fb+c&pass=x&scope=all",
	}
	out, err := SetPoint(req, "body:user", "a b", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.Body != "user=a+b&pass=x&scope=all" {
		t.Fatalf("got %q", out.Body)
	}
}

func TestBodyControlRestoresRawBytes(t *testing.T) {
	req := Request{
		Method:  "POST",
		URL:     "https://t.test/login",
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		Body:    "user=a%2Fb+c&pass=x",
	}
	c := Candidate{Point: "body:user", Request: req}
	ctrl, err := baselineControlRequest(c)
	if err != nil {
		t.Fatal(err)
	}
	if ctrl.Body != req.Body {
		t.Fatalf("control body not byte-identical: %q", ctrl.Body)
	}
}

// End to end: a server that signs the raw query sees an unchanged signature
// while the target value still arrives decoded.
func TestSpliceKeepsSignatureStableEndToEnd(t *testing.T) {
	const captured = "a=%2Fp&q=widget&sig=1a2b3c"
	var seenQuery, seenValue string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		seenValue = r.URL.Query().Get("q")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	out, err := SetPoint(Request{Method: "GET", URL: srv.URL + "/s?" + captured}, "query:q", "widget' AND 1=1-- ", false)
	if err != nil {
		t.Fatal(err)
	}
	u := strings.TrimPrefix(out.URL, srv.URL)
	if !strings.HasPrefix(u, "/s?a=%2Fp&") || !strings.HasSuffix(u, "&sig=1a2b3c") {
		t.Fatalf("signed pairs rewritten: %s", u)
	}
	if _, err := http.Get(out.URL); err != nil {
		t.Fatal(err)
	}
	if seenValue != "widget' AND 1=1-- " {
		t.Errorf("server decoded %q", seenValue)
	}
	if !strings.Contains(seenQuery, "a=%2Fp") || !strings.Contains(seenQuery, "sig=1a2b3c") {
		t.Errorf("server saw rewritten bytes: %s", seenQuery)
	}
}

// Mutating the path must not rewrite the query or fragment.
func TestPathSpliceKeepsQueryBytes(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test/a/b?a=%2F&b=2#frag"}, "path", "/x y", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://t.test/x%20y?a=%2F&b=2#frag" {
		t.Fatalf("got %q", out.URL)
	}
}

func TestPathSpliceOnHostWithoutPath(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test?q=1"}, "path", "deep/p", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://t.test/deep/p?q=1" {
		t.Fatalf("got %q", out.URL)
	}
}

// A fragment is kept as captured instead of being re-encoded.
func TestPathSpliceKeepsRawFragment(t *testing.T) {
	out, err := SetPoint(Request{URL: "https://t.test/a?q=%2F#sec tion"}, "path", "/b", false)
	if err != nil {
		t.Fatal(err)
	}
	if out.URL != "https://t.test/b?q=%2F#sec tion" {
		t.Fatalf("got %q", out.URL)
	}
}
