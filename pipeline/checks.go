package pipeline

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Check kinds.
const (
	CheckStatusEq            = "status_eq"
	CheckStatusIn            = "status_in"
	CheckBodyContains        = "body_contains"
	CheckBodyNotContains     = "body_not_contains"
	CheckBodyRegex           = "body_regex"
	CheckBodyNotRegex        = "body_not_regex"
	CheckCallbackHit         = "callback_hit"
	CheckCallbackNotHit      = "callback_not_hit"
	CheckBodyDiffersFrom     = "body_differs_from"
	CheckBodyEqualsFrom      = "body_equals_from"
	CheckStatusDiffersFrom   = "status_differs_from"
	CheckStatusEqualsFrom    = "status_equals_from"
	CheckResponseDiffersFrom = "response_differs_from"
	CheckResponseEqualsFrom  = "response_equals_from"
	CheckHeaderDiffersFrom   = "header_differs_from"
	CheckHeaderEqualsFrom    = "header_equals_from"
	CheckDurationDeltaGte    = "duration_delta_gte"
	CheckDurationDeltaLt     = "duration_delta_lt"
	CheckHeaderEquals        = "header_equals"
	CheckHeaderContains      = "header_contains"
	CheckJSONPathEquals      = "json_path_equals"
	CheckJSONPathContains    = "json_path_contains"
	CheckStateContains       = "state_contains"
	CheckStateNotContains    = "state_not_contains"
)

// EvalChecks returns true only if every check passes. Checks evaluate against
// the final step response unless Check.Step selects a specific step. cbMark is
// the callback log position captured before the chain started; callback checks
// only count hits that arrived after it.
func EvalChecks(checks []Check, exec *chainExecution, cb *CallbackServer, cbMark int) (bool, string) {
	for _, ch := range checks {
		resp, ok := exec.responseFor(ch.Step)
		if !ok {
			if ch.Step == "" {
				return false, "no response recorded"
			}
			return false, fmt.Sprintf("step %q has no response", ch.Step)
		}
		if ch.Kind == CheckStateContains || ch.Kind == CheckStateNotContains {
			res, ok := exec.StateOutputs[ch.Command]
			if !ok {
				return false, fmt.Sprintf("%s requires command output for %q", ch.Kind, ch.Command)
			}
			if res.Err != nil {
				return false, fmt.Sprintf("state command %q failed: %v", ch.Command, res.Err)
			}
			has := strings.Contains(res.Output, ch.Value)
			if ch.Kind == CheckStateContains {
				if !has {
					return false, fmt.Sprintf("state output does not contain %q", ch.Value)
				}
			} else if has {
				return false, fmt.Sprintf("state output contains %q", ch.Value)
			}
			continue
		}
		if isCrossStepCheck(ch.Kind) {
			other, otherOK := exec.responseFor(ch.OtherStep)
			if !otherOK {
				if ch.OtherStep == "" {
					return false, fmt.Sprintf("%s requires other_step", ch.Kind)
				}
				return false, fmt.Sprintf("other_step %q has no response", ch.OtherStep)
			}
			passed, detail := evalCrossStepCheck(ch, resp, other)
			if !passed {
				if ch.Step != "" {
					detail = fmt.Sprintf("step %q: %s", ch.Step, detail)
				}
				return false, detail
			}
			continue
		}
		if ok, detail := ch.Eval(resp, cb, cbMark); !ok {
			if ch.Step != "" {
				detail = fmt.Sprintf("step %q: %s", ch.Step, detail)
			}
			return false, detail
		}
	}
	return true, ""
}

func isCrossStepCheck(kind string) bool {
	switch kind {
	case CheckBodyDiffersFrom, CheckBodyEqualsFrom,
		CheckStatusDiffersFrom, CheckStatusEqualsFrom,
		CheckResponseDiffersFrom, CheckResponseEqualsFrom,
		CheckHeaderDiffersFrom, CheckHeaderEqualsFrom,
		CheckDurationDeltaGte, CheckDurationDeltaLt:
		return true
	default:
		return false
	}
}

func evalCrossStepCheck(c Check, a, b Response) (bool, string) {
	switch c.Kind {
	case CheckBodyDiffersFrom, CheckBodyEqualsFrom:
		ab := normalizeBodyForCompare(a.Body, c.Ignore)
		bb := normalizeBodyForCompare(b.Body, c.Ignore)
		differs := ab != bb
		if c.Kind == CheckBodyDiffersFrom {
			if differs {
				return true, ""
			}
			return false, fmt.Sprintf("body matches step %q", c.OtherStep)
		}
		if !differs {
			return true, ""
		}
		return false, fmt.Sprintf("body differs from step %q", c.OtherStep)
	case CheckStatusDiffersFrom, CheckStatusEqualsFrom:
		same := a.Status == b.Status
		if c.Kind == CheckStatusDiffersFrom {
			if !same {
				return true, ""
			}
			return false, fmt.Sprintf("status matches step %q (%d)", c.OtherStep, a.Status)
		}
		if same {
			return true, ""
		}
		return false, fmt.Sprintf("status %d differs from step %q (%d)", a.Status, c.OtherStep, b.Status)
	case CheckResponseDiffersFrom, CheckResponseEqualsFrom:
		ab := normalizeBodyForCompare(a.Body, c.Ignore)
		bb := normalizeBodyForCompare(b.Body, c.Ignore)
		same := a.Status == b.Status && ab == bb
		if c.Kind == CheckResponseDiffersFrom {
			if !same {
				return true, ""
			}
			return false, fmt.Sprintf("response matches step %q", c.OtherStep)
		}
		if same {
			return true, ""
		}
		return false, fmt.Sprintf("response differs from step %q", c.OtherStep)
	case CheckHeaderDiffersFrom, CheckHeaderEqualsFrom:
		name := strings.TrimSpace(c.Target)
		if name == "" {
			return false, fmt.Sprintf("%s: target header is empty", c.Kind)
		}
		av, aok := responseHeaderValue(a, name)
		bv, bok := responseHeaderValue(b, name)
		same := aok == bok && (!aok || av == bv)
		if c.Kind == CheckHeaderDiffersFrom {
			if !same {
				return true, ""
			}
			return false, fmt.Sprintf("header %q matches step %q", name, c.OtherStep)
		}
		if same {
			return true, ""
		}
		if !aok {
			return false, fmt.Sprintf("header %q missing on first response", name)
		}
		if !bok {
			return false, fmt.Sprintf("header %q missing on step %q", name, c.OtherStep)
		}
		return false, fmt.Sprintf("header %q differs from step %q", name, c.OtherStep)
	case CheckDurationDeltaGte, CheckDurationDeltaLt:
		threshold, err := strconv.ParseInt(strings.TrimSpace(c.Value), 10, 64)
		if err != nil || threshold < 0 {
			return false, fmt.Sprintf("%s: bad threshold %q", c.Kind, c.Value)
		}
		delta := a.DurationMS - b.DurationMS
		if c.Kind == CheckDurationDeltaGte {
			if delta >= threshold {
				return true, ""
			}
			return false, fmt.Sprintf("duration delta %dms < %dms", delta, threshold)
		}
		if delta < threshold {
			return true, ""
		}
		return false, fmt.Sprintf("duration delta %dms >= %dms", delta, threshold)
	default:
		return false, fmt.Sprintf("unknown cross-step check kind %q", c.Kind)
	}
}

// normalizeBodyForCompare removes probe payload strings (and common escaped
// forms) before comparing two bodies, so merely reflecting the payload cannot
// satisfy a boolean differential check.
func responseHeaderValue(resp Response, name string) (string, bool) {
	k := headerKey(resp.Headers, name)
	if k == "" {
		return "", false
	}
	return resp.Headers[k], true
}

func normalizeBodyForCompare(body string, ignore []string) string {
	if len(ignore) == 0 {
		return strings.TrimSpace(body)
	}
	seen := make(map[string]bool)
	var variants []string
	for _, raw := range ignore {
		if raw == "" {
			continue
		}
		escapedJSON := ""
		if b, err := json.Marshal(raw); err == nil && len(b) >= 2 {
			escapedJSON = string(b[1 : len(b)-1])
		}
		queryEscaped := url.QueryEscape(raw)
		for _, v := range []string{
			raw,
			html.EscapeString(raw),
			queryEscaped,
			strings.ReplaceAll(queryEscaped, "+", "%20"),
			url.PathEscape(raw),
			escapedJSON,
		} {
			if v != "" && !seen[v] {
				seen[v] = true
				variants = append(variants, v)
			}
		}
	}
	sort.Slice(variants, func(i, j int) bool { return len(variants[i]) > len(variants[j]) })
	out := body
	for _, v := range variants {
		out = strings.ReplaceAll(out, v, "{{PAYLOAD}}")
	}
	return strings.TrimSpace(out)
}

// Eval runs a single check against a response and callback log.
func (c Check) Eval(resp Response, cb *CallbackServer, cbMark int) (bool, string) {
	switch c.Kind {
	case CheckStatusEq:
		want, err := strconv.Atoi(c.Value)
		if err != nil {
			return false, fmt.Sprintf("status_eq: bad value %q", c.Value)
		}
		if resp.Status != want {
			return false, fmt.Sprintf("status %d != %d", resp.Status, want)
		}
		return true, ""
	case CheckStatusIn:
		for _, part := range strings.Split(c.Value, ",") {
			want, err := strconv.Atoi(strings.TrimSpace(part))
			if err == nil && resp.Status == want {
				return true, ""
			}
		}
		return false, fmt.Sprintf("status %d not in [%s]", resp.Status, c.Value)
	case CheckBodyContains:
		if !strings.Contains(resp.Body, c.Value) {
			return false, fmt.Sprintf("body does not contain %q", c.Value)
		}
		return true, ""
	case CheckBodyNotContains:
		if strings.Contains(resp.Body, c.Value) {
			return false, fmt.Sprintf("body contains %q", c.Value)
		}
		return true, ""
	case CheckBodyRegex:
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return false, fmt.Sprintf("body_regex: bad pattern %q: %v", c.Value, err)
		}
		if !re.MatchString(resp.Body) {
			return false, fmt.Sprintf("body does not match /%s/", c.Value)
		}
		return true, ""
	case CheckBodyNotRegex:
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return false, fmt.Sprintf("body_not_regex: bad pattern %q: %v", c.Value, err)
		}
		if re.MatchString(resp.Body) {
			return false, fmt.Sprintf("body matches /%s/", c.Value)
		}
		return true, ""
	case CheckCallbackHit:
		if cb == nil || !cb.HitSince(cbMark, c.Value) {
			return false, fmt.Sprintf("callback path %q not observed", c.Value)
		}
		return true, ""
	case CheckCallbackNotHit:
		if cb != nil && cb.HitSince(cbMark, c.Value) {
			return false, fmt.Sprintf("callback path %q was hit", c.Value)
		}
		return true, ""
	case CheckHeaderEquals, CheckHeaderContains:
		if strings.TrimSpace(c.Target) == "" {
			return false, fmt.Sprintf("%s: target header is empty", c.Kind)
		}
		k := headerKey(resp.Headers, c.Target)
		if k == "" {
			return false, fmt.Sprintf("header %q not present", c.Target)
		}
		actual := resp.Headers[k]
		if c.Kind == CheckHeaderEquals {
			if actual != c.Value {
				return false, fmt.Sprintf("header %q = %q, want %q", c.Target, actual, c.Value)
			}
			return true, ""
		}
		if !strings.Contains(actual, c.Value) {
			return false, fmt.Sprintf("header %q does not contain %q", c.Target, c.Value)
		}
		return true, ""
	case CheckJSONPathEquals, CheckJSONPathContains:
		if strings.TrimSpace(c.Target) == "" {
			return false, fmt.Sprintf("%s: target JSON path is empty", c.Kind)
		}
		dec := json.NewDecoder(strings.NewReader(resp.Body))
		dec.UseNumber()
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return false, fmt.Sprintf("response is not JSON: %v", err)
		}
		tokens, err := parseJSONPathTokens(c.Target)
		if err != nil {
			return false, err.Error()
		}
		v, ok, err := getJSONPathValue(doc, tokens)
		if err != nil {
			return false, err.Error()
		}
		if !ok {
			return false, fmt.Sprintf("json path %q not found", c.Target)
		}
		actual, err := formatJSONPointValue(v)
		if err != nil {
			return false, fmt.Sprintf("format json path %q: %v", c.Target, err)
		}
		if c.Kind == CheckJSONPathEquals {
			if actual != c.Value {
				return false, fmt.Sprintf("json path %q = %q, want %q", c.Target, actual, c.Value)
			}
			return true, ""
		}
		if !strings.Contains(actual, c.Value) {
			return false, fmt.Sprintf("json path %q does not contain %q", c.Target, c.Value)
		}
		return true, ""
	default:
		return false, fmt.Sprintf("unknown check kind %q", c.Kind)
	}
}
