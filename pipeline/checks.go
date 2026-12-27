package pipeline

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Check kinds.
const (
	CheckStatusEq        = "status_eq"
	CheckStatusIn        = "status_in"
	CheckBodyContains    = "body_contains"
	CheckBodyNotContains = "body_not_contains"
	CheckBodyRegex       = "body_regex"
	CheckBodyNotRegex    = "body_not_regex"
	CheckCallbackHit     = "callback_hit"
	CheckCallbackNotHit  = "callback_not_hit"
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
		if ok, detail := ch.Eval(resp, cb, cbMark); !ok {
			if ch.Step != "" {
				detail = fmt.Sprintf("step %q: %s", ch.Step, detail)
			}
			return false, detail
		}
	}
	return true, ""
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
	default:
		return false, fmt.Sprintf("unknown check kind %q", c.Kind)
	}
}
