package pipeline

import (
	"fmt"
	"strings"
)

// sqlErrorPattern recognizes common database error messages that prove an
// injected quote broke out of the query.
const sqlErrorPattern = `(?i)(unrecognized token|syntax error|sql syntax|sqlstate|sql exception|sqlexception|sqlite|ora-[0-9]{5}|mysql|postgres|pg::|odbc|unterminated (quoted )?string|quoted string not properly terminated|sql command not properly ended|invalid query)`

type webContract struct {
	class string
}

func (w webContract) Class() string { return w.class }

// WebContracts returns the v1 proof templates for HTTP/web findings.
func WebContracts() map[string]Contract {
	out := make(map[string]Contract)
	for _, class := range []string{"sqli", "xss", "ssrf", "idor", "auth_bypass", "rce"} {
		out[class] = webContract{class: class}
	}
	return out
}

func hintOr(c Candidate, key, def string) string {
	if v, ok := c.Hint[key]; ok && v != "" {
		return v
	}
	return def
}

// Plan turns a candidate into a concrete positive PoC and negative control.
func (w webContract) Plan(c Candidate, ctx PlanContext) (ProofPlan, error) {
	switch w.class {
	case "sqli":
		payload := hintOr(c, "payload", "'")
		pos, err := SetPoint(c.Request, c.Point, payload, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		return ProofPlan{
			Positive: pos,
			Negative: neg,
			PositiveChecks: []Check{
				{Kind: CheckBodyRegex, Value: sqlErrorPattern},
			},
			NegativeChecks: []Check{
				{Kind: CheckBodyNotRegex, Value: sqlErrorPattern},
			},
			Payload: payload,
			Summary: fmt.Sprintf("error-based SQLi payload %q at %s", payload, c.Point),
		}, nil

	case "xss":
		payload := hintOr(c, "payload", `<svg/onload=alert(1)>`)
		pos, err := SetPoint(c.Request, c.Point, payload, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		return ProofPlan{
			Positive: pos,
			Negative: neg,
			PositiveChecks: []Check{
				{Kind: CheckStatusEq, Value: "200"},
				{Kind: CheckBodyContains, Value: payload},
			},
			NegativeChecks: []Check{
				{Kind: CheckBodyNotContains, Value: payload},
			},
			Payload: payload,
			Summary: fmt.Sprintf("unencoded HTML reflection payload %q at %s", payload, c.Point),
		}, nil

	case "ssrf":
		cbPath := "/cb/" + ctx.Token
		payload := strings.TrimRight(ctx.CallbackBase, "/") + cbPath
		pos, err := SetPoint(c.Request, c.Point, payload, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		return ProofPlan{
			Positive: pos,
			Negative: neg,
			PositiveChecks: []Check{
				{Kind: CheckCallbackHit, Value: cbPath},
			},
			NegativeChecks: []Check{
				{Kind: CheckCallbackNotHit, Value: cbPath},
			},
			Payload: payload,
			Summary: fmt.Sprintf("server-side fetch of attacker callback %q at %s", payload, c.Point),
		}, nil

	case "idor":
		other := c.Hint["other_id"]
		if other == "" {
			other = c.Hint["payload"]
		}
		if other == "" {
			return ProofPlan{}, fmt.Errorf("idor contract needs hint.other_id (cross-tenant object identifier)")
		}
		marker := c.Hint["marker"]
		if marker == "" {
			return ProofPlan{}, fmt.Errorf("idor contract needs hint.marker (content unique to the other object)")
		}
		pos, err := SetPoint(c.Request, c.Point, other, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		return ProofPlan{
			Positive: pos,
			Negative: neg,
			PositiveChecks: []Check{
				{Kind: CheckBodyContains, Value: marker},
			},
			NegativeChecks: []Check{
				{Kind: CheckBodyNotContains, Value: marker},
			},
			Payload: other,
			Summary: fmt.Sprintf("cross-object access: swap %s to other id %q and look for %q", c.Point, other, marker),
		}, nil

	case "auth_bypass":
		payload := hintOr(c, "payload", "127.0.0.1")
		marker := c.Hint["marker"]
		pos, err := SetPoint(c.Request, c.Point, payload, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		posChecks := []Check{{Kind: CheckStatusEq, Value: "200"}}
		if marker != "" {
			posChecks = append(posChecks, Check{Kind: CheckBodyContains, Value: marker})
		}
		var negChecks []Check
		if marker != "" {
			negChecks = append(negChecks, Check{Kind: CheckBodyNotContains, Value: marker})
		} else {
			negChecks = append(negChecks, Check{Kind: CheckStatusIn, Value: "401,403"})
		}
		return ProofPlan{
			Positive:       pos,
			Negative:       neg,
			PositiveChecks: posChecks,
			NegativeChecks: negChecks,
			Payload:        payload,
			Summary:        fmt.Sprintf("trust/authorization bypass via %s=%q", c.Point, payload),
		}, nil

	case "rce":
		payload := hintOr(c, "payload", "127.0.0.1;id")
		marker := hintOr(c, "marker", "uid=")
		pos, err := SetPoint(c.Request, c.Point, payload, false)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := baselineControlRequest(c)
		if err != nil {
			return ProofPlan{}, err
		}
		return ProofPlan{
			Positive: pos,
			Negative: neg,
			PositiveChecks: []Check{
				{Kind: CheckBodyContains, Value: marker},
			},
			NegativeChecks: []Check{
				{Kind: CheckBodyNotContains, Value: marker},
			},
			Payload: payload,
			Summary: fmt.Sprintf("command injection payload %q at %s, expecting %q", payload, c.Point, marker),
		}, nil
	}
	return ProofPlan{}, fmt.Errorf("no web contract for class %q", w.class)
}
