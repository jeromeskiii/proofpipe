package pipeline

import (
	"fmt"
	"strings"
)

// sqlErrorProduct names database products that may appear in an error message.
// A product name alone is never evidence of an injection, so every product
// alternative below has to be followed by an error word.
const sqlErrorProduct = `(?:sqlite|mysql|mariadb|postgres(?:ql)?|odbc|oracle|mssql|sql server)`

// sqlErrorPattern recognizes database error messages that prove an injected
// quote broke out of the query.
//
// A bare product name proves nothing: a page advertising "Powered by SQLite" or
// "MySQL 8" satisfies the error check, and the untouched baseline page then
// satisfies the negative control as well, so the finding sits at "reproduced"
// forever and can never verify. Product names are therefore only accepted next
// to an error word (sqlite3.OperationalError, PG::SyntaxError,
// MySQLSyntaxErrorException); the remaining alternatives are error text that
// stands on its own.
const sqlErrorPattern = `(?i)(` +
	// Error text that stands on its own.
	`unrecognized token|` +
	`syntax error|` +
	`sql syntax|` +
	`sqlstate|` +
	`sql exception|` +
	`sqlexception|` +
	`invalid query|` +
	`invalid object name|` +
	// Dialect-specific error text.
	`ora-[0-9]{5}|` + // Oracle
	`pls-[0-9]{5}|` + // Oracle PL/SQL
	`unterminated (quoted )?string|` + // PostgreSQL
	`quoted string not properly terminated|` + // MySQL
	`sql command not properly ended|` + // Oracle
	`incorrect syntax near|` + // SQL Server
	`unclosed quotation mark|` + // SQL Server
	`no such (table|column):|` + // SQLite
	`ambiguous column name|` + // SQLite
	`near "[^"]*":|` + // SQLite
	`\[microsoft\]\[odbc|` + // SQL Server ODBC driver banner
	`sql[a-z]*error|` + // SQLSyntaxErrorException
	// Product names, each requiring an adjacent error word.
	sqlErrorProduct + `[ \t.:_0-9]{0,3}(?:[a-z0-9_]+[ \t.:_0-9]{0,2})?(?:error|exception)|` +
	`pg::[a-z]*(?:error|exception|invalid|unknown|undefined|failure)|` + // PostgreSQL class names
	`mysql_[a-z_]+\(\) expects` + // mysql_fetch_array() expects parameter 1
	`)`

type webContract struct {
	class string
}

func (w webContract) Class() string { return w.class }

// WebContracts returns the v1 proof templates for HTTP/web findings.
func WebContracts() map[string]Contract {
	out := make(map[string]Contract)
	for _, class := range []string{"sqli", "xss", "stored_xss", "ssrf", "idor", "auth_bypass", "rce", "ssti", "xxe", "nosqli", "authz"} {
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

// Plan turns a candidate into a concrete positive PoC chain and negative
// control chain. For single-request candidates both chains have one step; for
// multi-request candidates the trigger is applied to the target step only.
func (w webContract) Plan(c Candidate, ctx PlanContext) (ProofPlan, error) {
	plan, err := w.buildPlan(c, ctx)
	if err != nil {
		return ProofPlan{}, err
	}
	plan = applyCheckStep(c, plan)
	return applyStateChecks(c, plan), nil
}

func applyStateChecks(c Candidate, plan ProofPlan) ProofPlan {
	command := strings.TrimSpace(c.Hint["state_command"])
	if command == "" {
		return plan
	}
	marker := strings.TrimSpace(c.Hint["state_marker"])
	if marker == "" {
		marker = c.Hint["marker"]
	}
	if marker == "" {
		marker = plan.Payload
	}
	if marker == "" {
		return plan
	}
	plan.PositiveChecks = append(plan.PositiveChecks, Check{
		Kind:    CheckStateContains,
		Command: command,
		Value:   marker,
	})
	plan.NegativeChecks = append(plan.NegativeChecks, Check{
		Kind:    CheckStateNotContains,
		Command: command,
		Value:   marker,
	})
	return plan
}

func applyCheckStep(c Candidate, plan ProofPlan) ProofPlan {
	step := strings.TrimSpace(c.CheckStep)
	if step == "" {
		step = strings.TrimSpace(c.Hint["check_step"])
	}
	if step == "" {
		return plan
	}
	isState := func(kind string) bool {
		return kind == CheckStateContains || kind == CheckStateNotContains
	}
	for i := range plan.PositiveChecks {
		if !isCrossStepCheck(plan.PositiveChecks[i].Kind) && !isState(plan.PositiveChecks[i].Kind) {
			plan.PositiveChecks[i].Step = step
		}
	}
	for i := range plan.NegativeChecks {
		if !isCrossStepCheck(plan.NegativeChecks[i].Kind) && !isState(plan.NegativeChecks[i].Kind) {
			plan.NegativeChecks[i].Step = step
		}
	}
	return plan
}

func (w webContract) buildPlan(c Candidate, ctx PlanContext) (ProofPlan, error) {
	switch w.class {
	case "sqli":
		return planSQLi(c)

	case "xss":
		payload := hintOr(c, "payload", `<svg/onload=alert(1)>`)
		pos, err := positiveChain(c, payload)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := negativeChain(c)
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
		pos, err := positiveChain(c, payload)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := negativeChain(c)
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
		pos, err := positiveChain(c, other)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := negativeChain(c)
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
		pos, err := positiveChain(c, payload)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := negativeChain(c)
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

	case "stored_xss":
		return planStoredXSS(c)

	case "ssti":
		return planSSTI(c)

	case "nosqli":
		return planNoSQLi(c)

	case "xxe":
		return planXXE(c, ctx)

	case "authz":
		return planAuthz(c)

	case "rce":
		payload := hintOr(c, "payload", "127.0.0.1;id")
		marker := hintOr(c, "marker", "uid=")
		pos, err := positiveChain(c, payload)
		if err != nil {
			return ProofPlan{}, err
		}
		neg, err := negativeChain(c)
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
