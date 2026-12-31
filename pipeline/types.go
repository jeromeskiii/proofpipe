// Package pipeline implements the web proof pipeline: it turns candidate web
// findings into verified findings by replaying a positive PoC and a negative
// control, then recording tiered results, evidence, metrics, and recipes.
package pipeline

import (
	"context"
	"net/http"
	"time"
)

// Request is a captured HTTP request that can be replayed.
type Request struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Response is the recorded outcome of a replay.
type Response struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
	DurationMS int64             `json:"duration_ms"`
}

// Evidence anchors one replay to the request that produced it.
type Evidence struct {
	Sequence string   `json:"sequence"`       // pos_1, pos_2, neg_1
	Step     string   `json:"step,omitempty"` // step name in a chain
	Request  Request  `json:"request"`
	Response Response `json:"response"`
}

// Step is one request in a proof chain.
type Step struct {
	Name    string    `json:"name,omitempty"`
	Session string    `json:"session,omitempty"` // optional named session profile
	Request Request   `json:"request"`
	Extract []Extract `json:"extract,omitempty"`
}

// Extract captures a value from a step's response for later steps.
// Placeholders of the form {{name}} (or {{urlquery:name}}) in a later step's
// URL, headers, or body are replaced with the extracted value.
type Extract struct {
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`    // regex (default), json, header, cookie
	Pattern  string `json:"pattern,omitempty"` // regex, JSON dot path, header name, or cookie name
	Group    int    `json:"group,omitempty"`   // regex group; 0 = first group if present, else whole match
	Optional bool   `json:"optional,omitempty"`
}

// Chain is an ordered sequence of HTTP requests replayed as one proof.
type Chain struct {
	Steps []Step `json:"steps"`
}

// Candidate is an unverified finding handed to the pipeline.
type Candidate struct {
	ID       string  `json:"id"`
	Class    string  `json:"class"` // sqli, xss, ssrf, idor, auth_bypass, rce
	Title    string  `json:"title"`
	Severity string  `json:"severity,omitempty"`
	Stack    string  `json:"stack,omitempty"`
	Point    string  `json:"point"` // query:<name>, header:<name>, cookie:<name>, body:<field>, json:<path>, path
	Request  Request `json:"request"`
	// Session selects a named session profile for every chain step that does
	// not set one. Empty uses the default/top-level session.
	Session string            `json:"session,omitempty"`
	Hint    map[string]string `json:"hint,omitempty"`
	// Chain enables multi-request proofs. When empty, Request is used as a
	// single-step chain.
	Chain []Step `json:"chain,omitempty"`
	// TargetStep selects the step Point mutates: a step name, "#N" (1-based),
	// or "" / "last" for the final step.
	TargetStep string `json:"target_step,omitempty"`
	// CheckStep selects which chain step's response checks evaluate: a step
	// name, "#N" (1-based), or "" / "final" for the final step. It can also be
	// supplied as hint.check_step.
	CheckStep string `json:"check_step,omitempty"`
}

// Tier is the trust level of a finding.
type Tier string

const (
	TierCandidate  Tier = "candidate"  // positive PoC not proven
	TierReproduced Tier = "reproduced" // positive repeats, but negative control also shows the effect
	TierFlaky      Tier = "flaky"      // positive proven on only one of two runs
	TierVerified   Tier = "verified"   // positive proven twice and negative control is clean
)

// Check is a machine-checkable assertion over a replayed response or callback log.
type Check struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
	// Step optionally selects a step response by name or "#N"; empty means the
	// final response of the chain.
	Step string `json:"step,omitempty"`
	// OtherStep selects the comparison step for cross-step checks such as
	// body/status/response/header_differs_from/_equals_from and
	// duration_delta_gte/duration_delta_lt.
	OtherStep string `json:"other_step,omitempty"`
	// Ignore lists probe payload strings to normalize out of bodies before a
	// body comparison (including common URL/HTML/JSON escaped variants).
	Ignore []string `json:"ignore,omitempty"`
	// Target is the header name or JSON path for header_*/json_path_* checks.
	Target string `json:"target,omitempty"`
	// Command is the shell command for state_contains/state_not_contains checks.
	Command string `json:"command,omitempty"`
}

// ProofPlan is a contract's concrete positive PoC and negative control.
type ProofPlan struct {
	Positive       Chain   `json:"positive"`
	Negative       Chain   `json:"negative"`
	PositiveChecks []Check `json:"positive_checks"`
	NegativeChecks []Check `json:"negative_checks"`
	Payload        string  `json:"payload,omitempty"`
	Summary        string  `json:"summary,omitempty"`
}

// PlanContext carries per-candidate runtime inputs into a contract.
type PlanContext struct {
	CallbackBase string // e.g. http://127.0.0.1:54321
	Token        string // unique token for callback URLs
}

// Contract is a proof template for one vulnerability class.
type Contract interface {
	Class() string
	Plan(c Candidate, ctx PlanContext) (ProofPlan, error)
}

// Finding is the persisted result of verifying one candidate.
type Finding struct {
	ID             string     `json:"id"`
	CandidateID    string     `json:"candidate_id"`
	Class          string     `json:"class"`
	Title          string     `json:"title"`
	Severity       string     `json:"severity,omitempty"`
	Stack          string     `json:"stack,omitempty"`
	Point          string     `json:"point"`
	Tier           Tier       `json:"tier"`
	Reason         string     `json:"reason"`
	Payload        string     `json:"payload,omitempty"`
	Steps          int        `json:"steps,omitempty"`
	PositiveChecks []Check    `json:"positive_checks,omitempty"`
	NegativeChecks []Check    `json:"negative_checks,omitempty"`
	Evidence       []Evidence `json:"evidence,omitempty"`
	DurationMS     int64      `json:"duration_ms"`
}

// ClassMetrics summarizes one vulnerability class in a run.
type ClassMetrics struct {
	Candidates int `json:"candidates"`
	Verified   int `json:"verified"`
	Reproduced int `json:"reproduced"`
	Flaky      int `json:"flaky"`
	Unverified int `json:"unverified"`
}

// Metrics is the funnel for a run.
type Metrics struct {
	RunID            string                  `json:"run_id"`
	StartedAt        string                  `json:"started_at"`
	DurationMS       int64                   `json:"duration_ms"`
	Candidates       int                     `json:"candidates"`
	Deduped          int                     `json:"deduped"`
	Unique           int                     `json:"unique"`
	Verified         int                     `json:"verified"`
	Reproduced       int                     `json:"reproduced"`
	Flaky            int                     `json:"flaky"`
	Unverified       int                     `json:"unverified"`
	ControlFailures  int                     `json:"control_failures"`
	VerificationRate float64                 `json:"verification_rate"`
	ProofsPerHour    float64                 `json:"proofs_per_hour"`
	AvgFindingMS     int64                   `json:"avg_finding_ms"`
	ByClass          map[string]ClassMetrics `json:"by_class"`
}

// Recipe is a successful proof plan remembered for reuse on the same stack.
// Candidate stores the replayable input so the proof can be re-run against a
// new build (see Pipeline.Replay). Legacy recipes from older runs have no
// Candidate and are reported as skipped on replay.
type Recipe struct {
	ID             string     `json:"id,omitempty"`
	Class          string     `json:"class"`
	Stack          string     `json:"stack"`
	Point          string     `json:"point"`
	Payload        string     `json:"payload"`
	Steps          int        `json:"steps,omitempty"`
	VerifiedCount  int        `json:"verified_count"`
	LastVerifiedAt string     `json:"last_verified_at"`
	Candidate      *Candidate `json:"candidate,omitempty"`
}

// RunResult is returned by Pipeline.Run.
type RunResult struct {
	RunID    string    `json:"run_id"`
	OutDir   string    `json:"out_dir"`
	Findings []Finding `json:"findings"`
	Metrics  Metrics   `json:"metrics"`
	Recipes  []Recipe  `json:"recipes"`
}

// Config controls a pipeline run.
type Config struct {
	RunID           string // optional; defaults to a timestamp + random suffix
	OutDir          string
	RecipeDir       string
	Workers         int
	Timeout         time.Duration
	Client          *http.Client
	Session         *Session
	BaseURL         string   // resolves relative candidate URLs (/path)
	AllowedHosts    []string // optional scope guard; empty allows any host
	CallbackListen  string   // e.g. 127.0.0.1:0 or 0.0.0.0:8888
	CallbackBaseURL string   // public/tunnel URL that forwards to CallbackListen
	// BeforeChain runs before every chain attempt (each positive run and the
	// negative control). Per-target environments use it to restore snapshots.
	BeforeChain func(ctx context.Context) error
	// StateRunner executes hint.state_command probes for server-side state
	// assertions. Nil runs commands with sh -c in the current directory.
	StateRunner StateRunner
	// Secrets are additional sensitive values to mask in finding output,
	// including reasons, payloads, checks, and evidence.
	Secrets []string
	// NoRedact disables default finding redaction of sensitive headers and
	// Secrets.
	NoRedact bool
	// Contracts registers additional or overriding proof contracts. Built-in
	// web contracts remain available unless overridden by class.
	Contracts []Contract
}
