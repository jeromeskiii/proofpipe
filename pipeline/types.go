// Package pipeline implements the web proof pipeline: it turns candidate web
// findings into verified findings by replaying a positive PoC and a negative
// control, then recording tiered results, evidence, metrics, and recipes.
package pipeline

import (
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
	Sequence string   `json:"sequence"` // pos_1, pos_2, neg_1
	Request  Request  `json:"request"`
	Response Response `json:"response"`
}

// Candidate is an unverified finding handed to the pipeline.
type Candidate struct {
	ID       string            `json:"id"`
	Class    string            `json:"class"` // sqli, xss, ssrf, idor, auth_bypass, rce
	Title    string            `json:"title"`
	Severity string            `json:"severity,omitempty"`
	Stack    string            `json:"stack,omitempty"`
	Point    string            `json:"point"` // query:<name>, header:<name>, body:<field>, path
	Request  Request           `json:"request"`
	Hint     map[string]string `json:"hint,omitempty"`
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
}

// ProofPlan is a contract's concrete positive PoC and negative control.
type ProofPlan struct {
	Positive       Request `json:"positive"`
	Negative       Request `json:"negative"`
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
type Recipe struct {
	Class          string `json:"class"`
	Stack          string `json:"stack"`
	Point          string `json:"point"`
	Payload        string `json:"payload"`
	VerifiedCount  int    `json:"verified_count"`
	LastVerifiedAt string `json:"last_verified_at"`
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
	OutDir          string
	RecipeDir       string
	Workers         int
	Timeout         time.Duration
	Client          *http.Client
	Session         *Session
	AllowedHosts    []string // optional scope guard; empty allows any host
	CallbackListen  string   // e.g. 127.0.0.1:0 or 0.0.0.0:8888
	CallbackBaseURL string   // public/tunnel URL that forwards to CallbackListen
}
