package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Replay statuses describe what happened when a previously verified proof was
// re-run against a target (usually a new build).
const (
	ReplayOpen       = "open"       // proof still verifies: finding still present
	ReplayReproduced = "reproduced" // positive still fires, control also fires
	ReplayFlaky      = "flaky"      // positive proven on only one of two runs
	ReplayFixed      = "fixed"      // positive no longer proven: fix landed
	ReplaySkipped    = "skipped"    // recipe has no stored candidate (legacy)
)

// ReplayEntry is the replay outcome for one recipe.
type ReplayEntry struct {
	CandidateID string `json:"candidate_id"`
	Title       string `json:"title,omitempty"`
	Class       string `json:"class"`
	Stack       string `json:"stack,omitempty"`
	Point       string `json:"point"`
	Status      string `json:"status"`
	Tier        Tier   `json:"tier,omitempty"`
	FindingID   string `json:"finding_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// ReplayReport is written to replay.json in the replay run directory.
type ReplayReport struct {
	RunID      string        `json:"run_id"`
	OutDir     string        `json:"out_dir"`
	StartedAt  string        `json:"started_at"`
	DurationMS int64         `json:"duration_ms"`
	Total      int           `json:"total"`
	Open       int           `json:"open"`
	Reproduced int           `json:"reproduced"`
	Flaky      int           `json:"flaky"`
	Fixed      int           `json:"fixed"`
	Skipped    int           `json:"skipped"`
	Entries    []ReplayEntry `json:"entries"`
}

// Unfixed counts recipes whose proof still reproduces in some form. This is
// the set that fails a replay CI gate (--fail-on-open).
func (r *ReplayReport) Unfixed() int {
	return r.Open + r.Reproduced + r.Flaky
}

// LoadRecipes reads recipes.json from a file or from a directory.
func LoadRecipes(path string) ([]Recipe, error) {
	if path == "" {
		return nil, fmt.Errorf("recipes path is required")
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, "recipes.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var recipes []Recipe
	if err := json.Unmarshal(data, &recipes); err == nil {
		return recipes, nil
	}
	var wrapped struct {
		Recipes []Recipe `json:"recipes"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return nil, fmt.Errorf("parse recipes: %w", err)
	}
	return wrapped.Recipes, nil
}

// RewriteTarget rewrites the scheme+host (and optional base path) of every
// request in a candidate to point at targetBase, keeping each request's path
// and query. Relative request URLs are resolved against targetBase.
func RewriteTarget(c *Candidate, targetBase string) error {
	if c == nil {
		return nil
	}
	base, err := url.Parse(strings.TrimSpace(targetBase))
	if err != nil {
		return fmt.Errorf("parse target %q: %w", targetBase, err)
	}
	if base.Scheme == "" || base.Host == "" {
		return fmt.Errorf("target %q must include scheme and host, e.g. https://target.test", targetBase)
	}
	basePath := strings.TrimRight(base.Path, "/")
	rewrite := func(req *Request) error {
		if strings.TrimSpace(req.URL) == "" {
			return nil
		}
		u, err := url.Parse(req.URL)
		if err != nil {
			return fmt.Errorf("parse request URL %q: %w", req.URL, err)
		}
		if u.IsAbs() {
			u.Scheme = base.Scheme
			u.Host = base.Host
			u.User = base.User
			if basePath != "" && !strings.HasPrefix(u.Path, basePath+"/") && u.Path != basePath {
				u.Path = basePath + "/" + strings.TrimLeft(u.Path, "/")
			}
			req.URL = u.String()
			return nil
		}
		req.URL = strings.TrimRight(base.String(), "/") + "/" + strings.TrimLeft(req.URL, "/")
		return nil
	}
	if err := rewrite(&c.Request); err != nil {
		return err
	}
	for i := range c.Chain {
		if err := rewrite(&c.Chain[i].Request); err != nil {
			return err
		}
	}
	return nil
}

// RewriteRecipesTarget rewrites every stored candidate in recipes to targetBase.
func RewriteRecipesTarget(recipes []Recipe, targetBase string) error {
	for i := range recipes {
		if recipes[i].Candidate == nil {
			continue
		}
		if err := RewriteTarget(recipes[i].Candidate, targetBase); err != nil {
			return err
		}
	}
	return nil
}

// Replay re-verifies previously verified proofs (from recipes) against the
// current target and reports which findings are fixed and which still
// reproduce. It writes findings, metrics, and replay.json into the replay run
// directory and leaves the source recipes untouched.
func (p *Pipeline) Replay(ctx context.Context, recipes []Recipe) (*ReplayReport, error) {
	started := time.Now().UTC()
	report := &ReplayReport{Total: len(recipes)}
	usedIDs := map[string]bool{}
	var candidates []Candidate
	entries := make([]ReplayEntry, 0, len(recipes))
	type pending struct {
		entryIdx int
		cid      string
	}
	pend := make([]pending, 0, len(recipes))

	for i, r := range recipes {
		if r.Candidate == nil {
			entries = append(entries, ReplayEntry{
				CandidateID: r.ID,
				Class:       r.Class,
				Stack:       r.Stack,
				Point:       r.Point,
				Status:      ReplaySkipped,
				Reason:      "recipe has no stored candidate",
			})
			report.Skipped++
			continue
		}
		c := cloneCandidate(*r.Candidate)
		id := strings.TrimSpace(c.ID)
		if id == "" {
			id = strings.TrimSpace(r.ID)
		}
		if id == "" {
			id = fmt.Sprintf("replay-%03d", i+1)
		}
		baseID := id
		for n := 2; usedIDs[id]; n++ {
			id = fmt.Sprintf("%s-%d", baseID, n)
		}
		usedIDs[id] = true
		c.ID = id
		if c.Class == "" {
			c.Class = r.Class
		}
		if c.Point == "" {
			c.Point = r.Point
		}
		if c.Stack == "" {
			c.Stack = r.Stack
		}
		if c.Title == "" {
			c.Title = r.Class + " proof " + r.Point
		}
		entries = append(entries, ReplayEntry{
			CandidateID: id,
			Title:       c.Title,
			Class:       c.Class,
			Stack:       c.Stack,
			Point:       c.Point,
		})
		pend = append(pend, pending{entryIdx: len(entries) - 1, cid: id})
		candidates = append(candidates, c)
	}

	// Replay must not rewrite the source recipes.json (e.g. an env dir keeps
	// history for fixed findings too).
	cfg := p.cfg
	cfg.RecipeDir = ""
	rp := New(cfg)
	p.contractsMu.RLock()
	for _, c := range p.contracts {
		if err := rp.Register(c); err != nil {
			p.contractsMu.RUnlock()
			return nil, err
		}
	}
	p.contractsMu.RUnlock()
	res, err := rp.run(ctx, candidates, false)
	if err != nil {
		return nil, err
	}
	report.RunID = res.RunID
	report.OutDir = res.OutDir

	findingsByCandidate := make(map[string]Finding, len(res.Findings))
	for _, f := range res.Findings {
		findingsByCandidate[f.CandidateID] = f
	}
	for _, pd := range pend {
		e := &entries[pd.entryIdx]
		f, ok := findingsByCandidate[pd.cid]
		if !ok {
			e.Status = ReplayFixed
			e.Reason = "candidate was deduped against another recipe"
			report.Fixed++
			continue
		}
		e.FindingID = f.ID
		e.Tier = f.Tier
		e.Reason = f.Reason
		switch f.Tier {
		case TierVerified:
			e.Status = ReplayOpen
			report.Open++
		case TierReproduced:
			e.Status = ReplayReproduced
			report.Reproduced++
		case TierFlaky:
			e.Status = ReplayFlaky
			report.Flaky++
		default:
			e.Status = ReplayFixed
			report.Fixed++
		}
	}
	report.Entries = entries
	finished := time.Now().UTC()
	report.StartedAt = started.Format(time.RFC3339)
	report.DurationMS = finished.Sub(started).Milliseconds()
	if err := (&Store{Dir: res.OutDir}).WriteJSON("replay.json", report); err != nil {
		return nil, fmt.Errorf("write replay report: %w", err)
	}
	return report, nil
}
