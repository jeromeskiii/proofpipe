package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Version identifies proofpipe in generated artifacts such as SARIF. Release
// builds override it with -ldflags "-X proofpipe/pipeline.Version=<version>".
var Version = "0.3.3"

// SARIFLog is a minimal SARIF 2.1.0 document containing one proofpipe run.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri,omitempty"`
	Rules           []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription SARIFMessage   `json:"shortDescription"`
	Help             SARIFMessage   `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations"`
	Fingerprints        map[string]string `json:"fingerprints,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type SARIFLocation struct {
	PhysicalLocation *SARIFPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations,omitempty"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

type SARIFLogicalLocation struct {
	Name               string `json:"name,omitempty"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

var sarifClassDescriptions = map[string]string{
	"sqli":        "SQL injection",
	"xss":         "Reflected cross-site scripting",
	"stored_xss":  "Stored cross-site scripting",
	"ssrf":        "Server-side request forgery",
	"idor":        "Insecure direct object reference",
	"auth_bypass": "Authentication bypass",
	"rce":         "Remote command execution",
	"ssti":        "Server-side template injection",
	"xxe":         "XML external entity injection",
	"nosqli":      "NoSQL injection",
	"authz":       "Broken object-level authorization",
}

// BuildSARIF converts proofpipe findings into a SARIF 2.1.0 log. Rules are
// emitted once per vulnerability class; results carry the proof tier and
// stable fingerprints so code scanning can track the same finding across runs.
func BuildSARIF(findings []Finding) SARIFLog {
	classes := map[string]bool{}
	for _, f := range findings {
		classes[f.Class] = true
	}
	names := make([]string, 0, len(classes))
	for class := range classes {
		names = append(names, class)
	}
	sort.Strings(names)
	rules := make([]SARIFRule, 0, len(names))
	ruleIndex := make(map[string]int, len(names))
	for _, class := range names {
		desc := sarifClassDescriptions[class]
		if desc == "" {
			desc = class + " finding"
		}
		ruleIndex[class] = len(rules)
		rules = append(rules, SARIFRule{
			ID:               class,
			Name:             class,
			ShortDescription: SARIFMessage{Text: desc},
			Help:             SARIFMessage{Text: "Proof: positive PoC replayed twice plus a clean negative control."},
			Properties:       map[string]any{"tags": []string{"security", "web"}},
		})
	}
	results := make([]SARIFResult, 0, len(findings))
	for _, f := range findings {
		method, reqURL := sarifFindingRequest(f)
		level := sarifLevel(f.Severity)
		class := strings.ToLower(strings.TrimSpace(f.Class))
		if class == "" {
			class = "unknown"
		}
		idx, ok := ruleIndex[class]
		if !ok {
			idx = len(rules)
			ruleIndex[class] = idx
			rules = append(rules, SARIFRule{
				ID:               class,
				Name:             class,
				ShortDescription: SARIFMessage{Text: class + " finding"},
			})
		}
		message := fmt.Sprintf("%s: %s", f.Tier, f.Title)
		if f.Tier != TierVerified && strings.TrimSpace(f.Reason) != "" {
			message += " (" + f.Reason + ")"
		}
		// GitHub code scanning requires artifact URIs relative to the checkout
		// (file scheme); the request URL lives in properties.url and
		// logicalLocations instead.
		locURI := sarifArtifactURI(reqURL, f.ID)
		fp := sarifFingerprint(class, f.Point, method, reqURL, f.ID)
		props := map[string]any{
			"class":       class,
			"tier":        string(f.Tier),
			"verified":    f.Tier == TierVerified,
			"candidateId": f.CandidateID,
			"findingId":   f.ID,
			"point":       f.Point,
		}
		if f.Severity != "" {
			props["severity"] = f.Severity
		}
		if f.Payload != "" {
			props["payload"] = f.Payload
		}
		if reqURL != "" {
			props["url"] = reqURL
		}
		if method != "" {
			props["method"] = method
		}
		loc := SARIFLocation{
			PhysicalLocation: &SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: locURI},
				Region:           &SARIFRegion{StartLine: 1},
			},
		}
		if method != "" || reqURL != "" {
			loc.LogicalLocations = []SARIFLogicalLocation{{
				Name:               strings.TrimSpace(method + " " + requestPathOnly(reqURL)),
				FullyQualifiedName: strings.TrimSpace(method + " " + reqURL),
				Kind:               "resource",
			}}
		}
		results = append(results, SARIFResult{
			RuleID:              class,
			RuleIndex:           idx,
			Level:               level,
			Message:             SARIFMessage{Text: message},
			Locations:           []SARIFLocation{loc},
			Fingerprints:        map[string]string{"proofpipe/v1": fp},
			PartialFingerprints: map[string]string{"proofpipe/v1": fp},
			Properties:          props,
		})
	}
	return SARIFLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Tool: SARIFTool{Driver: SARIFDriver{
				Name:            "proofpipe",
				Version:         Version,
				SemanticVersion: Version,
				Rules:           rules,
			}},
			Results: results,
		}},
	}
}

// sarifArtifactURI maps a finding to a stable repo-relative artifact path so
// code scanning accepts it. The URL itself stays in properties and logicalLocations.
func sarifArtifactURI(rawURL, id string) string {
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			p := strings.Trim(u.Path, "/")
			if p != "" {
				return "proofpipe/" + p
			}
		}
	}
	return "proofpipe/" + url.PathEscape(id)
}

func sarifFindingRequest(f Finding) (method, rawURL string) {
	for _, e := range f.Evidence {
		if strings.HasPrefix(e.Sequence, "pos") && strings.TrimSpace(e.Request.URL) != "" {
			return strings.ToUpper(strings.TrimSpace(e.Request.Method)), e.Request.URL
		}
	}
	for _, e := range f.Evidence {
		if strings.TrimSpace(e.Request.URL) != "" {
			return strings.ToUpper(strings.TrimSpace(e.Request.Method)), e.Request.URL
		}
	}
	return "", ""
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	case "low", "info", "informational":
		return "note"
	default:
		return "warning"
	}
}

func requestPathOnly(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Path == "" {
		return raw
	}
	return u.Path
}

func sarifFingerprint(class, point, method, rawURL, id string) string {
	target := requestPathOnly(rawURL)
	if target == "" {
		target = id
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{
		strings.ToLower(class), strings.TrimSpace(point), strings.ToUpper(method), target,
	}, "|")))
	return hex.EncodeToString(sum[:16])
}

// WriteSARIF writes findings as SARIF 2.1.0 to path, optionally filtering to
// verified findings only.
func WriteSARIF(path string, findings []Finding, verifiedOnly bool) error {
	if verifiedOnly {
		filtered := make([]Finding, 0, len(findings))
		for _, f := range findings {
			if f.Tier == TierVerified {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}
	log := BuildSARIF(findings)
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal SARIF: %w", err)
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write SARIF: %w", err)
	}
	return nil
}

// LoadFindings reads findings.json from a file or a run directory.
func LoadFindings(path string) ([]Finding, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("findings path is required")
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		path = filepath.Join(path, "findings.json")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	if err := json.Unmarshal(data, &findings); err != nil {
		return nil, fmt.Errorf("parse findings: %w", err)
	}
	return findings, nil
}
