package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/bananeadin-code/saasift/internal/findings"
	"github.com/bananeadin-code/saasift/internal/scanner"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

type SARIF struct {
	w       io.Writer
	target  string
	version string
	rules   map[string]bool
	log     sarifLog
}

func NewSARIF(w io.Writer, target, version string) *SARIF {
	return &SARIF{
		w: w, target: target, version: version,
		rules: map[string]bool{},
		log: sarifLog{
			Version: "2.1.0",
			Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
			Runs: []sarifRun{{
				Tool: sarifTool{Driver: sarifDriver{
					Name:           "SaaSift",
					Version:        version,
					InformationURI: "https://github.com/bananeadin-code/saasift",
					Rules:          []sarifRule{},
				}},
				Results: []sarifResult{},
			}},
		},
	}
}

func (s *SARIF) Report(r scanner.Result) error {
	if r.Severity < findings.Low {
		return nil
	}
	uri := s.target + "/" + r.Path
	if strings.Contains(r.Path, "://") {
		uri = r.Path
	}

	parts := []string{fmt.Sprintf("%s responded %d", displayPath(r), r.Status)}
	parts = append(parts, r.Details...)
	for _, m := range r.Secrets {
		parts = append(parts, fmt.Sprintf("[%s] %s: %s", m.Severity, m.Title, m.Value))
	}

	cat := category(r)
	if len(r.Secrets) > 0 {
		cat = "secret"
	}
	s.add(cat, r.Severity, strings.Join(parts, " | "), uri)
	return nil
}

func (s *SARIF) Close() error {
	enc := json.NewEncoder(s.w)
	enc.SetIndent("", "  ")
	return enc.Encode(s.log)
}

func (s *SARIF) add(category string, sev findings.Severity, msg, uri string) {
	ruleID := category + "/" + sev.String()
	run := &s.log.Runs[0]
	if !s.rules[ruleID] {
		s.rules[ruleID] = true
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID:               ruleID,
			ShortDescription: sarifText{Text: ruleTitles[category]},
			Properties: map[string]any{
				"security-severity": securityScore(sev),
				"tags":              []string{"security"},
			},
		})
	}
	var loc sarifLocation
	loc.PhysicalLocation.ArtifactLocation.URI = uri
	run.Results = append(run.Results, sarifResult{
		RuleID:    ruleID,
		Level:     sarifLevel(sev),
		Message:   sarifText{Text: msg},
		Locations: []sarifLocation{loc},
	})
}

var ruleTitles = map[string]string{
	"exposed-path":      "Sensitive path exposed",
	"exposed-sourcemap": "Source map exposes original code",
	"cloud-storage":     "Cloud storage misconfiguration",
	"frontend":          "Sensitive data in frontend code",
	"secret":            "Credential exposed",
}

func category(r scanner.Result) string {
	switch r.Source {
	case "sourcemap":
		return "exposed-sourcemap"
	case "cloud":
		return "cloud-storage"
	case "javascript", "html":
		return "frontend"
	default:
		return "exposed-path"
	}
}

func sarifLevel(s findings.Severity) string {
	switch {
	case s >= findings.High:
		return "error"
	case s == findings.Medium:
		return "warning"
	default:
		return "note"
	}
}

func securityScore(s findings.Severity) string {
	switch s {
	case findings.Critical:
		return "9.5"
	case findings.High:
		return "8.0"
	case findings.Medium:
		return "5.5"
	default:
		return "2.0"
	}
}
