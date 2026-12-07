package report

import (
	"encoding/json"
	"fmt"
	m "goprune/internal/models"
	"io"
	"strings"
)

type jsonFinding struct {
	VulnID       string         `json:"vuln_id"`
	Aliases      []string       `json:"aliases,omitempty"`
	Coordinate   string         `json:"coordinate"`
	Reachability m.Reachability `json:"reachability"`
	MatchedCoord string         `json:"matched_coord,omitempty"`
	FixedVersion []string       `json:"fixed_version,omitempty"`
	Summary      string         `json:"summary,omitempty"`
}

func RenderJSON(w io.Writer, findings []m.ReachabilityResult) error {
	out := make([]jsonFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, jsonFinding{
			VulnID:       f.Finding.VulnID,
			Aliases:      f.Finding.Aliases,
			Coordinate:   strings.Join([]string{f.Finding.Dependency.GroupID, f.Finding.Dependency.ArtifactID, f.Finding.Dependency.Version}, ":"),
			Reachability: m.Reachability(f.Status),
			MatchedCoord: f.Matched,
			FixedVersion: f.Finding.FixedVersion,
			Summary:      f.Finding.Summary,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("encoding findings as json: %w", err)
	}

	return nil
}