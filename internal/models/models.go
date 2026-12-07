package models

// Dependencies from pom.xml
type Dependency struct {
	GroupID    string       `json:"groupId"`
	ArtifactID string       `json:"artifactId"`
	Version    string       `json:"version"`
	Type       string       `json:"type"`
	Scope      string       `json:"scope"`
	Children   []Dependency `json:"children"`
}

// Dependencies for the osv query
type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}
type OSVQuery struct {
	Package OSVPackage `json:"package"`
	Version string     `json:"version"`
}
type OSVBatchRequest struct {
	Queries []OSVQuery `json:"queries"`
}

// Response struct from osv batchquery
type OSVBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
	} `json:"results"`
}

// Response struct from osv correlating to specific vuln
type OSVVulnDetail struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced,omitempty"`
				Fixed        string `json:"fixed,omitempty"`
				LastAffected string `json:"last_affected,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Struct for creating the parent/child n-ary tree so we can keep track of relations
type DepNode struct {
	Coord    string
	Parent   *DepNode
	Children []*DepNode
}
type DepTree struct {
	Roots   []*DepNode
	ByCoord map[string][]*DepNode
}

type Reachability string

const (
	ReachabilityHigh       Reachability = "HIGH"
	ReachabilityTransitive Reachability = "TRANSITIVE"
	ReachabilityLow        Reachability = "LOW"
)

type Finding struct {
	VulnID       string		// OSV/GHSA identifier (e.g., "GHSA-xxxx-xxxx-xxxx")
	Aliases      []string	// Related IDs such as CVE numbers (e.g., ["CVE-2021-44228"])
	Summary      string       
	FixedVersion []string     
	Dependency   Dependency   
	Reachability Reachability 
	MatchedCoord string		// Coordinate that matched source imports (vuln coord or ancestor coord)
}

// Struct used to aggregate our findings to print to stdout (json)
type ReachabilityResult struct {
	Finding Finding
	Status  string // "HIGH", "TRANSITIVE", "LOW"
	Matched string // Coordinate that triggered the match, if any
}
