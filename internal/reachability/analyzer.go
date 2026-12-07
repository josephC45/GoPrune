package reachability

import (
	m "goprune/internal/models"
	"strings"
)

func resolveAllImports(imports []string, index JarIndex) map[string]struct{} {
	coords := make(map[string]struct{})

	for _, raw := range imports {
		imp := strings.TrimSpace(raw)
		if imp == "" {
			continue
		}

		if strings.HasSuffix(imp, ".*") {
			pkg := strings.TrimSuffix(imp, ".*")
			if coord, ok := index.PackageToCoord[pkg]; ok {
				coords[coord] = struct{}{}
			}
			continue
		}

		if coord, ok := index.ClassToCoord[imp]; ok {
			coords[coord] = struct{}{}
			continue
		}

		// Handle static imports pointing to a field/method rather than a class:
		if lastDot := strings.LastIndex(imp, "."); lastDot != -1 {
			parentSym := imp[:lastDot]
			if coord, ok := index.ClassToCoord[parentSym]; ok {
				coords[coord] = struct{}{}
			}
		}
	}

	return coords
}

func classifyFinding(vulnCoord string, importedCoords map[string]struct{}, tree *m.DepTree) (m.Reachability, string) {
	if _, ok := importedCoords[vulnCoord]; ok {
		return m.ReachabilityHigh, vulnCoord
	}
	if ancestorCoord, ok := FindImportedAncestor(tree, vulnCoord, importedCoords); ok {
		return m.ReachabilityTransitive, ancestorCoord
	}
	return m.ReachabilityLow, ""
}

func Analyze(findings []m.Finding, imports []string, index JarIndex, tree *m.DepTree) []m.ReachabilityResult {
	importedCoords := resolveAllImports(imports, index)

	results := make([]m.ReachabilityResult, 0, len(findings))
	for _, f := range findings {
		vulnCoord := strings.Join([]string{f.Dependency.GroupID, f.Dependency.ArtifactID, f.Dependency.Version}, ":")
		status, matched := classifyFinding(vulnCoord, importedCoords, tree)

		results = append(results, m.ReachabilityResult{
			Finding: f,
			Status:  string(status),
			Matched: matched,
		})
	}
	return results
}
