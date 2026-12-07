package reachability

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func normalizeImportStatement(line string) string {
	s := strings.TrimPrefix(line, "import ")
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "static ")
	s = strings.TrimSpace(s)

	// Trim semicolon and anything after it
	if idx := strings.Index(s, ";"); idx != -1 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func isTypeDeclaration(line string) bool {
	tokens := []string{
		"public class ", "class ",
		"public interface ", "interface ",
		"public enum ", "enum ",
		"public record ", "record ",
		"public @interface ", "@interface ",
		"abstract class ", "final class ", "sealed class ",
	}
	for _, tok := range tokens {
		if strings.HasPrefix(line, tok) {
			return true
		}
	}
	return false
}

func parseFileImports(filePath string) (imports []string, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
Loop:
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "":
			continue
		case line == "" || strings.HasPrefix(line, "package "):
			continue
		case strings.HasPrefix(line, "import "):
			cleaned := normalizeImportStatement(line)
			if cleaned != "" {
				imports = append(imports, cleaned)
			}
			continue
		// Once we reach type declarations (class, interface, enum, record, etc.) imports are finished
		case isTypeDeclaration(line):
			break Loop
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return imports, nil
}

/* ScanJavaImports walks <projectDir>/src/main/java and returns unique normalized import paths (e.g., "com.fasterxml.jackson.core.JsonParser"
   or "org.slf4j.*").
*/
func ScanJavaImports(projectDir string) (imports []string, err error) {
	mainSrcDir := filepath.Join(projectDir, "src", "main", "java")

	info, err := os.Stat(mainSrcDir)
	if err != nil {
		if os.IsNotExist(err) {
			// Project has no src/main/java directory; no source imports to match.
			return nil, nil
		}
		return nil, fmt.Errorf("stat %q: %w", mainSrcDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("expected directory at %q", mainSrcDir)
	}

	seen := make(map[string]struct{})
	err = filepath.WalkDir(mainSrcDir, func(path string, d fs.DirEntry, walkErr error) error {
		switch {
		case walkErr != nil:
			return walkErr
		case d.IsDir():
			return nil
		case !strings.HasSuffix(d.Name(), ".java"):
			return nil
		}
		fileImports, err := parseFileImports(path)
		if err != nil {
			return fmt.Errorf("scanning %q: %w", path, err)
		}

		for _, imp := range fileImports {
			if _, exists := seen[imp]; !exists {
				seen[imp] = struct{}{}
				imports = append(imports, imp)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking java sources in %q: %w", mainSrcDir, err)
	}

	return imports, nil
}