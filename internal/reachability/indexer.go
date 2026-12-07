package reachability

import (
	"archive/zip"
	"errors"
	"fmt"
	m "goprune/internal/models"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

type JarIndex struct {
	ClassToCoord   map[string]string
	PackageToCoord map[string]string
}

func jarPath(m2Repo string, dependency m.Dependency) string {
	groupPath := strings.ReplaceAll(dependency.GroupID, ".", string(os.PathSeparator))

	ext := dependency.Type
	if ext == "" || ext == "test-jar" || ext == "bundle" {
		ext = "jar"
	}

	filename := fmt.Sprintf("%s-%s.%s", dependency.ArtifactID, dependency.Version, ext)
	return filepath.Join(m2Repo, groupPath, dependency.ArtifactID, dependency.Version, filename)
}

func indexSingleJar(jarPath, coord string, idx *JarIndex) error {
	reader, err := zip.OpenReader(jarPath)
	if err != nil {
		return err
	}
	defer reader.Close()

	for _, file := range reader.File {

		if file.FileInfo().IsDir() || !strings.HasSuffix(file.Name, ".class") {
			continue
		}

		base := path.Base(file.Name)
		if base == "module-info.class" || base == "package-info.class" {
			continue
		}

		cleanPath := file.Name
		switch {
		case file.FileInfo().IsDir() || !strings.HasSuffix(file.Name, ".class"):
			parts := strings.SplitN(cleanPath, "/", 4)
			if len(parts) < 4 {
				continue
			}
			cleanPath = parts[3]
		case strings.HasPrefix(cleanPath, "META-INF/"):
			continue
		}

		symbol := strings.ReplaceAll(strings.TrimSuffix(cleanPath, ".class"), "/", ".")
		lastDot := strings.LastIndex(symbol, ".")
		if lastDot == -1 {
			continue
		}
		pkg := symbol[:lastDot]

		if dollar := strings.IndexByte(symbol, '$'); dollar != -1 {
			after := symbol[dollar+1:]
			if len(after) > 0 && unicode.IsDigit(rune(after[0])) {
				continue // Skip anonymous inner classes like Foo$1
			}
			symbol = strings.ReplaceAll(symbol, "$", ".")
		}

		idx.ClassToCoord[symbol] = coord
		idx.PackageToCoord[pkg] = coord
	}

	return nil
}

func buildJarIndex(m2Repo string, dependencies []m.Dependency) (*JarIndex, error) {
	idx := &JarIndex{
		ClassToCoord:   make(map[string]string),
		PackageToCoord: make(map[string]string),
	}

	for _, dep := range dependencies {
		if dep.Type == "pom" || dep.Scope == "test" {
			continue
		}

		jarPath := jarPath(m2Repo, dep)
		coord := strings.Join([]string{dep.GroupID, dep.ArtifactID, dep.Version}, ":")
		if err := indexSingleJar(jarPath, coord, idx); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("indexing %s: %w", jarPath, err)
		}
	}

	return idx, nil
}

func HandleJarIndexer(dependencies []m.Dependency) (*JarIndex, error) {
	home, err := os.UserHomeDir()
	if errors.Is(err, os.ErrPermission) {
		fmt.Fprintln(os.Stderr, "Error navigating to home directory due to permissions: ", err)
	}

	m2Repo := filepath.Join(home, ".m2", "repository")
	idx, err := buildJarIndex(m2Repo, dependencies)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(os.Stderr, "Error occurred building jar index: ", err)
	}

	return idx, nil
}
