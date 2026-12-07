package maven

import (
	"encoding/json"
	"errors"
	"fmt"
	m "goprune/internal/models"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func findManifestFileDirectory(directory, buildType string) (manifestFileDirectory string, err error) {
	err = filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("Error occurred walking project directories looking for build type %q", buildType)

		}
		if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), buildType) {
			manifestFileDirectory = directory
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("No file found for build type %q", buildType)
	}
	if manifestFileDirectory == "" {
		return "", fmt.Errorf("No file found for build type %q", buildType)
	}
	return manifestFileDirectory, nil
}

func collectAllDependencies(dependency m.Dependency) (children []m.Dependency) {
	for _, child := range dependency.Children {
		children = append(children, child)
		children = append(children, collectAllDependencies(child)...)
	}
	return children
}

func parseDependencyTree(manifestFileDirectory string) ([]m.Dependency, error) {
	err := os.Chdir(manifestFileDirectory)
	if err != nil {
		return nil, fmt.Errorf("Issue changing directory to where manifest file resides")
	}

	cmd := exec.Command("mvn", "-B", "dependency:tree", "-DoutputType=json", "-DoutputFile=dependency-tree.json")
	err = cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("Issue running cmd, see if you have the necessary build tools installed")
	}

	var dependency m.Dependency
	dependencyTreeContents, err := os.ReadFile("dependency-tree.json")
	if err != nil {
		return nil, fmt.Errorf("Issue reading dependency-tree.json file, perhaps it does not exist. Check working directory permissions")
	}

	err = json.Unmarshal(dependencyTreeContents, &dependency)
	if err != nil {
		return nil, fmt.Errorf("Issue parsing dependency-tree.json")
	}

	allDependencies := collectAllDependencies(dependency)
	return allDependencies, err
}

func deduplicateDependencies(dependencies []m.Dependency) (uniqueDependencies []m.Dependency) {
	seen := make(map[string]bool)
	for _, dependency := range dependencies {
		key := strings.Join([]string{dependency.GroupID, dependency.ArtifactID, dependency.Version}, ":")
		if seen[key] {
			continue
		}
		seen[key] = true
		uniqueDependencies = append(uniqueDependencies, dependency)
	}
	return uniqueDependencies
}

func buildDepTree(roots []m.Dependency) *m.DepTree {
	tree := &m.DepTree{
		ByCoord: make(map[string][]*m.DepNode),
	}

	var add func(dep m.Dependency, parent *m.DepNode)
	add = func(dep m.Dependency, parent *m.DepNode) {
		coord := strings.Join([]string{dep.GroupID, dep.ArtifactID, dep.Version}, ":")
		node := &m.DepNode{
			Coord:  coord,
			Parent: parent,
		}

		if parent == nil {
			tree.Roots = append(tree.Roots, node)
		} else {
			parent.Children = append(parent.Children, node)
		}
		tree.ByCoord[coord] = append(tree.ByCoord[coord], node)

		for _, child := range dep.Children {
			add(child, node)
		}
	}

	for _, root := range roots {
		add(root, nil)
	}

	return tree
}

func ParseProjectDependencies(directory, buildType string) ([]m.Dependency, *m.DepTree, error) {
	manifestFileDirectory, err := findManifestFileDirectory(directory, buildType)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "File or Directory missing:", err)
	}
	dependencies, err := parseDependencyTree(manifestFileDirectory)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "File or directory missing:", err)
	} else if errors.Is(err, os.ErrPermission) {
		fmt.Fprintln(os.Stderr, "Build tool cmd could not be run or file could not be written, check permissions", err)
	}
	return deduplicateDependencies(dependencies), buildDepTree(dependencies), nil
}
