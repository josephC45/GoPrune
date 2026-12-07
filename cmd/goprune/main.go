package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	mvnTree "goprune/internal/maven"
	osvScan "goprune/internal/osv"
	internal "goprune/internal/reachability"
	report "goprune/internal/report"
	"os"
	"time"
)

func main() {
	projectPath := flag.String("path", ".", "Path of maven project to run goprune SCA against")
	buildType := flag.String("build-type", ".xml", "File extension used by build automation tool of project (e.g. mvn -> .xml)")
	flag.Parse()

	fmt.Println("Parsing dependency tree...")
	uniqueDependencies, dependencyTree, err := mvnTree.ParseProjectDependencies(*projectPath, *buildType)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(os.Stderr, "Error occurred: ", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fmt.Println("Querying OSV for vulnerabilities...")
	findings, err := osvScan.OSVScan(ctx, uniqueDependencies)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Indexing jar files from .m2 ...")
	jarIndex, err := internal.HandleJarIndexer(uniqueDependencies)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(os.Stderr, "Error occurred: ", err)
	}

	fmt.Println("Scanning import statements from java files...")
	imports, err := internal.ScanJavaImports("\\testdata\\sample-project") //insert path to project here
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintln(os.Stderr, "Error occurred: ", err)
	}
	fmt.Println("Results:")
	results := internal.Analyze(findings, imports, *jarIndex, dependencyTree)
	if err := report.RenderJSON(os.Stdout, results); err != nil {
		fmt.Fprintln(os.Stderr, "rendering report: %w", err)
	}
}
