# GoPrune

**GoPrune** is a Go-based Software Composition Analysis (SCA) and reachability analyzer for Maven projects. It parses dependency graphs, indexes `.m2` JAR archives and Java source imports, queries the OSV vulnerability database, and classifies findings by reachability (`HIGH`, `TRANSITIVE`, or `LOW`) so security and engineering teams can prioritize actionable fixes.

## Prerequisites

* **Go** (to build and run `goprune`)
* **Apache Maven (`mvn`)** installed and available in `PATH` — required because `goprune` builds the dependency graph by running `mvn` commands against the target project.
* **Read access to `~/.m2`:** `goprune` requires permissions to read the `.m2` directory in the user's home folder so it can inspect cached `.jar` archives and index Java classes/packages. (`must change line 43 of main.go`)
* **Write access to the target Java project directory:** During execution, `goprune` writes the dependency tree JSON output into the target Java project directory. (`will change in future to be file saved elsewhere or a tmp file`)

## How Reachability Classification Works

`goprune` evaluates each vulnerability finding against Java source imports and the Maven dependency tree (`DepTree`):

| Level | Condition | `MatchedCoord` |
| :--- | :--- | :--- |
| **`HIGH`** | The vulnerable coordinate is directly imported in project Java source files. | Vulnerable coordinate itself |
| **`TRANSITIVE`** | The vulnerable coordinate is not directly imported, but `FindImportedAncestor` finds an imported ancestor along `Parent` pointers in `DepTree`. | First matching imported ancestor coordinate |
| **`LOW`** | Neither the vulnerable coordinate nor any of its ancestors in `DepTree` is imported by project source code. | Empty / none |

## Pipeline Overview

1. **Dependency Tree Construction (`buildDepTree`)**: Builds a hierarchical (n-ary tree)`*m.DepTree` from Maven dependency output (`Roots`, `Children`, `Parent` pointers, and `ByCoord` index).
2. **Symbol & JAR Indexing (`JarIndex`)**: Maps Java types/packages in `.m2` JAR archives to Maven coordinates and scans Java source files for imports (`ScanJavaImports`).
3. **Vulnerability Lookup**: Queries OSV advisories (`v1/querybatch` and `v1/vulns/{id}`) for dependencies in the graph.
4. **Reachability Classification (`classifyFinding` / `FindImportedAncestor`)**: Assigns `HIGH`, `TRANSITIVE`, or `LOW` along with the matched coordinate.
5. **Report Rendering (`render.go`)**: Formats results in `json` for readability and/or CI/CD automation.

## Usage

### Build

```bash
go build -o goprune ./cmd/goprune
```

### Run Against a Maven Project

```bash
# Machine-readable JSON output for CI/CD pipelines
./goprune --path /path/to/maven-project --build-type .xml
```

## CI/CD Integration

For automated pipelines, prefer `json` and keep diagnostic or progress logs on `stderr` so `stdout` remains valid JSON:

```bash
./goprune --path /path/to/maven-project --build-type .xml > goprune-report.json
```

Recommended CI/CD practices:

* **Threshold exit codes:** Exit `0` when policy passes and non-zero (for example, `1`) when findings exceed the configured threshold (`high` or `transitive`).
* **Deterministic output:** Sort findings and ancestor chains consistently so diffs, caching, and baselines stay reproducible across runs.

## Sample Output

This is a result snippet generated from the `testdata/sample-project` folder containing a App.java file, pom.xml and the dependency-tree.json output (dependency-tree.json will be written elsewhere or to a tmp file as mentioned above)

![goprune JSON output showing summary counts and finding details](docs/json_output.png)