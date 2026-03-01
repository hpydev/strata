# Package-Level Exceptions Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Replace CVE-level exception approval with package-level exceptions where the gate owns consolidation logic, produces a GateReport consumed by strata-review and gowno, and supports iterative re-evaluation.

**Architecture:** The gate activity parses SBOM + Grype results, resolves system packages (RPM/pip/kernel/binary), matches package-level exceptions from PostgreSQL, and produces a GateReport JSON. The workflow loops on gate evaluation until all blocking packages are excepted or the operator cancels. strata-review is a thin client that downloads the gate report, collects package-level decisions, uploads exceptions.json to S3, and signals the workflow. The worker handles all database writes.

**Tech Stack:** Go 1.24, Temporal SDK v1.40, PostgreSQL 15, pgx v5, parquet-go v0.28, AWS SDK v2 (S3), CycloneDX JSON (SBOM format), Grype JSON

**Design doc:** `docs/plans/2026-03-01-package-level-exceptions-design.md`

---

### Task 1: New Go Types + PostgreSQL Schema

**Files:**
- Modify: `worker/models.go`
- Modify: `infra/init-pipeline-db.sql`
- Create: `worker/models_test.go`

**Step 1: Add PostgreSQL tables to init script**

Add to `infra/init-pipeline-db.sql` after the existing `image_lifecycle_event_hot` table:

```sql
CREATE TABLE IF NOT EXISTS package_exception (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    package_type    TEXT NOT NULL,
    package_name    TEXT NOT NULL,
    reason          TEXT NOT NULL,
    expires         DATE NOT NULL,
    reviewer        TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    build_id        TEXT,
    UNIQUE(package_type, package_name, expires, reviewer)
);

CREATE TABLE IF NOT EXISTS exception_cve_coverage (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    exception_id    UUID NOT NULL REFERENCES package_exception(id),
    cve_id          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    package_version TEXT NOT NULL,
    fixed_version   TEXT,
    has_fix         BOOLEAN NOT NULL,
    UNIQUE(exception_id, cve_id)
);
```

**Step 2: Add new types to `worker/models.go`**

Add these types (keep all existing types — they're still used elsewhere):

```go
// --- Gate Report types (produced by gate, consumed by strata-review and gowno) ---

// GateReport is the comprehensive output of the gate activity.
// Saved to S3 per-run as gate-report.json.
type GateReport struct {
	BuildID           string                    `json:"build_id"`
	AMIID             string                    `json:"ami_id"`
	Timestamp         string                    `json:"timestamp"`
	Passed            bool                      `json:"passed"`
	Actions           []PackageAction           `json:"actions"`
	Counts            CVECounts                 `json:"counts"`
	Findings          []Finding                 `json:"findings"`
	AppliedExceptions []AppliedPackageException `json:"applied_exceptions"`
}

// PackageAction represents a system package with all its vulnerable modules.
type PackageAction struct {
	PackageType    string              `json:"package_type"`
	PackageName    string              `json:"package_name"`
	PackageVersion string              `json:"package_version"`
	UpdateHint     string              `json:"update_hint"`
	BinaryPaths    []string            `json:"binary_paths,omitempty"`
	Modules        []VulnerableModule  `json:"modules"`
	SeverityCounts map[string]int      `json:"severity_counts"`
	HasFixable     bool                `json:"has_fixable"`
	HasUnfixable   bool                `json:"has_unfixable"`
	Blocking       bool                `json:"blocking"`
	Excepted       bool                `json:"excepted"`
	ExceptionID    *string             `json:"exception_id,omitempty"`
}

// VulnerableModule is a specific module within a system package that has CVEs.
type VulnerableModule struct {
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Purl    string    `json:"purl"`
	CVEs    []CVEInfo `json:"cves"`
}

// CVEInfo is a single CVE within a vulnerable module.
type CVEInfo struct {
	ID           string  `json:"id"`
	Severity     string  `json:"severity"`
	FixedVersion string  `json:"fixed_version,omitempty"`
	HasFix       bool    `json:"has_fix"`
	Description  string  `json:"description,omitempty"`
	CVSS         float64 `json:"cvss,omitempty"`
	EPSS         float64 `json:"epss,omitempty"`
	State        string  `json:"state"`
}

// AppliedPackageException records an exception that was matched during gate evaluation.
type AppliedPackageException struct {
	ID          string `json:"id"`
	PackageType string `json:"package_type"`
	PackageName string `json:"package_name"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	Reviewer    string `json:"reviewer"`
	CVEsCovered int    `json:"cves_covered"`
}

// --- Package-level exception types ---

// PackageException is a row from the package_exception PostgreSQL table.
type PackageException struct {
	ID          string `json:"id"`
	PackageType string `json:"package_type"`
	PackageName string `json:"package_name"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	Reviewer    string `json:"reviewer"`
	CreatedAt   string `json:"created_at"`
	BuildID     string `json:"build_id,omitempty"`
}

// ExceptionKey returns the matching key "type:name" for this exception.
func (e PackageException) ExceptionKey() string {
	return e.PackageType + ":" + e.PackageName
}

// --- Exception file format (uploaded by strata-review to S3) ---

// PackageExceptionFile is the top-level structure of the exceptions.json uploaded by strata-review.
type PackageExceptionFile struct {
	Reviewer   string                    `json:"reviewer"`
	Timestamp  string                    `json:"timestamp"`
	BuildID    string                    `json:"build_id"`
	Exceptions []PackageExceptionEntry   `json:"exceptions"`
}

// PackageExceptionEntry is a single package-level exception decision.
type PackageExceptionEntry struct {
	PackageType string              `json:"package_type"`
	PackageName string              `json:"package_name"`
	Reason      string              `json:"reason"`
	Expires     string              `json:"expires"`
	CVEsCovered []CVECoverageEntry  `json:"cves_covered"`
}

// CVECoverageEntry records a CVE covered by a package exception at the time of the decision.
type CVECoverageEntry struct {
	CVEID          string `json:"cve_id"`
	Severity       string `json:"severity"`
	PackageVersion string `json:"package_version"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	HasFix         bool   `json:"has_fix"`
}

// --- Parquet row types for exception tables ---

// PackageExceptionRow is written to Parquet for Trino compliance queries.
type PackageExceptionRow struct {
	ID          string `parquet:"id"`
	PackageType string `parquet:"package_type"`
	PackageName string `parquet:"package_name"`
	Reason      string `parquet:"reason"`
	Expires     string `parquet:"expires"`
	Reviewer    string `parquet:"reviewer"`
	CreatedAt   int64  `parquet:"created_at,timestamp(millisecond)"`
	BuildID     string `parquet:"build_id,optional"`
}

// ExceptionCVECoverageRow is written to Parquet for Trino compliance queries.
type ExceptionCVECoverageRow struct {
	ID             string `parquet:"id"`
	ExceptionID    string `parquet:"exception_id"`
	CVEID          string `parquet:"cve_id"`
	Severity       string `parquet:"severity"`
	PackageVersion string `parquet:"package_version"`
	FixedVersion   string `parquet:"fixed_version,optional"`
	HasFix         bool   `parquet:"has_fix"`
}

// --- Updated signal types ---

// ReviewAcceptSignalV2 is sent by strata-review after uploading exceptions.json to S3.
type ReviewAcceptSignalV2 struct {
	Reviewer string `json:"reviewer"`
	BuildID  string `json:"build_id"`
}

// ReviewCancelSignal is sent when an operator cancels the pipeline.
type ReviewCancelSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}

// --- Updated activity inputs ---

// EvaluateGateInputV2 includes S3 URIs for SBOM and Grype results.
type EvaluateGateInputV2 struct {
	BuildID        string `json:"build_id"`
	AMIID          string `json:"ami_id"`
	GrypeS3URI     string `json:"grype_s3_uri"`
	SBOMS3URI      string `json:"sbom_s3_uri"`
	Bucket         string `json:"bucket"`
}

// PersistExceptionsInputV2 points to the exceptions.json in S3.
type PersistExceptionsInputV2 struct {
	BuildID  string `json:"build_id"`
	Bucket   string `json:"bucket"`
}
```

**Step 3: Write a JSON round-trip test**

Create `worker/models_test.go`:

```go
package main

import (
	"encoding/json"
	"testing"
)

func TestGateReport_JSONRoundTrip(t *testing.T) {
	excID := "exc-123"
	report := GateReport{
		BuildID:   "build-1",
		AMIID:     "ami-abc",
		Timestamp: "2026-03-01T00:00:00Z",
		Passed:    false,
		Actions: []PackageAction{
			{
				PackageType:    "rpm",
				PackageName:    "amazon-ssm-agent",
				PackageVersion: "3.3.3598.0",
				UpdateHint:     "dnf update amazon-ssm-agent",
				Modules: []VulnerableModule{
					{
						Name: "stdlib", Version: "go1.24.11", Purl: "pkg:golang/stdlib@go1.24.11",
						CVEs: []CVEInfo{{ID: "CVE-2025-1111", Severity: "HIGH", HasFix: true, State: "active"}},
					},
				},
				SeverityCounts: map[string]int{"HIGH": 1},
				HasFixable:     true,
				Blocking:       true,
			},
			{
				PackageType: "rpm",
				PackageName: "openssl",
				Excepted:    true,
				ExceptionID: &excID,
			},
		},
		Counts:            CVECounts{High: 1},
		AppliedExceptions: []AppliedPackageException{{ID: excID, PackageType: "rpm", PackageName: "openssl", CVEsCovered: 2}},
	}

	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded GateReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded.BuildID != "build-1" {
		t.Errorf("expected build-1, got %s", decoded.BuildID)
	}
	if len(decoded.Actions) != 2 {
		t.Fatalf("expected 2 actions, got %d", len(decoded.Actions))
	}
	if decoded.Actions[0].PackageName != "amazon-ssm-agent" {
		t.Errorf("expected amazon-ssm-agent, got %s", decoded.Actions[0].PackageName)
	}
	if decoded.Actions[1].ExceptionID == nil || *decoded.Actions[1].ExceptionID != excID {
		t.Error("expected exception_id to round-trip")
	}
}

func TestPackageExceptionFile_JSONRoundTrip(t *testing.T) {
	file := PackageExceptionFile{
		Reviewer:  "alan",
		Timestamp: "2026-03-01T14:30:00Z",
		BuildID:   "build-1",
		Exceptions: []PackageExceptionEntry{
			{
				PackageType: "rpm",
				PackageName: "amazon-ssm-agent",
				Reason:      "Vendor patch pending",
				Expires:     "2026-06-01",
				CVEsCovered: []CVECoverageEntry{
					{CVEID: "CVE-2025-1111", Severity: "HIGH", PackageVersion: "3.3.3598.0", HasFix: true},
				},
			},
		},
	}

	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded PackageExceptionFile
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded.Reviewer != "alan" {
		t.Errorf("expected alan, got %s", decoded.Reviewer)
	}
	if len(decoded.Exceptions) != 1 {
		t.Fatalf("expected 1 exception, got %d", len(decoded.Exceptions))
	}
	if len(decoded.Exceptions[0].CVEsCovered) != 1 {
		t.Fatalf("expected 1 CVE covered, got %d", len(decoded.Exceptions[0].CVEsCovered))
	}
}

func TestPackageException_ExceptionKey(t *testing.T) {
	e := PackageException{PackageType: "rpm", PackageName: "openssl"}
	if e.ExceptionKey() != "rpm:openssl" {
		t.Errorf("expected rpm:openssl, got %s", e.ExceptionKey())
	}
}
```

**Step 4: Run tests**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run TestGateReport_JSONRoundTrip -v && go test ./worker/ -run TestPackageExceptionFile_JSONRoundTrip -v && go test ./worker/ -run TestPackageException_ExceptionKey -v`

Expected: all PASS

**Step 5: Commit**

```bash
git add worker/models.go worker/models_test.go infra/init-pipeline-db.sql
git commit -m "feat: add package-level exception types and PostgreSQL schema"
```

---

### Task 2: CycloneDX SBOM Parser

Port gowno's `sbom.ts` parsing and `buildBinaryToRpmIndex` to Go. This gives the gate the ability to understand SBOM structure.

**Files:**
- Create: `worker/sbom_parser.go`
- Create: `worker/sbom_parser_test.go`
- Create: `worker/testdata/test-sbom.cdx.json`

**Step 1: Create test fixture**

Create `worker/testdata/test-sbom.cdx.json` — a minimal CycloneDX SBOM with:
- 1 RPM component (`amazon-ssm-agent`)
- 1 Go binary component (`ssm-agent-worker`) with mainModule property
- 1 Go module (`stdlib`) as a dependency of the Go binary
- 1 Python component (`cryptography`)
- 1 Kernel component (`linux-kernel`)
- Dependencies array linking Go binary → stdlib

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "components": [
    {
      "bom-ref": "rpm-ssm",
      "type": "library",
      "name": "amazon-ssm-agent",
      "version": "3.3.3598.0",
      "purl": "pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0",
      "properties": [
        {"name": "syft:package:type", "value": "rpm"},
        {"name": "syft:package:foundBy", "value": "rpm-db-cataloger"}
      ]
    },
    {
      "bom-ref": "go-ssm-worker",
      "type": "library",
      "name": "github.com/aws/amazon-ssm-agent",
      "version": "3.3.3598.0",
      "purl": "pkg:golang/github.com/aws/amazon-ssm-agent@3.3.3598.0",
      "properties": [
        {"name": "syft:package:type", "value": "go-module"},
        {"name": "syft:package:foundBy", "value": "go-module-binary-cataloger"},
        {"name": "syft:metadata:mainModule", "value": "github.com/aws/amazon-ssm-agent"},
        {"name": "syft:location:0:path", "value": "/usr/bin/ssm-agent-worker"}
      ]
    },
    {
      "bom-ref": "go-stdlib",
      "type": "library",
      "name": "stdlib",
      "version": "go1.24.11",
      "purl": "pkg:golang/stdlib@go1.24.11",
      "properties": [
        {"name": "syft:package:type", "value": "go-module"},
        {"name": "syft:package:foundBy", "value": "go-module-binary-cataloger"},
        {"name": "syft:location:0:path", "value": "/usr/bin/ssm-agent-worker"}
      ]
    },
    {
      "bom-ref": "pip-crypto",
      "type": "library",
      "name": "cryptography",
      "version": "41.0.7",
      "purl": "pkg:pypi/cryptography@41.0.7",
      "properties": [
        {"name": "syft:package:type", "value": "python"},
        {"name": "syft:package:foundBy", "value": "python-installed-package-cataloger"},
        {"name": "syft:location:0:path", "value": "/usr/lib/python3.9/site-packages/cryptography"}
      ]
    },
    {
      "bom-ref": "kernel",
      "type": "library",
      "name": "linux-kernel",
      "version": "6.12.68",
      "purl": "pkg:generic/linux-kernel@6.12.68",
      "properties": [
        {"name": "syft:package:type", "value": "linux-kernel"},
        {"name": "syft:package:foundBy", "value": "linux-kernel-cataloger"}
      ]
    }
  ],
  "dependencies": [
    {"ref": "go-ssm-worker", "dependsOn": ["go-stdlib"]},
    {"ref": "go-stdlib", "dependsOn": []},
    {"ref": "rpm-ssm", "dependsOn": []},
    {"ref": "pip-crypto", "dependsOn": []},
    {"ref": "kernel", "dependsOn": []}
  ]
}
```

**Step 2: Write the failing tests**

Create `worker/sbom_parser_test.go`:

```go
package main

import (
	"os"
	"testing"
)

func loadTestSBOM(t *testing.T) *SBOMDocument {
	t.Helper()
	data, err := os.ReadFile("testdata/test-sbom.cdx.json")
	if err != nil {
		t.Fatalf("read test SBOM: %v", err)
	}
	doc, err := ParseSBOM(data)
	if err != nil {
		t.Fatalf("parse SBOM: %v", err)
	}
	return doc
}

func TestParseSBOM(t *testing.T) {
	doc := loadTestSBOM(t)
	if len(doc.Components) != 5 {
		t.Errorf("expected 5 components, got %d", len(doc.Components))
	}
	if len(doc.Dependencies) != 5 {
		t.Errorf("expected 5 dependencies, got %d", len(doc.Dependencies))
	}
}

func TestGetComponentProperty(t *testing.T) {
	doc := loadTestSBOM(t)
	comp := doc.Components[0] // amazon-ssm-agent RPM
	val := GetComponentProperty(comp, "syft:package:type")
	if val != "rpm" {
		t.Errorf("expected rpm, got %s", val)
	}
}

func TestGetComponentLocations(t *testing.T) {
	doc := loadTestSBOM(t)
	// go-ssm-worker has one location
	comp := doc.Components[1]
	locs := GetComponentLocations(comp)
	if len(locs) != 1 || locs[0] != "/usr/bin/ssm-agent-worker" {
		t.Errorf("expected [/usr/bin/ssm-agent-worker], got %v", locs)
	}
}

func TestBuildBinaryToRPMIndex(t *testing.T) {
	doc := loadTestSBOM(t)
	index := BuildBinaryToRPMIndex(doc)

	// ssm-agent-worker binary should map to amazon-ssm-agent RPM
	rpm, ok := index["/usr/bin/ssm-agent-worker"]
	if !ok {
		t.Fatal("expected /usr/bin/ssm-agent-worker in index")
	}
	if rpm.Name != "amazon-ssm-agent" {
		t.Errorf("expected amazon-ssm-agent RPM, got %s", rpm.Name)
	}
}

func TestBuildBinaryToRPMIndex_SkipsLocalBin(t *testing.T) {
	// A binary in /usr/local/bin/ should NOT map to an RPM (standalone)
	doc := &SBOMDocument{
		Components: []SBOMComponent{
			{BomRef: "rpm-foo", Name: "foo", Version: "1.0", Purl: "pkg:rpm/amzn/foo@1.0",
				Properties: []SBOMProperty{{Name: "syft:package:type", Value: "rpm"}}},
			{BomRef: "go-foo", Name: "github.com/example/foo", Version: "1.0",
				Purl: "pkg:golang/github.com/example/foo@1.0",
				Properties: []SBOMProperty{
					{Name: "syft:package:type", Value: "go-module"},
					{Name: "syft:package:foundBy", Value: "go-module-binary-cataloger"},
					{Name: "syft:metadata:mainModule", Value: "github.com/example/foo"},
					{Name: "syft:location:0:path", Value: "/usr/local/bin/foo"},
				}},
		},
	}
	index := BuildBinaryToRPMIndex(doc)
	if _, ok := index["/usr/local/bin/foo"]; ok {
		t.Error("expected /usr/local/bin/ binaries to be excluded from RPM index")
	}
}

func TestMapInstallMethod(t *testing.T) {
	tests := []struct {
		foundBy  string
		expected string
	}{
		{"python-installed-package-cataloger", "pip/system"},
		{"go-module-binary-cataloger", "Go binary"},
		{"linux-kernel-cataloger", "kernel"},
		{"rpm-db-cataloger", "rpm"},
		{"something-unknown", "something-unknown"},
	}
	for _, tt := range tests {
		got := MapInstallMethod(tt.foundBy)
		if got != tt.expected {
			t.Errorf("MapInstallMethod(%q) = %q, want %q", tt.foundBy, got, tt.expected)
		}
	}
}
```

**Step 3: Run tests to verify they fail**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run TestParseSBOM -v`

Expected: FAIL — `ParseSBOM` not defined

**Step 4: Write SBOM parser implementation**

Create `worker/sbom_parser.go`:

```go
package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// --- CycloneDX SBOM types ---

type SBOMDocument struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	Components   []SBOMComponent `json:"components"`
	Dependencies []SBOMDependency `json:"dependencies"`
}

type SBOMComponent struct {
	BomRef     string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Purl       string         `json:"purl"`
	Properties []SBOMProperty `json:"properties"`
}

type SBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type SBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// RPMInfo holds the name and version of an RPM package that owns a binary.
type RPMInfo struct {
	Name    string
	Version string
	Purl    string
}

// --- Install method mapping (ported from gowno sbom.ts) ---

var installMethodMap = map[string]string{
	"python-installed-package-cataloger": "pip/system",
	"go-module-binary-cataloger":         "Go binary",
	"linux-kernel-cataloger":             "kernel",
	"rpm-db-cataloger":                   "rpm",
	"dpkg-db-cataloger":                  "dpkg",
	"alpm-db-cataloger":                  "pacman",
}

// MapInstallMethod converts a syft cataloger name to a human-readable label.
func MapInstallMethod(foundBy string) string {
	if label, ok := installMethodMap[foundBy]; ok {
		return label
	}
	return foundBy
}

// --- SBOM parsing ---

// ParseSBOM parses a CycloneDX JSON SBOM.
func ParseSBOM(data []byte) (*SBOMDocument, error) {
	var doc SBOMDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing SBOM JSON: %w", err)
	}
	if doc.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("expected CycloneDX format, got %q", doc.BomFormat)
	}
	return &doc, nil
}

// GetComponentProperty returns the value of a named property, or "" if not found.
func GetComponentProperty(comp SBOMComponent, name string) string {
	for _, p := range comp.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// GetComponentLocations extracts all syft:location:N:path properties.
func GetComponentLocations(comp SBOMComponent) []string {
	var locs []string
	for _, p := range comp.Properties {
		if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
			locs = append(locs, p.Value)
		}
	}
	return locs
}

// BuildBinaryToRPMIndex maps binary paths to their owning RPM packages.
// Go binaries in /usr/bin/ are matched to RPMs by basename or mainModule last segment.
// Binaries in /usr/local/bin/ are treated as standalone (excluded from index).
func BuildBinaryToRPMIndex(doc *SBOMDocument) map[string]RPMInfo {
	// Collect RPMs by name
	rpms := make(map[string]RPMInfo)
	for _, comp := range doc.Components {
		if GetComponentProperty(comp, "syft:package:type") == "rpm" {
			rpms[comp.Name] = RPMInfo{Name: comp.Name, Version: comp.Version, Purl: comp.Purl}
		}
	}

	// Collect Go binary metadata: binary paths and mainModules
	type binaryMeta struct {
		paths      []string
		mainModule string
	}
	goBinaries := make(map[string]*binaryMeta) // keyed by mainModule or bom-ref

	for _, comp := range doc.Components {
		if GetComponentProperty(comp, "syft:package:type") != "go-module" {
			continue
		}
		foundBy := GetComponentProperty(comp, "syft:package:foundBy")
		if foundBy != "go-module-binary-cataloger" {
			continue
		}
		mainMod := GetComponentProperty(comp, "syft:metadata:mainModule")
		locs := GetComponentLocations(comp)
		if len(locs) == 0 {
			continue
		}

		// Aggregate by mainModule (multiple components share the same binary)
		key := comp.BomRef
		if mainMod != "" {
			key = mainMod
		}
		if existing, ok := goBinaries[key]; ok {
			for _, loc := range locs {
				found := false
				for _, el := range existing.paths {
					if el == loc {
						found = true
						break
					}
				}
				if !found {
					existing.paths = append(existing.paths, loc)
				}
			}
		} else {
			goBinaries[key] = &binaryMeta{paths: locs, mainModule: mainMod}
		}
	}

	// Map binary paths to RPMs
	index := make(map[string]RPMInfo)
	for _, meta := range goBinaries {
		for _, binPath := range meta.paths {
			// Skip standalone binaries in /usr/local/
			if strings.HasPrefix(binPath, "/usr/local/") {
				continue
			}
			basename := filepath.Base(binPath)

			// Try exact basename match to RPM name
			if rpm, ok := rpms[basename]; ok {
				index[binPath] = rpm
				continue
			}

			// Try mainModule last segment match to RPM name
			if meta.mainModule != "" {
				lastSeg := filepath.Base(meta.mainModule)
				if rpm, ok := rpms[lastSeg]; ok {
					index[binPath] = rpm
					continue
				}
				// Try matching mainModule org/name pattern against RPM names
				for rpmName, rpm := range rpms {
					if strings.Contains(strings.ToLower(meta.mainModule), strings.ToLower(rpmName)) {
						index[binPath] = rpm
						break
					}
				}
			}
		}
	}

	return index
}
```

**Step 5: Run all SBOM parser tests**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run "TestParseSBOM|TestGetComponent|TestBuildBinaryToRPM|TestMapInstallMethod" -v`

Expected: all PASS

**Step 6: Commit**

```bash
git add worker/sbom_parser.go worker/sbom_parser_test.go worker/testdata/test-sbom.cdx.json
git commit -m "feat: add CycloneDX SBOM parser with binary-to-RPM index"
```

---

### Task 3: System Package Consolidation

Port gowno's `computeSystemActions` logic. Takes findings + SBOM data, produces `[]PackageAction`.

**Files:**
- Create: `worker/consolidate.go`
- Create: `worker/consolidate_test.go`

**Step 1: Write the failing tests**

Create `worker/consolidate_test.go`:

```go
package main

import (
	"testing"
)

func TestResolveSystemPackageFromType_RPM(t *testing.T) {
	binaryToRPM := map[string]RPMInfo{
		"/usr/bin/ssm-agent-worker": {Name: "amazon-ssm-agent", Version: "3.3.3598.0"},
	}
	finding := Finding{
		PackageName: "stdlib", PackageVersion: "go1.24.11",
		CVEID: "CVE-2025-1", Severity: "HIGH", HasFix: true,
	}
	location := "/usr/bin/ssm-agent-worker"

	res := ResolveSystemPackageFromType(finding, "go-module", location, binaryToRPM)
	if res.PackageType != "rpm" {
		t.Errorf("expected rpm, got %s", res.PackageType)
	}
	if res.PackageName != "amazon-ssm-agent" {
		t.Errorf("expected amazon-ssm-agent, got %s", res.PackageName)
	}
	if res.UpdateHint != "dnf update amazon-ssm-agent" {
		t.Errorf("expected dnf update hint, got %s", res.UpdateHint)
	}
}

func TestResolveSystemPackageFromType_Pip(t *testing.T) {
	finding := Finding{PackageName: "cryptography", PackageVersion: "41.0.7"}
	res := ResolveSystemPackageFromType(finding, "python", "", nil)
	if res.PackageType != "pip" {
		t.Errorf("expected pip, got %s", res.PackageType)
	}
	if res.UpdateHint != "pip install --upgrade cryptography" {
		t.Errorf("expected pip hint, got %s", res.UpdateHint)
	}
}

func TestResolveSystemPackageFromType_Kernel(t *testing.T) {
	finding := Finding{PackageName: "linux-kernel", PackageVersion: "6.12.68"}
	res := ResolveSystemPackageFromType(finding, "linux-kernel", "", nil)
	if res.PackageType != "kernel" {
		t.Errorf("expected kernel, got %s", res.PackageType)
	}
	if res.UpdateHint != "dnf update kernel" {
		t.Errorf("expected dnf update kernel, got %s", res.UpdateHint)
	}
}

func TestResolveSystemPackageFromType_StandaloneBinary(t *testing.T) {
	finding := Finding{PackageName: "go-custom-tool", PackageVersion: "1.0.0"}
	res := ResolveSystemPackageFromType(finding, "go-module", "/usr/local/bin/custom-tool", nil)
	if res.PackageType != "binary" {
		t.Errorf("expected binary, got %s", res.PackageType)
	}
	if res.PackageName != "custom-tool" {
		t.Errorf("expected custom-tool, got %s", res.PackageName)
	}
}

func TestConsolidateFindings(t *testing.T) {
	doc := loadTestSBOM(t) // from sbom_parser_test.go

	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "HIGH", PackageName: "stdlib", PackageVersion: "go1.24.11",
			FixedVersion: "go1.24.12", HasFix: true, State: "active"},
		{CVEID: "CVE-2025-2", Severity: "CRITICAL", PackageName: "stdlib", PackageVersion: "go1.24.11",
			FixedVersion: "go1.24.12", HasFix: true, State: "active"},
		{CVEID: "CVE-2025-3", Severity: "HIGH", PackageName: "cryptography", PackageVersion: "41.0.7",
			FixedVersion: "42.0.0", HasFix: true, State: "active"},
		{CVEID: "CVE-2025-4", Severity: "HIGH", PackageName: "linux-kernel", PackageVersion: "6.12.68",
			HasFix: false, State: "active"},
	}

	actions := ConsolidateFindings(findings, doc)

	if len(actions) < 3 {
		t.Fatalf("expected at least 3 actions (RPM, pip, kernel), got %d", len(actions))
	}

	// Find the RPM action (amazon-ssm-agent) - should have 2 CVEs via stdlib
	var rpmAction *PackageAction
	for i := range actions {
		if actions[i].PackageType == "rpm" && actions[i].PackageName == "amazon-ssm-agent" {
			rpmAction = &actions[i]
			break
		}
	}
	if rpmAction == nil {
		t.Fatal("expected amazon-ssm-agent RPM action")
	}
	totalCVEs := 0
	for _, mod := range rpmAction.Modules {
		totalCVEs += len(mod.CVEs)
	}
	if totalCVEs != 2 {
		t.Errorf("expected 2 CVEs in RPM action, got %d", totalCVEs)
	}
	if !rpmAction.HasFixable {
		t.Error("expected HasFixable=true for RPM action")
	}

	// Find the pip action (cryptography)
	var pipAction *PackageAction
	for i := range actions {
		if actions[i].PackageType == "pip" {
			pipAction = &actions[i]
			break
		}
	}
	if pipAction == nil {
		t.Fatal("expected pip action")
	}
	if pipAction.PackageName != "cryptography" {
		t.Errorf("expected cryptography, got %s", pipAction.PackageName)
	}

	// Find the kernel action
	var kernelAction *PackageAction
	for i := range actions {
		if actions[i].PackageType == "kernel" {
			kernelAction = &actions[i]
			break
		}
	}
	if kernelAction == nil {
		t.Fatal("expected kernel action")
	}
	if kernelAction.HasFixable {
		t.Error("expected HasFixable=false for kernel (no fix)")
	}
	if !kernelAction.HasUnfixable {
		t.Error("expected HasUnfixable=true for kernel")
	}
}
```

**Step 2: Run tests to verify they fail**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run "TestResolveSystemPackage|TestConsolidateFindings" -v`

Expected: FAIL — functions not defined

**Step 3: Write consolidation implementation**

Create `worker/consolidate.go`:

```go
package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ResolvedPackage holds the resolved system package info for a finding.
type ResolvedPackage struct {
	PackageType    string
	PackageName    string
	PackageVersion string
	UpdateHint     string
	BinaryPath     string
	Key            string // "type:name" for grouping
}

var severityWeight = map[string]int{
	"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": 0,
}

// ResolveSystemPackageFromType resolves a finding to its system-level package using the SBOM component type.
func ResolveSystemPackageFromType(finding Finding, sbomType string, binaryPath string, binaryToRPM map[string]RPMInfo) ResolvedPackage {
	switch sbomType {
	case "linux-kernel":
		return ResolvedPackage{
			PackageType: "kernel", PackageName: "linux-kernel",
			PackageVersion: finding.PackageVersion,
			UpdateHint: "dnf update kernel",
			Key: "kernel:linux-kernel",
		}
	case "python":
		return ResolvedPackage{
			PackageType: "pip", PackageName: finding.PackageName,
			PackageVersion: finding.PackageVersion,
			UpdateHint: fmt.Sprintf("pip install --upgrade %s", finding.PackageName),
			Key: "pip:" + finding.PackageName,
		}
	case "go-module":
		// Try to find owning RPM via binary path
		if binaryPath != "" && !strings.HasPrefix(binaryPath, "/usr/local/") && binaryToRPM != nil {
			if rpm, ok := binaryToRPM[binaryPath]; ok {
				return ResolvedPackage{
					PackageType: "rpm", PackageName: rpm.Name,
					PackageVersion: rpm.Version,
					UpdateHint: fmt.Sprintf("dnf update %s", rpm.Name),
					BinaryPath: binaryPath,
					Key: "rpm:" + rpm.Name,
				}
			}
		}
		// Standalone binary
		binName := finding.PackageName
		if binaryPath != "" {
			binName = filepath.Base(binaryPath)
		}
		return ResolvedPackage{
			PackageType: "binary", PackageName: binName,
			PackageVersion: finding.PackageVersion,
			UpdateHint: fmt.Sprintf("manually update %s binary", binName),
			BinaryPath: binaryPath,
			Key: "binary:" + binName,
		}
	case "rpm":
		return ResolvedPackage{
			PackageType: "rpm", PackageName: finding.PackageName,
			PackageVersion: finding.PackageVersion,
			UpdateHint: fmt.Sprintf("dnf update %s", finding.PackageName),
			Key: "rpm:" + finding.PackageName,
		}
	default:
		// Fallback: use package name directly
		return ResolvedPackage{
			PackageType: "binary", PackageName: finding.PackageName,
			PackageVersion: finding.PackageVersion,
			UpdateHint: fmt.Sprintf("update %s", finding.PackageName),
			Key: "binary:" + finding.PackageName,
		}
	}
}

// ConsolidateFindings groups findings by system package using SBOM data.
// Returns PackageAction slice sorted by impact score descending.
func ConsolidateFindings(findings []Finding, doc *SBOMDocument) []PackageAction {
	binaryToRPM := BuildBinaryToRPMIndex(doc)

	// Build component index: map package name -> SBOM component(s)
	compByName := make(map[string][]SBOMComponent)
	for _, comp := range doc.Components {
		compByName[comp.Name] = append(compByName[comp.Name], comp)
	}

	// Group findings by resolved system package
	type moduleKey struct {
		name    string
		version string
	}
	type actionGroup struct {
		resolved ResolvedPackage
		modules  map[moduleKey]*VulnerableModule
		binPaths map[string]bool
	}
	groups := make(map[string]*actionGroup)

	for _, f := range findings {
		// Find SBOM component for this finding
		sbomType := ""
		binaryPath := ""
		comps := compByName[f.PackageName]
		for _, comp := range comps {
			sbomType = GetComponentProperty(comp, "syft:package:type")
			locs := GetComponentLocations(comp)
			if len(locs) > 0 {
				binaryPath = locs[0]
			}
			break
		}

		resolved := ResolveSystemPackageFromType(f, sbomType, binaryPath, binaryToRPM)

		g, ok := groups[resolved.Key]
		if !ok {
			g = &actionGroup{
				resolved: resolved,
				modules:  make(map[moduleKey]*VulnerableModule),
				binPaths: make(map[string]bool),
			}
			groups[resolved.Key] = g
		}

		mk := moduleKey{name: f.PackageName, version: f.PackageVersion}
		mod, ok := g.modules[mk]
		if !ok {
			purl := ""
			if len(comps) > 0 {
				purl = comps[0].Purl
			}
			mod = &VulnerableModule{Name: f.PackageName, Version: f.PackageVersion, Purl: purl}
			g.modules[mk] = mod
		}

		mod.CVEs = append(mod.CVEs, CVEInfo{
			ID: f.CVEID, Severity: f.Severity,
			FixedVersion: f.FixedVersion, HasFix: f.HasFix,
			State: f.State,
		})

		if resolved.BinaryPath != "" {
			g.binPaths[resolved.BinaryPath] = true
		}
	}

	// Convert groups to PackageAction slice
	var actions []PackageAction
	for _, g := range groups {
		var modules []VulnerableModule
		sevCounts := make(map[string]int)
		hasFixable := false
		hasUnfixable := false

		for _, mod := range g.modules {
			modules = append(modules, *mod)
			for _, cve := range mod.CVEs {
				sevCounts[cve.Severity]++
				if cve.HasFix {
					hasFixable = true
				} else {
					hasUnfixable = true
				}
			}
		}

		// Sort modules by name for deterministic output
		sort.Slice(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })

		var binPaths []string
		for p := range g.binPaths {
			binPaths = append(binPaths, p)
		}
		sort.Strings(binPaths)

		// Blocking: has HIGH or CRITICAL with fixes
		blocking := false
		for _, mod := range modules {
			for _, cve := range mod.CVEs {
				if (cve.Severity == "CRITICAL" || cve.Severity == "HIGH") && cve.HasFix && cve.State == "active" {
					blocking = true
				}
			}
		}

		actions = append(actions, PackageAction{
			PackageType:    g.resolved.PackageType,
			PackageName:    g.resolved.PackageName,
			PackageVersion: g.resolved.PackageVersion,
			UpdateHint:     g.resolved.UpdateHint,
			BinaryPaths:    binPaths,
			Modules:        modules,
			SeverityCounts: sevCounts,
			HasFixable:     hasFixable,
			HasUnfixable:   hasUnfixable,
			Blocking:       blocking,
		})
	}

	// Sort by impact score descending
	sort.Slice(actions, func(i, j int) bool {
		return impactScore(actions[i]) > impactScore(actions[j])
	})

	return actions
}

func impactScore(a PackageAction) int {
	score := 0
	for sev, count := range a.SeverityCounts {
		score += severityWeight[sev] * count
	}
	return score
}
```

**Step 4: Run tests**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run "TestResolveSystemPackage|TestConsolidateFindings" -v`

Expected: all PASS

**Step 5: Commit**

```bash
git add worker/consolidate.go worker/consolidate_test.go
git commit -m "feat: add system package consolidation logic"
```

---

### Task 4: Package-Level Gate Evaluation

Rewrite gate to use `PackageException` instead of `CVEException`, produce a `GateReport` with package-level exception matching.

**Files:**
- Modify: `worker/gate.go`
- Modify: `worker/gate_test.go`

**Step 1: Write new gate tests**

Add to `worker/gate_test.go` (keep existing tests until Task 11 cleanup):

```go
func TestEvaluateGateReport_PassesWithNoBlocking(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "LOW", PackageName: "stdlib",
			PackageVersion: "go1.24.11", HasFix: true, State: "active"},
	}
	report := EvaluateGateReport("build-1", "ami-abc", findings, nil, doc)
	if !report.Passed {
		t.Error("expected gate to pass with only LOW findings")
	}
}

func TestEvaluateGateReport_BlocksOnHighWithFix(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "HIGH", PackageName: "stdlib",
			PackageVersion: "go1.24.11", FixedVersion: "go1.24.12", HasFix: true, State: "active"},
	}
	report := EvaluateGateReport("build-1", "ami-abc", findings, nil, doc)
	if report.Passed {
		t.Error("expected gate to fail with HIGH finding")
	}
	found := false
	for _, a := range report.Actions {
		if a.Blocking {
			found = true
		}
	}
	if !found {
		t.Error("expected at least one blocking action")
	}
}

func TestEvaluateGateReport_PackageExceptionExcepts(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "HIGH", PackageName: "stdlib",
			PackageVersion: "go1.24.11", FixedVersion: "go1.24.12", HasFix: true, State: "active"},
	}
	exceptions := []PackageException{
		{ID: "exc-1", PackageType: "rpm", PackageName: "amazon-ssm-agent",
			Reason: "vendor patch pending", Expires: "2099-12-31", Reviewer: "alan"},
	}
	report := EvaluateGateReport("build-1", "ami-abc", findings, exceptions, doc)
	if !report.Passed {
		t.Error("expected gate to pass — RPM package is excepted")
	}
	if len(report.AppliedExceptions) != 1 {
		t.Fatalf("expected 1 applied exception, got %d", len(report.AppliedExceptions))
	}
	if report.AppliedExceptions[0].ID != "exc-1" {
		t.Errorf("expected exc-1, got %s", report.AppliedExceptions[0].ID)
	}
	for _, a := range report.Actions {
		if a.PackageName == "amazon-ssm-agent" {
			if !a.Excepted {
				t.Error("expected amazon-ssm-agent to be marked excepted")
			}
			if a.Blocking {
				t.Error("expected amazon-ssm-agent to NOT be blocking")
			}
		}
	}
}

func TestEvaluateGateReport_ExpiredExceptionDoesNotApply(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "HIGH", PackageName: "stdlib",
			PackageVersion: "go1.24.11", FixedVersion: "go1.24.12", HasFix: true, State: "active"},
	}
	exceptions := []PackageException{
		{ID: "exc-1", PackageType: "rpm", PackageName: "amazon-ssm-agent",
			Reason: "old", Expires: "2020-01-01", Reviewer: "alan"},
	}
	report := EvaluateGateReport("build-1", "ami-abc", findings, exceptions, doc)
	if report.Passed {
		t.Error("expected gate to fail — exception is expired")
	}
}

func TestEvaluateGateReport_CountsAllFindings(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{CVEID: "CVE-2025-1", Severity: "HIGH", PackageName: "stdlib",
			PackageVersion: "go1.24.11", HasFix: true, State: "active"},
		{CVEID: "CVE-2025-2", Severity: "CRITICAL", PackageName: "cryptography",
			PackageVersion: "41.0.7", HasFix: true, State: "active"},
		{CVEID: "CVE-2025-3", Severity: "LOW", PackageName: "linux-kernel",
			PackageVersion: "6.12.68", HasFix: false, State: "active"},
	}
	report := EvaluateGateReport("build-1", "ami-abc", findings, nil, doc)
	if report.Counts.High != 1 {
		t.Errorf("expected 1 HIGH, got %d", report.Counts.High)
	}
	if report.Counts.Critical != 1 {
		t.Errorf("expected 1 CRITICAL, got %d", report.Counts.Critical)
	}
	if report.Counts.Low != 1 {
		t.Errorf("expected 1 LOW, got %d", report.Counts.Low)
	}
}
```

**Step 2: Run tests to verify they fail**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run TestEvaluateGateReport -v`

Expected: FAIL — `EvaluateGateReport` not defined

**Step 3: Write `EvaluateGateReport` implementation**

Add to `worker/gate.go`:

```go
// EvaluateGateReport produces a full GateReport with package-level consolidation and exception matching.
func EvaluateGateReport(buildID, amiID string, findings []Finding, exceptions []PackageException, doc *SBOMDocument) GateReport {
	today := time.Now().UTC().Format("2006-01-02")

	// Build active exception map keyed by "type:name"
	activeExceptions := make(map[string]PackageException)
	for _, e := range exceptions {
		if e.Expires >= today {
			activeExceptions[e.ExceptionKey()] = e
		}
	}

	// Count all findings by severity
	var counts CVECounts
	for _, f := range findings {
		switch f.Severity {
		case "CRITICAL":
			counts.Critical++
		case "HIGH":
			counts.High++
		case "MEDIUM":
			counts.Medium++
		case "LOW":
			counts.Low++
		default:
			counts.Unknown++
		}
	}

	// Consolidate findings into system package actions
	actions := ConsolidateFindings(findings, doc)

	// Apply package-level exceptions
	var applied []AppliedPackageException
	passed := true

	for i := range actions {
		key := actions[i].PackageType + ":" + actions[i].PackageName
		if exc, ok := activeExceptions[key]; ok {
			actions[i].Excepted = true
			excID := exc.ID
			actions[i].ExceptionID = &excID
			actions[i].Blocking = false

			// Mark all CVEs in this action as excepted
			cveCovered := 0
			for mi := range actions[i].Modules {
				for ci := range actions[i].Modules[mi].CVEs {
					actions[i].Modules[mi].CVEs[ci].State = "excepted"
					cveCovered++
				}
			}

			// Also update the findings slice
			for fi := range findings {
				for _, mod := range actions[i].Modules {
					for _, cve := range mod.CVEs {
						if findings[fi].CVEID == cve.ID && findings[fi].PackageName == mod.Name {
							findings[fi].State = "accepted"
						}
					}
				}
			}

			applied = append(applied, AppliedPackageException{
				ID: exc.ID, PackageType: exc.PackageType, PackageName: exc.PackageName,
				Reason: exc.Reason, Expires: exc.Expires, Reviewer: exc.Reviewer,
				CVEsCovered: cveCovered,
			})
		}
		if actions[i].Blocking {
			passed = false
		}
	}

	return GateReport{
		BuildID:           buildID,
		AMIID:             amiID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339),
		Passed:            passed,
		Actions:           actions,
		Counts:            counts,
		Findings:          findings,
		AppliedExceptions: applied,
	}
}
```

**Step 4: Run all gate tests (old + new)**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run "TestEvaluateGate" -v`

Expected: all PASS (both old `TestEvaluateGate_*` and new `TestEvaluateGateReport_*`)

**Step 5: Commit**

```bash
git add worker/gate.go worker/gate_test.go
git commit -m "feat: add package-level gate evaluation with GateReport"
```

---

### Task 5: LoadActiveExceptions + SaveGateReport Activities

**Files:**
- Modify: `worker/activities.go`

**Step 1: Add `LoadActiveExceptions` activity**

Add to `worker/activities.go`:

```go
// LoadActiveExceptions reads active (non-expired) package exceptions from PostgreSQL.
func (a *Activities) LoadActiveExceptions(ctx context.Context) ([]PackageException, error) {
	db, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}
	defer db.Close(ctx)

	rows, err := db.Query(ctx, `
		SELECT id, package_type, package_name, reason,
		       expires::text, reviewer, created_at::text, COALESCE(build_id, '')
		FROM package_exception
		WHERE expires >= CURRENT_DATE
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("querying exceptions: %w", err)
	}
	defer rows.Close()

	var exceptions []PackageException
	for rows.Next() {
		var e PackageException
		if err := rows.Scan(&e.ID, &e.PackageType, &e.PackageName, &e.Reason,
			&e.Expires, &e.Reviewer, &e.CreatedAt, &e.BuildID); err != nil {
			return nil, fmt.Errorf("scanning exception row: %w", err)
		}
		exceptions = append(exceptions, e)
	}
	return exceptions, rows.Err()
}
```

**Step 2: Add `SaveGateReport` activity**

Add to `worker/activities.go`:

```go
// SaveGateReport writes the GateReport JSON to S3.
func (a *Activities) SaveGateReport(ctx context.Context, report GateReport, bucket string) error {
	data, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshaling gate report: %w", err)
	}

	key := fmt.Sprintf("%s/gate-report.json", report.BuildID)
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("uploading gate report to S3: %w", err)
	}
	return nil
}
```

**Step 3: Rewrite `EvaluateGate` activity to use v2 logic**

Replace the existing `EvaluateGate` method in `worker/activities.go` (around lines 269-288) with:

```go
// EvaluateGate downloads Grype results + SBOM from S3, loads active exceptions from PostgreSQL,
// consolidates findings into system packages, and produces a GateReport.
func (a *Activities) EvaluateGate(ctx context.Context, input EvaluateGateInputV2) (GateReport, error) {
	// Download Grype results from S3
	grypeKey := fmt.Sprintf("%s/grype-results.json", input.BuildID)
	grypeResp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(input.Bucket),
		Key:    aws.String(grypeKey),
	})
	if err != nil {
		return GateReport{}, fmt.Errorf("downloading grype results: %w", err)
	}
	grypeData, err := io.ReadAll(grypeResp.Body)
	grypeResp.Body.Close()
	if err != nil {
		return GateReport{}, fmt.Errorf("reading grype results: %w", err)
	}

	// Parse Grype results into findings (reuse existing parseGrypeJSON helper)
	findings, err := parseGrypeJSON(grypeData)
	if err != nil {
		return GateReport{}, fmt.Errorf("parsing grype results: %w", err)
	}

	// Download and parse SBOM
	sbomKey := strings.TrimPrefix(input.SBOMS3URI, "s3://"+input.Bucket+"/")
	sbomResp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(input.Bucket),
		Key:    aws.String(sbomKey),
	})
	if err != nil {
		return GateReport{}, fmt.Errorf("downloading SBOM: %w", err)
	}
	sbomData, err := io.ReadAll(sbomResp.Body)
	sbomResp.Body.Close()
	if err != nil {
		return GateReport{}, fmt.Errorf("reading SBOM: %w", err)
	}

	doc, err := ParseSBOM(sbomData)
	if err != nil {
		return GateReport{}, fmt.Errorf("parsing SBOM: %w", err)
	}

	// Load active exceptions from PostgreSQL
	exceptions, err := a.LoadActiveExceptions(ctx)
	if err != nil {
		return GateReport{}, fmt.Errorf("loading exceptions: %w", err)
	}

	// Produce gate report
	report := EvaluateGateReport(input.BuildID, input.AMIID, findings, exceptions, doc)
	return report, nil
}
```

**Note:** The Grype JSON parsing logic currently lives inline within the `ScanSBOM` activity (around lines 220-260 of activities.go). Extract it into a standalone `parseGrypeJSON(data []byte) ([]Finding, error)` function so both `ScanSBOM` and `EvaluateGate` can use it. The extraction is straightforward — move the JSON parsing and finding construction into its own function, and have `ScanSBOM` call it.

**Step 4: Add required imports**

Ensure `worker/activities.go` imports include `io` and `strings` (add if not present).

**Step 5: Run compilation check**

Run: `cd /Users/alan/code/strata && go build ./worker/`

Expected: compiles successfully

**Step 6: Commit**

```bash
git add worker/activities.go
git commit -m "feat: add LoadActiveExceptions and SaveGateReport activities, rewrite EvaluateGate"
```

---

### Task 6: PersistExceptions Rewrite

Replace the file-based `persistExceptionsToFile` with S3 + PostgreSQL + Parquet writes.

**Files:**
- Modify: `worker/activities.go`
- Modify: `worker/parquet.go`

**Step 1: Add Parquet writers for exception tables**

Add to `worker/parquet.go`:

```go
// WritePackageExceptionToBuffer writes package exception rows as Parquet to a buffer.
func WritePackageExceptionToBuffer(rows []PackageExceptionRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[PackageExceptionRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// WriteExceptionCVECoverageToBuffer writes CVE coverage rows as Parquet to a buffer.
func WriteExceptionCVECoverageToBuffer(rows []ExceptionCVECoverageRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[ExceptionCVECoverageRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// UploadPackageExceptionParquet writes package exception rows to S3 as Parquet.
func UploadPackageExceptionParquet(ctx context.Context, s3Client *s3.Client, rows []PackageExceptionRow, bucket string) error {
	if len(rows) == 0 {
		return nil
	}
	buf, err := WritePackageExceptionToBuffer(rows)
	if err != nil {
		return fmt.Errorf("writing exception parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/package_exception/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	return err
}

// UploadExceptionCVECoverageParquet writes CVE coverage rows to S3 as Parquet.
func UploadExceptionCVECoverageParquet(ctx context.Context, s3Client *s3.Client, rows []ExceptionCVECoverageRow, bucket string) error {
	if len(rows) == 0 {
		return nil
	}
	buf, err := WriteExceptionCVECoverageToBuffer(rows)
	if err != nil {
		return fmt.Errorf("writing coverage parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/exception_cve_coverage/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	return err
}
```

**Step 2: Rewrite PersistExceptions activity**

Replace `persistExceptionsToFile` and the old `PersistExceptions` in `worker/activities.go` with:

```go
// PersistExceptions downloads exceptions.json from S3, writes to PostgreSQL, and writes Parquet.
func (a *Activities) PersistExceptions(ctx context.Context, input PersistExceptionsInputV2) error {
	// Download exceptions.json from S3
	key := fmt.Sprintf("%s/exceptions.json", input.BuildID)
	resp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(input.Bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("downloading exceptions.json: %w", err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("reading exceptions.json: %w", err)
	}

	var file PackageExceptionFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("parsing exceptions.json: %w", err)
	}

	if len(file.Exceptions) == 0 {
		return nil
	}

	// Write to PostgreSQL
	db, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to database: %w", err)
	}
	defer db.Close(ctx)

	var parquetExcRows []PackageExceptionRow
	var parquetCovRows []ExceptionCVECoverageRow
	now := time.Now().UTC()

	for _, exc := range file.Exceptions {
		// Insert package_exception
		var excID string
		err := db.QueryRow(ctx, `
			INSERT INTO package_exception (package_type, package_name, reason, expires, reviewer, build_id)
			VALUES ($1, $2, $3, $4::date, $5, $6)
			ON CONFLICT (package_type, package_name, expires, reviewer) DO UPDATE SET reason = EXCLUDED.reason
			RETURNING id::text
		`, exc.PackageType, exc.PackageName, exc.Reason, exc.Expires, file.Reviewer, file.BuildID).Scan(&excID)
		if err != nil {
			return fmt.Errorf("inserting package_exception: %w", err)
		}

		parquetExcRows = append(parquetExcRows, PackageExceptionRow{
			ID: excID, PackageType: exc.PackageType, PackageName: exc.PackageName,
			Reason: exc.Reason, Expires: exc.Expires, Reviewer: file.Reviewer,
			CreatedAt: toMillis(now), BuildID: file.BuildID,
		})

		// Insert CVE coverage rows
		for _, cve := range exc.CVEsCovered {
			var covID string
			err := db.QueryRow(ctx, `
				INSERT INTO exception_cve_coverage (exception_id, cve_id, severity, package_version, fixed_version, has_fix)
				VALUES ($1::uuid, $2, $3, $4, $5, $6)
				ON CONFLICT (exception_id, cve_id) DO NOTHING
				RETURNING id::text
			`, excID, cve.CVEID, cve.Severity, cve.PackageVersion, cve.FixedVersion, cve.HasFix).Scan(&covID)
			if err != nil {
				// ON CONFLICT DO NOTHING means no row returned — that's fine
				continue
			}
			parquetCovRows = append(parquetCovRows, ExceptionCVECoverageRow{
				ID: covID, ExceptionID: excID, CVEID: cve.CVEID,
				Severity: cve.Severity, PackageVersion: cve.PackageVersion,
				FixedVersion: cve.FixedVersion, HasFix: cve.HasFix,
			})
		}
	}

	// Write Parquet to S3
	if err := UploadPackageExceptionParquet(ctx, a.S3Client, parquetExcRows, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading exception parquet: %w", err)
	}
	if err := UploadExceptionCVECoverageParquet(ctx, a.S3Client, parquetCovRows, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading coverage parquet: %w", err)
	}

	return nil
}
```

**Step 3: Run compilation check**

Run: `cd /Users/alan/code/strata && go build ./worker/`

Expected: compiles successfully

**Step 4: Commit**

```bash
git add worker/activities.go worker/parquet.go
git commit -m "feat: rewrite PersistExceptions to use S3 + PostgreSQL + Parquet"
```

---

### Task 7: Iterative Gate Loop in Workflow

Rewrite the workflow to loop on gate evaluation with the new signal types.

**Files:**
- Modify: `worker/workflow.go`
- Modify: `worker/workflow_test.go`

**Step 1: Write new workflow tests**

Add to `worker/workflow_test.go`:

```go
func TestAMIPipelineWorkflow_IterativeGate_PassOnFirstEval(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(
		BuildAMIOutput{AMIID: "ami-test", BuildDate: "2026-03-01", SBOMS3URI: "s3://bucket/build/sbom.cdx.json"}, nil)
	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(
		ScanSBOMOutput{Findings: []Finding{{CVEID: "CVE-1", Severity: "LOW", HasFix: false, State: "active"}}}, nil)
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(
		GateReport{BuildID: "build-1", AMIID: "ami-test", Passed: true, Counts: CVECounts{Low: 1}}, nil)
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if env.GetWorkflowError() != nil {
		t.Fatalf("unexpected error: %v", env.GetWorkflowError())
	}
}

func TestAMIPipelineWorkflow_IterativeGate_AcceptAndReEval(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(
		BuildAMIOutput{AMIID: "ami-test", BuildDate: "2026-03-01", SBOMS3URI: "s3://bucket/build/sbom.cdx.json"}, nil)
	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(
		ScanSBOMOutput{Findings: []Finding{{CVEID: "CVE-1", Severity: "HIGH", HasFix: true, State: "active"}}}, nil)

	callCount := 0
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(
		func(ctx context.Context, input EvaluateGateInputV2) (GateReport, error) {
			callCount++
			if callCount == 1 {
				return GateReport{BuildID: "build-1", AMIID: "ami-test", Passed: false,
					Actions: []PackageAction{{PackageType: "rpm", PackageName: "openssl", Blocking: true}},
					Counts:  CVECounts{High: 1}}, nil
			}
			return GateReport{BuildID: "build-1", AMIID: "ami-test", Passed: true,
				Counts: CVECounts{High: 1}}, nil
		})
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("PersistExceptions", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignalV2{Reviewer: "alan", BuildID: "build-1"})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	if env.GetWorkflowError() != nil {
		t.Fatalf("unexpected error: %v", env.GetWorkflowError())
	}
	if callCount != 2 {
		t.Errorf("expected EvaluateGate called 2 times, got %d", callCount)
	}
}

func TestAMIPipelineWorkflow_IterativeGate_CancelPreservesExceptions(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(
		BuildAMIOutput{AMIID: "ami-test", BuildDate: "2026-03-01", SBOMS3URI: "s3://bucket/build/sbom.cdx.json"}, nil)
	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(
		ScanSBOMOutput{Findings: []Finding{{CVEID: "CVE-1", Severity: "HIGH", HasFix: true, State: "active"}}}, nil)
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(
		GateReport{BuildID: "build-1", AMIID: "ami-test", Passed: false, Counts: CVECounts{High: 1}}, nil)
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-cancel", ReviewCancelSignal{Reviewer: "alan", Reason: "will rebuild"})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")
	if !env.IsWorkflowCompleted() {
		t.Fatal("workflow did not complete")
	}
	// PersistExceptions should NOT be called (cancel, not accept)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
	// UpdateKarpenter should NOT be called (pipeline cancelled)
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}
```

**Step 2: Run tests to verify they fail**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run "TestAMIPipelineWorkflow_IterativeGate" -v`

Expected: FAIL

**Step 3: Rewrite workflow with iterative gate loop**

Rewrite `worker/workflow.go`. The workflow function should follow this structure:

1. Build AMI (same as before)
2. Scan SBOM (same as before)
3. **Gate loop:**
   - Execute `EvaluateGate` activity with `EvaluateGateInputV2`
   - Execute `SaveGateReport` activity
   - If passed → break
   - Wait for signal: `review-accept` (V2) or `review-cancel` or 24h timeout
   - If cancel/timeout → write metadata with cancelled/timeout status, return
   - If accept → execute `PersistExceptions` with `PersistExceptionsInputV2` → loop
4. Write metadata (status: "staged")
5. Update Karpenter

Key changes from current workflow:
- `EvaluateGate` now takes `EvaluateGateInputV2` and returns `GateReport`
- Signal channels: `review-accept` receives `ReviewAcceptSignalV2`, `review-cancel` receives `ReviewCancelSignal`
- `review-reject` renamed to `review-cancel`
- Query handlers: `gate-result` returns latest `GateReport`, `review-status` shows iteration count
- `PersistExceptions` uses `PersistExceptionsInputV2` (S3-based)
- `WriteMetadata` still uses `WriteMetadataInput` (update status values as needed)

**Note:** The old tests (`TestAMIPipelineWorkflow_HappyPath`, etc.) will need their mock signatures updated to match the new activity interfaces. Update them to use `EvaluateGateInputV2` → `GateReport` returns, `PersistExceptionsInputV2`, etc.

**Step 4: Run all workflow tests**

Run: `cd /Users/alan/code/strata && go test ./worker/ -run TestAMIPipelineWorkflow -v`

Expected: all PASS (both adapted old tests and new iterative tests)

**Step 5: Commit**

```bash
git add worker/workflow.go worker/workflow_test.go
git commit -m "feat: implement iterative gate loop with package-level review signals"
```

---

### Task 8: strata-review — Consume Gate Report + Package-Level UX

Rewrite strata-review to download gate-report.json, display package actions, and collect package-level decisions.

**Files:**
- Modify: `cmd/strata-review/main.go`
- Modify: `cmd/strata-review/types.go`
- Modify: `cmd/strata-review/review.go`
- Modify: `cmd/strata-review/download.go`
- Modify: `cmd/strata-review/audit.go`
- Modify: `cmd/strata-review/signal.go`
- Delete or gut: `cmd/strata-review/enrich.go` (gate does enrichment now)

**Step 1: Update types.go**

Add gate report types (mirror from `worker/models.go` — JSON deserialization targets):

```go
// GateReport mirrors the worker's GateReport for JSON deserialization.
type GateReport struct {
	BuildID           string                    `json:"build_id"`
	AMIID             string                    `json:"ami_id"`
	Timestamp         string                    `json:"timestamp"`
	Passed            bool                      `json:"passed"`
	Actions           []PackageAction           `json:"actions"`
	Counts            CVECounts                 `json:"counts"`
	AppliedExceptions []AppliedPackageException `json:"applied_exceptions"`
}

type PackageAction struct {
	PackageType    string             `json:"package_type"`
	PackageName    string             `json:"package_name"`
	PackageVersion string             `json:"package_version"`
	UpdateHint     string             `json:"update_hint"`
	BinaryPaths    []string           `json:"binary_paths,omitempty"`
	Modules        []VulnerableModule `json:"modules"`
	SeverityCounts map[string]int     `json:"severity_counts"`
	HasFixable     bool               `json:"has_fixable"`
	HasUnfixable   bool               `json:"has_unfixable"`
	Blocking       bool               `json:"blocking"`
	Excepted       bool               `json:"excepted"`
	ExceptionID    *string            `json:"exception_id,omitempty"`
}

type VulnerableModule struct {
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Purl    string    `json:"purl"`
	CVEs    []CVEInfo `json:"cves"`
}

type CVEInfo struct {
	ID           string  `json:"id"`
	Severity     string  `json:"severity"`
	FixedVersion string  `json:"fixed_version,omitempty"`
	HasFix       bool    `json:"has_fix"`
	Description  string  `json:"description,omitempty"`
	CVSS         float64 `json:"cvss,omitempty"`
	EPSS         float64 `json:"epss,omitempty"`
	State        string  `json:"state"`
}

type CVECounts struct {
	Critical int `json:"CRITICAL"`
	High     int `json:"HIGH"`
	Medium   int `json:"MEDIUM"`
	Low      int `json:"LOW"`
	Unknown  int `json:"UNKNOWN"`
}

type AppliedPackageException struct {
	ID          string `json:"id"`
	PackageType string `json:"package_type"`
	PackageName string `json:"package_name"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	Reviewer    string `json:"reviewer"`
	CVEsCovered int    `json:"cves_covered"`
}
```

Add package exception file types:

```go
type PackageExceptionFile struct {
	Reviewer   string                  `json:"reviewer"`
	Timestamp  string                  `json:"timestamp"`
	BuildID    string                  `json:"build_id"`
	Exceptions []PackageExceptionEntry `json:"exceptions"`
}

type PackageExceptionEntry struct {
	PackageType string             `json:"package_type"`
	PackageName string             `json:"package_name"`
	Reason      string             `json:"reason"`
	Expires     string             `json:"expires"`
	CVEsCovered []CVECoverageEntry `json:"cves_covered"`
}

type CVECoverageEntry struct {
	CVEID          string `json:"cve_id"`
	Severity       string `json:"severity"`
	PackageVersion string `json:"package_version"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	HasFix         bool   `json:"has_fix"`
}
```

Update signal types:

```go
type ReviewAcceptSignalV2 struct {
	Reviewer string `json:"reviewer"`
	BuildID  string `json:"build_id"`
}

type ReviewCancelSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}
```

Remove old types: `ReviewAcceptSignal`, `ReviewRejectSignal`, `ReviewException`, `EnrichedFinding`, and any Grype/SBOM parsing types that are no longer needed.

**Step 2: Update download.go — add DownloadGateReport + UploadExceptionsFile**

```go
// DownloadGateReport fetches the gate-report.json for a build from S3.
func DownloadGateReport(ctx context.Context, s3Client *s3.Client, bucket, buildID string) (*GateReport, error) {
	key := fmt.Sprintf("%s/gate-report.json", buildID)
	resp, err := s3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, fmt.Errorf("downloading gate report: %w", err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("reading gate report: %w", err)
	}
	var report GateReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parsing gate report: %w", err)
	}
	return &report, nil
}

// UploadExceptionsFile uploads the package exception decisions to S3.
func UploadExceptionsFile(ctx context.Context, s3Client *s3.Client, bucket string, file PackageExceptionFile) error {
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling exceptions: %w", err)
	}
	key := fmt.Sprintf("%s/exceptions.json", file.BuildID)
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	return err
}
```

Remove old `DownloadAndVerify` for Grype/SBOM files (no longer needed — gate report replaces them).

**Step 3: Rewrite review.go — package-level UX**

Replace the per-CVE `walkThroughCVEs` with package-level review:

- `showPackageActions(report *GateReport)` — Display blocking packages with module/CVE details
- `walkThroughPackages(report *GateReport) ([]PackageExceptionEntry, error)` — For each blocking package: show details, ask accept/skip, if accept collect reason + expiry, auto-populate CVEsCovered from the action's modules
- `chooseAction()` — Accept (provide exceptions) or Cancel pipeline
- `confirmDecision()` — Final review before sending

The key UX change: instead of walking through individual CVEs, the operator sees:

```
╭──────────────────────────────────────────────────────────╮
│  Package: amazon-ssm-agent (RPM)  v3.3.3598.0           │
│  Modules: stdlib go1.24.11 (2 CVEs), circl v1.3.7 (1)  │
│  Severity: 1 CRITICAL, 2 HIGH                           │
│  Update: dnf update amazon-ssm-agent                     │
╰──────────────────────────────────────────────────────────╯

  Accept risk for this package? [y/n]
  Reason: _______________________
  Expiry (YYYY-MM-DD): __________
```

When the reviewer accepts a package, `CVEsCovered` is auto-populated from the action's modules — the reviewer never manually handles individual CVEs.

**Step 4: Rewrite main.go flow**

The main flow becomes:
1. Config + Temporal + S3 setup (same)
2. Discover pending reviews (same)
3. Select review (same)
4. **Download gate-report.json from S3** (replaces Grype + SBOM download)
5. Show package action summary
6. Choose action: Accept or Cancel
7. If Accept: walk through blocking packages → build `PackageExceptionFile`
8. Upload exceptions.json to S3
9. Upload review audit artifact to S3
10. Signal workflow (`review-accept` with V2 payload, or `review-cancel`)

**Step 5: Update signal.go**

```go
func SendAcceptSignal(ctx context.Context, client client.Client, workflowID string, signal ReviewAcceptSignalV2) error {
	return client.SignalWorkflow(ctx, workflowID, "", "review-accept", signal)
}

func SendCancelSignal(ctx context.Context, client client.Client, workflowID string, signal ReviewCancelSignal) error {
	return client.SignalWorkflow(ctx, workflowID, "", "review-cancel", signal)
}
```

**Step 6: Delete or gut enrich.go**

The enrichment logic is no longer needed — the gate produces all the data strata-review needs. Remove `enrich.go` and `enrich_test.go`, or keep a minimal version if any helper functions are still useful.

**Step 7: Run compilation check**

Run: `cd /Users/alan/code/strata && go build ./cmd/strata-review/`

Expected: compiles successfully

**Step 8: Run strata-review tests**

Run: `cd /Users/alan/code/strata && go test ./cmd/strata-review/ -v`

Expected: update tests to match new types, all PASS

**Step 9: Commit**

```bash
git add cmd/strata-review/
git commit -m "feat: rewrite strata-review for package-level exception UX"
```

---

### Task 9: gowno — Gate Report Input Mode

Add ability for gowno to load a gate-report.json and render from it, while keeping standalone Grype+SBOM mode.

**Files:**
- Modify: `gowno/src/types.ts`
- Modify: `gowno/src/hooks/useGrypeData.ts`
- Modify: `gowno/src/components/ActionsView.tsx`
- Modify: `gowno/src/App.tsx`

**Step 1: Add TypeScript types for GateReport**

Add to `gowno/src/types.ts`:

```typescript
// Gate Report types (produced by the Go gate, consumed by gowno)
export interface GateReport {
  build_id: string
  ami_id: string
  timestamp: string
  passed: boolean
  actions: PackageActionReport[]
  counts: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number; UNKNOWN: number }
  findings: FindingReport[]
  applied_exceptions: AppliedPackageExceptionReport[]
}

export interface PackageActionReport {
  package_type: string
  package_name: string
  package_version: string
  update_hint: string
  binary_paths?: string[]
  modules: VulnerableModuleReport[]
  severity_counts: Record<string, number>
  has_fixable: boolean
  has_unfixable: boolean
  blocking: boolean
  excepted: boolean
  exception_id?: string
}

export interface VulnerableModuleReport {
  name: string
  version: string
  purl: string
  cves: CVEInfoReport[]
}

export interface CVEInfoReport {
  id: string
  severity: string
  fixed_version?: string
  has_fix: boolean
  description?: string
  cvss?: number
  epss?: number
  state: string
}

export interface FindingReport {
  cve_id: string
  severity: string
  package_name: string
  package_version: string
  fixed_version?: string
  has_fix: boolean
  state: string
}

export interface AppliedPackageExceptionReport {
  id: string
  package_type: string
  package_name: string
  reason: string
  expires: string
  reviewer: string
  cves_covered: number
}

// Package-level exception for export (matches worker's PackageExceptionEntry)
export interface PackageExceptionEntry {
  package_type: string
  package_name: string
  reason: string
  expires: string
  cves_covered: {
    cve_id: string
    severity: string
    package_version: string
    fixed_version?: string
    has_fix: boolean
  }[]
}
```

**Step 2: Add gate report loading to useGrypeData hook**

Extend the hook's state and API in `gowno/src/hooks/useGrypeData.ts`:
- Add `gateReport: GateReport | null` state
- Add `loadGateReport(json: string)` function — parses gate report JSON, sets state
- When `gateReport` is set, derive `systemActions` from `report.actions` by mapping `PackageActionReport[]` → `SystemPackageAction[]`
- Keep all existing functionality for standalone Grype+SBOM mode unchanged

**Step 3: Update App.tsx**

Add a third input option for "Load Gate Report" alongside the existing Grype + SBOM drop zones. When a gate report is loaded:
- Switch to Actions tab automatically
- Show build context (build_id, ami_id, timestamp, passed status)
- Disable raw Grype+SBOM drop zones (they're not needed in gate report mode)

**Step 4: Update ActionsView.tsx**

The Actions view should accept either:
- `SystemPackageAction[]` from computed (standalone mode)
- `PackageActionReport[]` from gate report (gate mode)

Add a mapping function `mapReportToSystemActions(actions: PackageActionReport[]): SystemPackageAction[]` to convert gate report actions to the existing display format. This keeps the rendering code unified.

Update exception export to produce `PackageExceptionFile` format (with `PackageExceptionEntry[]`) when in gate report mode. The export includes `reviewer`, `timestamp`, `build_id` from the gate report metadata.

**Step 5: Run gowno build**

Run: `cd /Users/alan/code/strata/gowno && npm run build`

Expected: builds successfully

**Step 6: Run gowno tests**

Run: `cd /Users/alan/code/strata/gowno && npm test`

Expected: all existing tests pass. Add new tests for gate report loading and type mapping.

**Step 7: Commit**

```bash
git add gowno/
git commit -m "feat: add gate report input mode to gowno"
```

---

### Task 10: Trino Catalog Configuration

Add Trino table definitions for the new exception Parquet tables.

**Files:**
- Create: `infra/trino-schema/exception-tables.sql`

**Step 1: Create Trino schema file**

Create `infra/trino-schema/exception-tables.sql`:

```sql
-- Run against Trino to create external tables for exception Parquet data

CREATE TABLE IF NOT EXISTS ami_lake.default.package_exception (
    id VARCHAR,
    package_type VARCHAR,
    package_name VARCHAR,
    reason VARCHAR,
    expires VARCHAR,
    reviewer VARCHAR,
    created_at TIMESTAMP,
    build_id VARCHAR
) WITH (
    external_location = 's3a://hpydev-ami-pipeline-poc-sboms/lake/package_exception/',
    format = 'PARQUET'
);

CREATE TABLE IF NOT EXISTS ami_lake.default.exception_cve_coverage (
    id VARCHAR,
    exception_id VARCHAR,
    cve_id VARCHAR,
    severity VARCHAR,
    package_version VARCHAR,
    fixed_version VARCHAR,
    has_fix BOOLEAN
) WITH (
    external_location = 's3a://hpydev-ami-pipeline-poc-sboms/lake/exception_cve_coverage/',
    format = 'PARQUET'
);
```

**Step 2: Commit**

```bash
git add infra/trino-schema/exception-tables.sql
git commit -m "feat: add Trino table definitions for exception Parquet data"
```

---

### Task 11: Clean Up Legacy Code

Remove old CVE-level exception code that's been superseded.

**Files:**
- Modify: `worker/models.go` — remove `CVEException`, `ExceptionsFile`, `ReviewAcceptSignal`, `ReviewRejectSignal`, `ReviewException`
- Modify: `worker/gate.go` — remove old `EvaluateFindings` function
- Modify: `worker/gate_test.go` — remove old `TestEvaluateGate_*` tests
- Modify: `worker/activities.go` — remove old `persistExceptionsToFile`
- Delete: `worker/exceptions.json`

**Step 1: Remove legacy types from models.go**

Remove: `CVEException`, `ExceptionsFile`, `ReviewAcceptSignal`, `ReviewException`, `ReviewRejectSignal`, `EvaluateGateInput` (replaced by V2). Keep `ReviewStatus` if still used by query handlers, otherwise remove.

**Step 2: Remove old `EvaluateFindings` from gate.go**

Delete the entire old function.

**Step 3: Remove old gate tests from gate_test.go**

Delete `TestEvaluateGate_AllPass`, `TestEvaluateGate_BlocksOnHighWithFix`, `TestEvaluateGate_CriticalWithFixBlocks`, `TestEvaluateGate_HighWithoutFixPasses`, `TestEvaluateGate_ExceptionBypasses`, `TestEvaluateGate_ExpiredException`.

**Step 4: Remove old file-based exception logic from activities.go**

Delete `persistExceptionsToFile` and any references to reading `worker/exceptions.json`.

**Step 5: Delete exceptions.json**

```bash
rm worker/exceptions.json
```

**Step 6: Run all tests**

Run: `cd /Users/alan/code/strata && go test ./worker/ -v && go test ./cmd/strata-review/ -v`

Expected: all PASS

**Step 7: Run full build**

Run: `cd /Users/alan/code/strata && go build ./worker/ && go build ./cmd/strata-review/`

Expected: both compile successfully

**Step 8: Commit**

```bash
git add -A
git commit -m "refactor: remove legacy CVE-level exception code"
```
