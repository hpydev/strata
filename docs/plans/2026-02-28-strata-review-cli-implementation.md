# strata-review CLI — Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a Go CLI tool using Charm's `huh` that walks a reviewer through the human-in-the-loop quality gate workflow — discover pending reviews, show enriched CVE context, accept/reject, and audit.

**Architecture:** Linear CLI wizard built on `charmbracelet/huh` forms. Connects to Temporal to discover and signal workflows, downloads Grype results + SBOM from S3 for CVE enrichment, uploads audit artifacts to S3. Separate binary at `cmd/strata-review/`.

**Tech Stack:** Go, charmbracelet/huh, charmbracelet/lipgloss, Temporal Go SDK client, AWS SDK v2 (S3)

---

### Task 1: Add query handlers to workflow

The CLI needs two new query handlers on the workflow to get build context and gate results.

**Files:**
- Modify: `worker/workflow.go:24-31`
- Modify: `worker/models.go`
- Test: `worker/workflow_test.go`

**Step 1: Add BuildContext type to models.go**

Add after the `ReviewStatus` struct (line 163):

```go
// BuildContext is returned by the "build-context" query handler.
type BuildContext struct {
	BuildID   string `json:"build_id"`
	AMIID     string `json:"ami_id"`
	SBOMS3URI string `json:"sbom_s3_uri"`
	Bucket    string `json:"bucket"`
}
```

**Step 2: Add query handlers to workflow.go**

After the existing `review-status` query handler (line 31), add:

```go
	// Register gate-result query handler.
	err = workflow.SetQueryHandler(ctx, "gate-result", func() (GateResult, error) {
		return gateResult, nil
	})
	if err != nil {
		return PipelineResult{}, err
	}

	// Register build-context query handler.
	buildContext := BuildContext{}
	err = workflow.SetQueryHandler(ctx, "build-context", func() (BuildContext, error) {
		return buildContext, nil
	})
	if err != nil {
		return PipelineResult{}, err
	}
```

Then after the BuildAMI activity completes (after line 60), populate the build context:

```go
	buildContext = BuildContext{
		BuildID:   buildID,
		AMIID:     buildResult.AMIID,
		SBOMS3URI: buildResult.SBOMS3URI,
		Bucket:    "", // derived from SBOMS3URI by CLI
	}
```

**Step 3: Run tests**

Run: `cd worker && go test ./... -v`
Expected: All 15 tests pass (query handlers don't affect existing test behavior).

**Step 4: Commit**

```bash
git add worker/models.go worker/workflow.go
git commit -m "feat: add gate-result and build-context query handlers for CLI"
```

---

### Task 2: Scaffold project and add dependencies

**Files:**
- Create: `cmd/strata-review/main.go`
- Create: `cmd/strata-review/types.go`

**Step 1: Add huh dependency**

Run: `go get github.com/charmbracelet/huh@latest`

**Step 2: Create types.go with all type definitions**

```go
package main

import "time"

// --- Signal payloads (duplicated from worker, kept in sync manually) ---

// ReviewAcceptSignal is the payload sent via the "review-accept" Temporal signal.
type ReviewAcceptSignal struct {
	Reviewer   string            `json:"reviewer"`
	Exceptions []ReviewException `json:"exceptions"`
}

// ReviewException is a per-CVE decision made during human review.
type ReviewException struct {
	CVEID   string `json:"cveId"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	Persist bool   `json:"persist"`
}

// ReviewRejectSignal is the payload sent via the "review-reject" Temporal signal.
type ReviewRejectSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}

// ReviewStatus is returned by the "review-status" query handler.
type ReviewStatus struct {
	Status       string `json:"status"`
	BlockingCVEs int    `json:"blocking_cves"`
	WaitingSince string `json:"waiting_since"`
}

// BuildContext is returned by the "build-context" query handler.
type BuildContext struct {
	BuildID   string `json:"build_id"`
	AMIID     string `json:"ami_id"`
	SBOMS3URI string `json:"sbom_s3_uri"`
	Bucket    string `json:"bucket"`
}

// Finding mirrors the worker's Finding type.
type Finding struct {
	SnapshotID     string `json:"snapshot_id"`
	CVEID          string `json:"cve_id"`
	Severity       string `json:"severity"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	HasFix         bool   `json:"has_fix"`
	State          string `json:"state"`
}

// CVECounts holds counts by severity level.
type CVECounts struct {
	Critical int `json:"CRITICAL"`
	High     int `json:"HIGH"`
	Medium   int `json:"MEDIUM"`
	Low      int `json:"LOW"`
	Unknown  int `json:"UNKNOWN"`
}

// GateResult mirrors the worker's GateResult type.
type GateResult struct {
	Passed   bool      `json:"passed"`
	Blocking []Finding `json:"blocking"`
	Counts   CVECounts `json:"counts"`
	Findings []Finding `json:"findings"`
}

// --- Grype JSON parse types ---

// GrypeOutput is the top-level Grype JSON structure.
type GrypeOutput struct {
	Matches []GrypeMatch `json:"matches"`
	Source  struct {
		Type   string `json:"type"`
		Target string `json:"target"`
	} `json:"source"`
	Distro struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"distro"`
	Descriptor struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
}

// GrypeMatch is a single vulnerability match from Grype.
type GrypeMatch struct {
	Vulnerability GrypeVuln    `json:"vulnerability"`
	Artifact      GrypeArtifact `json:"artifact"`
	MatchDetails  []struct {
		Fix struct {
			SuggestedVersion string `json:"suggestedVersion"`
		} `json:"fix"`
	} `json:"matchDetails"`
	RelatedVulnerabilities []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
	} `json:"relatedVulnerabilities"`
}

// GrypeVuln holds vulnerability details from a Grype match.
type GrypeVuln struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	CVSS        []struct {
		Version string `json:"version"`
		Vector  string `json:"vector"`
		Metrics struct {
			BaseScore float64 `json:"baseScore"`
		} `json:"metrics"`
	} `json:"cvss"`
	EPSS []struct {
		CVE        string  `json:"cve"`
		EPSS       float64 `json:"epss"`
		Percentile float64 `json:"percentile"`
	} `json:"epss"`
	Fix struct {
		Versions []string `json:"versions"`
		State    string   `json:"state"`
	} `json:"fix"`
	URLs []string `json:"urls"`
	Risk float64  `json:"risk"`
}

// GrypeArtifact holds package info from a Grype match.
type GrypeArtifact struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Type      string `json:"type"`
	Language  string `json:"language"`
	PURL      string `json:"purl"`
	Locations []struct {
		Path string `json:"path"`
	} `json:"locations"`
}

// --- CycloneDX SBOM parse types ---

// SBOM is the top-level CycloneDX JSON structure (fields we care about).
type SBOM struct {
	Components   []SBOMComponent   `json:"components"`
	Dependencies []SBOMDependency  `json:"dependencies"`
}

// SBOMComponent is a single component from the CycloneDX SBOM.
type SBOMComponent struct {
	BomRef     string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Properties []SBOMProperty `json:"properties"`
}

// SBOMProperty is a name/value property on an SBOM component.
type SBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SBOMDependency describes what a component depends on.
type SBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// --- Enriched finding (Grype + SBOM combined) ---

// EnrichedFinding combines Grype match data with SBOM context.
type EnrichedFinding struct {
	CVEID          string
	Severity       string
	Description    string
	PackageName    string
	PackageVersion string
	FixVersion     string
	Risk           float64
	CVSSScore      float64
	EPSSScore      float64
	URLs           []string
	InstalledVia   string   // human label from syft:package:foundBy
	DiskLocations  []string // from syft:location:N:path
	RequiredBy     []string // reverse dependency lookup
	PURL           string
}

// --- Audit artifact ---

// ReviewArtifact is the JSON structure uploaded to S3 for audit.
type ReviewArtifact struct {
	WorkflowID   string              `json:"workflow_id"`
	BuildID      string              `json:"build_id"`
	AMIID        string              `json:"ami_id"`
	Reviewer     string              `json:"reviewer"`
	Decision     string              `json:"decision"`
	Timestamp    time.Time           `json:"timestamp"`
	Exceptions   []ReviewException   `json:"exceptions,omitempty"`
	RejectReason string              `json:"reject_reason,omitempty"`
	CVEsReviewed []CVEReviewEntry    `json:"blocking_cves_reviewed"`
	Checksums    ArtifactChecksums   `json:"checksums"`
}

// CVEReviewEntry records the reviewer's per-CVE decision.
type CVEReviewEntry struct {
	CVEID      string `json:"cve_id"`
	Severity   string `json:"severity"`
	Package    string `json:"package"`
	Version    string `json:"version"`
	FixVersion string `json:"fix_version"`
	Accepted   bool   `json:"accepted"`
}

// ArtifactChecksums holds SHA256 hashes of source data files.
type ArtifactChecksums struct {
	GrypeResultsSHA256 string `json:"grype_results_sha256"`
	SBOMSHA256         string `json:"sbom_sha256"`
}

// --- Config ---

// Config holds CLI configuration from environment.
type Config struct {
	TemporalAddress string
	SBOMBucket      string
	AWSRegion       string
}

// --- Pending review (for discovery list) ---

// PendingReview represents a workflow awaiting human review.
type PendingReview struct {
	WorkflowID   string
	RunID        string
	BuildContext BuildContext
	GateResult   GateResult
	ReviewStatus ReviewStatus
}
```

**Step 3: Create main.go skeleton**

```go
package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"strings"
)

func main() {
	loadEnvFile(".env")

	cfg := Config{
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
	}

	ctx := context.Background()
	_ = cfg
	_ = ctx
	fmt.Println("strata-review — AMI pipeline review tool")
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if os.Getenv(strings.TrimSpace(key)) == "" {
			os.Setenv(strings.TrimSpace(key), strings.TrimSpace(val))
		}
	}
}
```

**Step 4: Verify it builds**

Run: `go build ./cmd/strata-review/`
Expected: Builds (huh types unused warnings are OK for now, they'll be used in later tasks).

**Step 5: Commit**

```bash
git add cmd/strata-review/ go.mod go.sum
git commit -m "feat: scaffold strata-review CLI with types and dependencies"
```

---

### Task 3: Download + checksum verification

**Files:**
- Create: `cmd/strata-review/download.go`
- Create: `cmd/strata-review/download_test.go`

**Step 1: Write the failing test**

```go
package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestVerifySHA256(t *testing.T) {
	// Create a temp file with known content
	tmp, err := os.CreateTemp("", "checksum-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	content := []byte("hello world")
	os.WriteFile(tmp.Name(), content, 0644)

	expectedHash := fmt.Sprintf("%x", sha256.Sum256(content))

	// Should pass with correct hash
	gotHash, err := verifySHA256(tmp.Name())
	if err != nil {
		t.Fatalf("verifySHA256 failed: %v", err)
	}
	if gotHash != expectedHash {
		t.Errorf("expected %s, got %s", expectedHash, gotHash)
	}
}
```

**Step 2: Run test to verify it fails**

Run: `cd cmd/strata-review && go test -run TestVerifySHA256 -v`
Expected: FAIL — `verifySHA256` not defined.

**Step 3: Implement download.go**

```go
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// downloadFromS3 downloads a file from S3 to a local path and returns its SHA256 hash.
func downloadFromS3(ctx context.Context, client *s3.Client, bucket, key, localPath string) (string, error) {
	resp, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return "", fmt.Errorf("downloading s3://%s/%s: %w", bucket, key, err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return "", fmt.Errorf("reading S3 object: %w", err)
	}

	data := buf.Bytes()
	hash := sha256.Sum256(data)
	hashHex := fmt.Sprintf("%x", hash)

	if err := os.WriteFile(localPath, data, 0644); err != nil {
		return "", fmt.Errorf("writing %s: %w", localPath, err)
	}

	return hashHex, nil
}

// verifySHA256 computes the SHA256 hash of a local file and returns it.
func verifySHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	hash := sha256.Sum256(data)
	return fmt.Sprintf("%x", hash), nil
}

// parseBucketAndKey extracts bucket and key from an S3 URI (s3://bucket/key).
func parseBucketAndKey(s3URI string) (bucket, key string, err error) {
	s3URI = strings.TrimPrefix(s3URI, "s3://")
	parts := strings.SplitN(s3URI, "/", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid S3 URI: %s", s3URI)
	}
	return parts[0], parts[1], nil
}
```

**Step 4: Run test to verify it passes**

Run: `cd cmd/strata-review && go test -run TestVerifySHA256 -v`
Expected: PASS

**Step 5: Commit**

```bash
git add cmd/strata-review/download.go cmd/strata-review/download_test.go
git commit -m "feat: add S3 download with SHA256 checksum verification"
```

---

### Task 4: Grype + SBOM parsing and CVE enrichment

**Files:**
- Create: `cmd/strata-review/enrich.go`
- Create: `cmd/strata-review/enrich_test.go`

**Step 1: Write the failing test**

```go
package main

import (
	"testing"
)

func TestEnrichFindings(t *testing.T) {
	grype := &GrypeOutput{
		Matches: []GrypeMatch{
			{
				Vulnerability: GrypeVuln{
					ID:          "CVE-2024-1234",
					Severity:    "Critical",
					Description: "Bad vulnerability",
					CVSS: []struct {
						Version string `json:"version"`
						Vector  string `json:"vector"`
						Metrics struct {
							BaseScore float64 `json:"baseScore"`
						} `json:"metrics"`
					}{
						{Metrics: struct {
							BaseScore float64 `json:"baseScore"`
						}{BaseScore: 9.8}},
					},
					EPSS: []struct {
						CVE        string  `json:"cve"`
						EPSS       float64 `json:"epss"`
						Percentile float64 `json:"percentile"`
					}{
						{EPSS: 0.95},
					},
					Fix:  struct {
						Versions []string `json:"versions"`
						State    string   `json:"state"`
					}{Versions: []string{"2.0.0"}, State: "fixed"},
					Risk: 75.0,
					URLs: []string{"https://example.com/advisory"},
				},
				Artifact: GrypeArtifact{
					Name:    "libfoo",
					Version: "1.0.0",
					PURL:    "pkg:pypi/libfoo@1.0.0",
				},
			},
		},
	}

	sbom := &SBOM{
		Components: []SBOMComponent{
			{
				BomRef:  "pkg:pypi/libfoo@1.0.0?package-id=abc",
				Type:    "library",
				Name:    "libfoo",
				Version: "1.0.0",
				PURL:    "pkg:pypi/libfoo@1.0.0",
				Properties: []SBOMProperty{
					{Name: "syft:package:foundBy", Value: "python-installed-package-cataloger"},
					{Name: "syft:location:0:path", Value: "/usr/lib/python3.9/site-packages/libfoo"},
				},
			},
		},
		Dependencies: []SBOMDependency{
			{Ref: "pkg:pypi/myapp@1.0.0?package-id=xyz", DependsOn: []string{"pkg:pypi/libfoo@1.0.0?package-id=abc"}},
		},
	}

	blocking := []Finding{
		{CVEID: "CVE-2024-1234", Severity: "CRITICAL", PackageName: "libfoo", PackageVersion: "1.0.0", HasFix: true},
	}

	enriched := enrichFindings(blocking, grype, sbom)

	if len(enriched) != 1 {
		t.Fatalf("expected 1 enriched finding, got %d", len(enriched))
	}
	e := enriched[0]
	if e.CVEID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", e.CVEID)
	}
	if e.Description != "Bad vulnerability" {
		t.Errorf("expected 'Bad vulnerability', got %s", e.Description)
	}
	if e.CVSSScore != 9.8 {
		t.Errorf("expected CVSS 9.8, got %f", e.CVSSScore)
	}
	if e.EPSSScore != 0.95 {
		t.Errorf("expected EPSS 0.95, got %f", e.EPSSScore)
	}
	if e.FixVersion != "2.0.0" {
		t.Errorf("expected fix 2.0.0, got %s", e.FixVersion)
	}
	if e.InstalledVia != "pip/system" {
		t.Errorf("expected 'pip/system', got %s", e.InstalledVia)
	}
	if len(e.DiskLocations) != 1 || e.DiskLocations[0] != "/usr/lib/python3.9/site-packages/libfoo" {
		t.Errorf("expected disk location, got %v", e.DiskLocations)
	}
	if len(e.RequiredBy) != 1 || e.RequiredBy[0] != "myapp" {
		t.Errorf("expected required by myapp, got %v", e.RequiredBy)
	}
}

func TestInstallMethodLabel(t *testing.T) {
	tests := []struct {
		foundBy string
		want    string
	}{
		{"python-installed-package-cataloger", "pip/system"},
		{"go-module-binary-cataloger", "Go binary"},
		{"linux-kernel-cataloger", "kernel"},
		{"rpm-db-cataloger", "rpm-db-cataloger"},
	}
	for _, tt := range tests {
		got := installMethodLabel(tt.foundBy)
		if got != tt.want {
			t.Errorf("installMethodLabel(%s) = %s, want %s", tt.foundBy, got, tt.want)
		}
	}
}
```

**Step 2: Run test to verify it fails**

Run: `cd cmd/strata-review && go test -run TestEnrichFindings -v`
Expected: FAIL — `enrichFindings` not defined.

**Step 3: Implement enrich.go**

```go
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// parseGrypeResults reads and parses a Grype results JSON file.
func parseGrypeResults(path string) (*GrypeOutput, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading grype results: %w", err)
	}
	var out GrypeOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parsing grype results: %w", err)
	}
	return &out, nil
}

// parseSBOM reads and parses a CycloneDX SBOM JSON file.
func parseSBOM(path string) (*SBOM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading SBOM: %w", err)
	}
	var out SBOM
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parsing SBOM: %w", err)
	}
	return &out, nil
}

// enrichFindings cross-references blocking CVEs with Grype match details and SBOM context.
func enrichFindings(blocking []Finding, grype *GrypeOutput, sbom *SBOM) []EnrichedFinding {
	// Index Grype matches by CVE ID + package name for lookup.
	type matchKey struct {
		cveID   string
		pkgName string
	}
	grypeIndex := make(map[matchKey]*GrypeMatch)
	for i := range grype.Matches {
		m := &grype.Matches[i]
		key := matchKey{cveID: m.Vulnerability.ID, pkgName: m.Artifact.Name}
		grypeIndex[key] = m
		// Also index by related vulnerability IDs (e.g., GHSA → CVE mapping).
		for _, rv := range m.RelatedVulnerabilities {
			relKey := matchKey{cveID: rv.ID, pkgName: m.Artifact.Name}
			grypeIndex[relKey] = m
		}
	}

	// Index SBOM components by purl (strip version qualifiers for fuzzy match).
	sbomByPURL := make(map[string]*SBOMComponent)
	for i := range sbom.Components {
		c := &sbom.Components[i]
		if c.PURL != "" {
			sbomByPURL[stripPURLQualifiers(c.PURL)] = c
		}
	}

	// Build reverse dependency map: component bom-ref → list of component names that depend on it.
	reverseDeps := make(map[string][]string)
	bomRefToName := make(map[string]string)
	for i := range sbom.Components {
		bomRefToName[sbom.Components[i].BomRef] = sbom.Components[i].Name
	}
	for _, dep := range sbom.Dependencies {
		parentName := bomRefToName[dep.Ref]
		for _, childRef := range dep.DependsOn {
			reverseDeps[childRef] = append(reverseDeps[childRef], parentName)
		}
	}

	var enriched []EnrichedFinding
	for _, f := range blocking {
		ef := EnrichedFinding{
			CVEID:          f.CVEID,
			Severity:       f.Severity,
			PackageName:    f.PackageName,
			PackageVersion: f.PackageVersion,
			FixVersion:     f.FixedVersion,
		}

		// Enrich from Grype match.
		key := matchKey{cveID: f.CVEID, pkgName: f.PackageName}
		if m, ok := grypeIndex[key]; ok {
			ef.Description = m.Vulnerability.Description
			ef.Risk = m.Vulnerability.Risk
			ef.URLs = m.Vulnerability.URLs
			ef.PURL = m.Artifact.PURL
			if len(m.Vulnerability.CVSS) > 0 {
				ef.CVSSScore = m.Vulnerability.CVSS[0].Metrics.BaseScore
			}
			if len(m.Vulnerability.EPSS) > 0 {
				ef.EPSSScore = m.Vulnerability.EPSS[0].EPSS
			}
			if ef.FixVersion == "" && len(m.Vulnerability.Fix.Versions) > 0 {
				ef.FixVersion = m.Vulnerability.Fix.Versions[0]
			}
			if ef.PURL == "" {
				ef.PURL = m.Artifact.PURL
			}
		}

		// Enrich from SBOM.
		purl := ef.PURL
		if purl == "" {
			purl = fmt.Sprintf("pkg:pypi/%s@%s", f.PackageName, f.PackageVersion)
		}
		if comp, ok := sbomByPURL[stripPURLQualifiers(purl)]; ok {
			ef.InstalledVia = installMethodLabel(getProperty(comp, "syft:package:foundBy"))
			ef.DiskLocations = getLocationProperties(comp)
			// Reverse deps by bom-ref.
			if deps, ok := reverseDeps[comp.BomRef]; ok {
				ef.RequiredBy = deps
			}
		}

		enriched = append(enriched, ef)
	}

	return enriched
}

// installMethodLabel maps syft cataloger names to human-readable labels.
func installMethodLabel(foundBy string) string {
	switch foundBy {
	case "python-installed-package-cataloger":
		return "pip/system"
	case "go-module-binary-cataloger":
		return "Go binary"
	case "linux-kernel-cataloger":
		return "kernel"
	default:
		return foundBy
	}
}

// getProperty returns the value of a named property on an SBOM component.
func getProperty(comp *SBOMComponent, name string) string {
	for _, p := range comp.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// getLocationProperties returns all syft:location:N:path values from an SBOM component.
func getLocationProperties(comp *SBOMComponent) []string {
	var locs []string
	for _, p := range comp.Properties {
		if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
			locs = append(locs, p.Value)
		}
	}
	return locs
}

// stripPURLQualifiers removes the ?qualifiers from a purl for fuzzy matching.
// "pkg:pypi/foo@1.0?package-id=abc" → "pkg:pypi/foo@1.0"
func stripPURLQualifiers(purl string) string {
	if idx := strings.Index(purl, "?"); idx != -1 {
		return purl[:idx]
	}
	return purl
}
```

**Step 4: Run tests**

Run: `cd cmd/strata-review && go test -run "TestEnrichFindings|TestInstallMethodLabel" -v`
Expected: PASS

**Step 5: Commit**

```bash
git add cmd/strata-review/enrich.go cmd/strata-review/enrich_test.go
git commit -m "feat: add Grype + SBOM parsing and CVE enrichment"
```

---

### Task 5: Discover pending reviews

**Files:**
- Create: `cmd/strata-review/discover.go`

**Step 1: Implement discover.go**

```go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
)

// discoverPendingReviews lists running AMIPipelineWorkflow instances and queries
// each for review-status, returning those awaiting review.
func discoverPendingReviews(ctx context.Context, c client.Client) ([]PendingReview, error) {
	resp, err := c.ListWorkflow(ctx, &workflowservice.ListWorkflowExecutionsRequest{
		Query: "WorkflowType = 'AMIPipelineWorkflow' AND ExecutionStatus = 'Running'",
	})
	if err != nil {
		return nil, fmt.Errorf("listing workflows: %w", err)
	}

	var pending []PendingReview
	for _, exec := range resp.Executions {
		wfID := exec.Execution.WorkflowId
		runID := exec.Execution.RunId

		// Query review-status.
		statusResp, err := c.QueryWorkflow(ctx, wfID, runID, "review-status")
		if err != nil {
			continue // skip workflows that don't support this query (pre-upgrade)
		}
		var status ReviewStatus
		if err := statusResp.Get(&status); err != nil {
			continue
		}
		if status.Status != "awaiting_review" {
			continue
		}

		// Query build-context.
		ctxResp, err := c.QueryWorkflow(ctx, wfID, runID, "build-context")
		if err != nil {
			continue
		}
		var bc BuildContext
		if err := ctxResp.Get(&bc); err != nil {
			continue
		}

		// Query gate-result.
		gateResp, err := c.QueryWorkflow(ctx, wfID, runID, "gate-result")
		if err != nil {
			continue
		}
		var gate GateResult
		if err := gateResp.Get(&gate); err != nil {
			continue
		}

		pending = append(pending, PendingReview{
			WorkflowID:   wfID,
			RunID:        runID,
			BuildContext: bc,
			GateResult:   gate,
			ReviewStatus: status,
		})
	}

	return pending, nil
}

// formatWaitTime returns a human-readable duration since the review started.
func formatWaitTime(waitingSince string) string {
	t, err := time.Parse(time.RFC3339, waitingSince)
	if err != nil {
		return "unknown"
	}
	d := time.Since(t)
	if d < time.Minute {
		return "just now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

// formatCounts returns a summary string like "3 Critical, 2 High".
func formatCounts(gate GateResult) string {
	var parts []string
	if gate.Counts.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%d Critical", gate.Counts.Critical))
	}
	if gate.Counts.High > 0 {
		parts = append(parts, fmt.Sprintf("%d High", gate.Counts.High))
	}
	if gate.Counts.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%d Medium", gate.Counts.Medium))
	}
	if gate.Counts.Low > 0 {
		parts = append(parts, fmt.Sprintf("%d Low", gate.Counts.Low))
	}
	if len(parts) == 0 {
		return "no blocking CVEs"
	}
	return fmt.Sprintf("%s", joinParts(parts))
}

func joinParts(parts []string) string {
	result := ""
	for i, p := range parts {
		if i > 0 {
			result += ", "
		}
		result += p
	}
	return result
}

// prettyJSON formats a struct as indented JSON for debugging.
func prettyJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
```

**Step 2: Verify it builds**

Run: `go build ./cmd/strata-review/`
Expected: Builds without errors.

**Step 3: Commit**

```bash
git add cmd/strata-review/discover.go
git commit -m "feat: add workflow discovery for pending reviews"
```

---

### Task 6: Audit artifact + S3 upload

**Files:**
- Create: `cmd/strata-review/audit.go`
- Create: `cmd/strata-review/audit_test.go`

**Step 1: Write the failing test**

```go
package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBuildReviewArtifact(t *testing.T) {
	enriched := []EnrichedFinding{
		{CVEID: "CVE-2024-1234", Severity: "CRITICAL", PackageName: "openssl", PackageVersion: "1.1.1t", FixVersion: "1.1.1u"},
	}
	exceptions := []ReviewException{
		{CVEID: "CVE-2024-1234", Reason: "not reachable", Expires: "2026-06-01", Persist: true},
	}
	accepted := map[string]bool{"CVE-2024-1234": true}

	artifact := buildReviewArtifact(
		"wf-123", "build-abc", "ami-xyz", "alan", "accept",
		enriched, exceptions, accepted,
		"aaa", "bbb",
	)

	if artifact.WorkflowID != "wf-123" {
		t.Errorf("expected wf-123, got %s", artifact.WorkflowID)
	}
	if artifact.Decision != "accept" {
		t.Errorf("expected accept, got %s", artifact.Decision)
	}
	if len(artifact.CVEsReviewed) != 1 {
		t.Fatalf("expected 1 CVE reviewed, got %d", len(artifact.CVEsReviewed))
	}
	if !artifact.CVEsReviewed[0].Accepted {
		t.Error("expected CVE to be accepted")
	}
	if artifact.Checksums.GrypeResultsSHA256 != "aaa" {
		t.Errorf("expected grype hash aaa, got %s", artifact.Checksums.GrypeResultsSHA256)
	}

	// Verify it marshals to valid JSON.
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}

	_ = time.Now() // ensure time import is used
}
```

**Step 2: Run test to verify it fails**

Run: `cd cmd/strata-review && go test -run TestBuildReviewArtifact -v`
Expected: FAIL — `buildReviewArtifact` not defined.

**Step 3: Implement audit.go**

```go
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// buildReviewArtifact constructs the audit artifact from review decisions.
func buildReviewArtifact(
	workflowID, buildID, amiID, reviewer, decision string,
	enriched []EnrichedFinding,
	exceptions []ReviewException,
	accepted map[string]bool,
	grypeHash, sbomHash string,
) ReviewArtifact {
	var reviewed []CVEReviewEntry
	for _, ef := range enriched {
		reviewed = append(reviewed, CVEReviewEntry{
			CVEID:      ef.CVEID,
			Severity:   ef.Severity,
			Package:    ef.PackageName,
			Version:    ef.PackageVersion,
			FixVersion: ef.FixVersion,
			Accepted:   accepted[ef.CVEID],
		})
	}

	return ReviewArtifact{
		WorkflowID:   workflowID,
		BuildID:      buildID,
		AMIID:        amiID,
		Reviewer:     reviewer,
		Decision:     decision,
		Timestamp:    time.Now().UTC(),
		Exceptions:   exceptions,
		CVEsReviewed: reviewed,
		Checksums: ArtifactChecksums{
			GrypeResultsSHA256: grypeHash,
			SBOMSHA256:         sbomHash,
		},
	}
}

// uploadAuditArtifact uploads the review artifact to S3 with checksum verification.
func uploadAuditArtifact(ctx context.Context, client *s3.Client, bucket, buildID string, artifact ReviewArtifact) error {
	data, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling audit artifact: %w", err)
	}

	hash := sha256.Sum256(data)
	checksumB64 := base64.StdEncoding.EncodeToString(hash[:])

	key := fmt.Sprintf("%s/review-artifact.json", buildID)
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		Body:              bytes.NewReader(data),
		ChecksumAlgorithm: s3types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(checksumB64),
	})
	if err != nil {
		return fmt.Errorf("uploading audit artifact to s3://%s/%s: %w", bucket, key, err)
	}

	return nil
}
```

**Step 4: Run test**

Run: `cd cmd/strata-review && go test -run TestBuildReviewArtifact -v`
Expected: PASS

**Step 5: Commit**

```bash
git add cmd/strata-review/audit.go cmd/strata-review/audit_test.go
git commit -m "feat: add audit artifact builder and S3 upload"
```

---

### Task 7: Signal sender

**Files:**
- Create: `cmd/strata-review/signal.go`

**Step 1: Implement signal.go**

```go
package main

import (
	"context"
	"fmt"

	"go.temporal.io/sdk/client"
)

// sendAcceptSignal sends a review-accept signal to the workflow.
func sendAcceptSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewAcceptSignal) error {
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-accept", signal)
	if err != nil {
		return fmt.Errorf("sending accept signal: %w", err)
	}
	return nil
}

// sendRejectSignal sends a review-reject signal to the workflow.
func sendRejectSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewRejectSignal) error {
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-reject", signal)
	if err != nil {
		return fmt.Errorf("sending reject signal: %w", err)
	}
	return nil
}
```

**Step 2: Verify it builds**

Run: `go build ./cmd/strata-review/`
Expected: Builds.

**Step 3: Commit**

```bash
git add cmd/strata-review/signal.go
git commit -m "feat: add Temporal signal sender for accept/reject"
```

---

### Task 8: Review forms (huh wizard)

This is the main user-facing code — the interactive review workflow using `huh` forms.

**Files:**
- Create: `cmd/strata-review/review.go`

**Step 1: Implement review.go**

```go
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
)

var (
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	successStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	errorStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("9"))
	dimStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
)

// selectPendingReview shows a list of pending reviews and lets the user pick one.
func selectPendingReview(pending []PendingReview) (*PendingReview, error) {
	if len(pending) == 0 {
		fmt.Println(dimStyle.Render("No pending reviews found."))
		os.Exit(0)
	}

	var options []huh.Option[int]
	for i, pr := range pending {
		label := fmt.Sprintf("%s  |  %s  |  waiting %s",
			pr.WorkflowID,
			formatCounts(pr.GateResult),
			formatWaitTime(pr.ReviewStatus.WaitingSince),
		)
		options = append(options, huh.NewOption(label, i))
	}

	var selected int
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[int]().
				Title(fmt.Sprintf("Pending Reviews (%d found)", len(pending))).
				Options(options...).
				Value(&selected),
		),
	)
	if err := form.Run(); err != nil {
		return nil, err
	}

	return &pending[selected], nil
}

// showSummary displays the review summary and optionally the CVE detail table.
func showSummary(pr *PendingReview, enriched []EnrichedFinding) error {
	fmt.Println()
	fmt.Println(titleStyle.Render(fmt.Sprintf("─── AMI Pipeline Review: %s ───", pr.WorkflowID)))
	fmt.Println()
	fmt.Printf("  AMI:       %s\n", pr.BuildContext.AMIID)
	fmt.Printf("  Build ID:  %s\n", pr.BuildContext.BuildID)
	fmt.Printf("  Blocking:  %d CVEs (%s)\n", len(pr.GateResult.Blocking), formatCounts(pr.GateResult))
	fmt.Printf("  Waiting:   %s\n", formatWaitTime(pr.ReviewStatus.WaitingSince))
	fmt.Println()

	var viewDetails bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("View blocking CVEs?").
				Value(&viewDetails),
		),
	)
	if err := form.Run(); err != nil {
		return err
	}

	if viewDetails {
		printCVETable(enriched)
	}

	return nil
}

// printCVETable prints a formatted table of enriched CVE findings.
func printCVETable(enriched []EnrichedFinding) {
	fmt.Println()

	// Header
	header := fmt.Sprintf("  %-18s %-10s %-20s %-12s %-10s %-15s %s",
		"CVE", "Severity", "Package", "Version", "Fix", "Installed via", "Location")
	fmt.Println(lipgloss.NewStyle().Bold(true).Render(header))
	fmt.Println(strings.Repeat("─", 110))

	for _, ef := range enriched {
		loc := ""
		if len(ef.DiskLocations) > 0 {
			loc = ef.DiskLocations[0]
			if len(loc) > 30 {
				loc = "..." + loc[len(loc)-27:]
			}
		}
		installedVia := ef.InstalledVia
		if installedVia == "" {
			installedVia = "-"
		}
		fix := ef.FixVersion
		if fix == "" {
			fix = "No fix"
		}

		sevStyle := lipgloss.NewStyle()
		switch strings.ToUpper(ef.Severity) {
		case "CRITICAL":
			sevStyle = sevStyle.Foreground(lipgloss.Color("9"))
		case "HIGH":
			sevStyle = sevStyle.Foreground(lipgloss.Color("208"))
		}

		fmt.Printf("  %-18s %s %-20s %-12s %-10s %-15s %s\n",
			ef.CVEID,
			sevStyle.Render(fmt.Sprintf("%-10s", ef.Severity)),
			truncateStr(ef.PackageName, 20),
			truncateStr(ef.PackageVersion, 12),
			truncateStr(fix, 10),
			truncateStr(installedVia, 15),
			loc,
		)
	}
	fmt.Println()
}

// chooseAction asks the user to accept or reject.
func chooseAction() (string, error) {
	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("What would you like to do?").
				Options(
					huh.NewOption("Accept risk (add exceptions and promote AMI)", "accept"),
					huh.NewOption("Reject (stop pipeline)", "reject"),
				).
				Value(&action),
		),
	)
	if err := form.Run(); err != nil {
		return "", err
	}
	return action, nil
}

// walkThroughCVEs walks the reviewer through each blocking CVE for accept/skip decisions.
func walkThroughCVEs(enriched []EnrichedFinding) ([]ReviewException, map[string]bool, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("─── Accept Risk: Walk through each CVE ───"))
	fmt.Println()

	var exceptions []ReviewException
	accepted := make(map[string]bool)
	defaultExpiry := time.Now().AddDate(0, 3, 0).Format("2006-01-02") // 90 days

	for _, ef := range enriched {
		fmt.Printf("  %s (%s) — %s %s → %s\n",
			ef.CVEID, ef.Severity, ef.PackageName, ef.PackageVersion, ef.FixVersion)
		if ef.Description != "" {
			fmt.Printf("  %s\n", dimStyle.Render(truncateStr(ef.Description, 80)))
		}
		if ef.InstalledVia != "" {
			fmt.Printf("  Installed via: %s\n", ef.InstalledVia)
		}
		if len(ef.RequiredBy) > 0 {
			fmt.Printf("  Required by: %s\n", strings.Join(ef.RequiredBy, ", "))
		}
		fmt.Println()

		var accept bool
		var reason string
		var expiry string
		var persist bool

		form := huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Accept this CVE?").
					Value(&accept),
			),
		)
		if err := form.Run(); err != nil {
			return nil, nil, err
		}

		if !accept {
			accepted[ef.CVEID] = false
			continue
		}

		accepted[ef.CVEID] = true

		detailForm := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().
					Title("Reason").
					Value(&reason).
					Validate(huh.ValidateNotEmpty()),
				huh.NewInput().
					Title(fmt.Sprintf("Expiry (YYYY-MM-DD, empty for %s)", defaultExpiry)).
					Value(&expiry),
				huh.NewConfirm().
					Title("Persist to exceptions.json?").
					Value(&persist),
			),
		)
		if err := detailForm.Run(); err != nil {
			return nil, nil, err
		}

		if expiry == "" {
			expiry = defaultExpiry
		}

		exceptions = append(exceptions, ReviewException{
			CVEID:   ef.CVEID,
			Reason:  reason,
			Expires: expiry,
			Persist: persist,
		})
	}

	return exceptions, accepted, nil
}

// collectRejection prompts for a rejection reason.
func collectRejection() (string, error) {
	var reason string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Reason for rejection").
				Value(&reason).
				Validate(huh.ValidateNotEmpty()),
		),
	)
	if err := form.Run(); err != nil {
		return "", err
	}
	return reason, nil
}

// confirmDecision shows a summary and asks for final confirmation.
func confirmDecision(action string, workflowID string, exceptions []ReviewException, rejectReason string) (bool, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("─── Confirm ───"))
	fmt.Println()

	if action == "accept" {
		fmt.Printf("  Accepting %d CVEs for %s:\n", len(exceptions), workflowID)
		for _, ex := range exceptions {
			persistLabel := "one-time"
			if ex.Persist {
				persistLabel = "persist"
			}
			fmt.Printf("    %s — %s until %s (%s)\n", ex.CVEID, ex.Reason, ex.Expires, persistLabel)
		}
	} else {
		fmt.Printf("  Rejecting %s: %s\n", workflowID, rejectReason)
	}
	fmt.Println()

	var confirm bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Send %s signal?", action)).
				Value(&confirm),
		),
	)
	if err := form.Run(); err != nil {
		return false, err
	}
	return confirm, nil
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
```

**Step 2: Verify it builds**

Run: `go build ./cmd/strata-review/`
Expected: Builds.

**Step 3: Commit**

```bash
git add cmd/strata-review/review.go
git commit -m "feat: add huh-based review wizard forms"
```

---

### Task 9: Wire everything together in main.go

Connect all the pieces into the full CLI workflow.

**Files:**
- Modify: `cmd/strata-review/main.go`

**Step 1: Replace main.go with the full implementation**

```go
package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"go.temporal.io/sdk/client"
)

func main() {
	loadEnvFile(".env")

	cfg := Config{
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
	}

	ctx := context.Background()

	fmt.Println(titleStyle.Render("strata-review — AMI pipeline review tool"))
	fmt.Println()

	// Connect to Temporal.
	fmt.Printf("  Connecting to Temporal (%s)...\n", cfg.TemporalAddress)
	tc, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddress,
		Namespace: "default",
	})
	if err != nil {
		log.Fatalf("Failed to connect to Temporal: %v", err)
	}
	defer tc.Close()

	// Set up S3 client.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
	if err != nil {
		log.Fatalf("Failed to load AWS config: %v", err)
	}
	s3Client := s3.NewFromConfig(awsCfg)

	// Step 1: Discover pending reviews.
	pending, err := discoverPendingReviews(ctx, tc)
	if err != nil {
		log.Fatalf("Failed to discover pending reviews: %v", err)
	}

	// Step 2: Select a review.
	pr, err := selectPendingReview(pending)
	if err != nil {
		log.Fatalf("Selection failed: %v", err)
	}

	// Step 3: Download Grype results + SBOM from S3.
	buildID := pr.BuildContext.BuildID
	bucket := cfg.SBOMBucket

	tmpDir, err := os.MkdirTemp("", "strata-review-*")
	if err != nil {
		log.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	grypeKey := fmt.Sprintf("%s/grype-results.json", buildID)
	grypeLocal := filepath.Join(tmpDir, "grype-results.json")
	fmt.Printf("  Downloading grype results from s3://%s/%s...\n", bucket, grypeKey)
	grypeHash, err := downloadFromS3(ctx, s3Client, bucket, grypeKey, grypeLocal)
	if err != nil {
		log.Fatalf("Failed to download grype results: %v", err)
	}
	fmt.Printf("  SHA256: %s\n", dimStyle.Render(grypeHash))

	sbomBucket, sbomKey, err := parseBucketAndKey(pr.BuildContext.SBOMS3URI)
	if err != nil {
		log.Fatalf("Failed to parse SBOM URI: %v", err)
	}
	sbomLocal := filepath.Join(tmpDir, "sbom.cdx.json")
	fmt.Printf("  Downloading SBOM from s3://%s/%s...\n", sbomBucket, sbomKey)
	sbomHash, err := downloadFromS3(ctx, s3Client, sbomBucket, sbomKey, sbomLocal)
	if err != nil {
		log.Fatalf("Failed to download SBOM: %v", err)
	}
	fmt.Printf("  SHA256: %s\n", dimStyle.Render(sbomHash))
	fmt.Println()

	// Step 4: Parse and enrich.
	grype, err := parseGrypeResults(grypeLocal)
	if err != nil {
		log.Fatalf("Failed to parse grype results: %v", err)
	}
	sbom, err := parseSBOM(sbomLocal)
	if err != nil {
		log.Fatalf("Failed to parse SBOM: %v", err)
	}
	enriched := enrichFindings(pr.GateResult.Blocking, grype, sbom)

	// Step 5: Show summary + optional detail.
	if err := showSummary(pr, enriched); err != nil {
		log.Fatalf("Summary display failed: %v", err)
	}

	// Step 6: Choose action.
	action, err := chooseAction()
	if err != nil {
		log.Fatalf("Action selection failed: %v", err)
	}

	// Get reviewer name.
	reviewer := os.Getenv("USER")
	if reviewer == "" {
		if u, err := user.Current(); err == nil {
			reviewer = u.Username
		}
	}

	var exceptions []ReviewException
	var accepted map[string]bool
	var rejectReason string

	if action == "accept" {
		// Step 7a: Walk through each CVE.
		exceptions, accepted, err = walkThroughCVEs(enriched)
		if err != nil {
			log.Fatalf("CVE walkthrough failed: %v", err)
		}
	} else {
		// Step 7b: Collect rejection reason.
		rejectReason, err = collectRejection()
		if err != nil {
			log.Fatalf("Rejection failed: %v", err)
		}
		accepted = make(map[string]bool)
	}

	// Step 8: Confirm.
	confirmed, err := confirmDecision(action, pr.WorkflowID, exceptions, rejectReason)
	if err != nil {
		log.Fatalf("Confirmation failed: %v", err)
	}
	if !confirmed {
		fmt.Println(dimStyle.Render("  Cancelled."))
		return
	}

	// Step 9: Upload audit artifact.
	artifact := buildReviewArtifact(
		pr.WorkflowID, buildID, pr.BuildContext.AMIID, reviewer, action,
		enriched, exceptions, accepted,
		grypeHash, sbomHash,
	)
	if action == "reject" {
		artifact.RejectReason = rejectReason
	}
	fmt.Printf("  Uploading audit artifact to s3://%s/%s/review-artifact.json...\n", bucket, buildID)
	if err := uploadAuditArtifact(ctx, s3Client, bucket, buildID, artifact); err != nil {
		log.Fatalf("Failed to upload audit artifact: %v", err)
	}

	// Step 10: Send signal.
	if action == "accept" {
		err = sendAcceptSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewAcceptSignal{
			Reviewer:   reviewer,
			Exceptions: exceptions,
		})
	} else {
		err = sendRejectSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewRejectSignal{
			Reviewer: reviewer,
			Reason:   rejectReason,
		})
	}
	if err != nil {
		log.Fatalf("Failed to send signal: %v", err)
	}

	fmt.Println()
	if action == "accept" {
		fmt.Println(successStyle.Render("  ✓ Accept signal sent. Workflow will continue to promote AMI."))
	} else {
		fmt.Println(successStyle.Render("  ✓ Reject signal sent. Workflow will terminate."))
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if os.Getenv(strings.TrimSpace(key)) == "" {
			os.Setenv(strings.TrimSpace(key), strings.TrimSpace(val))
		}
	}
}
```

**Step 2: Build the binary**

Run: `go build -o /tmp/strata-review ./cmd/strata-review/`
Expected: Builds without errors.

**Step 3: Commit**

```bash
git add cmd/strata-review/main.go
git commit -m "feat: wire strata-review CLI with full review workflow"
```

---

### Task 10: Final verification

**Step 1: Run all tests**

Run: `go test ./... -v -count=1`
Expected: All tests pass (worker tests + CLI tests).

**Step 2: Build both binaries**

Run: `go build -o /tmp/strata-worker ./worker/ && go build -o /tmp/strata-review ./cmd/strata-review/`
Expected: Both build.

**Step 3: Verify CLI starts**

Run: `/tmp/strata-review`
Expected: Shows title, connects to Temporal (may fail if no server running — that's OK, verifies the binary runs).

**Step 4: Commit any remaining changes**

```bash
git add -A
git commit -m "chore: final verification — all tests pass, both binaries build"
```
