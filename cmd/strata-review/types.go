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
	Vulnerability GrypeVuln     `json:"vulnerability"`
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
	Components   []SBOMComponent  `json:"components"`
	Dependencies []SBOMDependency `json:"dependencies"`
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
	WorkflowID   string            `json:"workflow_id"`
	BuildID      string            `json:"build_id"`
	AMIID        string            `json:"ami_id"`
	Reviewer     string            `json:"reviewer"`
	Decision     string            `json:"decision"`
	Timestamp    time.Time         `json:"timestamp"`
	Exceptions   []ReviewException `json:"exceptions,omitempty"`
	RejectReason string            `json:"reject_reason,omitempty"`
	CVEsReviewed []CVEReviewEntry  `json:"blocking_cves_reviewed"`
	Checksums    ArtifactChecksums `json:"checksums"`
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
