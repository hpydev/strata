package main

import "time"

// --- Gate report types (mirrors worker's gate-report.json) ---

// GateReport is the gate evaluation output downloaded from S3.
// Note: Findings field is intentionally omitted — strata-review only needs Actions.
type GateReport struct {
	BuildID           string                    `json:"build_id"`
	AMIID             string                    `json:"ami_id"`
	Timestamp         string                    `json:"timestamp"`
	Passed            bool                      `json:"passed"`
	Actions           []PackageAction           `json:"actions"`
	Counts            CVECounts                 `json:"counts"`
	AppliedExceptions []AppliedPackageException `json:"applied_exceptions"`
}

// PackageAction describes the gate's evaluation of a single system package.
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

// VulnerableModule is a library/module within a system package that has CVEs.
type VulnerableModule struct {
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Purl    string    `json:"purl"`
	CVEs    []CVEInfo `json:"cves"`
}

// CVEInfo holds per-CVE detail within a vulnerable module.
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

// CVECounts holds counts by severity level.
type CVECounts struct {
	Critical int `json:"CRITICAL"`
	High     int `json:"HIGH"`
	Medium   int `json:"MEDIUM"`
	Low      int `json:"LOW"`
	Unknown  int `json:"UNKNOWN"`
}

// AppliedPackageException records an exception that was already applied by the gate.
type AppliedPackageException struct {
	ID          string `json:"id"`
	PackageType string `json:"package_type"`
	PackageName string `json:"package_name"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	Reviewer    string `json:"reviewer"`
	CVEsCovered int    `json:"cves_covered"`
}

// --- Exception file types (uploaded to S3) ---

// PackageExceptionFile is the exceptions.json uploaded after review.
type PackageExceptionFile struct {
	Reviewer   string                  `json:"reviewer"`
	Timestamp  string                  `json:"timestamp"`
	BuildID    string                  `json:"build_id"`
	Exceptions []PackageExceptionEntry `json:"exceptions"`
}

// PackageExceptionEntry is a single package-level exception decision.
type PackageExceptionEntry struct {
	PackageType string             `json:"package_type"`
	PackageName string             `json:"package_name"`
	Reason      string             `json:"reason"`
	Expires     string             `json:"expires"`
	CVEsCovered []CVECoverageEntry `json:"cves_covered"`
}

// CVECoverageEntry records which CVE is covered by an exception.
type CVECoverageEntry struct {
	CVEID          string `json:"cve_id"`
	Severity       string `json:"severity"`
	PackageVersion string `json:"package_version"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	HasFix         bool   `json:"has_fix"`
}

// --- V2 signal types ---

// ReviewAcceptSignalV2 is the payload sent via the "review-accept" Temporal signal.
type ReviewAcceptSignalV2 struct {
	Reviewer string `json:"reviewer"`
	BuildID  string `json:"build_id"`
}

// ReviewCancelSignal is the payload sent via the "review-cancel" Temporal signal.
type ReviewCancelSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}

// --- Query response types ---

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

// --- Audit artifact ---

// ReviewArtifact is the JSON structure uploaded to S3 for audit.
type ReviewArtifact struct {
	WorkflowID       string                  `json:"workflow_id"`
	BuildID          string                  `json:"build_id"`
	AMIID            string                  `json:"ami_id"`
	Reviewer         string                  `json:"reviewer"`
	Decision         string                  `json:"decision"`
	Timestamp        time.Time               `json:"timestamp"`
	CancelReason     string                  `json:"cancel_reason,omitempty"`
	PackagesReviewed []PackageReviewEntry    `json:"packages_reviewed"`
	Exceptions       []PackageExceptionEntry `json:"exceptions,omitempty"`
	Checksums        ArtifactChecksums       `json:"checksums"`
}

// PackageReviewEntry records the reviewer's per-package decision.
type PackageReviewEntry struct {
	PackageType    string `json:"package_type"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	CVECount       int    `json:"cve_count"`
	Blocking       bool   `json:"blocking"`
	Accepted       bool   `json:"accepted"`
}

// ArtifactChecksums holds SHA256 hashes of source data files.
type ArtifactChecksums struct {
	GateReportSHA256 string `json:"gate_report_sha256"`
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
	ReviewStatus ReviewStatus
}
