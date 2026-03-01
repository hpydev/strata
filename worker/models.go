package main

import "time"

// BuildAMIInput is the input for the build_ami activity.
type BuildAMIInput struct {
	BuildID  string `json:"build_id"`
	OSFamily string `json:"os_family"`
}

// BuildAMIOutput is the output from the build_ami activity.
type BuildAMIOutput struct {
	AMIID     string `json:"ami_id"`
	BuildDate string `json:"build_date"`
	SBOMS3URI string `json:"sbom_s3_uri"`
}

// ScanSBOMInput is the input for the scan_sbom activity.
type ScanSBOMInput struct {
	BuildID string `json:"build_id"`
}

// Finding represents a single CVE finding from a Grype scan.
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

// ScanSBOMOutput is the output from the scan_sbom activity.
type ScanSBOMOutput struct {
	Findings []Finding `json:"findings"`
}

// EvaluateGateInput is the input for the evaluate_gate activity.
type EvaluateGateInput struct {
	BuildID  string    `json:"build_id"`
	Findings []Finding `json:"findings"`
}

// CVECounts holds counts by severity level.
type CVECounts struct {
	Critical int `json:"CRITICAL"`
	High     int `json:"HIGH"`
	Medium   int `json:"MEDIUM"`
	Low      int `json:"LOW"`
	Unknown  int `json:"UNKNOWN"`
}

// GateResult is the output from the evaluate_gate activity.
type GateResult struct {
	Passed   bool      `json:"passed"`
	Blocking []Finding `json:"blocking"`
	Counts   CVECounts `json:"counts"`
	Findings []Finding `json:"findings"`
}

// WriteMetadataInput is the input for the write_metadata activity.
type WriteMetadataInput struct {
	BuildID    string     `json:"build_id"`
	AMIID      string     `json:"ami_id"`
	OSFamily   string     `json:"os_family"`
	GateResult GateResult `json:"gate_result"`
	SBOMS3URI  string     `json:"sbom_s3_uri"`
	Status     string     `json:"status"`
	Reviewer   string     `json:"reviewer"`
}

// UpdateKarpenterInput is the input for the update_karpenter activity.
type UpdateKarpenterInput struct {
	BuildID   string `json:"build_id"`
	AMIID     string `json:"ami_id"`
	BuildDate string `json:"build_date"`
}

// PipelineResult is the final output of the AMI pipeline workflow.
type PipelineResult struct {
	BuildID    string    `json:"build_id"`
	AMIID      string    `json:"ami_id"`
	GatePassed bool      `json:"gate_passed"`
	CVECounts  CVECounts `json:"cve_counts"`
}

// CVEException represents a single entry in the exceptions list.
type CVEException struct {
	CVEID   string `json:"cve_id"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// ExceptionsFile is the top-level structure of exceptions.json.
type ExceptionsFile struct {
	Exceptions []CVEException `json:"exceptions"`
}

// VulnSnapshotRow is a single row written to the Parquet vulnerability snapshot table.
type VulnSnapshotRow struct {
	SnapshotID     string `parquet:"snapshot_id"`
	BuildID        string `parquet:"build_id"`
	ScanTimestamp  int64  `parquet:"scan_timestamp,timestamp(millisecond)"`
	Scanner        string `parquet:"scanner"`
	CVEID          string `parquet:"cve_id"`
	Severity       string `parquet:"severity"`
	PackageName    string `parquet:"package_name"`
	PackageVersion string `parquet:"package_version"`
	FixedVersion   string `parquet:"fixed_version,optional"`
	State          string `parquet:"state"`
}

// LifecycleEventRow is a single row written to the Parquet lifecycle event table.
type LifecycleEventRow struct {
	EventID        string `parquet:"event_id"`
	BuildID        string `parquet:"build_id"`
	Cloud          string `parquet:"cloud"`
	Region         string `parquet:"region"`
	EventType      string `parquet:"event_type"`
	EventTimestamp int64  `parquet:"event_timestamp,timestamp(millisecond)"`
	TargetEnv      string `parquet:"target_env,optional"`
	TargetType     string `parquet:"target_type,optional"`
	TargetID       string `parquet:"target_id,optional"`
	InitiatedBy    string `parquet:"initiated_by"`
}

// Config holds all configuration read from environment variables.
type Config struct {
	SBOMBucket      string
	AWSRegion       string
	DatabaseURL     string
	EKSClusterName  string
	TemporalAddress string
}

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

// toMillis converts a time.Time to milliseconds since epoch for Parquet timestamps.
func toMillis(t time.Time) int64 {
	return t.UnixMilli()
}

// --- Gate Report types ---

// GateReport is the full gate evaluation output consumed by strata-review and gowno.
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

// PackageAction describes the disposition of a single package in the gate report.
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

// VulnerableModule is a module within a package that has known CVEs.
type VulnerableModule struct {
	Name    string    `json:"name"`
	Version string    `json:"version"`
	Purl    string    `json:"purl"`
	CVEs    []CVEInfo `json:"cves"`
}

// CVEInfo holds details about a single CVE within a vulnerable module.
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

// AppliedPackageException records a package-level exception that was applied during gate evaluation.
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

// PackageException represents a stored exception for a specific package type+name.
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

// ExceptionKey returns the canonical key for matching this exception to packages.
func (e PackageException) ExceptionKey() string {
	return e.PackageType + ":" + e.PackageName
}

// --- Exception file format (uploaded by strata-review to S3) ---

// PackageExceptionFile is the top-level structure of the exception file uploaded by strata-review.
type PackageExceptionFile struct {
	Reviewer   string                  `json:"reviewer"`
	Timestamp  string                  `json:"timestamp"`
	BuildID    string                  `json:"build_id"`
	Exceptions []PackageExceptionEntry `json:"exceptions"`
}

// PackageExceptionEntry is a single package exception within an exception file.
type PackageExceptionEntry struct {
	PackageType string             `json:"package_type"`
	PackageName string             `json:"package_name"`
	Reason      string             `json:"reason"`
	Expires     string             `json:"expires"`
	CVEsCovered []CVECoverageEntry `json:"cves_covered"`
}

// CVECoverageEntry records which CVE is covered by a package exception.
type CVECoverageEntry struct {
	CVEID          string `json:"cve_id"`
	Severity       string `json:"severity"`
	PackageVersion string `json:"package_version"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	HasFix         bool   `json:"has_fix"`
}

// --- Parquet row types for exception tables ---

// PackageExceptionRow is a single row written to the Parquet package exception table.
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

// ExceptionCVECoverageRow is a single row written to the Parquet exception CVE coverage table.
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

// ReviewAcceptSignalV2 is the v2 review accept signal with build-level approval.
type ReviewAcceptSignalV2 struct {
	Reviewer string `json:"reviewer"`
	BuildID  string `json:"build_id"`
}

// ReviewCancelSignal cancels a pending review.
type ReviewCancelSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}

// --- Updated activity inputs ---

// EvaluateGateInputV2 is the input for the v2 evaluate_gate activity.
type EvaluateGateInputV2 struct {
	BuildID    string `json:"build_id"`
	AMIID      string `json:"ami_id"`
	GrypeS3URI string `json:"grype_s3_uri"`
	SBOMS3URI  string `json:"sbom_s3_uri"`
	Bucket     string `json:"bucket"`
}

// PersistExceptionsInputV2 is the input for the v2 persist_exceptions activity.
type PersistExceptionsInputV2 struct {
	BuildID string `json:"build_id"`
	Bucket  string `json:"bucket"`
}
