# Package-Level Exception Approval Design

## Problem

The current strata-review exception process operates at the individual CVE level — an operator walks through each blocking CVE and explains why it's acceptable. But operators reason at the **package level**: "we can't update amazon-ssm-agent because the vendor hasn't released a patch yet." The CVEs are a consequence of the package state, not independent decisions.

gowno's Actions page already solves the presentation side by consolidating CVEs into system package actions. This design brings that same mental model to the exception approval workflow and centralizes the consolidation logic in the gate.

## Design Decisions

- **Package-level gate**: A package exception covers all CVEs (current and future) for that package until expiry.
- **Gate owns consolidation**: The gate parses SBOM + Grype results, resolves system packages, and produces a GateReport. No duplicate logic in consumers.
- **CLI-side is thin**: strata-review downloads the gate report, displays it, collects decisions, uploads exceptions.json to S3, and signals the workflow. No database access.
- **Worker owns persistence**: All PostgreSQL + Parquet writes go through Temporal activities.
- **Exception key**: `package_type:package_name` (e.g., `rpm:amazon-ssm-agent`, `pip:cryptography`).
- **Iterative gate loop**: Gate evaluates, operator provides exceptions for some packages, gate re-evaluates. Repeats until all blocking packages are excepted or operator cancels.
- **Cancel preserves exceptions**: Exceptions already persisted are committed decisions — cancelling the pipeline does not roll them back.
- **PostgreSQL is the live exception store**: Gate reads active exceptions from the database (not from a config file).
- **S3 is per-run archival**: Each pipeline run saves its gate report, exceptions.json snapshot, and review artifacts for disaster recovery.

## Gate Report Schema

The gate produces a `GateReport` JSON saved to `s3://{bucket}/{build_id}/gate-report.json`.

```go
type GateReport struct {
    BuildID           string                     `json:"build_id"`
    AMIID             string                     `json:"ami_id"`
    Timestamp         string                     `json:"timestamp"`
    Passed            bool                       `json:"passed"`
    Actions           []PackageAction            `json:"actions"`
    Counts            CVECounts                  `json:"counts"`
    Findings          []Finding                  `json:"findings"`
    AppliedExceptions []AppliedPackageException  `json:"applied_exceptions"`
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

## Exception File Format (exceptions.json)

Uploaded by strata-review to `s3://{bucket}/{build_id}/exceptions.json`. Also exportable from gowno for local handoff.

```json
{
  "reviewer": "alan",
  "timestamp": "2026-03-01T14:30:00Z",
  "build_id": "abc123",
  "exceptions": [
    {
      "package_type": "rpm",
      "package_name": "amazon-ssm-agent",
      "reason": "Cannot update until vendor releases patched RPM",
      "expires": "2026-06-01",
      "cves_covered": [
        {
          "cve_id": "CVE-2025-1111",
          "severity": "HIGH",
          "package_version": "3.3.3598.0",
          "fixed_version": "3.3.3700.0",
          "has_fix": true
        }
      ]
    }
  ]
}
```

The `cves_covered` array is auto-populated from the gate report — the reviewer selects packages, not CVEs.

## PostgreSQL Schema

```sql
CREATE TABLE package_exception (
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

CREATE TABLE exception_cve_coverage (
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

Both tables are also written as Parquet to S3 for Trino compliance queries.

## Iterative Gate Loop

```
for {
    evaluate_gate:
        1. Load active exceptions from PostgreSQL (WHERE expires >= today)
        2. Parse Grype results + SBOM from S3
        3. Resolve findings → system packages (binary-to-RPM, pip, kernel)
        4. Match package exceptions
        5. Produce GateReport → save to S3

    if gate passed → break, continue to write_metadata + update_karpenter

    wait for signal: review-accept | review-cancel | 24h timeout

    if cancel or timeout:
        tag AMI with status, terminate workflow
        (persisted exceptions remain)

    if accept:
        persist_exceptions:
            1. Download exceptions.json from S3
            2. Write package_exception + exception_cve_coverage to PostgreSQL
            3. Write Parquet for Trino

    → loop back to evaluate_gate with updated exceptions
}
```

## Component Changes

### Gate (worker/gate.go)
- Add SBOM parsing (CycloneDX JSON)
- Add binary-to-RPM resolution (ported from gowno sbom.ts)
- Add system package consolidation (ported from gowno parser.ts computeSystemActions)
- Read active exceptions from PostgreSQL via new LoadActiveExceptions activity
- Match exceptions by package_type + package_name
- Produce GateReport JSON
- New activity: SaveGateReport (S3 write)

### PersistExceptions (worker/activities.go)
- Read exceptions.json from S3 (not local file)
- Write package_exception + exception_cve_coverage to PostgreSQL
- Write Parquet for Trino

### strata-review (cmd/strata-review/)
- Download gate-report.json from S3 (replaces raw Grype + SBOM download)
- Display package actions (grouped view matching gowno's Actions page)
- Collect package-level decisions (reason + expiry per package)
- Auto-populate cves_covered from gate report data
- Upload exceptions.json to S3
- Signal workflow (accept or cancel)
- Remove: local Grype/SBOM parsing, per-CVE review loop

### gowno (gowno/src/)
- Add gate-report.json as input mode (alongside raw Grype + SBOM)
- When loaded from gate report: render from report data, skip own parsing
- Keep standalone Grype + SBOM mode for offline use
- Exception export produces same exceptions.json format
- Actions view renders from PackageAction[] in gate report

### Write Metadata (worker/activities.go)
- Add Parquet writes for package_exception and exception_cve_coverage
- Trino catalog configs for new tables

## Data Architecture

| Store | Purpose | Access Pattern |
|-------|---------|----------------|
| PostgreSQL | Live global exception store | Gate reads active exceptions; worker writes on review |
| S3 per-run | Archival: gate-report.json, exceptions.json, Grype, SBOM, review artifact | Disaster recovery, audit trail |
| S3 Parquet | Trino-queryable exception history | Compliance queries at CVE and package level over time |

## Build Order (Gate-First)

1. PostgreSQL schema + LoadActiveExceptions activity
2. SBOM parser + binary-to-RPM resolution in Go
3. System package consolidation in Go
4. GateReport production + SaveGateReport activity
5. Iterative gate loop in workflow
6. PersistExceptions rewrite (S3 → PostgreSQL + Parquet)
7. strata-review: consume gate report, package-level UX
8. gowno: gate report input mode
9. Write metadata: Parquet for exception tables
