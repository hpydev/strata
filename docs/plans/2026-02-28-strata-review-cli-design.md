# strata-review CLI — Design

**Date:** 2026-02-28
**Status:** Approved

## Overview

`strata-review` is a Go CLI tool that guides a reviewer through the human-in-the-loop quality gate workflow without requiring them to remember Temporal signal commands, workflow IDs, or JSON payloads. It uses Charm's `huh` form library to present a step-by-step wizard: discover pending reviews, show enriched CVE context (from Grype results + SBOM cross-referencing), accept or reject, and store an audit artifact in S3.

## Stack

- Go
- `charmbracelet/huh` — interactive forms and prompts
- `charmbracelet/lipgloss` — table styling
- Temporal Go SDK client — workflow queries and signals
- AWS SDK v2 — S3 download/upload

## Workflow

The user runs `strata-review` with no arguments:

1. **Discover** — Connect to Temporal, list running `AMIPipelineWorkflow` instances, query each for `review-status`, show those with `awaiting_review` in a select list
2. **Context** — Query selected workflow for `build-context` (AMI ID, build ID, S3 URIs) and `gate-result` (blocking CVEs, counts). Show summary
3. **Download** — Fetch Grype results and CycloneDX SBOM from S3, verify SHA256 checksums on download
4. **Enrich** — Parse both files, cross-reference by purl, attach install method, disk location, and dependency info to each blocking CVE
5. **Display** — Show summary counts, offer to expand into a full CVE table with enriched details
6. **Decide** — Accept risk or reject
7. **Accept path** — Walk through each blocking CVE: accept/skip, reason, expiry, persist flag
8. **Reject path** — Prompt for rejection reason
9. **Confirm** — Show summary of decision, confirm before sending
10. **Audit** — Upload review artifact JSON to S3 with checksum
11. **Signal** — Send `review-accept` or `review-reject` signal to Temporal

## Data Flow

```
strata-review
      │
      │  query: review-status, build-context, gate-result
      ▼
   Temporal ──► workflow ID, AMI ID, build ID, S3 URIs, blocking CVEs
      │
      │  download: grype-results.json, sbom.cdx.json
      ▼
     S3 ──► raw files (SHA256 verified)
      │
      │  parse + cross-reference by purl
      ▼
   Enriched findings ──► reviewer sees full context
      │
      │  reviewer decides (accept/reject via huh forms)
      ▼
   Review artifact ──► uploaded to S3 (checksummed)
      │
      │  signal: review-accept or review-reject
      ▼
   Temporal ──► workflow resumes
```

## Temporal Integration

### Existing query handlers

- `review-status` — returns `ReviewStatus{Status, BlockingCVEs, WaitingSince}`

### New query handlers (added to workflow.go)

- `gate-result` — returns `GateResult{Passed, Blocking, Counts, Findings}`
- `build-context` — returns build ID, AMI ID, SBOM S3 URI, S3 bucket

### Discovery

```
client.ListWorkflow(ctx, &workflowservice.ListWorkflowExecutionsRequest{
    Query: "WorkflowType = 'AMIPipelineWorkflow' AND ExecutionStatus = 'Running'",
})
```

Then query each for `review-status` to filter to `awaiting_review`.

### Signaling

Uses existing `review-accept` and `review-reject` signal names with existing payload types.

## CVE Enrichment

### Cross-referencing: Grype → SBOM

Join key: `artifact.purl` (Grype) → `component.purl` (SBOM)

Each blocking CVE is enriched with:
- **Description** — from Grype `vulnerability.description`
- **CVSS score** — from Grype `vulnerability.cvss[]`
- **EPSS score** — from Grype `vulnerability.epss[]`
- **Advisory URLs** — from Grype `vulnerability.urls[]`
- **Install method** — from SBOM `syft:package:foundBy` property (mapped to human labels: pip/system, Go binary, kernel)
- **Disk location** — from SBOM `syft:location:N:path` properties
- **Required by** — from SBOM `dependencies[]` graph (reverse lookup)

### Display

Summary counts shown by default. Expandable table:

| CVE | Severity | Package | Version | Fix | Installed via | Location |
|-----|----------|---------|---------|-----|---------------|----------|
| CVE-2024-1234 | CRITICAL | openssl | 1.1.1t | 1.1.1u | system | /usr/lib64/ |

## Audit Artifact

Uploaded to `s3://{bucket}/{build_id}/review-artifact.json` with `ChecksumSHA256`:

```json
{
  "workflow_id": "ami-pipeline-xxx",
  "build_id": "abc123",
  "ami_id": "ami-xxx",
  "reviewer": "alan",
  "decision": "accept",
  "timestamp": "2026-02-28T18:30:00Z",
  "exceptions": [
    {
      "cve_id": "CVE-2024-1234",
      "reason": "Not reachable in our usage",
      "expires": "2026-06-01",
      "persist": true
    }
  ],
  "blocking_cves_reviewed": [
    {
      "cve_id": "CVE-2024-1234",
      "severity": "CRITICAL",
      "package": "openssl",
      "version": "1.1.1t",
      "fix_version": "1.1.1u",
      "accepted": true
    }
  ],
  "checksums": {
    "grype_results_sha256": "abc...",
    "sbom_sha256": "def..."
  }
}
```

## Data Integrity

- **S3 download** — compute SHA256 of downloaded files, store in audit artifact
- **S3 upload** — audit artifact uploaded with `ChecksumSHA256` (S3 verifies on receipt)
- **SBOM** — worker already verifies SBOM checksum on upload (from E2E fixes)

## Project Structure

```
cmd/strata-review/
├── main.go          # Entry point, .env loading, Temporal + S3 client setup
├── discover.go      # List running workflows, query review-status + build-context
├── download.go      # Download Grype + SBOM from S3, verify SHA256 checksums
├── enrich.go        # Parse Grype + SBOM JSON, cross-reference by purl
├── review.go        # huh forms: summary, CVE table, accept/reject, per-CVE walkthrough
├── audit.go         # Build review artifact JSON, upload to S3 with checksum
├── signal.go        # Send accept/reject signal to Temporal
└── types.go         # Signal payload types, Grype/SBOM parse structs
```

## Worker Changes

Add two query handlers to `worker/workflow.go` (~10 lines):

```go
workflow.SetQueryHandler(ctx, "gate-result", func() (GateResult, error) {
    return gateResult, nil
})

workflow.SetQueryHandler(ctx, "build-context", func() (BuildContext, error) {
    return BuildContext{
        BuildID:   buildID,
        AMIID:     buildResult.AMIID,
        SBOMS3URI: buildResult.SBOMS3URI,
        Bucket:    /* from config or derived */,
    }, nil
})
```

## Configuration

All config from environment / `.env` file (same as worker):
- `TEMPORAL_ADDRESS` — defaults to `localhost:7233`
- `SBOM_BUCKET` — S3 bucket name
- `AWS_REGION` — defaults to `us-east-1`
- `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` — for S3 access

## Dependencies

- `github.com/charmbracelet/huh` (new)
- `github.com/charmbracelet/lipgloss` (new, comes with huh)
- `github.com/aws/aws-sdk-go-v2` (existing)
- `go.temporal.io/sdk/client` (existing)
