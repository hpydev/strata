# strata-review

Interactive CLI tool for the AMI pipeline human-in-the-loop quality gate. When the vulnerability gate blocks an AMI due to unfixed HIGH/CRITICAL CVEs, `strata-review` guides a reviewer through the accept/reject decision with full CVE context.

## Build

```bash
go build -o strata-review ./cmd/strata-review/
```

## Configuration

Configuration is read from environment variables or a `.env` file in the working directory.

| Variable | Default | Description |
|----------|---------|-------------|
| `TEMPORAL_ADDRESS` | `localhost:7233` | Temporal server address |
| `SBOM_BUCKET` | `hpydev-ami-pipeline-poc-sboms` | S3 bucket for SBOMs and artifacts |
| `AWS_REGION` | `us-east-1` | AWS region |
| `AWS_ACCESS_KEY_ID` | (from AWS config) | AWS credentials |
| `AWS_SECRET_ACCESS_KEY` | (from AWS config) | AWS credentials |

Example `.env`:

```
TEMPORAL_ADDRESS=localhost:7233
SBOM_BUCKET=hpydev-ami-pipeline-poc-sboms
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
```

## Usage

```bash
./strata-review
```

The tool runs as an interactive wizard with no arguments. It will:

1. **Discover** pending reviews by querying Temporal for running `AMIPipelineWorkflow` instances awaiting review
2. **Select** a workflow to review from the list
3. **Download** Grype results and CycloneDX SBOM from S3 (SHA256 verified)
4. **Enrich** blocking CVEs with CVSS/EPSS scores, install method, disk locations, and reverse dependencies
5. **Display** a summary with an optional detail table
6. **Decide** — accept risk or reject the AMI
7. **Accept path** — walk through each blocking CVE: reason, expiry, persist flag
8. **Reject path** — provide a rejection reason
9. **Confirm** the decision before sending
10. **Audit** — upload a review artifact to S3 with SHA256 checksum
11. **Signal** — send `review-accept` or `review-reject` to the Temporal workflow

## Prerequisites

- Temporal server running with the AMI pipeline worker registered
- AWS credentials with access to the SBOM S3 bucket
- At least one running workflow in `awaiting_review` state (gate failed)

## Tests

```bash
go test ./cmd/strata-review/ -v
```
