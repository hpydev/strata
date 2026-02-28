# AMI Pipeline POC — Design

**Date:** 2026-02-27
**Status:** Approved
**Parent spec:** `ami-pipeline-poc-plan.md`

---

## Goal

Build an end-to-end AMI pipeline POC: Packer build → SBOM capture → CVE scan → quality gate → metadata write → Karpenter update. Temporal orchestrates the workflow. Trino queries S3 Parquet for compliance. All infrastructure runs as OSS in Docker Compose.

## Key Deviations from Parent Spec

| Area | Parent spec | This design |
|------|-------------|-------------|
| Language | Python | Go (Temporal's primary SDK) |
| PostgreSQL | RDS Free Tier | Docker Compose (OSS, vendor-agnostic) |
| Temporal image | `temporalio/auto-setup:1.24` | `temporalio/auto-setup:1.29.3` |
| Karpenter | Real NodeClass patch | Stubbed — EKS cluster setup deferred |
| S3 | AWS S3 | AWS S3 (unchanged) |

## Architecture

```
Docker Compose (local)
├── PostgreSQL 15
│   ├── DB: temporal     (Temporal internal state)
│   └── DB: ami_pipeline (hot tier: image_record, lifecycle events)
├── Temporal Server (auto-setup:1.29.3)
│   └── gRPC :7233, UI :8080
└── Trino (single-node)
    └── Hive connector → AWS S3 Parquet
    └── HTTP :8081

Go Worker (runs locally, connects to Temporal :7233)
├── AMIPipelineWorkflow
│   ├── build_ami        → Packer subprocess → AMI + SBOM to S3
│   ├── scan_sbom        → Grype subprocess → findings
│   ├── evaluate_gate    → blocks on unfixed HIGH/CRITICAL CVEs
│   ├── write_metadata   → dual-write: PostgreSQL + S3 Parquet
│   └── update_karpenter → stubbed (logs only)
```

## Project Structure

```
strata/
├── docker-compose.yml
├── infra/
│   ├── trino-config/
│   │   ├── config.properties
│   │   └── catalog/
│   │       └── ami_lake.properties
│   └── schema.sql
├── packer/
│   └── al2023.pkr.hcl
├── ansible/
│   ├── harden.yml
│   └── roles/hardening/tasks/main.yml
├── scripts/
│   └── generate-sbom.sh
├── worker/
│   ├── main.go
│   ├── workflow.go
│   ├── activities.go
│   ├── parquet.go
│   ├── models.go
│   └── exceptions.json
├── go.mod
└── go.sum
```

## Docker Compose Stack

**PostgreSQL 15** — Shared instance, two databases. Temporal auto-setup creates its own schema. Pipeline schema applied via init script (`infra/schema.sql`).

**Temporal** (`temporalio/auto-setup:1.29.3`) — Connects to PostgreSQL for persistence. Exposes gRPC on 7233, UI on 8080.

**Trino** — Single-node coordinator with Hive connector reading S3 Parquet. AWS credentials passed via environment or catalog config. Port 8081.

## Go Worker

**`models.go`** — Input/output structs for all activities. Plain Go structs serialized as JSON by Temporal.

**`workflow.go`** — `AMIPipelineWorkflow` registered with Temporal. Calls five activities sequentially. Timeouts: `build_ami` 1h with 5m heartbeat, `scan_sbom` 30m, `evaluate_gate` 5m (no retry), `write_metadata` 10m, `update_karpenter` 10m. Standard retry: 3 attempts, 10s initial, 2x backoff.

**`activities.go`** — Methods on an `Activities` struct holding shared clients (S3, PostgreSQL, EC2). `build_ami` shells out to Packer, heartbeats every 60s. `scan_sbom` shells out to Grype. `evaluate_gate` reads `exceptions.json`, blocks on unfixed HIGH/CRITICAL. `write_metadata` dual-writes to PostgreSQL and S3 Parquet. `update_karpenter` is stubbed.

**`parquet.go`** — Apache Arrow Go for Parquet writing, uploaded to S3. Vulnerability snapshots partitioned by severity.

**`main.go`** — Reads env vars, initializes clients, registers workflow + activities, starts worker.

## Error Handling

- Gate failure: `write_metadata` records failure to both sinks, deregisters AMI, returns `temporal.NewNonRetryableApplicationError`. Workflow fails cleanly.
- Transient errors: Activities retry 3x with exponential backoff. `build_ami` heartbeats so Temporal detects stuck builds.
- `evaluate_gate`: 1 attempt only — failure is a business decision, not an error.

## Environment Variables

```
SBOM_BUCKET=ami-pipeline-poc-sboms
AWS_REGION=us-east-1
DATABASE_URL=postgres://pipeline:pipeline@localhost:5432/ami_pipeline
EKS_CLUSTER_NAME=<deferred>
TEMPORAL_ADDRESS=localhost:7233
```

## Build Phases

1. **Docker Compose + infra** — `docker-compose.yml`, Trino config, PostgreSQL schema, S3 bucket. Done when all services start and Trino DDL runs.
2. **Packer + Ansible + SBOM** — HCL template, hardening playbook, SBOM script. Done when `packer build` produces AMI + SBOM in S3.
3. **Go worker** — All Go source, `go.mod`. Done when worker connects to Temporal and runs a full workflow.
4. **Trino compliance queries** — Partition sync, documented queries. Done when queries return real data.
5. **EKS + Karpenter** — Deferred. Separate effort.

## Scope Exclusions

Kafka, Vault, multi-cloud, multi-region, multi-account, CIS benchmarking, soak validation, EOL automation, auto-rollback, ASG/standalone EC2 targets.
