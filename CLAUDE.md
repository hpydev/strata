# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Strata is an AMI pipeline orchestration system that builds, scans, gates, and deploys Amazon Machine Images. The project is currently in the planning/POC phase — `ami-pipeline-poc-plan.md` contains the full architectural specification.

## Architecture

The pipeline is a **Temporal durable workflow** (Python) with five sequential activities:

1. **build_ami** — Packer build with Ansible hardening, Syft SBOM generation to S3
2. **scan_sbom** — Grype CVE scan against the SBOM
3. **evaluate_gate** — Quality gate blocking unfixed HIGH/CRITICAL CVEs (with exceptions list)
4. **write_metadata** — Dual-write to PostgreSQL (hot tier) and S3 Parquet (data lake via Trino)
5. **update_karpenter_nodeclass** — Patches EKS EC2NodeClass with the approved AMI

The dual-write pattern mirrors production Kafka Connect architecture — Temporal activities write directly to both sinks for the POC; Kafka replaces the direct S3 write in production.

## Key Technology Choices

- **Temporal** (not GitHub Actions) — durable workflows with per-activity retry, no full-pipeline restarts on transient failures
- **Trino on S3 Parquet** (not direct PostgreSQL) — compliance queries run against the same storage layer as production
- **Packer** (HCL2) for AMI templates, **Ansible** for hardening
- **Syft** for SBOM generation, **Grype** for CVE scanning

## Planned Project Structure

```
ami-pipeline-poc/
├── packer/al2023.pkr.hcl           # Packer AMI template
├── ansible/harden.yml               # System hardening playbook
├── scripts/generate-sbom.sh         # Syft SBOM generation
├── worker/
│   ├── workflow.py                  # Temporal workflow definition
│   ├── activities.py                # Activity implementations
│   ├── worker.py                    # Worker entry point
│   ├── parquet_writer.py            # S3 Parquet write helper
│   └── exceptions.json             # CVE exception list
├── infra/
│   ├── docker-compose.yml           # Temporal + Trino
│   ├── trino-config/                # Trino catalog config
│   └── schema.sql                   # PostgreSQL schema
└── requirements.txt
```

## Dependencies

Python: `temporalio>=1.6.0`, `boto3>=1.34`, `psycopg2-binary>=2.9`, `pyarrow>=15.0`
CLI tools: `packer`, `ansible`, `syft`, `grype`, `trino-cli`, `kubectl`, `aws`

## Scope Exclusions (intentional for POC)

Kafka/Kafka Connect, Vault, multi-cloud, multi-region, multi-account, CIS benchmarking, soak validation, EOL automation, auto-rollback, ASG/standalone EC2 targets.
