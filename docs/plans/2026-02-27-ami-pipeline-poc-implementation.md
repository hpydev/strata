# AMI Pipeline POC Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a working AMI pipeline POC with Temporal orchestration, Packer AMI builds, CVE scanning, quality gate, dual-write metadata (PostgreSQL + S3 Parquet), and Trino compliance queries.

**Architecture:** Self-hosted Docker Compose stack (Temporal + Trino + PostgreSQL) on localhost. Go worker connects to Temporal, orchestrates five sequential activities. Packer builds AMIs on AWS, SBOM/scan results stored in S3, metadata dual-written to PostgreSQL (hot tier) and S3 Parquet (Trino tier).

**Tech Stack:** Go, Temporal Go SDK, AWS SDK Go v2, parquet-go, pgx/v5, Packer (HCL2), Ansible, Syft, Grype, Trino, PostgreSQL 15, Docker Compose.

---

## Task 1: Project Skeleton and Docker Compose Stack

**Files:**
- Create: `.gitignore`
- Create: `.env.example`
- Create: `docker-compose.yml`
- Create: `infra/init-pipeline-db.sql`
- Create: `infra/trino-config/catalog/ami_lake.properties.example`
- Create: `infra/trino-init.sql`

**Step 1: Create `.gitignore`**

```gitignore
# Environment
.env

# Trino config with credentials
infra/trino-config/catalog/ami_lake.properties

# Go
/worker/worker

# OS
.DS_Store

# IDE
.idea/
.vscode/
```

**Step 2: Create `.env.example`**

```bash
# Copy to .env and fill in values
AWS_ACCESS_KEY_ID=your-access-key
AWS_SECRET_ACCESS_KEY=your-secret-key
AWS_REGION=us-east-1
SBOM_BUCKET=ami-pipeline-poc-sboms
```

**Step 3: Create `docker-compose.yml`**

```yaml
services:
  postgresql:
    image: postgres:15
    environment:
      POSTGRES_USER: temporal
      POSTGRES_PASSWORD: temporal
      POSTGRES_DB: temporal
    ports:
      - "5432:5432"
    volumes:
      - postgres-data:/var/lib/postgresql/data
      - ./infra/init-pipeline-db.sql:/docker-entrypoint-initdb.d/02-init-pipeline-db.sql
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U temporal"]
      interval: 5s
      timeout: 5s
      retries: 10

  temporal:
    image: temporalio/auto-setup:1.29.3
    depends_on:
      postgresql:
        condition: service_healthy
    environment:
      DB: postgres12
      DB_PORT: "5432"
      POSTGRES_USER: temporal
      POSTGRES_PWD: temporal
      POSTGRES_SEEDS: postgresql
      DYNAMIC_CONFIG_FILE_PATH: config/dynamicconfig/development-sql.yaml
    ports:
      - "7233:7233"
    healthcheck:
      test: ["CMD", "temporal", "operator", "cluster", "health"]
      interval: 10s
      timeout: 5s
      retries: 20
      start_period: 30s

  temporal-ui:
    image: temporalio/ui:latest
    depends_on:
      temporal:
        condition: service_healthy
    environment:
      TEMPORAL_ADDRESS: temporal:7233
    ports:
      - "8080:8080"

  trino:
    image: trinodb/trino:latest
    ports:
      - "8081:8080"
    volumes:
      - ./infra/trino-config/catalog/ami_lake.properties:/etc/trino/catalog/ami_lake.properties:ro
    depends_on:
      postgresql:
        condition: service_healthy

volumes:
  postgres-data:
```

**Step 4: Create `infra/init-pipeline-db.sql`**

This runs automatically on first PostgreSQL start via `/docker-entrypoint-initdb.d/`.

```sql
-- Create the pipeline database (Temporal uses the 'temporal' DB created by POSTGRES_DB)
CREATE DATABASE ami_pipeline;

\connect ami_pipeline;

CREATE TABLE IF NOT EXISTS image_record (
    build_id          TEXT PRIMARY KEY,
    os_family         TEXT NOT NULL,
    ami_id            TEXT,
    git_sha           TEXT,
    build_timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status            TEXT NOT NULL DEFAULT 'built',
    sbom_s3_uri       TEXT,
    cve_critical      INT DEFAULT 0,
    cve_high          INT DEFAULT 0,
    cve_medium        INT DEFAULT 0,
    cve_low           INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS image_lifecycle_event_hot (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    build_id        TEXT REFERENCES image_record(build_id),
    event_type      TEXT NOT NULL,
    event_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    target_env      TEXT,
    target_type     TEXT,
    target_id       TEXT,
    initiated_by    TEXT DEFAULT 'pipeline'
);
```

**Step 5: Create `infra/trino-config/catalog/ami_lake.properties.example`**

```properties
connector.name=hive
hive.metastore=file
hive.metastore.catalog.dir=s3://YOUR_SBOM_BUCKET/trino-catalog/
hive.s3.aws-access-key=YOUR_ACCESS_KEY
hive.s3.aws-secret-key=YOUR_SECRET_KEY
hive.s3.region=us-east-1
hive.non-managed-table-writes-enabled=true
hive.s3.path-style-access=false
```

**Step 6: Create `infra/trino-init.sql`**

This is run manually after Trino starts (not auto-executed).

```sql
CREATE SCHEMA IF NOT EXISTS ami_lake.pipeline
WITH (location = 's3://ami-pipeline-poc-sboms/lake/');

CREATE TABLE IF NOT EXISTS ami_lake.pipeline.image_vuln_snapshot (
  snapshot_id     VARCHAR,
  build_id        VARCHAR,
  scan_timestamp  TIMESTAMP,
  scanner         VARCHAR,
  cve_id          VARCHAR,
  package_name    VARCHAR,
  package_version VARCHAR,
  fixed_version   VARCHAR,
  state           VARCHAR,
  severity        VARCHAR
)
WITH (
  format = 'PARQUET',
  external_location = 's3://ami-pipeline-poc-sboms/lake/image_vuln_snapshot/',
  partitioned_by = ARRAY['severity']
);

CREATE TABLE IF NOT EXISTS ami_lake.pipeline.image_lifecycle_event (
  event_id        VARCHAR,
  build_id        VARCHAR,
  cloud           VARCHAR,
  region          VARCHAR,
  event_type      VARCHAR,
  event_timestamp TIMESTAMP,
  target_env      VARCHAR,
  target_type     VARCHAR,
  target_id       VARCHAR,
  initiated_by    VARCHAR
)
WITH (
  format = 'PARQUET',
  external_location = 's3://ami-pipeline-poc-sboms/lake/image_lifecycle_event/'
);
```

**Step 7: Commit**

```bash
git init
git add .gitignore .env.example docker-compose.yml infra/
git commit -m "feat: add Docker Compose stack and infrastructure config

Temporal (auto-setup:1.29.3) + PostgreSQL 15 + Trino + Temporal UI.
Shared PostgreSQL with separate databases for Temporal and pipeline.
Trino configured with Hive S3 connector for Parquet data lake."
```

---

## Task 2: Verify Infrastructure Stack

**Prerequisites:** Docker installed, `.env` file created from `.env.example`, `ami_lake.properties` created from example with real AWS credentials.

**Step 1: Create `.env` and Trino config from examples**

```bash
cp .env.example .env
# Edit .env with real AWS credentials

cp infra/trino-config/catalog/ami_lake.properties.example infra/trino-config/catalog/ami_lake.properties
# Edit ami_lake.properties with real AWS credentials and bucket name
```

**Step 2: Create S3 bucket**

```bash
source .env
aws s3 mb s3://${SBOM_BUCKET} --region ${AWS_REGION}
```

**Step 3: Start the stack**

```bash
docker compose up -d
```

Expected: All four services start without errors.

**Step 4: Verify Temporal**

```bash
# Wait for Temporal to be ready (health check handles this)
docker compose ps
```

Expected: All services show "healthy" or "running". Browse to `http://localhost:8080` and see the Temporal UI.

```bash
# Install Temporal CLI if not already installed
brew install temporal

# Test Temporal connectivity
temporal workflow list --namespace default --address localhost:7233
```

Expected: Empty list, no errors.

**Step 5: Verify PostgreSQL pipeline database**

```bash
docker compose exec postgresql psql -U temporal -d ami_pipeline -c '\dt'
```

Expected: Shows `image_record` and `image_lifecycle_event_hot` tables.

**Step 6: Verify Trino and run DDL**

```bash
docker compose exec trino trino --execute "SELECT 1"
```

Expected: Returns `1`.

```bash
# Run the Trino DDL to create schema and tables
# Replace bucket name in the SQL first if different from default
docker compose exec -T trino trino < infra/trino-init.sql
```

Expected: Schema and tables created.

```bash
docker compose exec trino trino --execute "SHOW SCHEMAS FROM ami_lake"
```

Expected: Returns `pipeline` (and `information_schema`, `default`).

---

## Task 3: Packer Template + Ansible + SBOM Script

**Files:**
- Create: `packer/al2023.pkr.hcl`
- Create: `ansible/harden.yml`
- Create: `ansible/roles/hardening/tasks/main.yml`
- Create: `scripts/generate-sbom.sh`

**Step 1: Create `packer/al2023.pkr.hcl`**

```hcl
packer {
  required_plugins {
    amazon = {
      version = ">= 1.2.0"
      source  = "github.com/hashicorp/amazon"
    }
    ansible = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/ansible"
    }
  }
}

variable "build_id" {
  type = string
}

variable "git_sha" {
  type = string
}

variable "sbom_bucket" {
  type = string
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

source "amazon-ebs" "al2023" {
  region = var.aws_region
  source_ami_filter {
    filters = {
      name                = "al2023-ami-2023*-x86_64"
      root-device-type    = "ebs"
      virtualization-type = "hvm"
    }
    owners      = ["amazon"]
    most_recent = true
  }
  instance_type = "t3.medium"
  ssh_username  = "ec2-user"
  ami_name      = "al2023-${formatdate("YYYYMMDD", timestamp())}-${substr(var.build_id, 0, 8)}"
  tags = {
    "ami:family"        = "al2023"
    "ami:build-id"      = var.build_id
    "ami:git-sha"       = var.git_sha
    "ami:build-date"    = formatdate("YYYY-MM-DD", timestamp())
    "pipeline:approved" = "false"
    "pipeline:env"      = "pending"
  }
}

build {
  sources = ["source.amazon-ebs.al2023"]

  provisioner "ansible" {
    playbook_file   = "../ansible/harden.yml"
    extra_arguments = ["--extra-vars", "build_id=${var.build_id}"]
  }

  provisioner "shell" {
    environment_vars = [
      "BUILD_ID=${var.build_id}",
      "SBOM_BUCKET=${var.sbom_bucket}"
    ]
    script = "../scripts/generate-sbom.sh"
  }
}
```

**Step 2: Create `ansible/harden.yml`**

```yaml
---
- name: Harden AL2023
  hosts: all
  become: true
  vars:
    build_id: "{{ build_id }}"
  roles:
    - hardening
```

**Step 3: Create `ansible/roles/hardening/tasks/main.yml`**

Minimal hardening for the POC — enough to prove the pipeline works.

```yaml
---
- name: Update all packages
  ansible.builtin.dnf:
    name: "*"
    state: latest
    update_only: true

- name: Disable root SSH login
  ansible.builtin.lineinfile:
    path: /etc/ssh/sshd_config
    regexp: "^#?PermitRootLogin"
    line: "PermitRootLogin no"

- name: Ensure audit daemon is running
  ansible.builtin.systemd:
    name: auditd
    state: started
    enabled: true

- name: Set file permissions on /etc/passwd
  ansible.builtin.file:
    path: /etc/passwd
    mode: "0644"

- name: Set file permissions on /etc/shadow
  ansible.builtin.file:
    path: /etc/shadow
    mode: "0000"
```

**Step 4: Create `scripts/generate-sbom.sh`**

```bash
#!/bin/bash
set -euo pipefail
# Runs INSIDE the Packer build (shell provisioner on the AMI being built).
# Generates a CycloneDX SBOM of the filesystem and uploads to S3.

echo "Installing Syft..."
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

echo "Generating SBOM for build ${BUILD_ID}..."
syft / -o cyclonedx-json --quiet > /tmp/sbom.cdx.json

echo "Uploading SBOM to s3://${SBOM_BUCKET}/${BUILD_ID}/sbom.cdx.json..."
aws s3 cp /tmp/sbom.cdx.json "s3://${SBOM_BUCKET}/${BUILD_ID}/sbom.cdx.json"

echo "SBOM generation complete."
```

**Step 5: Make script executable and commit**

```bash
chmod +x scripts/generate-sbom.sh
git add packer/ ansible/ scripts/
git commit -m "feat: add Packer AMI template, Ansible hardening, and SBOM script

AL2023 Packer template with amazon-ebs source, Ansible hardening role,
and Syft SBOM generation uploaded to S3 during build."
```

---

## Task 4: Go Module and Data Models

**Files:**
- Create: `go.mod` (via `go mod init`)
- Create: `worker/models.go`

**Step 1: Initialize Go module**

```bash
go mod init github.com/alan/strata
```

**Step 2: Create `worker/models.go`**

```go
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

// toMillis converts a time.Time to milliseconds since epoch for Parquet timestamps.
func toMillis(t time.Time) int64 {
	return t.UnixMilli()
}
```

**Step 3: Add dependencies and commit**

```bash
cd /Users/alan/code/strata
go mod tidy
git add go.mod worker/models.go
git commit -m "feat: add Go module and pipeline data models

Input/output structs for all five Temporal activities,
Parquet row types with struct tags, and configuration struct."
```

---

## Task 5: Parquet Writer (TDD)

**Files:**
- Create: `worker/parquet.go`
- Create: `worker/parquet_test.go`

**Step 1: Write the failing test**

```go
// worker/parquet_test.go
package main

import (
	"bytes"
	"testing"
	"time"

	parquetgo "github.com/parquet-go/parquet-go"
)

func TestWriteVulnSnapshotParquet(t *testing.T) {
	rows := []VulnSnapshotRow{
		{
			SnapshotID:     "snap-001",
			BuildID:        "build-001",
			ScanTimestamp:  toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
			Scanner:        "grype",
			CVEID:          "CVE-2024-1234",
			Severity:       "HIGH",
			PackageName:    "openssl",
			PackageVersion: "3.0.1",
			FixedVersion:   "3.0.2",
			State:          "active",
		},
		{
			SnapshotID:     "snap-002",
			BuildID:        "build-001",
			ScanTimestamp:  toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
			Scanner:        "grype",
			CVEID:          "CVE-2024-5678",
			Severity:       "MEDIUM",
			PackageName:    "curl",
			PackageVersion: "7.80.0",
			FixedVersion:   "",
			State:          "active",
		},
	}

	buf, err := WriteVulnSnapshotToBuffer(rows)
	if err != nil {
		t.Fatalf("WriteVulnSnapshotToBuffer() error: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected non-empty parquet output")
	}

	// Read back and verify
	reader := bytes.NewReader(buf.Bytes())
	pf, err := parquetgo.OpenFile[VulnSnapshotRow](reader, int64(buf.Len()))
	if err != nil {
		t.Fatalf("OpenFile() error: %v", err)
	}

	var readRows []VulnSnapshotRow
	for _, rg := range pf.RowGroups() {
		rgRows := make([]VulnSnapshotRow, rg.NumRows())
		n, err := parquetgo.NewGenericReader[VulnSnapshotRow](rg).Read(rgRows)
		if err != nil {
			t.Fatalf("Read() error: %v", err)
		}
		readRows = append(readRows, rgRows[:n]...)
	}

	if len(readRows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(readRows))
	}
	if readRows[0].CVEID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", readRows[0].CVEID)
	}
	if readRows[1].PackageName != "curl" {
		t.Errorf("expected curl, got %s", readRows[1].PackageName)
	}
}

func TestWriteLifecycleEventParquet(t *testing.T) {
	row := LifecycleEventRow{
		EventID:        "evt-001",
		BuildID:        "build-001",
		Cloud:          "aws",
		Region:         "us-east-1",
		EventType:      "gate_passed",
		EventTimestamp: toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
		TargetEnv:      "",
		TargetType:     "",
		TargetID:       "",
		InitiatedBy:    "pipeline",
	}

	buf, err := WriteLifecycleEventToBuffer([]LifecycleEventRow{row})
	if err != nil {
		t.Fatalf("WriteLifecycleEventToBuffer() error: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected non-empty parquet output")
	}

	reader := bytes.NewReader(buf.Bytes())
	pf, err := parquetgo.OpenFile[LifecycleEventRow](reader, int64(buf.Len()))
	if err != nil {
		t.Fatalf("OpenFile() error: %v", err)
	}

	var readRows []LifecycleEventRow
	for _, rg := range pf.RowGroups() {
		rgRows := make([]LifecycleEventRow, rg.NumRows())
		n, err := parquetgo.NewGenericReader[LifecycleEventRow](rg).Read(rgRows)
		if err != nil {
			t.Fatalf("Read() error: %v", err)
		}
		readRows = append(readRows, rgRows[:n]...)
	}

	if len(readRows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(readRows))
	}
	if readRows[0].EventType != "gate_passed" {
		t.Errorf("expected gate_passed, got %s", readRows[0].EventType)
	}
}
```

**Step 2: Run test to verify it fails**

```bash
cd /Users/alan/code/strata && go test ./worker/ -v -run TestWrite
```

Expected: FAIL — `WriteVulnSnapshotToBuffer` and `WriteLifecycleEventToBuffer` undefined.

**Step 3: Implement `worker/parquet.go`**

```go
package main

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	parquetgo "github.com/parquet-go/parquet-go"
	"github.com/google/uuid"
)

// WriteVulnSnapshotToBuffer writes vulnerability snapshot rows as Parquet to a buffer.
func WriteVulnSnapshotToBuffer(rows []VulnSnapshotRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[VulnSnapshotRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// WriteLifecycleEventToBuffer writes lifecycle event rows as Parquet to a buffer.
func WriteLifecycleEventToBuffer(rows []LifecycleEventRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[LifecycleEventRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// UploadVulnSnapshotParquet writes vulnerability snapshot rows as Parquet to S3,
// partitioned by severity to match the Trino table definition.
func UploadVulnSnapshotParquet(ctx context.Context, s3Client *s3.Client, rows []VulnSnapshotRow, buildID, bucket string) error {
	if len(rows) == 0 {
		return nil
	}

	// Group by severity for partitioning
	bySeverity := make(map[string][]VulnSnapshotRow)
	for _, r := range rows {
		bySeverity[r.Severity] = append(bySeverity[r.Severity], r)
	}

	for severity, sevRows := range bySeverity {
		buf, err := WriteVulnSnapshotToBuffer(sevRows)
		if err != nil {
			return fmt.Errorf("writing severity=%s partition: %w", severity, err)
		}
		key := fmt.Sprintf("lake/image_vuln_snapshot/severity=%s/%s-%s.parquet",
			severity, buildID, uuid.New().String()[:8])
		_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
			Body:   bytes.NewReader(buf.Bytes()),
		})
		if err != nil {
			return fmt.Errorf("uploading severity=%s parquet to S3: %w", severity, err)
		}
	}
	return nil
}

// UploadLifecycleEventParquet writes a lifecycle event row as Parquet to S3.
func UploadLifecycleEventParquet(ctx context.Context, s3Client *s3.Client, row LifecycleEventRow, bucket string) error {
	buf, err := WriteLifecycleEventToBuffer([]LifecycleEventRow{row})
	if err != nil {
		return fmt.Errorf("writing lifecycle event parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/image_lifecycle_event/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	if err != nil {
		return fmt.Errorf("uploading lifecycle event parquet to S3: %w", err)
	}
	return nil
}
```

**Step 4: Install dependencies and run tests**

```bash
cd /Users/alan/code/strata && go mod tidy && go test ./worker/ -v -run TestWrite
```

Expected: PASS — both tests should pass.

**Step 5: Commit**

```bash
git add worker/parquet.go worker/parquet_test.go go.mod go.sum
git commit -m "feat: add Parquet writer with S3 upload and unit tests

Writes VulnSnapshot and LifecycleEvent rows as Parquet using parquet-go.
VulnSnapshot partitioned by severity for Trino compatibility.
Buffer-based writing tested with round-trip read verification."
```

---

## Task 6: Gate Evaluation Logic (TDD)

**Files:**
- Create: `worker/gate.go`
- Create: `worker/gate_test.go`

**Step 1: Write the failing test**

```go
// worker/gate_test.go
package main

import (
	"testing"
)

func TestEvaluateGate_AllPass(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: true, State: "active"},
		{CVEID: "CVE-2024-0002", Severity: "MEDIUM", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass with only LOW/MEDIUM findings")
	}
	if len(result.Blocking) != 0 {
		t.Errorf("expected 0 blocking, got %d", len(result.Blocking))
	}
	if result.Counts.Low != 1 {
		t.Errorf("expected 1 LOW, got %d", result.Counts.Low)
	}
	if result.Counts.Medium != 1 {
		t.Errorf("expected 1 MEDIUM, got %d", result.Counts.Medium)
	}
}

func TestEvaluateGate_BlocksOnHighWithFix(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
		{CVEID: "CVE-2024-0002", Severity: "LOW", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail with HIGH finding that has a fix")
	}
	if len(result.Blocking) != 1 {
		t.Errorf("expected 1 blocking, got %d", len(result.Blocking))
	}
	if result.Blocking[0].CVEID != "CVE-2024-0001" {
		t.Errorf("expected CVE-2024-0001, got %s", result.Blocking[0].CVEID)
	}
}

func TestEvaluateGate_CriticalWithFixBlocks(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail with CRITICAL finding that has a fix")
	}
	if result.Counts.Critical != 1 {
		t.Errorf("expected 1 CRITICAL, got %d", result.Counts.Critical)
	}
}

func TestEvaluateGate_HighWithoutFixPasses(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: false, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass — HIGH finding has no fix available")
	}
}

func TestEvaluateGate_ExceptionBypasses(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{
		{CVEID: "CVE-2024-0001", Reason: "accepted risk", Expires: "2099-12-31"},
	}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass — HIGH finding is in exception list")
	}
	// Verify the finding's state was updated to "accepted"
	if result.Findings[0].State != "accepted" {
		t.Errorf("expected state=accepted, got %s", result.Findings[0].State)
	}
}

func TestEvaluateGate_ExpiredException(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{
		{CVEID: "CVE-2024-0001", Reason: "old exception", Expires: "2020-01-01"},
	}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail — exception has expired")
	}
}
```

**Step 2: Run test to verify it fails**

```bash
cd /Users/alan/code/strata && go test ./worker/ -v -run TestEvaluateGate
```

Expected: FAIL — `EvaluateFindings` undefined.

**Step 3: Implement `worker/gate.go`**

```go
package main

import "time"

// EvaluateFindings applies the quality gate logic to a list of CVE findings.
// It blocks on unfixed HIGH/CRITICAL CVEs that are not in the active exception list.
// This is a pure function with no side effects — suitable for unit testing.
func EvaluateFindings(findings []Finding, exceptions []CVEException) GateResult {
	today := time.Now().UTC().Format("2006-01-02")

	activeExceptions := make(map[string]bool)
	for _, e := range exceptions {
		if e.Expires >= today {
			activeExceptions[e.CVEID] = true
		}
	}

	var blocking []Finding
	var counts CVECounts

	for i := range findings {
		switch findings[i].Severity {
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

		if activeExceptions[findings[i].CVEID] {
			findings[i].State = "accepted"
			continue
		}

		if (findings[i].Severity == "CRITICAL" || findings[i].Severity == "HIGH") && findings[i].HasFix {
			blocking = append(blocking, findings[i])
		}
	}

	return GateResult{
		Passed:   len(blocking) == 0,
		Blocking: blocking,
		Counts:   counts,
		Findings: findings,
	}
}
```

**Step 4: Run test to verify it passes**

```bash
cd /Users/alan/code/strata && go test ./worker/ -v -run TestEvaluateGate
```

Expected: PASS — all 6 tests should pass.

**Step 5: Commit**

```bash
git add worker/gate.go worker/gate_test.go
git commit -m "feat: add quality gate evaluation logic with unit tests

Blocks on unfixed HIGH/CRITICAL CVEs not in the active exception list.
Expired exceptions are ignored. Pure function, no side effects."
```

---

## Task 7: Workflow Definition

**Files:**
- Create: `worker/workflow.go`

**Step 1: Create `worker/workflow.go`**

```go
package main

import (
	"time"

	"github.com/google/uuid"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

// AMIPipelineWorkflow orchestrates the five-stage AMI pipeline.
func AMIPipelineWorkflow(ctx workflow.Context, osFamily string) (PipelineResult, error) {
	logger := workflow.GetLogger(ctx)
	buildID := uuid.New().String()

	if osFamily == "" {
		osFamily = "al2023"
	}

	// Retry policy for expensive, idempotent activities.
	standardRetry := &temporal.RetryPolicy{
		InitialInterval:    10 * time.Second,
		BackoffCoefficient: 2.0,
		MaximumInterval:    5 * time.Minute,
		MaximumAttempts:    3,
	}

	// No retry for gate — failure is a business decision, not an error.
	noRetry := &temporal.RetryPolicy{
		MaximumAttempts: 1,
	}

	// Step 1: Build AMI (long-running — 20-30 min).
	// Heartbeat timeout: if the activity stops heartbeating for 5 min, Temporal reschedules it.
	buildCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 1 * time.Hour,
		HeartbeatTimeout:    5 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	var buildResult BuildAMIOutput
	err := workflow.ExecuteActivity(buildCtx, "BuildAMI", BuildAMIInput{
		BuildID:  buildID,
		OSFamily: osFamily,
	}).Get(ctx, &buildResult)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("AMI built", "ami_id", buildResult.AMIID)

	// Step 2: Scan SBOM (5-10 min).
	scanCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 30 * time.Minute,
		HeartbeatTimeout:    5 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	var scanResult ScanSBOMOutput
	err = workflow.ExecuteActivity(scanCtx, "ScanSBOM", ScanSBOMInput{
		BuildID: buildID,
	}).Get(ctx, &scanResult)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("SBOM scanned", "findings", len(scanResult.Findings))

	// Step 3: Evaluate gate (seconds).
	gateCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         noRetry,
	})
	var gateResult GateResult
	err = workflow.ExecuteActivity(gateCtx, "EvaluateGate", EvaluateGateInput{
		BuildID:  buildID,
		Findings: scanResult.Findings,
	}).Get(ctx, &gateResult)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Gate evaluated", "passed", gateResult.Passed)

	// Step 4: Write metadata to PostgreSQL + S3 Parquet.
	// Handles both gate pass and gate fail paths.
	// On gate fail: deregisters AMI, writes gate_failed status, returns non-retryable error.
	metadataCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	err = workflow.ExecuteActivity(metadataCtx, "WriteMetadata", WriteMetadataInput{
		BuildID:    buildID,
		AMIID:      buildResult.AMIID,
		OSFamily:   osFamily,
		GateResult: gateResult,
		SBOMS3URI:  buildResult.SBOMS3URI,
	}).Get(ctx, nil)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Metadata written")

	// Step 5: Update Karpenter NodeClass (only reached if gate passed).
	karpenterCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	err = workflow.ExecuteActivity(karpenterCtx, "UpdateKarpenter", UpdateKarpenterInput{
		BuildID:   buildID,
		AMIID:     buildResult.AMIID,
		BuildDate: buildResult.BuildDate,
	}).Get(ctx, nil)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Karpenter updated")

	return PipelineResult{
		BuildID:    buildID,
		AMIID:      buildResult.AMIID,
		GatePassed: gateResult.Passed,
		CVECounts:  gateResult.Counts,
	}, nil
}
```

**Step 2: Commit**

```bash
go mod tidy
git add worker/workflow.go go.mod go.sum
git commit -m "feat: add Temporal workflow definition

Five sequential activities with appropriate timeouts and retry policies.
build_ami: 1h timeout, 5m heartbeat. evaluate_gate: no retry.
Standard retry: 3 attempts, 10s initial, 2x backoff."
```

---

## Task 8: Activity Implementations

**Files:**
- Create: `worker/activities.go`
- Create: `worker/exceptions.json`

**Step 1: Create `worker/exceptions.json`**

```json
{
  "exceptions": [
    {
      "cve_id": "CVE-2024-0000",
      "reason": "Example exception — no real CVE, placeholder for POC testing",
      "expires": "2099-12-31"
    }
  ]
}
```

**Step 2: Create `worker/activities.go`**

```go
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

// Activities holds shared clients used across activity implementations.
type Activities struct {
	S3Client  *s3.Client
	EC2Client *ec2.Client
	Config    Config
}

// NewActivities creates a new Activities instance with initialized AWS clients.
func NewActivities(ctx context.Context, cfg Config) (*Activities, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	return &Activities{
		S3Client:  s3.NewFromConfig(awsCfg),
		EC2Client: ec2.NewFromConfig(awsCfg),
		Config:    cfg,
	}, nil
}

// BuildAMI runs Packer to build the AMI. Heartbeats every line of output
// so Temporal knows the activity is alive during the long build.
func (a *Activities) BuildAMI(ctx context.Context, input BuildAMIInput) (BuildAMIOutput, error) {
	logger := activity.GetLogger(ctx)

	gitSha, err := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
	if err != nil {
		// Non-fatal: use "unknown" if not in a git repo
		gitSha = []byte("unknown")
	}

	cmd := exec.CommandContext(ctx, "packer", "build",
		"-var", fmt.Sprintf("build_id=%s", input.BuildID),
		"-var", fmt.Sprintf("git_sha=%s", strings.TrimSpace(string(gitSha))),
		"-var", fmt.Sprintf("sbom_bucket=%s", a.Config.SBOMBucket),
		"-var", fmt.Sprintf("aws_region=%s", a.Config.AWSRegion),
		"-machine-readable",
		"packer/al2023.pkr.hcl",
	)
	cmd.Env = append(os.Environ(), "PACKER_LOG=0")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return BuildAMIOutput{}, fmt.Errorf("creating stdout pipe: %w", err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return BuildAMIOutput{}, fmt.Errorf("starting packer: %w", err)
	}

	var amiID string
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		activity.RecordHeartbeat(ctx, fmt.Sprintf("Packer: %s", truncate(line, 80)))

		// Extract AMI ID from Packer machine-readable output
		if strings.Contains(line, "artifact,0,id") {
			parts := strings.Split(line, ",")
			if len(parts) >= 5 {
				amiID = strings.TrimSpace(strings.Split(parts[4], ":")[len(strings.Split(parts[4], ":"))-1])
			}
		}
	}

	if err := cmd.Wait(); err != nil {
		return BuildAMIOutput{}, temporal.NewApplicationError(
			fmt.Sprintf("Packer build failed: %v", err), "PackerBuildFailed", err)
	}

	if amiID == "" {
		return BuildAMIOutput{}, temporal.NewNonRetryableApplicationError(
			"could not extract AMI ID from Packer output", "NoAMIID", nil)
	}

	buildDate := time.Now().UTC().Format("2006-01-02")
	sbomS3URI := fmt.Sprintf("s3://%s/%s/sbom.cdx.json", a.Config.SBOMBucket, input.BuildID)
	logger.Info("Packer build complete", "ami_id", amiID)

	return BuildAMIOutput{
		AMIID:     amiID,
		BuildDate: buildDate,
		SBOMS3URI: sbomS3URI,
	}, nil
}

// ScanSBOM downloads the SBOM from S3, runs Grype, and returns structured findings.
func (a *Activities) ScanSBOM(ctx context.Context, input ScanSBOMInput) (ScanSBOMOutput, error) {
	logger := activity.GetLogger(ctx)
	sbomLocal := "/tmp/sbom.cdx.json"
	sbomKey := fmt.Sprintf("%s/sbom.cdx.json", input.BuildID)

	logger.Info("Downloading SBOM", "build_id", input.BuildID)
	resp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(a.Config.SBOMBucket),
		Key:    aws.String(sbomKey),
	})
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("downloading SBOM from S3: %w", err)
	}
	defer resp.Body.Close()

	f, err := os.Create(sbomLocal)
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("creating local SBOM file: %w", err)
	}
	if _, err := f.ReadFrom(resp.Body); err != nil {
		f.Close()
		return ScanSBOMOutput{}, fmt.Errorf("writing SBOM to disk: %w", err)
	}
	f.Close()

	activity.RecordHeartbeat(ctx, "Running Grype scan...")
	cmd := exec.CommandContext(ctx, "grype", fmt.Sprintf("sbom:%s", sbomLocal),
		"-o", "json", "--quiet")
	grypeOutput, err := cmd.Output()
	if err != nil {
		return ScanSBOMOutput{}, temporal.NewApplicationError(
			fmt.Sprintf("Grype scan failed: %v", err), "GrypeScanFailed", err)
	}

	// Upload raw results to S3
	resultsKey := fmt.Sprintf("%s/grype-results.json", input.BuildID)
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(a.Config.SBOMBucket),
		Key:    aws.String(resultsKey),
		Body:   strings.NewReader(string(grypeOutput)),
	})
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("uploading grype results to S3: %w", err)
	}

	// Parse Grype JSON output
	var grypeResult struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
				Fix      struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(grypeOutput, &grypeResult); err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("parsing grype output: %w", err)
	}

	var findings []Finding
	for _, match := range grypeResult.Matches {
		fixedVersion := ""
		hasFix := len(match.Vulnerability.Fix.Versions) > 0
		if hasFix {
			fixedVersion = match.Vulnerability.Fix.Versions[0]
		}
		findings = append(findings, Finding{
			SnapshotID:     uuid.New().String(),
			CVEID:          match.Vulnerability.ID,
			Severity:       strings.ToUpper(match.Vulnerability.Severity),
			PackageName:    match.Artifact.Name,
			PackageVersion: match.Artifact.Version,
			FixedVersion:   fixedVersion,
			HasFix:         hasFix,
			State:          "active",
		})
	}

	logger.Info("Scan complete", "findings", len(findings))
	return ScanSBOMOutput{Findings: findings}, nil
}

// EvaluateGate reads the exception list and evaluates the quality gate.
func (a *Activities) EvaluateGate(ctx context.Context, input EvaluateGateInput) (GateResult, error) {
	logger := activity.GetLogger(ctx)

	data, err := os.ReadFile("worker/exceptions.json")
	if err != nil {
		return GateResult{}, fmt.Errorf("reading exceptions.json: %w", err)
	}
	var exceptionsFile ExceptionsFile
	if err := json.Unmarshal(data, &exceptionsFile); err != nil {
		return GateResult{}, fmt.Errorf("parsing exceptions.json: %w", err)
	}

	result := EvaluateFindings(input.Findings, exceptionsFile.Exceptions)
	logger.Info("Gate evaluated",
		"passed", result.Passed,
		"blocking", len(result.Blocking),
		"counts", result.Counts)

	return result, nil
}

// WriteMetadata dual-writes to PostgreSQL (hot tier) and S3 Parquet (Trino tier).
// On gate failure: deregisters the AMI and returns a non-retryable error.
func (a *Activities) WriteMetadata(ctx context.Context, input WriteMetadataInput) error {
	logger := activity.GetLogger(ctx)
	gate := input.GateResult
	status := "staged"
	eventType := "gate_passed"
	if !gate.Passed {
		status = "gate_failed"
		eventType = "gate_failed"
	}
	scanTS := time.Now().UTC()

	// 1. PostgreSQL (hot tier)
	conn, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, `
		INSERT INTO image_record
			(build_id, os_family, ami_id, status, sbom_s3_uri,
			 cve_critical, cve_high, cve_medium, cve_low)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (build_id) DO UPDATE SET
			status=EXCLUDED.status, ami_id=EXCLUDED.ami_id,
			cve_critical=EXCLUDED.cve_critical, cve_high=EXCLUDED.cve_high,
			cve_medium=EXCLUDED.cve_medium, cve_low=EXCLUDED.cve_low`,
		input.BuildID, input.OSFamily, input.AMIID, status, input.SBOMS3URI,
		gate.Counts.Critical, gate.Counts.High, gate.Counts.Medium, gate.Counts.Low,
	)
	if err != nil {
		return fmt.Errorf("inserting image_record: %w", err)
	}

	_, err = conn.Exec(ctx, `
		INSERT INTO image_lifecycle_event_hot
			(build_id, event_type, target_env, initiated_by)
		VALUES ($1, $2, $3, $4)`,
		input.BuildID, eventType, nil, "pipeline",
	)
	if err != nil {
		return fmt.Errorf("inserting lifecycle event: %w", err)
	}

	// 2. S3 Parquet (Trino tier)
	var vulnRows []VulnSnapshotRow
	for _, f := range gate.Findings {
		vulnRows = append(vulnRows, VulnSnapshotRow{
			SnapshotID:     f.SnapshotID,
			BuildID:        input.BuildID,
			ScanTimestamp:  toMillis(scanTS),
			Scanner:        "grype",
			CVEID:          f.CVEID,
			Severity:       f.Severity,
			PackageName:    f.PackageName,
			PackageVersion: f.PackageVersion,
			FixedVersion:   f.FixedVersion,
			State:          f.State,
		})
	}
	if err := UploadVulnSnapshotParquet(ctx, a.S3Client, vulnRows, input.BuildID, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading vuln snapshot parquet: %w", err)
	}

	eventRow := LifecycleEventRow{
		EventID:        uuid.New().String(),
		BuildID:        input.BuildID,
		Cloud:          "aws",
		Region:         a.Config.AWSRegion,
		EventType:      eventType,
		EventTimestamp: toMillis(scanTS),
		TargetEnv:      "",
		TargetType:     "",
		TargetID:       "",
		InitiatedBy:    "pipeline",
	}
	if err := UploadLifecycleEventParquet(ctx, a.S3Client, eventRow, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading lifecycle event parquet: %w", err)
	}

	logger.Info("Metadata written", "status", status, "vulns", len(vulnRows))

	// Gate failure: deregister AMI and fail workflow
	if !gate.Passed {
		_, err := a.EC2Client.DeregisterImage(ctx, &ec2.DeregisterImageInput{
			ImageId: aws.String(input.AMIID),
		})
		if err != nil {
			logger.Warn("Failed to deregister AMI", "ami_id", input.AMIID, "error", err)
		} else {
			logger.Warn("Gate failed — AMI deregistered", "ami_id", input.AMIID)
		}
		return temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("Quality gate failed. %d blocking CVEs. AMI deregistered.", len(gate.Blocking)),
			"GateFailed", nil)
	}

	return nil
}

// UpdateKarpenter is stubbed for now — logs the intent but does not patch any NodeClass.
// Real implementation requires an EKS cluster with Karpenter installed.
func (a *Activities) UpdateKarpenter(ctx context.Context, input UpdateKarpenterInput) error {
	logger := activity.GetLogger(ctx)

	// Tag AMI as approved
	_, err := a.EC2Client.CreateTags(ctx, &ec2.CreateTagsInput{
		Resources: []string{input.AMIID},
		Tags: []ec2types.Tag{
			{Key: aws.String("pipeline:approved"), Value: aws.String("true")},
			{Key: aws.String("pipeline:env"), Value: aws.String("nonprod")},
		},
	})
	if err != nil {
		return fmt.Errorf("tagging AMI as approved: %w", err)
	}

	// STUB: In production, this would:
	// 1. aws eks update-kubeconfig --name <cluster> --region <region>
	// 2. kubectl patch ec2nodeclass default --type=merge -p='...'
	logger.Info("STUB: Karpenter NodeClass update skipped (no EKS cluster configured)",
		"ami_id", input.AMIID, "build_date", input.BuildDate)

	// Write promoted lifecycle event to both sinks
	conn, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, `
		INSERT INTO image_lifecycle_event_hot
			(build_id, event_type, target_env, target_type, target_id, initiated_by)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		input.BuildID, "promoted", "nonprod", "eks", a.Config.EKSClusterName, "pipeline",
	)
	if err != nil {
		return fmt.Errorf("inserting promoted event: %w", err)
	}

	eventRow := LifecycleEventRow{
		EventID:        uuid.New().String(),
		BuildID:        input.BuildID,
		Cloud:          "aws",
		Region:         a.Config.AWSRegion,
		EventType:      "promoted",
		EventTimestamp: toMillis(time.Now().UTC()),
		TargetEnv:      "nonprod",
		TargetType:     "eks",
		TargetID:       a.Config.EKSClusterName,
		InitiatedBy:    "pipeline",
	}
	if err := UploadLifecycleEventParquet(ctx, a.S3Client, eventRow, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading promoted event parquet: %w", err)
	}

	logger.Info("AMI approved for nonprod", "ami_id", input.AMIID)
	return nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
```

**Step 3: Run compilation check**

```bash
cd /Users/alan/code/strata && go mod tidy && go build ./worker/
```

Expected: Compiles without errors.

**Step 4: Run all tests**

```bash
cd /Users/alan/code/strata && go test ./worker/ -v
```

Expected: All parquet and gate tests pass.

**Step 5: Commit**

```bash
git add worker/activities.go worker/exceptions.json go.mod go.sum
git commit -m "feat: add all five Temporal activity implementations

BuildAMI: Packer subprocess with heartbeating.
ScanSBOM: Grype scan with S3 upload of results.
EvaluateGate: delegates to pure EvaluateFindings function.
WriteMetadata: dual-write to PostgreSQL and S3 Parquet.
UpdateKarpenter: stubbed (tags AMI, writes events, no kubectl)."
```

---

## Task 9: Worker Entry Point

**Files:**
- Create: `worker/main.go`

**Step 1: Create `worker/main.go`**

```go
package main

import (
	"context"
	"log"
	"os"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func main() {
	cfg := Config{
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
		DatabaseURL:     envOrDefault("DATABASE_URL", "postgres://temporal:temporal@localhost:5432/ami_pipeline"),
		EKSClusterName:  envOrDefault("EKS_CLUSTER_NAME", ""),
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
	}

	ctx := context.Background()

	activities, err := NewActivities(ctx, cfg)
	if err != nil {
		log.Fatalf("Failed to create activities: %v", err)
	}

	c, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddress,
		Namespace: "default",
	})
	if err != nil {
		log.Fatalf("Failed to create Temporal client: %v", err)
	}
	defer c.Close()

	w := worker.New(c, "ami-pipeline", worker.Options{})
	w.RegisterWorkflow(AMIPipelineWorkflow)
	w.RegisterActivity(activities)

	log.Printf("Starting AMI pipeline worker (Temporal: %s, Task Queue: ami-pipeline)", cfg.TemporalAddress)
	if err := w.Run(worker.InterruptCh()); err != nil {
		log.Fatalf("Worker failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
```

**Step 2: Build the worker**

```bash
cd /Users/alan/code/strata && go mod tidy && go build -o worker/worker ./worker/
```

Expected: Binary created at `worker/worker` with no errors.

**Step 3: Commit**

```bash
git add worker/main.go go.mod go.sum
git commit -m "feat: add Temporal worker entry point

Reads config from env vars, initializes AWS clients, registers
workflow and activities, starts worker on ami-pipeline task queue."
```

---

## Task 10: Workflow Test with Temporal Test Framework

**Files:**
- Create: `worker/workflow_test.go`

**Step 1: Write `worker/workflow_test.go`**

```go
package main

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/sdk/testsuite"
)

func TestAMIPipelineWorkflow_HappyPath(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()

	// Mock BuildAMI
	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test123",
		BuildDate: "2026-02-27",
		SBOMS3URI: "s3://test-bucket/build-001/sbom.cdx.json",
	}, nil)

	// Mock ScanSBOM — return one LOW finding (should pass gate)
	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	// Mock EvaluateGate — gate passes
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed:   true,
		Blocking: nil,
		Counts:   CVECounts{Low: 1},
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	// Mock WriteMetadata
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// Mock UpdateKarpenter
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var result PipelineResult
	require.NoError(t, env.GetWorkflowResult(&result))
	require.Equal(t, "ami-test123", result.AMIID)
	require.True(t, result.GatePassed)
	require.Equal(t, 1, result.CVECounts.Low)
}

func TestAMIPipelineWorkflow_GateFails(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test456",
		BuildDate: "2026-02-27",
		SBOMS3URI: "s3://test-bucket/build-002/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed: false,
		Blocking: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
		Counts: CVECounts{Critical: 1},
		Findings: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	// WriteMetadata is called but returns non-retryable error (gate failed)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(
		fmt.Errorf("Quality gate failed. 1 blocking CVEs. AMI deregistered."))

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())

	// UpdateKarpenter should NOT have been called
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}
```

**Step 2: Run workflow tests**

```bash
cd /Users/alan/code/strata && go mod tidy && go test ./worker/ -v -run TestAMIPipelineWorkflow
```

Expected: PASS — both happy path and gate failure tests pass.

**Step 3: Commit**

```bash
git add worker/workflow_test.go go.mod go.sum
git commit -m "test: add workflow tests with Temporal test framework

Happy path: all activities succeed, gate passes, result returned.
Gate failure: WriteMetadata returns error, UpdateKarpenter never called."
```

---

## Task 11: End-to-End Smoke Test

**Prerequisites:** Docker Compose stack running (Task 2), Packer/Ansible/Syft/Grype installed, AWS credentials configured.

**Step 1: Start the worker**

```bash
source .env
export DATABASE_URL="postgres://temporal:temporal@localhost:5432/ami_pipeline"
export TEMPORAL_ADDRESS="localhost:7233"
cd /Users/alan/code/strata && go run ./worker/
```

Expected: `Starting AMI pipeline worker (Temporal: localhost:7233, Task Queue: ami-pipeline)`

**Step 2: Trigger a workflow (in a separate terminal)**

```bash
temporal workflow start \
  --task-queue ami-pipeline \
  --type AMIPipelineWorkflow \
  --input '"al2023"' \
  --namespace default \
  --address localhost:7233
```

Expected: Workflow ID printed. Monitor in Temporal UI at `http://localhost:8080`.

**Step 3: Verify in Temporal UI**

Browse to `http://localhost:8080`. The workflow should show all five activities completing. On a successful run, the workflow status should be "Completed".

**Step 4: Verify PostgreSQL data**

```bash
docker compose exec postgresql psql -U temporal -d ami_pipeline -c "SELECT build_id, status, ami_id, cve_critical, cve_high FROM image_record;"
```

Expected: One row with status `staged` (if gate passed) or `gate_failed`.

```bash
docker compose exec postgresql psql -U temporal -d ami_pipeline -c "SELECT build_id, event_type, event_timestamp FROM image_lifecycle_event_hot ORDER BY event_timestamp;"
```

Expected: `gate_passed` and `promoted` events (or just `gate_failed` if gate failed).

**Step 5: Verify S3 Parquet files**

```bash
source .env
aws s3 ls s3://${SBOM_BUCKET}/lake/ --recursive
```

Expected: Parquet files under `lake/image_vuln_snapshot/severity=*/` and `lake/image_lifecycle_event/`.

---

## Task 12: Trino Compliance Queries

**Files:**
- Create: `infra/queries.sql`

**Step 1: Sync Trino partitions**

After pipeline runs write Parquet files to S3, Trino needs to discover them:

```bash
docker compose exec trino trino --execute "
CALL system.sync_partition_metadata('pipeline', 'image_vuln_snapshot', 'ADD');
"
```

**Step 2: Create `infra/queries.sql`**

```sql
-- CVEs for a specific build
-- Replace <BUILD_ID> with an actual build ID from a pipeline run.
SELECT
  cve_id,
  severity,
  package_name,
  package_version,
  fixed_version,
  state
FROM ami_lake.pipeline.image_vuln_snapshot
WHERE build_id = '<BUILD_ID>'
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    WHEN 'MEDIUM'   THEN 3
    ELSE 4
  END;

-- What CVEs are running in nonprod right now?
SELECT
  v.cve_id,
  v.severity,
  v.package_name,
  v.package_version,
  v.fixed_version,
  e.event_timestamp AS deployed_at,
  e.target_id       AS cluster
FROM ami_lake.pipeline.image_vuln_snapshot v
JOIN ami_lake.pipeline.image_lifecycle_event e ON v.build_id = e.build_id
WHERE
  e.event_type = 'promoted'
  AND e.target_env = 'nonprod'
  AND v.state = 'active'
ORDER BY
  CASE v.severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    ELSE 3
  END;

-- Full pipeline event log
SELECT
  build_id,
  event_type,
  event_timestamp,
  target_env,
  target_type,
  target_id
FROM ami_lake.pipeline.image_lifecycle_event
ORDER BY event_timestamp DESC;

-- CVE count summary across all builds
SELECT
  severity,
  COUNT(DISTINCT cve_id) AS unique_cves,
  COUNT(*)               AS total_findings
FROM ami_lake.pipeline.image_vuln_snapshot
GROUP BY severity
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    ELSE 3
  END;
```

**Step 3: Run queries against Trino**

```bash
docker compose exec trino trino --catalog ami_lake --schema pipeline --execute "
SELECT cve_id, severity, package_name, state
FROM image_vuln_snapshot
LIMIT 10;
"
```

Expected: Real CVE data from your pipeline run.

**Step 4: Commit**

```bash
git add infra/queries.sql
git commit -m "docs: add Trino compliance queries

CVEs by build, CVEs running in nonprod, pipeline event log,
and CVE count summary. All run against S3 Parquet via Trino."
```

---

## Summary of Definitions of Done

| Task | Done When |
|------|-----------|
| 1. Docker Compose | Config files committed |
| 2. Verify infra | All services healthy, Trino DDL runs, PostgreSQL schema exists |
| 3. Packer + Ansible | Files committed, `packer validate` passes |
| 4. Go module + models | `go build ./worker/` compiles |
| 5. Parquet writer | `go test ./worker/ -run TestWrite` passes |
| 6. Gate evaluation | `go test ./worker/ -run TestEvaluateGate` passes |
| 7. Workflow | `go build ./worker/` compiles |
| 8. Activities | `go build ./worker/` compiles, existing tests still pass |
| 9. Worker entry | Binary builds at `worker/worker` |
| 10. Workflow tests | `go test ./worker/ -run TestAMIPipelineWorkflow` passes |
| 11. E2E smoke test | Workflow completes in Temporal UI, data in PostgreSQL and S3 |
| 12. Trino queries | Queries return real data from pipeline runs |
