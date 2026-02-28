# AMI Pipeline — Weekend POC Plan
## With Temporal + Trino

**Parent document:** AMI Pipeline Architecture v2.0
**Goal:** Demonstrate the core pipeline concept end-to-end in a single weekend — Packer build, SBOM capture, CVE scan, quality gate, structured metadata, and Karpenter NodeClass update — using Temporal as the workflow orchestrator and Trino as the data lake query layer.

---

## Why Temporal and Trino (Not GitHub Actions / Direct PostgreSQL)

This is worth explaining before getting into the mechanics, because choosing production-grade tools for a POC is a deliberate tradeoff.

**Temporal over GitHub Actions:** GitHub Actions runs a pipeline as a CI job. If your Packer build succeeds after 22 minutes but the Grype scan crashes due to a transient network error, Actions restarts from the beginning — you burn another 22 minutes and another EC2 instance. Temporal runs the pipeline as a durable workflow where each step is an activity with automatic retry, timeout, and heartbeat. If the scan crashes, Temporal replays from the scan activity, not from the Packer build. For a pipeline where individual steps are expensive and long-running, this isn't gold-plating — it's the right model. The other reason: a Temporal workflow is a first-class software artifact. It's versioned Go or Python code, it has a UI, it has history, and it's observable in ways a GitHub Actions YAML is not.

**Trino over direct PostgreSQL queries:** The architecture's compliance queries are designed to run against a Parquet data lake on S3, not against a relational database. Running them against PostgreSQL in the POC works but creates a false impression — you'd be proving the query logic against a different storage backend than the one you'll actually use. Running them against Trino on S3 Parquet in the POC means the compliance query you run Sunday afternoon is literally the same query, against literally the same storage layer, you'll run a year from now. The POC story is much stronger. Trino also runs fine in Docker on a laptop or a single EC2 instance — it does not require a cluster for a POC workload.

The tradeoff: both tools add setup time compared to GitHub Actions and raw PostgreSQL. Budget an extra half-day on the Temporal + Trino infrastructure before you start on the pipeline logic.

---

## What the POC Needs to Prove

The three things that matter:

1. **You can build a Packer AMI, capture a Syft SBOM, scan it with Grype, and enforce a gate** — meaning the core pipeline loop works mechanically.
2. **You can write structured metadata to a queryable Parquet data lake and run the compliance queries against it via Trino** — meaning "what CVEs were running this weekend" is answerable from the actual production query layer.
3. **You can control what AMI Karpenter uses** — meaning the deployment side isn't theoretical; you can show a NodeClass update picking up a pipeline-approved AMI.

---

## What to Cut Entirely This Weekend

These components belong in the full architecture but add no proof value to the POC:

- Kafka and Kafka Connect (Temporal activities write directly to S3 and PostgreSQL; Kafka is additive in production)
- HashiCorp Vault (flat JSON file for CVE exceptions)
- Multi-cloud (AWS only)
- Multi-region (single region)
- Multi-account / hub-and-spoke (single account)
- CIS benchmarking with OpenSCAP
- 48-hour soak validation
- EOL automation
- Auto-rollback
- ASG and standalone EC2 deployment targets (EKS/Karpenter only)

---

## POC Architecture

```
Temporal Worker (Python, runs on EC2 or locally)
    │
    │  Workflow: AMIPipelineWorkflow
    │
    ├─ Activity: build_ami
    │    └─ Runs Packer → returns ami_id
    │    └─ Ansible provisioner hardens the image
    │    └─ Syft generates sbom.cdx.json → S3
    │
    ├─ Activity: scan_sbom
    │    └─ Downloads sbom.cdx.json from S3
    │    └─ Runs Grype → grype-results.json → S3
    │    └─ Returns structured findings list
    │
    ├─ Activity: evaluate_gate
    │    └─ Reads findings from previous activity result
    │    └─ Reads exceptions.json
    │    └─ Returns gate_result (passed: bool, findings: list)
    │
    ├─ Activity: write_metadata          ← writes to BOTH sinks
    │    └─ PostgreSQL: image_record, image_lifecycle_event rows (hot tier)
    │    └─ S3 Parquet: vuln_snapshot, lifecycle_event files (Trino tier)
    │    └─ On gate fail: deregisters AMI, writes gate_failed status, raises
    │
    └─ Activity: update_karpenter_nodeclass
         └─ aws eks update-kubeconfig
         └─ kubectl patch ec2nodeclass
         └─ Writes promoted lifecycle event to both sinks

Trino (Docker, single node)
    └─ Hive connector pointed at S3 bucket
    └─ Catalogs: ami_lake.image_vuln_snapshot, ami_lake.image_lifecycle_event

PostgreSQL (RDS Free Tier)
    └─ Hot operational tier
    └─ image_record, image_lifecycle_event (for Temporal to read current state)
```

The dual-write in `write_metadata` — both PostgreSQL and S3 Parquet — is exactly what Kafka Connect does in production. Temporal activities do it directly for the POC. When you add Kafka in production, you remove the direct S3 write from the activity and let Kafka Connect handle it. The data model doesn't change.

---

## Infrastructure to Stand Up First (Saturday Morning, 3–4 Hours)

Do this before writing any pipeline code. Every piece of the pipeline depends on this infrastructure existing.

### Temporal

The fastest path for a weekend POC is **Temporal Cloud** — their free tier gives you a namespace with no cluster to manage. Sign up at cloud.temporal.io, create a namespace (e.g., `ami-pipeline-poc`), download the TLS certificates, and you're done. The Temporal worker runs locally or on an EC2 instance and connects to Temporal Cloud over mTLS.

If you prefer fully self-hosted, run Temporal via Docker Compose on an EC2 `t3.medium`:

```yaml
# docker-compose.yml (on EC2)
version: "3.8"
services:
  postgresql:
    image: postgres:15
    environment:
      POSTGRES_PASSWORD: temporal
      POSTGRES_USER: temporal
      POSTGRES_DB: temporal
    ports: ["5432:5432"]

  temporal:
    image: temporalio/auto-setup:1.24
    depends_on: [postgresql]
    environment:
      DB: postgresql
      DB_PORT: 5432
      POSTGRES_USER: temporal
      POSTGRES_PWD: temporal
      POSTGRES_SEEDS: postgresql
    ports: ["7233:7233"]

  temporal-ui:
    image: temporalio/ui:2.26
    depends_on: [temporal]
    environment:
      TEMPORAL_ADDRESS: temporal:7233
    ports: ["8080:8080"]
```

```bash
# On EC2
sudo apt-get install docker-compose -y
docker-compose up -d

# Install Temporal CLI locally for triggering workflows
brew install temporal   # or download binary from github.com/temporalio/cli
```

**Definition of done for Temporal:** Browse to `http://your-ec2-ip:8080` and see the Temporal UI. Run `temporal workflow list --namespace default` from your laptop and get an empty list with no errors.

### Trino

Run Trino as a single Docker container on the same EC2 instance or your laptop:

```bash
# Pull and start Trino
docker run -d \
  --name trino \
  -p 8081:8080 \
  -v $(pwd)/trino-config:/etc/trino \
  trinodb/trino:latest
```

Trino needs two config files to connect to S3:

```properties
# trino-config/catalog/ami_lake.properties
connector.name=hive
hive.metastore=file
hive.metastore.catalog.dir=s3://ami-pipeline-poc-sboms/trino-catalog/
hive.s3.aws-access-key=<your-key>
hive.s3.aws-secret-key=<your-secret>
hive.s3.region=us-east-1
hive.non-managed-table-writes-enabled=true
```

```properties
# trino-config/config.properties
coordinator=true
node-scheduler.include-coordinator=true
http-server.http.port=8080
discovery.uri=http://localhost:8080
```

After Trino is running, create the table schemas. These are DDL statements that tell Trino where to find the Parquet files on S3 — no data is moved:

```sql
-- Run in Trino CLI: docker exec -it trino trino
CREATE SCHEMA IF NOT EXISTS ami_lake.pipeline
WITH (location = 's3://ami-pipeline-poc-sboms/lake/');

CREATE TABLE IF NOT EXISTS ami_lake.pipeline.image_vuln_snapshot (
  snapshot_id     VARCHAR,
  build_id        VARCHAR,
  scan_timestamp  TIMESTAMP,
  scanner         VARCHAR,
  cve_id          VARCHAR,
  severity        VARCHAR,
  package_name    VARCHAR,
  package_version VARCHAR,
  fixed_version   VARCHAR,
  state           VARCHAR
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

**Definition of done for Trino:** `docker exec -it trino trino --execute "SHOW SCHEMAS FROM ami_lake;"` returns `pipeline`. The tables exist even though they're empty.

### PostgreSQL (Hot Tier)

Same as before — RDS Free Tier (`db.t3.micro`). Run the schema against it:

```sql
-- Hot tier schema (PostgreSQL only — operational queries)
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

Note: the PostgreSQL hot tier only needs `image_record` and a lightweight event log. The full `image_vuln_snapshot` table (potentially thousands of rows per build) lives in Parquet on S3, queried via Trino. This mirrors the production architecture exactly.

---

## Piece 1: Packer Template + SBOM (Saturday Morning, After Infrastructure)

Identical to the previous POC plan — the Packer template and Syft SBOM generation don't care who orchestrates them. The only change is that Packer is now invoked by a Temporal activity as a subprocess rather than a GitHub Actions step.

**Files:**
```
packer/al2023.pkr.hcl
ansible/harden.yml
scripts/generate-sbom.sh
```

**Packer template** (same as previous plan — HCL2 with `amazon-ebs` source, Ansible provisioner, shell provisioner for Syft):

```hcl
# packer/al2023.pkr.hcl
variable "build_id"    { type = string }
variable "git_sha"     { type = string }
variable "sbom_bucket" { type = string }
variable "aws_region"  { type = string default = "us-east-1" }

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
    environment_vars = ["BUILD_ID=${var.build_id}", "SBOM_BUCKET=${var.sbom_bucket}"]
    script           = "../scripts/generate-sbom.sh"
  }
}
```

**Definition of done:** `packer build -var build_id=test-001 ...` completes from the command line, AMI exists in EC2, `sbom.cdx.json` is in S3.

---

## Piece 2: Temporal Workflow + Activities (Saturday Afternoon + Sunday Morning)

This is the core of the Temporal POC. All pipeline logic lives here. The workflow coordinates five activities in sequence. Each activity is a Python function decorated with `@activity.defn`.

**Files:**
```
worker/
  workflow.py       # AMIPipelineWorkflow definition
  activities.py     # All five activity implementations
  worker.py         # Worker entry point
  parquet_writer.py # S3 Parquet write helper (used by write_metadata activity)
  exceptions.json   # CVE exception list
requirements.txt
```

### Worker Entry Point

```python
# worker/worker.py
import asyncio
from temporalio.client import Client
from temporalio.worker import Worker
from workflow import AMIPipelineWorkflow
from activities import (
    build_ami,
    scan_sbom,
    evaluate_gate,
    write_metadata,
    update_karpenter_nodeclass,
)

async def main():
    client = await Client.connect("localhost:7233")  # or Temporal Cloud endpoint
    worker = Worker(
        client,
        task_queue="ami-pipeline",
        workflows=[AMIPipelineWorkflow],
        activities=[
            build_ami,
            scan_sbom,
            evaluate_gate,
            write_metadata,
            update_karpenter_nodeclass,
        ],
    )
    await worker.run()

if __name__ == "__main__":
    asyncio.run(main())
```

### Workflow Definition

```python
# worker/workflow.py
from datetime import timedelta
from temporalio import workflow
from temporalio.common import RetryPolicy
import uuid

with workflow.unsafe.imports_passed_through():
    from activities import (
        BuildAMIInput, ScanSBOMInput, EvaluateGateInput,
        WriteMetadataInput, UpdateKarpenterInput,
    )

@workflow.defn
class AMIPipelineWorkflow:
    @workflow.run
    async def run(self, os_family: str = "al2023") -> dict:
        build_id = str(uuid.uuid4())

        # Retry policy for expensive, idempotent activities
        standard_retry = RetryPolicy(
            maximum_attempts=3,
            initial_interval=timedelta(seconds=10),
            backoff_coefficient=2.0,
        )

        # No retry for gate — failure is intentional
        no_retry = RetryPolicy(maximum_attempts=1)

        # Step 1: Build AMI (long-running — 20-30 min)
        # Heartbeat timeout: if the activity stops heartbeating for 5 min,
        # Temporal reschedules it. Packer build activity heartbeats every 60s.
        build_result = await workflow.execute_activity(
            build_ami,
            BuildAMIInput(build_id=build_id, os_family=os_family),
            start_to_close_timeout=timedelta(hours=1),
            heartbeat_timeout=timedelta(minutes=5),
            retry_policy=standard_retry,
        )

        # Step 2: Scan SBOM (5-10 min)
        scan_result = await workflow.execute_activity(
            scan_sbom,
            ScanSBOMInput(build_id=build_id),
            start_to_close_timeout=timedelta(minutes=30),
            retry_policy=standard_retry,
        )

        # Step 3: Evaluate gate (seconds)
        gate_result = await workflow.execute_activity(
            evaluate_gate,
            EvaluateGateInput(
                build_id=build_id,
                findings=scan_result["findings"],
            ),
            start_to_close_timeout=timedelta(minutes=5),
            retry_policy=no_retry,
        )

        # Step 4: Write metadata to PostgreSQL + S3 Parquet
        # This activity handles both gate pass AND gate fail paths.
        # On gate fail it deregisters the AMI and raises an ApplicationError
        # which fails the workflow cleanly with the gate_failed status recorded.
        await workflow.execute_activity(
            write_metadata,
            WriteMetadataInput(
                build_id=build_id,
                ami_id=build_result["ami_id"],
                os_family=os_family,
                gate_result=gate_result,
                sbom_s3_uri=build_result["sbom_s3_uri"],
            ),
            start_to_close_timeout=timedelta(minutes=10),
            retry_policy=standard_retry,
        )

        # Step 5: Update Karpenter NodeClass (only reached if gate passed)
        await workflow.execute_activity(
            update_karpenter_nodeclass,
            UpdateKarpenterInput(
                build_id=build_id,
                ami_id=build_result["ami_id"],
                build_date=build_result["build_date"],
            ),
            start_to_close_timeout=timedelta(minutes=10),
            retry_policy=standard_retry,
        )

        return {
            "build_id":    build_id,
            "ami_id":      build_result["ami_id"],
            "gate_passed": gate_result["passed"],
            "cve_counts":  gate_result["counts"],
        }
```

### Activities

```python
# worker/activities.py
import asyncio
import json
import os
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import boto3
import psycopg2
from temporalio import activity
from temporalio.exceptions import ApplicationError

from parquet_writer import write_vuln_snapshot_parquet, write_lifecycle_event_parquet

SBOM_BUCKET  = os.environ["SBOM_BUCKET"]
AWS_REGION   = os.environ.get("AWS_REGION", "us-east-1")
DATABASE_URL  = os.environ["DATABASE_URL"]
EKS_CLUSTER  = os.environ["EKS_CLUSTER_NAME"]

# ── Input dataclasses ──────────────────────────────────────────────────────────

@dataclass
class BuildAMIInput:
    build_id: str
    os_family: str = "al2023"

@dataclass
class ScanSBOMInput:
    build_id: str

@dataclass
class EvaluateGateInput:
    build_id: str
    findings: list

@dataclass
class WriteMetadataInput:
    build_id: str
    ami_id: str
    os_family: str
    gate_result: dict
    sbom_s3_uri: str

@dataclass
class UpdateKarpenterInput:
    build_id: str
    ami_id: str
    build_date: str

# ── Activities ─────────────────────────────────────────────────────────────────

@activity.defn
async def build_ami(input: BuildAMIInput) -> dict:
    """
    Runs Packer to build the AMI. Heartbeats every 60 seconds so Temporal
    knows the activity is alive during the long build.
    """
    git_sha = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()

    env = {
        **os.environ,
        "PACKER_LOG": "0",
    }

    proc = await asyncio.create_subprocess_exec(
        "packer", "build",
        "-var", f"build_id={input.build_id}",
        "-var", f"git_sha={git_sha}",
        "-var", f"sbom_bucket={SBOM_BUCKET}",
        "-var", f"aws_region={AWS_REGION}",
        "-machine-readable",
        "packer/al2023.pkr.hcl",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )

    ami_id = None
    output_lines = []

    while True:
        line = await proc.stdout.readline()
        if not line:
            break
        decoded = line.decode().strip()
        output_lines.append(decoded)

        # Heartbeat while waiting for Packer
        activity.heartbeat(f"Packer running... last line: {decoded[:80]}")

        # Extract AMI ID from Packer machine-readable output
        if "artifact,0,id" in decoded:
            parts = decoded.split(",")
            if len(parts) >= 5:
                ami_id = parts[4].split(":")[-1].strip()

    await proc.wait()

    if proc.returncode != 0:
        raise ApplicationError(
            f"Packer build failed (exit {proc.returncode})",
            non_retryable=False,
        )

    if not ami_id:
        raise ApplicationError("Could not extract AMI ID from Packer output", non_retryable=True)

    build_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    sbom_s3_uri = f"s3://{SBOM_BUCKET}/{input.build_id}/sbom.cdx.json"

    activity.logger.info(f"Packer build complete. AMI: {ami_id}")
    return {"ami_id": ami_id, "build_date": build_date, "sbom_s3_uri": sbom_s3_uri}


@activity.defn
async def scan_sbom(input: ScanSBOMInput) -> dict:
    """
    Downloads the SBOM from S3, runs Grype, returns structured findings.
    """
    s3 = boto3.client("s3", region_name=AWS_REGION)
    sbom_local = "/tmp/sbom.cdx.json"
    results_local = "/tmp/grype-results.json"

    activity.logger.info(f"Downloading SBOM for build {input.build_id}")
    s3.download_file(SBOM_BUCKET, f"{input.build_id}/sbom.cdx.json", sbom_local)

    activity.heartbeat("Running Grype scan...")
    proc = await asyncio.create_subprocess_exec(
        "grype", f"sbom:{sbom_local}",
        "-o", "json",
        "--quiet",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()

    if proc.returncode != 0:
        raise ApplicationError(f"Grype scan failed: {stderr.decode()}", non_retryable=False)

    grype_output = json.loads(stdout.decode())

    # Upload raw results to S3
    with open(results_local, "w") as f:
        json.dump(grype_output, f)
    s3.upload_file(results_local, SBOM_BUCKET, f"{input.build_id}/grype-results.json")

    # Normalize findings into our schema
    findings = []
    for match in grype_output.get("matches", []):
        vuln = match["vulnerability"]
        fix_versions = vuln.get("fix", {}).get("versions", [])
        findings.append({
            "snapshot_id":    str(uuid.uuid4()),
            "cve_id":         vuln.get("id", "UNKNOWN"),
            "severity":       vuln.get("severity", "UNKNOWN").upper(),
            "package_name":   match["artifact"]["name"],
            "package_version": match["artifact"]["version"],
            "fixed_version":  fix_versions[0] if fix_versions else None,
            "has_fix":        len(fix_versions) > 0,
            "state":          "active",
        })

    activity.logger.info(f"Scan complete. {len(findings)} findings.")
    return {"findings": findings}


@activity.defn
async def evaluate_gate(input: EvaluateGateInput) -> dict:
    """
    Reads findings and exception list. Returns gate verdict.
    Non-retryable — a gate failure is a deliberate outcome, not an error.
    """
    with open("worker/exceptions.json") as f:
        exceptions_data = json.load(f)

    today = datetime.now(timezone.utc).date().isoformat()
    active_exceptions = {
        e["cve_id"]
        for e in exceptions_data.get("exceptions", [])
        if e["expires"] >= today
    }

    blocking = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}

    for finding in input.findings:
        sev = finding["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        is_excepted = finding["cve_id"] in active_exceptions
        if is_excepted:
            finding["state"] = "accepted"

        if sev in ("CRITICAL", "HIGH") and finding["has_fix"] and not is_excepted:
            blocking.append(finding)

    gate_passed = len(blocking) == 0
    activity.logger.info(
        f"Gate {'PASSED' if gate_passed else 'FAILED'}. "
        f"Blocking: {len(blocking)}. Counts: {counts}"
    )

    return {
        "passed":   gate_passed,
        "blocking": blocking,
        "counts":   counts,
        "findings": input.findings,  # full list for metadata write
    }


@activity.defn
async def write_metadata(input: WriteMetadataInput) -> None:
    """
    Writes to two sinks simultaneously:
      1. PostgreSQL (hot tier — image_record, lightweight event)
      2. S3 Parquet (Trino tier — image_vuln_snapshot, image_lifecycle_event)

    On gate failure: deregisters the AMI, writes gate_failed status to both
    sinks, then raises ApplicationError to fail the workflow.
    """
    gate = input.gate_result
    status = "staged" if gate["passed"] else "gate_failed"
    scan_ts = datetime.now(timezone.utc)

    # ── 1. PostgreSQL (hot tier) ────────────────────────────────────────────
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO image_record
              (build_id, os_family, ami_id, status, sbom_s3_uri,
               cve_critical, cve_high, cve_medium, cve_low)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (build_id) DO UPDATE
              SET status=EXCLUDED.status, ami_id=EXCLUDED.ami_id,
                  cve_critical=EXCLUDED.cve_critical, cve_high=EXCLUDED.cve_high,
                  cve_medium=EXCLUDED.cve_medium, cve_low=EXCLUDED.cve_low
        """, (
            input.build_id, input.os_family, input.ami_id, status, input.sbom_s3_uri,
            gate["counts"].get("CRITICAL", 0), gate["counts"].get("HIGH", 0),
            gate["counts"].get("MEDIUM", 0),   gate["counts"].get("LOW", 0),
        ))

        event_type = "gate_passed" if gate["passed"] else "gate_failed"
        cur.execute("""
            INSERT INTO image_lifecycle_event_hot
              (build_id, event_type, target_env, initiated_by)
            VALUES (%s, %s, %s, %s)
        """, (input.build_id, event_type, None, "pipeline"))

        conn.commit()
    finally:
        cur.close()
        conn.close()

    # ── 2. S3 Parquet (Trino tier) ─────────────────────────────────────────
    # Write vulnerability snapshot rows as Parquet
    vuln_rows = [
        {
            "snapshot_id":    f["snapshot_id"],
            "build_id":       input.build_id,
            "scan_timestamp": scan_ts,
            "scanner":        "grype",
            "cve_id":         f["cve_id"],
            "severity":       f["severity"],
            "package_name":   f["package_name"],
            "package_version": f["package_version"],
            "fixed_version":  f.get("fixed_version"),
            "state":          f["state"],
        }
        for f in gate["findings"]
    ]
    write_vuln_snapshot_parquet(vuln_rows, input.build_id, SBOM_BUCKET, AWS_REGION)

    # Write lifecycle event row as Parquet
    event_row = {
        "event_id":        str(uuid.uuid4()),
        "build_id":        input.build_id,
        "cloud":           "aws",
        "region":          AWS_REGION,
        "event_type":      event_type,
        "event_timestamp": scan_ts,
        "target_env":      None,
        "target_type":     None,
        "target_id":       None,
        "initiated_by":    "pipeline",
    }
    write_lifecycle_event_parquet(event_row, SBOM_BUCKET, AWS_REGION)

    activity.logger.info(
        f"Metadata written to PostgreSQL and S3 Parquet. "
        f"Status: {status}. Vulns: {len(vuln_rows)}"
    )

    # ── Gate failure: deregister AMI and fail workflow ─────────────────────
    if not gate["passed"]:
        ec2 = boto3.client("ec2", region_name=AWS_REGION)
        ec2.deregister_image(ImageId=input.ami_id)
        activity.logger.warning(f"Gate failed. AMI {input.ami_id} deregistered.")
        raise ApplicationError(
            f"Quality gate failed. "
            f"{len(gate['blocking'])} blocking CVEs. AMI deregistered.",
            non_retryable=True,
        )


@activity.defn
async def update_karpenter_nodeclass(input: UpdateKarpenterInput) -> None:
    """
    Updates Karpenter EC2NodeClass to select the new approved AMI,
    tags the AMI as pipeline:approved=true, pipeline:env=nonprod,
    and writes a promoted lifecycle event to both sinks.
    """
    ec2 = boto3.client("ec2", region_name=AWS_REGION)

    # Tag AMI as approved
    ec2.create_tags(
        Resources=[input.ami_id],
        Tags=[
            {"Key": "pipeline:approved", "Value": "true"},
            {"Key": "pipeline:env",      "Value": "nonprod"},
        ],
    )

    # Update kubeconfig and patch NodeClass
    subprocess.run(
        ["aws", "eks", "update-kubeconfig",
         "--name", EKS_CLUSTER, "--region", AWS_REGION],
        check=True,
    )

    patch = json.dumps({
        "spec": {
            "amiSelectorTerms": [{
                "tags": {
                    "ami:family":        "al2023",
                    "ami:build-date":    input.build_date,
                    "pipeline:approved": "true",
                    "pipeline:env":      "nonprod",
                }
            }]
        }
    })

    subprocess.run(
        ["kubectl", "patch", "ec2nodeclass", "default",
         "--type=merge", f"-p={patch}"],
        check=True,
    )

    # Write promoted event to both sinks
    event_row = {
        "event_id":        str(uuid.uuid4()),
        "build_id":        input.build_id,
        "cloud":           "aws",
        "region":          AWS_REGION,
        "event_type":      "promoted",
        "event_timestamp": datetime.now(timezone.utc),
        "target_env":      "nonprod",
        "target_type":     "eks",
        "target_id":       EKS_CLUSTER,
        "initiated_by":    "pipeline",
    }
    write_lifecycle_event_parquet(event_row, SBOM_BUCKET, AWS_REGION)

    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO image_lifecycle_event_hot
              (build_id, event_type, target_env, target_type, target_id, initiated_by)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (input.build_id, "promoted", "nonprod", "eks", EKS_CLUSTER, "pipeline"))
        conn.commit()
    finally:
        cur.close()
        conn.close()

    activity.logger.info(
        f"Karpenter NodeClass updated. AMI {input.ami_id} approved for nonprod."
    )
```

### Parquet Writer Helper

```python
# worker/parquet_writer.py
"""
Writes rows as Parquet files directly to S3.
Uses pyarrow — no Spark, no Kafka Connect needed for the POC.
In production, Kafka Connect handles this. The S3 path and file layout
are identical so Trino sees the same structure either way.
"""
import io
import uuid
from datetime import datetime

import boto3
import pyarrow as pa
import pyarrow.parquet as pq


def _upload_parquet(table: pa.Table, s3_path: str, bucket: str, region: str):
    buf = io.BytesIO()
    pq.write_table(table, buf)
    buf.seek(0)
    boto3.client("s3", region_name=region).put_object(
        Bucket=bucket,
        Key=s3_path,
        Body=buf.getvalue(),
    )


def write_vuln_snapshot_parquet(rows: list, build_id: str, bucket: str, region: str):
    if not rows:
        return

    schema = pa.schema([
        ("snapshot_id",     pa.string()),
        ("build_id",        pa.string()),
        ("scan_timestamp",  pa.timestamp("us", tz="UTC")),
        ("scanner",         pa.string()),
        ("cve_id",          pa.string()),
        ("severity",        pa.string()),
        ("package_name",    pa.string()),
        ("package_version", pa.string()),
        ("fixed_version",   pa.string()),
        ("state",           pa.string()),
    ])

    table = pa.Table.from_pylist(rows, schema=schema)

    # Partition by severity — matches Trino table definition
    for severity in set(r["severity"] for r in rows):
        severity_rows = [r for r in rows if r["severity"] == severity]
        severity_table = pa.Table.from_pylist(severity_rows, schema=schema)
        filename = f"lake/image_vuln_snapshot/severity={severity}/{build_id}-{uuid.uuid4().hex[:8]}.parquet"
        _upload_parquet(severity_table, filename, bucket, region)


def write_lifecycle_event_parquet(row: dict, bucket: str, region: str):
    schema = pa.schema([
        ("event_id",        pa.string()),
        ("build_id",        pa.string()),
        ("cloud",           pa.string()),
        ("region",          pa.string()),
        ("event_type",      pa.string()),
        ("event_timestamp", pa.timestamp("us", tz="UTC")),
        ("target_env",      pa.string()),
        ("target_type",     pa.string()),
        ("target_id",       pa.string()),
        ("initiated_by",    pa.string()),
    ])

    table = pa.Table.from_pylist([row], schema=schema)
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
    filename = f"lake/image_lifecycle_event/{ts}-{uuid.uuid4().hex[:8]}.parquet"
    _upload_parquet(table, filename, bucket, region)
```

**Definition of done for Piece 2:** Start the worker with `python worker/worker.py`, trigger a workflow run via the Temporal CLI, and watch it execute in the Temporal UI. Every activity should show as completed in the workflow history. A gate failure should produce a `WorkflowFailed` status with the CVE details in the failure message.

```bash
# Trigger a workflow run
temporal workflow start \
  --task-queue ami-pipeline \
  --type AMIPipelineWorkflow \
  --input '"al2023"' \
  --namespace default

# Watch it in the UI or via CLI
temporal workflow list
```

---

## Piece 3: Trino Compliance Queries (Sunday Afternoon, 2 Hours)

After at least one successful workflow run, the Parquet files exist on S3. Now run the compliance queries against Trino. These are production queries — not approximations.

```bash
# Connect to Trino
docker exec -it trino trino --catalog ami_lake --schema pipeline
```

**Tell Trino to reload the S3 partitions (after new Parquet files are written):**

```sql
CALL system.sync_partition_metadata('pipeline', 'image_vuln_snapshot', 'ADD');
CALL system.sync_partition_metadata('pipeline', 'image_lifecycle_event', 'ADD');
```

**What CVEs does the AMI I just built have?**

```sql
SELECT
  cve_id,
  severity,
  package_name,
  package_version,
  fixed_version,
  state
FROM image_vuln_snapshot
WHERE build_id = '<your-build-id>'
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    WHEN 'MEDIUM'   THEN 3
    ELSE 4
  END;
```

**Simulate "what CVEs are running in nonprod right now?" (the February query pattern):**

```sql
SELECT
  v.cve_id,
  v.severity,
  v.package_name,
  v.package_version,
  v.fixed_version,
  e.event_timestamp AS deployed_at,
  e.target_id       AS cluster
FROM image_vuln_snapshot v
JOIN image_lifecycle_event e ON v.build_id = e.build_id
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
```

**Full pipeline event log:**

```sql
SELECT
  build_id,
  event_type,
  event_timestamp,
  target_env,
  target_type,
  target_id
FROM image_lifecycle_event
ORDER BY event_timestamp DESC;
```

**CVE count summary across all builds:**

```sql
SELECT
  severity,
  COUNT(DISTINCT cve_id) AS unique_cves,
  COUNT(*)               AS total_findings
FROM image_vuln_snapshot
GROUP BY severity
ORDER BY
  CASE severity
    WHEN 'CRITICAL' THEN 1
    WHEN 'HIGH'     THEN 2
    ELSE 3
  END;
```

**Definition of done:** All queries return real data from real Packer builds. The "what CVEs are in nonprod" query returns CVEs associated with the promoted lifecycle event from your workflow run.

---

## Suggested Weekend Schedule

**Saturday morning (3–4 hours) — Infrastructure only:**
Temporal (Docker Compose on EC2 or Temporal Cloud signup), Trino (Docker), RDS PostgreSQL, S3 bucket, Trino DDL. Do not write pipeline code yet. Finish when all three services are reachable and the Trino tables exist.

**Saturday midday (1–2 hours) — Packer template:**
Build the Packer template and verify it runs from the command line. Get one successful AMI build with SBOM in S3. Don't touch Temporal yet.

**Saturday afternoon (3–4 hours) — Temporal worker skeleton:**
Write `worker.py`, `workflow.py`, and stub versions of all five activities (activities that just log and return hardcoded values). Get the workflow executing end-to-end in Temporal with stubs. This proves your Temporal setup works before you add real logic.

**Saturday evening (2–3 hours) — Real activity implementations:**
Fill in `build_ami` and `scan_sbom` with real subprocess calls. Trigger a real workflow run and watch Packer execute inside a Temporal activity. Confirm SBOM lands in S3.

**Sunday morning (3–4 hours) — Gate, metadata, Karpenter:**
Implement `evaluate_gate`, `write_metadata` (both sinks), and `update_karpenter_nodeclass`. Wire up `parquet_writer.py`. Trigger a full workflow run and confirm PostgreSQL and S3 Parquet both have data.

**Sunday afternoon (2 hours) — Trino queries:**
Sync Trino partitions, run all five compliance queries, confirm they return real data. Screenshot results. Run a second workflow with a forced gate failure (temporarily lower the threshold) to confirm the failure path works and the AMI gets deregistered.

**Sunday evening (optional):**
Clean up any rough edges. Write a one-paragraph summary of what the POC proved. Commit everything.

---

## Repo Structure

```
ami-pipeline-poc/
├── packer/
│   └── al2023.pkr.hcl
├── ansible/
│   ├── harden.yml
│   └── roles/hardening/tasks/main.yml
├── scripts/
│   └── generate-sbom.sh
├── worker/
│   ├── workflow.py
│   ├── activities.py
│   ├── worker.py
│   ├── parquet_writer.py
│   └── exceptions.json
├── infra/
│   ├── docker-compose.yml      # Temporal + UI
│   ├── trino-config/
│   │   ├── config.properties
│   │   └── catalog/
│   │       └── ami_lake.properties
│   └── schema.sql              # PostgreSQL hot tier
├── requirements.txt
└── README.md
```

---

## Environment Variables for the Worker

```bash
export SBOM_BUCKET="ami-pipeline-poc-sboms"
export AWS_REGION="us-east-1"
export DATABASE_URL="postgres://user:pass@your-rds-host:5432/ami_pipeline_poc"
export EKS_CLUSTER_NAME="your-cluster-name"
export TEMPORAL_ADDRESS="localhost:7233"  # or cloud.temporal.io:7233 + certs
```

---

## Python Dependencies

```
# requirements.txt
temporalio>=1.6.0
boto3>=1.34
psycopg2-binary>=2.9
pyarrow>=15.0
```

---

## What This POC Intentionally Leaves Rough

**No Kafka.** The `parquet_writer.py` helper writes directly to S3 from inside the Temporal activity. In production, Kafka Connect handles the S3 Parquet sink. The file layout and schema are identical — adding Kafka is purely additive, the Trino queries don't change.

**No Vault.** `exceptions.json` is a flat file. The gate activity already reads from a file path — swapping in a Vault read is a one-function change.

**No multi-cloud.** The `cloud` and `region` fields are already in every Parquet row, hardcoded to `aws` and `us-east-1`. Multi-cloud is additive Packer source blocks and additional Trino catalogs.

**No CIS benchmarking.** OpenSCAP belongs in the real Phase 2.

**No soak validation.** The workflow ends at nonprod promotion. Soak is a timer-based Temporal workflow that's straightforward to add as a next step.

**Temporal worker runs locally or on one EC2.** Production runs the worker on Kubernetes (same code, different deployment). The workflow definition doesn't change.

---

*The POC is done when you can start a Temporal workflow, watch it execute in the UI, and then run a Trino query that answers "what CVEs are running in my nonprod cluster right now?" from real Parquet data on S3. That's the full production query path proven end to end.*
