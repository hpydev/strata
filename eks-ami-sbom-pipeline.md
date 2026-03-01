# EKS AMI SBOM Pipeline — Design Document

## Overview

This document describes the architecture and implementation plan for a command-line tool that:

1. Discovers all EKS-optimized AMIs published in a target AWS region over the last 2 years
2. Launches EC2 instances from those AMIs in parallel (3 workers × 3 instances concurrently)
3. Generates a Software Bill of Materials (SBOM) from each running instance
4. Downloads the SBOM to the local machine
5. Terminates the instance after collection

Temporal.io is used as the workflow orchestration engine to coordinate parallel workers, manage retries, handle failures gracefully, and provide full observability into every stage of the pipeline.

---

## Goals & Non-Goals

### Goals

- Fully automated, idempotent pipeline driven from a single CLI command
- Parallelism: 3 Temporal workers, each handling 1 instance at a time (3 concurrent instances max)
- Rich structured logging at every stage with request/response tracing
- Safe cleanup — no orphaned EC2 instances even on failure
- Outputs one SBOM file per AMI, saved locally in a structured directory

### Non-Goals

- SBOM analysis or vulnerability enrichment (out of scope; a separate pipeline concern)
- Multi-region parallelism (single region per invocation)
- Long-running persistent infrastructure (workers are ephemeral, launched alongside the CLI)

---

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  Local Machine                                                       │
│                                                                     │
│  ┌──────────────┐     ┌───────────────────────────────────────────┐ │
│  │  CLI Entry   │────▶│  Temporal Client                          │ │
│  │  (main.go)   │     │  - Submits root workflow                  │ │
│  └──────────────┘     │  - Polls for completion                   │ │
│                       └───────────────────┬───────────────────────┘ │
│                                           │                         │
│  ┌────────────────────────────────────────▼───────────────────────┐ │
│  │  Temporal Worker Pool (3 workers, same process or separate)    │ │
│  │                                                                │ │
│  │  Worker 1          Worker 2          Worker 3                  │ │
│  │  └─ Activity:      └─ Activity:      └─ Activity:              │ │
│  │     LaunchInstance    LaunchInstance    LaunchInstance          │ │
│  │     WaitForReady      WaitForReady      WaitForReady            │ │
│  │     GenerateSBOM      GenerateSBOM      GenerateSBOM            │ │
│  │     DownloadSBOM      DownloadSBOM      DownloadSBOM            │ │
│  │     TerminateInstance TerminateInstance TerminateInstance       │ │
│  └────────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌───────────────────────────────────────────────────────────────┐  │
│  │  Output Directory: ~/.eks-sbom-pipeline/sboms/                │  │
│  │  └─ {ami-id}/sbom.json                                        │  │
│  └───────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│  AWS (Target Region)                                                │
│  - EC2 instances launched per AMI (max 3 concurrently)             │
│  - Terminated immediately after SBOM download                      │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│  Temporal Server (local via Docker or managed)                      │
│  - Stores workflow state, activity history, retries                 │
│  - Web UI for real-time debugging at localhost:8233                 │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Technology Stack

| Component | Technology | Rationale |
|---|---|---|
| Language | Go | Native AWS SDK, strong Temporal SDK, fast startup |
| Orchestration | Temporal.io | Durable workflows, retry semantics, worker concurrency controls |
| AWS SDK | `aws-sdk-go-v2` | First-party, well-maintained |
| SBOM Generation | `syft` (Anchore) | Industry standard, runs as a binary on the remote instance |
| SSH/Remote exec | `golang.org/x/crypto/ssh` | Pure Go, no shell dependency |
| Logging | `zap` (Uber) | Structured JSON logging, DEBUG/INFO/WARN/ERROR levels |
| CLI | `cobra` | Standard Go CLI framework |
| Config | `viper` | Env vars + config file support |

---

## Project Structure

```
eks-ami-sbom/
├── cmd/
│   └── root.go                  # CLI entrypoint (cobra)
├── internal/
│   ├── aws/
│   │   ├── ami.go               # EKS AMI discovery
│   │   ├── ec2.go               # Launch, wait, terminate EC2
│   │   └── ssm.go               # SSM session helper (alternative to SSH)
│   ├── sbom/
│   │   ├── generate.go          # Remote syft execution
│   │   └── download.go          # SCP/SSM download to local disk
│   ├── workflows/
│   │   ├── pipeline.go          # Root workflow: fan-out over AMI list
│   │   └── ami_workflow.go      # Per-AMI child workflow
│   ├── activities/
│   │   ├── launch.go            # LaunchInstance activity
│   │   ├── wait.go              # WaitForInstanceReady activity
│   │   ├── sbom.go              # GenerateSBOM activity
│   │   ├── download.go          # DownloadSBOM activity
│   │   └── terminate.go         # TerminateInstance activity
│   ├── worker/
│   │   └── worker.go            # Worker registration and startup
│   └── logger/
│       └── logger.go            # Zap logger setup
├── config/
│   └── config.go                # Config struct + viper binding
├── main.go
└── go.mod
```

---

## Workflow Design

### Root Workflow: `EKSAMISBOMPipelineWorkflow`

The root workflow is responsible for:

1. Accepting the list of AMI IDs as input (passed from the CLI after discovery)
2. Fanning out child workflows — one per AMI — using `workflow.ExecuteChildWorkflow`
3. Enforcing the **3-instance concurrency limit** using a semaphore pattern (buffered channel / activity semaphore)
4. Aggregating results and writing a final summary

```go
// Concurrency: use a semaphore of size 3
sem := workflow.NewSemaphore(ctx, 3)

var futures []workflow.Future
for _, amiID := range amiIDs {
    if err := sem.Acquire(ctx, 1); err != nil {
        return err
    }
    f := workflow.ExecuteChildWorkflow(ctx, AMIWorkflow, AMIWorkflowInput{
        AMIID:     amiID,
        Region:    params.Region,
        OutputDir: params.OutputDir,
    })
    futures = append(futures, f)
    workflow.Go(ctx, func(ctx workflow.Context) {
        f.Get(ctx, nil)
        sem.Release(1)
    })
}

// Wait for all
for _, f := range futures {
    _ = f.Get(ctx, nil)
}
```

### Child Workflow: `AMIWorkflow`

Each child workflow handles the full lifecycle for a single AMI:

```
LaunchInstance → WaitForInstanceReady → GenerateSBOM → DownloadSBOM → TerminateInstance
```

Every step is a distinct Temporal activity with its own retry policy, timeout, and heartbeat. The instance is **always terminated** via a deferred cleanup activity registered with `workflow.Go` before the main sequence begins — ensuring no orphans even if the workflow is cancelled.

---

## Activity Specifications

### `LaunchInstance`

- **Input:** AMI ID, region, instance type (default: `t3.medium`), key pair name, security group, subnet ID
- **Output:** Instance ID, public DNS/IP
- **Retry policy:** 3 attempts, 10s initial interval, backoff 2×
- **Timeout:** 2 minutes
- **Debug logging:** Logs full `RunInstancesInput` and `RunInstancesOutput` as structured JSON

### `WaitForInstanceReady`

- **Input:** Instance ID, region
- **Output:** Public IP, SSH readiness confirmation
- **Mechanism:** Polls `DescribeInstanceStatus` until `ok/ok` system + instance checks pass; also verifies TCP port 22 is open
- **Heartbeat:** Every 15 seconds (Temporal requires heartbeats for long-running activities)
- **Timeout:** 10 minutes
- **Debug logging:** Logs each polling iteration with status and elapsed time

### `GenerateSBOM`

- **Input:** Instance IP, SSH key path, AMI ID
- **Output:** Remote path where SBOM was written (e.g., `/tmp/sbom-{amiID}.json`)
- **Mechanism:**
  1. SSH into the instance
  2. Install `syft` if not present: `curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin`
  3. Run: `syft / -o syft-json=/tmp/sbom-{amiID}.json`
- **Timeout:** 15 minutes (syft scanning a full root filesystem can take several minutes)
- **Heartbeat:** Every 30 seconds
- **Debug logging:** Streams remote stdout/stderr to local logger in real-time via SSH channel

### `DownloadSBOM`

- **Input:** Instance IP, SSH key path, remote SBOM path, local output directory
- **Output:** Local file path
- **Mechanism:** SCP via `golang.org/x/crypto/ssh` — streams file bytes over SSH directly to local disk
- **Timeout:** 5 minutes
- **Debug logging:** Logs byte count, transfer rate, and final local path

### `TerminateInstance`

- **Input:** Instance ID, region
- **Output:** Termination confirmation
- **Retry policy:** 5 attempts with exponential backoff (critical for cleanup)
- **Timeout:** 5 minutes
- **Debug logging:** Logs termination request and confirmation with instance state transitions

---

## Concurrency Model

```
Time ──────────────────────────────────────────────────────────────▶

Slot 1: [ami-aaa: launch → wait → sbom → download → terminate]
Slot 2: [ami-bbb: launch → wait → sbom → download → terminate]
Slot 3: [ami-ccc: launch → wait → sbom → download → terminate]
         ↑ slot freed ↑
Slot 1:             [ami-ddd: launch → wait → sbom → download → terminate]
         ...
```

- Temporal workers pick up activity tasks from the task queue. With 3 workers each configured to run 1 activity at a time (`MaxConcurrentActivityExecutionSize: 1`), the system naturally limits to 3 concurrent in-flight instances.
- The workflow-level semaphore prevents more than 3 child workflows from advancing past `LaunchInstance` simultaneously — providing a second guard rail.

---

## CLI Design

### Commands

```
eks-ami-sbom [flags]
eks-ami-sbom run [flags]       # Main pipeline command
eks-ami-sbom list-amis [flags] # Discovery only, no instances launched
eks-ami-sbom worker [flags]    # Start worker process separately
```

### Flags for `run`

```
--region           AWS region (default: us-east-1)
--lookback         Duration to look back for AMIs (default: 8760h = 1 year; set 17520h for 2 years)
--output-dir       Local directory to save SBOMs (default: ~/.eks-sbom-pipeline/sboms)
--instance-type    EC2 instance type (default: t3.medium)
--key-pair         EC2 key pair name for SSH access (required)
--key-path         Local path to private key file (required)
--security-group   Security group ID allowing inbound SSH (required)
--subnet-id        Subnet to launch instances in (required)
--workers          Number of Temporal workers (default: 3)
--temporal-host    Temporal server address (default: localhost:7233)
--log-level        Log level: debug, info, warn, error (default: info)
--dry-run          Discover and log AMIs without launching anything
--resume           Resume a previously started pipeline run (uses workflow ID from prior run)
```

### Example Usage

```bash
# Start Temporal locally (one-time setup)
docker run --rm -p 7233:7233 -p 8233:8233 temporalio/auto-setup:latest

# Run the pipeline
eks-ami-sbom run \
  --region us-west-2 \
  --lookback 17520h \
  --key-pair my-eks-key \
  --key-path ~/.ssh/my-eks-key.pem \
  --security-group sg-0abc123 \
  --subnet-id subnet-0def456 \
  --output-dir ~/sboms/eks-2024 \
  --log-level debug

# Dry run: just see what AMIs would be processed
eks-ami-sbom run --region us-west-2 --lookback 17520h --dry-run
```

---

## EKS AMI Discovery

EKS-optimized AMIs are published by AWS under specific SSM parameter paths or discoverable via EC2 `DescribeImages` with owner and name filters.

```go
// Owner: 602401143452 is Amazon's official EKS AMI account (all regions)
input := &ec2.DescribeImagesInput{
    Owners: []string{"602401143452"},
    Filters: []types.Filter{
        {Name: aws.String("name"), Values: []string{"amazon-eks-node-*"}},
        {Name: aws.String("state"), Values: []string{"available"}},
    },
}

// Filter client-side by CreationDate within the last 2 years
cutoff := time.Now().UTC().AddDate(-2, 0, 0)
for _, image := range output.Images {
    created, _ := time.Parse(time.RFC3339, aws.ToString(image.CreationDate))
    if created.After(cutoff) {
        results = append(results, image)
    }
}
```

> **Note:** Depending on region and how frequently EKS releases updates, this may return 50–200+ AMIs. The `--dry-run` flag is recommended on first pass to review the list before incurring EC2 costs.

---

## Output Structure

```
{output-dir}/
├── pipeline-run-{timestamp}.log     # Full structured log for this run
├── summary.json                     # Pipeline results: success/fail per AMI
└── sboms/
    ├── ami-0abc1234567890000/
    │   └── sbom.json
    ├── ami-0abc1234567890001/
    │   └── sbom.json
    └── ...
```

### `summary.json` Schema

```json
{
  "run_id": "eks-sbom-2024-11-01T10:00:00Z",
  "region": "us-west-2",
  "started_at": "2024-11-01T10:00:00Z",
  "completed_at": "2024-11-01T14:32:10Z",
  "total_amis": 87,
  "succeeded": 85,
  "failed": 2,
  "results": [
    {
      "ami_id": "ami-0abc1234567890000",
      "status": "success",
      "sbom_path": "/home/user/sboms/eks-2024/sboms/ami-0abc1234567890000/sbom.json",
      "instance_id": "i-0deadbeef1234567",
      "duration_seconds": 423
    },
    {
      "ami_id": "ami-0abc1234567890001",
      "status": "failed",
      "error": "activity DownloadSBOM: connection reset after 3 retries",
      "instance_id": "i-0deadbeef7654321",
      "duration_seconds": 901
    }
  ]
}
```

---

## Debugging & Observability

### Structured Logging

Every activity logs at `DEBUG` level with full context:

```json
{"level":"debug","ts":"2024-11-01T10:05:23Z","activity":"LaunchInstance","ami_id":"ami-0abc123","region":"us-west-2","instance_type":"t3.medium","msg":"launching instance","request":{"ImageId":"ami-0abc123",...}}
{"level":"debug","ts":"2024-11-01T10:05:25Z","activity":"LaunchInstance","ami_id":"ami-0abc123","instance_id":"i-0deadbeef","msg":"instance launched successfully","state":"pending"}
{"level":"debug","ts":"2024-11-01T10:07:41Z","activity":"WaitForInstanceReady","ami_id":"ami-0abc123","instance_id":"i-0deadbeef","elapsed_s":136,"system_status":"ok","instance_status":"ok","msg":"instance ready"}
```

Fields always present on every log line:

| Field | Description |
|---|---|
| `activity` | Which activity is executing |
| `workflow_id` | Temporal workflow ID |
| `run_id` | Temporal run ID |
| `ami_id` | The AMI being processed |
| `instance_id` | EC2 instance ID (once available) |
| `worker_id` | Which worker is handling this task |

### Temporal Web UI

With the local Temporal server running, navigate to `http://localhost:8233` to:

- View all workflow executions and their status
- Drill into individual activity histories with input/output payloads
- See retry attempts and failure reasons
- Manually terminate stuck workflows
- Query workflow state via search attributes

### Activity Heartbeats

Long-running activities (`WaitForInstanceReady`, `GenerateSBOM`) emit heartbeats every 15–30 seconds with progress details:

```go
activity.RecordHeartbeat(ctx, HeartbeatDetails{
    Stage:      "scanning_filesystem",
    PercentDone: 67,
    BytesScanned: 4_200_000_000,
    ElapsedSeconds: 182,
})
```

This allows Temporal to detect and restart stuck activities, and allows the worker to resume from a checkpoint on restart rather than restarting from scratch.

### Debug Mode: `--log-level debug`

In debug mode, the following additional information is logged:

- Full AWS API request and response bodies for every call
- SSH command stdout and stderr streamed line-by-line in real-time
- SCP byte transfer progress every 10 MB
- Temporal activity task heartbeat acknowledgements
- Semaphore acquire/release events in the root workflow

---

## Error Handling & Retry Strategy

| Activity | Max Attempts | Initial Interval | Backoff | Schedule-to-Close |
|---|---|---|---|---|
| LaunchInstance | 3 | 10s | 2× | 2 min |
| WaitForInstanceReady | 1 (heartbeat-based) | — | — | 10 min |
| GenerateSBOM | 2 | 30s | 1.5× | 20 min |
| DownloadSBOM | 3 | 15s | 2× | 10 min |
| TerminateInstance | 5 | 10s | 2× | 10 min |

### Instance Cleanup Guarantee

A deferred compensation activity is registered at the start of every `AMIWorkflow` child workflow:

```go
var instanceID string
defer func() {
    if instanceID != "" {
        // This runs even if the workflow panics or is cancelled
        workflow.ExecuteActivity(cleanupCtx, activities.TerminateInstance, instanceID, params.Region).Get(cleanupCtx, nil)
    }
}()
```

This ensures EC2 instances are always terminated, preventing runaway costs even when SBOMs fail to generate or download.

### Non-Retryable Errors

Certain errors are marked non-retryable to fail fast:

- `InvalidAMIID.NotFound` — AMI no longer exists, skip it
- `InvalidKeyPair.NotFound` — misconfiguration, abort entire pipeline
- `AuthFailure` — IAM permissions issue, abort entire pipeline
- `InsufficientInstanceCapacity` — emit warning and skip this AMI, continue

---

## IAM Requirements

The AWS credentials used must have the following permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeImages",
        "ec2:RunInstances",
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceStatus",
        "ec2:TerminateInstances",
        "ec2:CreateTags"
      ],
      "Resource": "*"
    }
  ]
}
```

> EC2 instances are tagged with `eks-sbom-pipeline=true` and `ami-id={ami-id}` to allow cost tracking and emergency cleanup via `aws ec2 describe-instances --filters Name=tag:eks-sbom-pipeline,Values=true`.

---

## Prerequisites & Setup

### Local Dependencies

```bash
# Temporal server (Docker)
docker pull temporalio/auto-setup:latest

# Go 1.21+
go version

# AWS credentials configured
aws sts get-caller-identity
```

### Build & Run

```bash
# Clone and build
git clone https://github.com/your-org/eks-ami-sbom
cd eks-ami-sbom
go build -o eks-ami-sbom ./main.go

# Start Temporal
docker run -d --rm \
  -p 7233:7233 -p 8233:8233 \
  --name temporal \
  temporalio/auto-setup:latest

# Run pipeline
./eks-ami-sbom run \
  --region us-west-2 \
  --lookback 17520h \
  --key-pair my-key \
  --key-path ~/.ssh/my-key.pem \
  --security-group sg-0abc123 \
  --subnet-id subnet-0def456 \
  --log-level debug
```

---

## Cost Considerations

- `t3.medium` in `us-west-2` costs approximately **$0.0416/hr**
- With 3 concurrent instances and ~8 minutes average per AMI lifecycle:
  - Effective cost per AMI: **~$0.017**
  - 100 AMIs ≈ **~$1.70** in EC2 costs
- Syft scans the full root filesystem — ensure instances are terminated promptly by keeping activity timeouts tight
- Use `--dry-run` to count AMIs before committing to a full run
- Tag-based cleanup command for emergency recovery: `aws ec2 terminate-instances --instance-ids $(aws ec2 describe-instances --filters Name=tag:eks-sbom-pipeline,Values=true Name=instance-state-name,Values=running --query 'Reservations[*].Instances[*].InstanceId' --output text)`

---

## Future Enhancements

- **SSM Session Manager** instead of SSH — eliminates need for open port 22 and key pair management
- **S3 upload** — stream SBOMs directly to an S3 bucket rather than local disk
- **Grype integration** — pipe each SBOM through Grype immediately after download for inline vulnerability scanning
- **Resume from checkpoint** — skip AMIs that already have a local SBOM file in the output directory
- **Multi-region mode** — fan out the root workflow across multiple regions simultaneously
- **Slack/PagerDuty notifications** — post pipeline summary on completion or alert on high failure rates
