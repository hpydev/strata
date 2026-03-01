# EKS AMI SBOM Collection Pipeline — Design

## Summary

New binary `strata-sbom` under `cmd/strata-sbom/` that discovers all EKS-optimized AMIs in an AWS region, launches EC2 instances from each, generates SBOMs via syft, uploads them to S3, and terminates the instances. Temporal orchestrates the pipeline with 3-instance concurrency.

## Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Binary location | `cmd/strata-sbom/` | Separate binary like strata-review, shares go.mod |
| Remote execution | SSM Session Manager | No SSH keys, security groups, or open ports needed |
| Process model | Single process | CLI starts workers + submits workflow + waits for completion |
| SBOM storage | S3 (instance uploads directly) | Consistent with existing strata patterns, avoids SSM 24KB limit |
| Workflow structure | Root + child workflows | Per-AMI workflow histories, individual retry, best observability |

## CLI

```
strata-sbom run --region us-west-2 --lookback 17520h --workers 3 --log-level debug
strata-sbom list-amis --region us-west-2 --lookback 17520h
strata-sbom run --region us-west-2 --dry-run
```

### Flags for `run`

| Flag | Default | Required | Description |
|---|---|---|---|
| `--region` | us-east-1 | no | AWS region |
| `--lookback` | 8760h | no | How far back to search for AMIs |
| `--instance-type` | t3.medium | no | EC2 instance type |
| `--subnet-id` | — | yes | Subnet for instances (needs internet or SSM VPC endpoint) |
| `--iam-instance-profile` | — | yes | IAM profile with SSM + S3 permissions |
| `--workers` | 3 | no | Number of concurrent instances |
| `--temporal-host` | localhost:7233 | no | Temporal server address |
| `--s3-bucket` | SBOM_BUCKET env | no | S3 bucket for SBOMs |
| `--log-level` | info | no | debug, info, warn, error |
| `--dry-run` | false | no | Discover AMIs only |
| `--resume` | — | no | Resume prior workflow by ID |

## File Layout

```
cmd/strata-sbom/
├── main.go           # cobra root command, .env loading, version flag
├── run.go            # 'run' subcommand: start workers + submit + wait
├── list.go           # 'list-amis' subcommand: discovery only
├── config.go         # Config struct + flag binding
├── workflow.go       # Root + child workflow definitions
├── activities.go     # Activities struct + all activity methods
├── models.go         # Input/output types
├── version.go        # Version constants
└── activities_test.go
```

## Workflows

### Root: `EKSAMISBOMPipelineWorkflow`

- Input: `PipelineInput{Region, AMIIDs, InstanceType, SubnetID, IAMProfile, S3Bucket}`
- Calls `DiscoverAMIs` activity to get AMI list
- Fans out child workflows per AMI using `workflow.NewSemaphore(ctx, N)` where N = worker count
- Aggregates results into `PipelineSummary`

### Child: `AMISBOMWorkflow`

- Input: `AMIWorkflowInput{AMIID, Region, InstanceType, SubnetID, IAMProfile, S3Bucket}`
- Sequence: `LaunchInstance` → `WaitForReady` → `GenerateSBOM` → `TerminateInstance`
- Deferred cleanup: always terminates instance even on failure/cancellation

## Activities

All activities are methods on an `Activities` struct initialized with EC2, SSM, and S3 clients.

### `DiscoverAMIs`

- `DescribeImages` with owner `602401143452`, name filter `amazon-eks-node-*`, state `available`
- Client-side filter by `CreationDate` within lookback window
- Timeout: 2 min, retries: 3

### `LaunchInstance`

- `RunInstances` with IAM instance profile, tags (`eks-sbom-pipeline=true`, `ami-id={id}`)
- No key pair or security group needed (SSM)
- Timeout: 2 min, retries: 3

### `WaitForReady`

- Poll `DescribeInstanceStatus` until system + instance checks pass
- Then poll `ssm:DescribeInstanceInformation` until instance appears as `Online`
- Heartbeat every 15s
- Timeout: 10 min, retries: 1

### `GenerateSBOM`

- `ssm:SendCommand` with document `AWS-RunShellScript`:
  ```bash
  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
  sudo syft / -o syft-json=/tmp/sbom.json
  aws s3 cp /tmp/sbom.json s3://{bucket}/eks-sboms/{ami-id}/sbom.json
  ```
- Poll `GetCommandInvocation` until complete
- Verify S3 object exists via `HeadObject`
- Heartbeat every 30s
- Timeout: 20 min, retries: 2

### `TerminateInstance`

- `TerminateInstances`
- Timeout: 5 min, retries: 5 (critical for cleanup)

## Concurrency

Root workflow semaphore limits to N concurrent child workflows (default 3). Each child occupies one slot from `LaunchInstance` through `TerminateInstance`, then releases.

```
Slot 1: [ami-aaa: launch → wait → sbom → terminate]
Slot 2: [ami-bbb: launch → wait → sbom → terminate]
Slot 3: [ami-ccc: launch → wait → sbom → terminate]
Slot 1:              [ami-ddd: launch → wait → sbom → terminate]
```

Task queue: `eks-sbom-pipeline` (separate from existing `ami-pipeline`).

## Error Handling

### Non-Retryable Errors (skip AMI)

- `InvalidAMIID.NotFound` — AMI deregistered
- `InsufficientInstanceCapacity` — skip with warning

### Non-Retryable Errors (abort pipeline)

- `AuthFailure` / `UnauthorizedOperation` — IAM issue
- `InvalidKeyPair.NotFound` — misconfiguration (shouldn't happen with SSM)

### Instance Cleanup

Deferred `TerminateInstance` in child workflow ensures no orphans:

```go
var instanceID string
defer func() {
    if instanceID != "" {
        workflow.ExecuteActivity(cleanupCtx, a.TerminateInstance, TerminateInput{instanceID, region})
    }
}()
```

Emergency cleanup: `aws ec2 terminate-instances --instance-ids $(aws ec2 describe-instances --filters Name=tag:eks-sbom-pipeline,Values=true Name=instance-state-name,Values=running --query 'Reservations[*].Instances[*].InstanceId' --output text)`

## IAM Requirements

### Caller (strata-sbom process)

Existing EC2 permissions plus:
- `ssm:SendCommand`
- `ssm:GetCommandInvocation`
- `ssm:DescribeInstanceInformation`

### Instance Profile

- `AmazonSSMManagedInstanceCore` (managed policy)
- `s3:PutObject` on `arn:aws:s3:::{bucket}/eks-sboms/*`

## S3 Key Structure

```
{bucket}/eks-sboms/{ami-id}/sbom.json
{bucket}/eks-sboms/runs/{run-id}/summary.json
```

## Infrastructure

Uses existing Docker Compose stack (Temporal + PostgreSQL). No new containers needed. The SBOM pipeline only requires Temporal — no PostgreSQL or Trino interaction.

## Build Integration

Taskfile additions:
```yaml
sbom:build     # go build -o dist/strata-sbom ./cmd/strata-sbom/
sbom:test      # go test ./cmd/strata-sbom/...
sbom:docker    # docker build from docker/sbom.Dockerfile
```

Versioning: `strata-sbom/vX.Y.Z` git tags, same pattern as worker and review.
