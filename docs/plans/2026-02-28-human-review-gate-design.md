# Human-in-the-Loop Quality Gate Review

**Date:** 2026-02-28
**Status:** Approved

## Overview

When the quality gate fails (blocking HIGH/CRITICAL CVEs with available fixes), instead of immediately terminating the workflow, the pipeline pauses and waits for a human reviewer to accept the risk or reject the AMI. This uses Temporal's signal+selector pattern — the workflow stays open for up to 24 hours while the reviewer decides via `temporal workflow signal`.

## Workflow Control Flow

Gate pass is unchanged. Gate failure enters a signal wait:

```
BuildAMI → ScanSBOM → EvaluateGate
                            │
                     ┌──────┴──────┐
                     │ gate passed │──→ WriteMetadata("staged") → UpdateKarpenter
                     └─────────────┘
                     ┌──────┴──────┐
                     │ gate failed │──→ Wait for signal (24h timeout)
                     └─────────────┘
                            │
               ┌────────────┼────────────┐
               │            │            │
          "accept"      "reject"     timeout
               │            │            │
               ▼            ▼            ▼
    WriteMetadata     WriteMetadata   WriteMetadata
   ("risk_accepted")  ("rejected")   ("review_timeout")
               │
    PersistExceptions (if any have Persist=true)
               │
    UpdateKarpenter
```

Three terminal outcomes from review: accept (promote AMI), reject (terminate), timeout (terminate). WriteMetadata always runs for audit trail.

## Signal Design

### `review-accept` signal

```go
type ReviewAcceptSignal struct {
    Reviewer   string            // who approved
    Exceptions []ReviewException // per-CVE decisions
}

type ReviewException struct {
    CVEID   string // e.g., "CVE-2024-1234"
    Reason  string // free text justification
    Expires string // "2026-06-01" or "" for one-time
    Persist bool   // true = append to exceptions.json, false = this run only
}
```

### `review-reject` signal

```go
type ReviewRejectSignal struct {
    Reviewer string // who rejected
    Reason   string // why
}
```

### `review-status` query

A query handler returns the current review state so operators can check progress:

```bash
temporal workflow query --workflow-id ami-pipeline-xxx --type review-status
```

Returns:

```go
type ReviewStatus struct {
    Status       string    // "awaiting_review", "accepted", "rejected", "timeout"
    BlockingCVEs int       // count of blocking CVEs
    WaitingSince time.Time // when the review wait started
}
```

### CLI Usage

```bash
# Accept with exceptions (per-CVE persist choice)
temporal workflow signal --workflow-id ami-pipeline-xxx \
  --name review-accept \
  --input '{"reviewer":"alan","exceptions":[{"cveId":"CVE-2024-1234","reason":"Not reachable","expires":"2026-06-01","persist":true}]}'

# Reject
temporal workflow signal --workflow-id ami-pipeline-xxx \
  --name review-reject \
  --input '{"reviewer":"alan","reason":"Too many critical CVEs, rebuild with updated base"}'

# Check status
temporal workflow query --workflow-id ami-pipeline-xxx --type review-status
```

## Metadata & AMI Tags

### Status Values

| Outcome | Status | AMI Tags | Lifecycle Event |
|---------|--------|----------|-----------------|
| Gate pass | `staged` (unchanged) | `pipeline:approved=true` | `gate_passed` |
| Accept risk | `risk_accepted` | `pipeline:approved=true`, `pipeline:risk-accepted-by=<reviewer>` | `risk_accepted` |
| Reject | `rejected` | `pipeline:status=rejected`, `pipeline:rejected-by=<reviewer>` | `rejected` |
| Timeout | `review_timeout` | `pipeline:status=review_timeout` | `review_timeout` |

### Exception Persistence

When `Persist: true` on a ReviewException:
- A `PersistExceptions` activity appends entries to `exceptions.json`
- Runs after WriteMetadata on the accept path, before UpdateKarpenter
- Uses atomic write (temp file + rename) to avoid partial writes
- Entries include the expiry date from the reviewer's signal

When `Persist: false`:
- Recorded in metadata/Parquet write (audit trail) but not written to `exceptions.json`
- Future runs will still block on those CVEs

## Implementation Scope

### Files Modified

| File | Change |
|------|--------|
| `worker/models.go` | Add `ReviewAcceptSignal`, `ReviewRejectSignal`, `ReviewException`, `ReviewStatus` structs |
| `worker/workflow.go` | Add signal wait loop after gate failure, query handler for `review-status` |
| `worker/activities.go` | Add `PersistExceptions` activity, extend `WriteMetadata` to handle new statuses and AMI tags |
| `worker/worker.go` | Register `PersistExceptions` activity |

### Files Not Touched

- `worker/gate.go` — gate evaluation logic unchanged
- `worker/parquet_writer.go` — status is already a string field
- `infra/schema.sql` — status and event_type are already TEXT columns
- Everything outside `worker/`

### Tests

- Workflow: gate fail → accept signal → WriteMetadata("risk_accepted") + PersistExceptions + UpdateKarpenter
- Workflow: gate fail → reject signal → WriteMetadata("rejected"), workflow ends
- Workflow: gate fail → timeout → WriteMetadata("review_timeout"), workflow ends
- Workflow: accept with `Persist: true` exceptions → PersistExceptions activity called
- Unit: PersistExceptions reads existing file, appends, writes atomically

## Technical Details

### Temporal Primitives Used

- `workflow.GetSignalChannel(ctx, "review-accept")` / `"review-reject"` — receive signals
- `workflow.NewSelector(ctx)` — race signal channels against timeout timer
- `workflow.NewTimer(ctx, 24 * time.Hour)` — review deadline
- `workflow.SetQueryHandler(ctx, "review-status", ...)` — queryable state

### Review Wait Timeout

24 hours. On timeout, the workflow writes metadata with `review_timeout` status and terminates. The AMI remains tagged for forensics (same as current gate_failed behavior).
