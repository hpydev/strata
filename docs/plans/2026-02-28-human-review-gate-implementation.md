# Human-in-the-Loop Quality Gate Review — Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** When the quality gate fails, pause the workflow and wait for a human reviewer to accept risk or reject the AMI, instead of immediately terminating.

**Architecture:** Temporal signal+selector pattern. After gate failure, the workflow waits up to 24h for a `review-accept` or `review-reject` signal. A `review-status` query handler lets operators check progress. WriteMetadata is refactored to accept an explicit status instead of deriving it from GateResult.Passed.

**Tech Stack:** Go, Temporal Go SDK (signals, selectors, timers, query handlers)

---

### Task 1: Add signal and review types

**Files:**
- Modify: `worker/models.go`

**Step 1: Add types**

Add the following types at the end of `worker/models.go` (before the closing of the file, after the `Config` struct):

```go
// ReviewAcceptSignal is the payload sent via the "review-accept" Temporal signal.
type ReviewAcceptSignal struct {
	Reviewer   string            `json:"reviewer"`
	Exceptions []ReviewException `json:"exceptions"`
}

// ReviewException is a per-CVE decision made during human review.
type ReviewException struct {
	CVEID   string `json:"cveId"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	Persist bool   `json:"persist"`
}

// ReviewRejectSignal is the payload sent via the "review-reject" Temporal signal.
type ReviewRejectSignal struct {
	Reviewer string `json:"reviewer"`
	Reason   string `json:"reason"`
}

// ReviewStatus is returned by the "review-status" query handler.
type ReviewStatus struct {
	Status       string `json:"status"`
	BlockingCVEs int    `json:"blocking_cves"`
	WaitingSince string `json:"waiting_since"`
}
```

**Step 2: Add Status and Reviewer fields to WriteMetadataInput**

Add two fields to the existing `WriteMetadataInput` struct:

```go
type WriteMetadataInput struct {
	BuildID    string     `json:"build_id"`
	AMIID      string     `json:"ami_id"`
	OSFamily   string     `json:"os_family"`
	GateResult GateResult `json:"gate_result"`
	SBOMS3URI  string     `json:"sbom_s3_uri"`
	Status     string     `json:"status"`
	Reviewer   string     `json:"reviewer"`
}
```

**Step 3: Commit**

```bash
git add worker/models.go
git commit -m "feat: add signal and review types for human-in-the-loop gate"
```

---

### Task 2: Refactor WriteMetadata to accept explicit status

Currently WriteMetadata derives status from `GateResult.Passed` and returns a `NonRetryableApplicationError` on gate failure. Refactor it to use the explicit `Status` field and never return gate-related errors — the workflow controls flow now.

**Files:**
- Modify: `worker/activities.go:292-396` (WriteMetadata method)
- Test: `worker/workflow_test.go` (existing tests will be updated in Task 5)

**Step 1: Write the failing test**

Add to `worker/activities_test.go` (create this file):

```go
package main

import (
	"testing"
)

func TestWriteMetadataStatusMapping(t *testing.T) {
	tests := []struct {
		name     string
		status   string
		wantTag  string
	}{
		{"staged uses approved tag", "staged", "pipeline:approved"},
		{"risk_accepted uses approved tag", "risk_accepted", "pipeline:approved"},
		{"rejected uses status tag", "rejected", "pipeline:status"},
		{"review_timeout uses status tag", "review_timeout", "pipeline:status"},
		{"gate_failed uses status tag", "gate_failed", "pipeline:status"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags := amiTagsForStatus(tt.status, "", GateResult{})
			found := false
			for _, tag := range tags {
				if *tag.Key == tt.wantTag {
					found = true
				}
			}
			if !found {
				t.Errorf("expected tag %s for status %s", tt.wantTag, tt.status)
			}
		})
	}
}
```

**Step 2: Run test to verify it fails**

Run: `cd worker && go test -run TestWriteMetadataStatusMapping -v`
Expected: FAIL — `amiTagsForStatus` is not defined.

**Step 3: Extract `amiTagsForStatus` helper**

Add to `worker/activities.go`:

```go
// amiTagsForStatus returns the EC2 tags to apply based on pipeline outcome.
func amiTagsForStatus(status, reviewer string, gate GateResult) []ec2types.Tag {
	switch status {
	case "staged", "risk_accepted":
		tags := []ec2types.Tag{
			{Key: aws.String("pipeline:approved"), Value: aws.String("true")},
			{Key: aws.String("pipeline:env"), Value: aws.String("nonprod")},
		}
		if reviewer != "" {
			tags = append(tags, ec2types.Tag{
				Key: aws.String("pipeline:risk-accepted-by"), Value: aws.String(reviewer),
			})
		}
		return tags
	case "rejected":
		tags := []ec2types.Tag{
			{Key: aws.String("pipeline:status"), Value: aws.String("rejected")},
		}
		if reviewer != "" {
			tags = append(tags, ec2types.Tag{
				Key: aws.String("pipeline:rejected-by"), Value: aws.String(reviewer),
			})
		}
		return tags
	default: // gate_failed, review_timeout
		return []ec2types.Tag{
			{Key: aws.String("pipeline:status"), Value: aws.String(status)},
			{Key: aws.String("pipeline:blocking-cves"), Value: aws.String(fmt.Sprintf("%d", len(gate.Blocking)))},
			{Key: aws.String("pipeline:cve-critical"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.Critical))},
			{Key: aws.String("pipeline:cve-high"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.High))},
		}
	}
}
```

**Step 4: Run test to verify it passes**

Run: `cd worker && go test -run TestWriteMetadataStatusMapping -v`
Expected: PASS

**Step 5: Refactor WriteMetadata to use explicit Status**

Replace the status derivation and gate-failure error logic in `WriteMetadata`. The method should:

1. Use `input.Status` directly (caller sets it) instead of deriving from `GateResult.Passed`
2. Map status to event type: `staged` → `gate_passed`, everything else uses the status as-is
3. Tag AMI using `amiTagsForStatus`
4. Return `nil` always (no more `NonRetryableApplicationError`)

Replace `worker/activities.go` WriteMetadata body (lines 292-396) with:

```go
func (a *Activities) WriteMetadata(ctx context.Context, input WriteMetadataInput) error {
	logger := activity.GetLogger(ctx)
	status := input.Status
	eventType := status
	if status == "staged" {
		eventType = "gate_passed"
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
		input.GateResult.Counts.Critical, input.GateResult.Counts.High,
		input.GateResult.Counts.Medium, input.GateResult.Counts.Low,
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
	for _, f := range input.GateResult.Findings {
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
		InitiatedBy:    "pipeline",
	}
	if err := UploadLifecycleEventParquet(ctx, a.S3Client, eventRow, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading lifecycle event parquet: %w", err)
	}

	// Tag AMI based on outcome
	tags := amiTagsForStatus(status, input.Reviewer, input.GateResult)
	if len(tags) > 0 {
		_, err := a.EC2Client.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{input.AMIID},
			Tags:      tags,
		})
		if err != nil {
			logger.Warn("Failed to tag AMI", "ami_id", input.AMIID, "error", err)
		}
	}

	logger.Info("Metadata written", "status", status, "vulns", len(vulnRows))
	return nil
}
```

**Step 6: Run all tests**

Run: `cd worker && go test ./... -v`
Expected: Existing workflow tests may fail (they expect `WriteMetadata` to return error on gate fail). That's expected — we'll fix those in Task 5.

**Step 7: Commit**

```bash
git add worker/activities.go worker/activities_test.go
git commit -m "refactor: WriteMetadata accepts explicit status, no more gate-fail error"
```

---

### Task 3: Add PersistExceptions activity

**Files:**
- Modify: `worker/activities.go` (add method to Activities)
- Test: `worker/activities_test.go`

**Step 1: Write the failing test**

Add to `worker/activities_test.go`:

```go
func TestPersistExceptions(t *testing.T) {
	// Create a temp exceptions file with one existing entry
	tmpFile, err := os.CreateTemp("", "exceptions-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	existing := ExceptionsFile{
		Exceptions: []CVEException{
			{CVEID: "CVE-2024-0000", Reason: "existing", Expires: "2099-12-31"},
		},
	}
	data, _ := json.MarshalIndent(existing, "", "  ")
	os.WriteFile(tmpFile.Name(), data, 0644)

	// Persist two new exceptions
	newExceptions := []ReviewException{
		{CVEID: "CVE-2024-1111", Reason: "not reachable", Expires: "2026-06-01", Persist: true},
		{CVEID: "CVE-2024-2222", Reason: "one-time only", Expires: "", Persist: false},
	}

	err = persistExceptionsToFile(tmpFile.Name(), newExceptions)
	if err != nil {
		t.Fatalf("persistExceptionsToFile: %v", err)
	}

	// Read back and verify
	result, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	var got ExceptionsFile
	json.Unmarshal(result, &got)

	// Should have 2 entries: original + the one with Persist=true (Persist=false skipped)
	if len(got.Exceptions) != 2 {
		t.Fatalf("expected 2 exceptions, got %d", len(got.Exceptions))
	}
	if got.Exceptions[1].CVEID != "CVE-2024-1111" {
		t.Errorf("expected CVE-2024-1111, got %s", got.Exceptions[1].CVEID)
	}
	if got.Exceptions[1].Reason != "not reachable" {
		t.Errorf("expected 'not reachable', got %s", got.Exceptions[1].Reason)
	}
}
```

**Step 2: Run test to verify it fails**

Run: `cd worker && go test -run TestPersistExceptions -v`
Expected: FAIL — `persistExceptionsToFile` is not defined.

**Step 3: Implement `persistExceptionsToFile` and `PersistExceptions` activity**

Add to `worker/activities.go`:

```go
// persistExceptionsToFile reads the existing exceptions file, appends new persistent entries,
// and writes atomically via temp file + rename.
func persistExceptionsToFile(path string, exceptions []ReviewException) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading exceptions file: %w", err)
	}
	var file ExceptionsFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("parsing exceptions file: %w", err)
	}

	for _, e := range exceptions {
		if !e.Persist {
			continue
		}
		file.Exceptions = append(file.Exceptions, CVEException{
			CVEID:   e.CVEID,
			Reason:  e.Reason,
			Expires: e.Expires,
		})
	}

	out, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling exceptions: %w", err)
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0644); err != nil {
		return fmt.Errorf("writing temp file: %w", err)
	}
	return os.Rename(tmp, path)
}

// PersistExceptionsInput is the input for the PersistExceptions activity.
type PersistExceptionsInput struct {
	Exceptions []ReviewException `json:"exceptions"`
}

// PersistExceptions appends reviewer-approved exceptions to the exceptions.json file.
func (a *Activities) PersistExceptions(ctx context.Context, input PersistExceptionsInput) error {
	return persistExceptionsToFile("worker/exceptions.json", input.Exceptions)
}
```

**Step 4: Run test to verify it passes**

Run: `cd worker && go test -run TestPersistExceptions -v`
Expected: PASS

**Step 5: Commit**

```bash
git add worker/activities.go worker/activities_test.go
git commit -m "feat: add PersistExceptions activity for durable risk acceptance"
```

---

### Task 4: Refactor workflow with signal wait and query handler

This is the core change. After gate failure, the workflow waits for a signal instead of propagating WriteMetadata's error.

**Files:**
- Modify: `worker/workflow.go`

**Step 1: Write the failing test — accept signal continues workflow**

Add to `worker/workflow_test.go`:

```go
func TestAMIPipelineWorkflow_GateFailAcceptRisk(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test789",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-003/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-3", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed: false,
		Blocking: []Finding{
			{SnapshotID: "snap-3", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
		Counts:   CVECounts{Critical: 1},
		Findings: []Finding{
			{SnapshotID: "snap-3", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("PersistExceptions", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	// Send accept signal after workflow starts waiting
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignal{
			Reviewer: "alan",
			Exceptions: []ReviewException{
				{CVEID: "CVE-2024-9999", Reason: "Not reachable", Expires: "2026-06-01", Persist: true},
			},
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var result PipelineResult
	require.NoError(t, env.GetWorkflowResult(&result))
	require.Equal(t, "ami-test789", result.AMIID)
	require.False(t, result.GatePassed)
}
```

**Step 2: Run test to verify it fails**

Run: `cd worker && go test -run TestAMIPipelineWorkflow_GateFailAcceptRisk -v`
Expected: FAIL — workflow currently errors on gate failure instead of waiting for signal.

**Step 3: Implement the signal wait in the workflow**

Replace the entire `worker/workflow.go` with:

```go
package main

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const reviewTimeout = 24 * time.Hour

// AMIPipelineWorkflow orchestrates the five-stage AMI pipeline.
// On gate failure, it waits up to 24h for a human review signal.
func AMIPipelineWorkflow(ctx workflow.Context, osFamily string) (PipelineResult, error) {
	logger := workflow.GetLogger(ctx)
	buildID := uuid.New().String()

	if osFamily == "" {
		osFamily = "al2023"
	}

	// Register review-status query handler.
	reviewStatus := ReviewStatus{Status: "not_applicable"}
	err := workflow.SetQueryHandler(ctx, "review-status", func() (ReviewStatus, error) {
		return reviewStatus, nil
	})
	if err != nil {
		return PipelineResult{}, err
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
	buildCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 1 * time.Hour,
		HeartbeatTimeout:    5 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	var buildResult BuildAMIOutput
	err = workflow.ExecuteActivity(buildCtx, "BuildAMI", BuildAMIInput{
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

	// Determine status and whether to promote based on gate result + human review.
	status := "staged"
	reviewer := ""
	promote := true
	var persistExceptions []ReviewException

	if !gateResult.Passed {
		// Gate failed — wait for human review signal.
		logger.Info("Gate failed, awaiting human review", "blocking", len(gateResult.Blocking))
		reviewStatus = ReviewStatus{
			Status:       "awaiting_review",
			BlockingCVEs: len(gateResult.Blocking),
			WaitingSince: workflow.Now(ctx).UTC().Format(time.RFC3339),
		}

		acceptCh := workflow.GetSignalChannel(ctx, "review-accept")
		rejectCh := workflow.GetSignalChannel(ctx, "review-reject")
		timer := workflow.NewTimer(ctx, reviewTimeout)

		selector := workflow.NewSelector(ctx)

		var acceptSignal ReviewAcceptSignal
		selector.AddReceive(acceptCh, func(c workflow.ReceiveChannel, more bool) {
			c.Receive(ctx, &acceptSignal)
			status = "risk_accepted"
			reviewer = acceptSignal.Reviewer
			promote = true
			persistExceptions = acceptSignal.Exceptions
			reviewStatus.Status = "accepted"
		})

		var rejectSignal ReviewRejectSignal
		selector.AddReceive(rejectCh, func(c workflow.ReceiveChannel, more bool) {
			c.Receive(ctx, &rejectSignal)
			status = "rejected"
			reviewer = rejectSignal.Reviewer
			promote = false
			reviewStatus.Status = "rejected"
		})

		selector.AddFuture(timer, func(f workflow.Future) {
			status = "review_timeout"
			promote = false
			reviewStatus.Status = "timeout"
		})

		selector.Select(ctx)
		logger.Info("Review resolved", "status", status, "reviewer", reviewer)
	}

	// Step 4: Write metadata to PostgreSQL + S3 Parquet (always runs).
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
		Status:     status,
		Reviewer:   reviewer,
	}).Get(ctx, nil)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Metadata written", "status", status)

	// Persist exceptions if reviewer chose to (only on accept path).
	if len(persistExceptions) > 0 {
		persistCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 1 * time.Minute,
			RetryPolicy:         standardRetry,
		})
		err = workflow.ExecuteActivity(persistCtx, "PersistExceptions", PersistExceptionsInput{
			Exceptions: persistExceptions,
		}).Get(ctx, nil)
		if err != nil {
			return PipelineResult{}, err
		}
		logger.Info("Exceptions persisted")
	}

	if !promote {
		return PipelineResult{
			BuildID:    buildID,
			AMIID:      buildResult.AMIID,
			GatePassed: false,
			CVECounts:  gateResult.Counts,
		}, fmt.Errorf("pipeline stopped: %s", status)
	}

	// Step 5: Update Karpenter NodeClass (only if promoting).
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

**Step 4: Run the new test**

Run: `cd worker && go test -run TestAMIPipelineWorkflow_GateFailAcceptRisk -v`
Expected: PASS

**Step 5: Commit**

```bash
git add worker/workflow.go worker/workflow_test.go
git commit -m "feat: add signal wait for human review on gate failure"
```

---

### Task 5: Update existing workflow tests + add reject/timeout tests

The existing `TestAMIPipelineWorkflow_GateFails` test expects WriteMetadata to return an error. Update it and add new tests.

**Files:**
- Modify: `worker/workflow_test.go`

**Step 1: Update existing gate-fail test to use reject signal**

Replace `TestAMIPipelineWorkflow_GateFails` with:

```go
func TestAMIPipelineWorkflow_GateFailReject(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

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

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// Send reject signal
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-reject", ReviewRejectSignal{
			Reviewer: "alan",
			Reason:   "Too many critical CVEs",
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "rejected")

	// UpdateKarpenter and PersistExceptions should NOT have been called
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}
```

**Step 2: Add timeout test**

```go
func TestAMIPipelineWorkflow_GateFailTimeout(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test-timeout",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-004/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-4", CVEID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed: false,
		Blocking: []Finding{
			{SnapshotID: "snap-4", CVEID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"},
		},
		Counts:   CVECounts{High: 1},
		Findings: []Finding{
			{SnapshotID: "snap-4", CVEID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// No signal sent — let the 24h timer fire.
	// Temporal test env auto-skips timers.

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "review_timeout")

	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}
```

**Step 3: Add accept-with-no-persist test**

```go
func TestAMIPipelineWorkflow_GateFailAcceptNoPersist(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test-nopersist",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-005/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-5", CVEID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed: false,
		Blocking: []Finding{
			{SnapshotID: "snap-5", CVEID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"},
		},
		Counts:   CVECounts{High: 1},
		Findings: []Finding{
			{SnapshotID: "snap-5", CVEID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	// Accept with no persistent exceptions
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignal{
			Reviewer:   "alan",
			Exceptions: []ReviewException{},
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	// PersistExceptions should NOT be called (empty list)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
	// UpdateKarpenter SHOULD be called (accepted = promote)
	env.AssertExpectations(t)
}
```

**Step 4: Run all tests**

Run: `cd worker && go test ./... -v`
Expected: ALL PASS (5 workflow tests + 6 gate tests + 2 activity tests)

**Step 5: Commit**

```bash
git add worker/workflow_test.go
git commit -m "test: add reject, timeout, and no-persist workflow tests"
```

---

### Task 6: Final verification

**Step 1: Run full test suite**

Run: `cd worker && go test ./... -v -count=1`
Expected: All tests pass.

**Step 2: Build the binary**

Run: `go build -o /tmp/strata-worker ./worker/`
Expected: Builds without errors.

**Step 3: Commit any remaining changes**

If anything was missed, commit it now.
