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
