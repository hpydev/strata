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

	// Register gate-result query handler (returns full GateReport).
	var gateReport GateReport
	err = workflow.SetQueryHandler(ctx, "gate-result", func() (GateReport, error) {
		return gateReport, nil
	})
	if err != nil {
		return PipelineResult{}, err
	}

	// Register build-context query handler.
	buildContext := BuildContext{}
	err = workflow.SetQueryHandler(ctx, "build-context", func() (BuildContext, error) {
		return buildContext, nil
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

	buildContext = BuildContext{
		BuildID:   buildID,
		AMIID:     buildResult.AMIID,
		SBOMS3URI: buildResult.SBOMS3URI,
		Bucket:    "", // derived from SBOMS3URI by CLI
	}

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
	err = workflow.ExecuteActivity(gateCtx, "EvaluateGate", EvaluateGateInputV2{
		BuildID:   buildID,
		AMIID:     buildResult.AMIID,
		SBOMS3URI: buildResult.SBOMS3URI,
		Bucket:    "", // derived at runtime
	}).Get(ctx, &gateReport)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Gate evaluated", "passed", gateReport.Passed)

	// Build a GateResult for downstream consumers (WriteMetadata, review status).
	var blockingFindings []Finding
	for _, action := range gateReport.Actions {
		if action.Blocking {
			for _, m := range action.Modules {
				for _, cve := range m.CVEs {
					blockingFindings = append(blockingFindings, Finding{
						CVEID:    cve.ID,
						Severity: cve.Severity,
						HasFix:   cve.HasFix,
						State:    cve.State,
					})
				}
			}
		}
	}
	gateResult := GateResult{
		Passed:   gateReport.Passed,
		Blocking: blockingFindings,
		Counts:   gateReport.Counts,
		Findings: gateReport.Findings,
	}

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
			_ = f.Get(ctx, nil)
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
		err = workflow.ExecuteActivity(persistCtx, "PersistExceptions", PersistExceptionsInputV2{
			BuildID: buildID,
			Bucket:  "", // derived at runtime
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
