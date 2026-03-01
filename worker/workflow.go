package main

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const reviewTimeout = 24 * time.Hour

// AMIPipelineWorkflow orchestrates the AMI pipeline with an iterative gate loop.
// On gate failure, it waits for a reviewer to upload exceptions and accept, then
// re-evaluates the gate. This repeats until the gate passes or the review is
// cancelled/timed out.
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

	// Step 3: Iterative gate loop.
	// Evaluate gate -> save report -> if passed break -> wait for signal -> persist exceptions -> re-evaluate.
	gateCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         noRetry,
	})
	saveCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	persistCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 1 * time.Minute,
		RetryPolicy:         standardRetry,
	})

	for {
		// (a) Execute EvaluateGate.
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

		// (b) Save gate report to S3.
		err = workflow.ExecuteActivity(saveCtx, "SaveGateReport", gateReport, "").Get(ctx, nil)
		if err != nil {
			return PipelineResult{}, err
		}

		// (c) gateReport variable is already updated (query handler returns latest).

		// (d) If gate passed, break out of the loop.
		if gateReport.Passed {
			break
		}

		// (e) Set review status to awaiting_review.
		reviewStatus = ReviewStatus{
			Status:       "awaiting_review",
			BlockingCVEs: countBlocking(gateReport),
			WaitingSince: workflow.Now(ctx).UTC().Format(time.RFC3339),
		}

		// (f) Wait for signal: review-accept, review-cancel, or 24h timeout.
		acceptCh := workflow.GetSignalChannel(ctx, "review-accept")
		cancelCh := workflow.GetSignalChannel(ctx, "review-cancel")
		timer := workflow.NewTimer(ctx, reviewTimeout)

		selector := workflow.NewSelector(ctx)

		signalResult := "" // "accepted", "cancelled", or "timeout"

		var acceptSignal ReviewAcceptSignalV2
		selector.AddReceive(acceptCh, func(c workflow.ReceiveChannel, more bool) {
			c.Receive(ctx, &acceptSignal)
			signalResult = "accepted"
			reviewStatus.Status = "accepted"
		})

		var cancelSignal ReviewCancelSignal
		selector.AddReceive(cancelCh, func(c workflow.ReceiveChannel, more bool) {
			c.Receive(ctx, &cancelSignal)
			signalResult = "cancelled"
			reviewStatus.Status = "cancelled"
		})

		selector.AddFuture(timer, func(f workflow.Future) {
			_ = f.Get(ctx, nil)
			signalResult = "timeout"
			reviewStatus.Status = "timeout"
		})

		selector.Select(ctx)

		// (g) If cancel or timeout, write metadata and return error.
		if signalResult == "cancelled" || signalResult == "timeout" {
			status := "cancelled"
			if signalResult == "timeout" {
				status = "review_timeout"
			}
			logger.Info("Review resolved", "status", status)

			metaCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
				StartToCloseTimeout: 10 * time.Minute,
				RetryPolicy:         standardRetry,
			})
			gateResult := buildGateResult(gateReport)
			err = workflow.ExecuteActivity(metaCtx, "WriteMetadata", WriteMetadataInput{
				BuildID:    buildID,
				AMIID:      buildResult.AMIID,
				OSFamily:   osFamily,
				GateResult: gateResult,
				SBOMS3URI:  buildResult.SBOMS3URI,
				Status:     status,
				Reviewer:   cancelSignal.Reviewer,
			}).Get(ctx, nil)
			if err != nil {
				return PipelineResult{}, err
			}

			return PipelineResult{
				BuildID:    buildID,
				AMIID:      buildResult.AMIID,
				GatePassed: false,
				CVECounts:  gateReport.Counts,
			}, fmt.Errorf("pipeline stopped: %s", status)
		}

		// (h) If accept, persist exceptions and re-evaluate.
		logger.Info("Review accepted, persisting exceptions", "reviewer", acceptSignal.Reviewer)
		err = workflow.ExecuteActivity(persistCtx, "PersistExceptions", PersistExceptionsInputV2{
			BuildID: buildID,
			Bucket:  "", // derived at runtime
		}).Get(ctx, nil)
		if err != nil {
			return PipelineResult{}, err
		}
		logger.Info("Exceptions persisted, re-evaluating gate")
		// Loop back to (a).
	}

	// Step 4: Gate passed - write metadata with status "staged".
	metadataCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	gateResult := buildGateResult(gateReport)
	err = workflow.ExecuteActivity(metadataCtx, "WriteMetadata", WriteMetadataInput{
		BuildID:    buildID,
		AMIID:      buildResult.AMIID,
		OSFamily:   osFamily,
		GateResult: gateResult,
		SBOMS3URI:  buildResult.SBOMS3URI,
		Status:     "staged",
	}).Get(ctx, nil)
	if err != nil {
		return PipelineResult{}, err
	}
	logger.Info("Metadata written", "status", "staged")

	// Step 5: Update Karpenter NodeClass.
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
		GatePassed: gateReport.Passed,
		CVECounts:  gateReport.Counts,
	}, nil
}

// countBlocking returns the number of blocking CVEs in a gate report.
func countBlocking(report GateReport) int {
	count := 0
	for _, action := range report.Actions {
		if action.Blocking {
			for _, m := range action.Modules {
				count += len(m.CVEs)
			}
		}
	}
	return count
}

// buildGateResult converts a GateReport to a GateResult for WriteMetadata.
func buildGateResult(report GateReport) GateResult {
	var blockingFindings []Finding
	for _, action := range report.Actions {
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
	return GateResult{
		Passed:   report.Passed,
		Blocking: blockingFindings,
		Counts:   report.Counts,
		Findings: report.Findings,
	}
}
