package main

import (
	"context"
	"fmt"

	"go.temporal.io/sdk/client"
)

// sendAcceptSignal sends a review-accept signal (V2) to the workflow.
func sendAcceptSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewAcceptSignalV2) error {
	logger.Debug("sending accept signal", "workflowID", workflowID, "runID", runID, "reviewer", signal.Reviewer, "buildID", signal.BuildID)
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-accept", signal)
	if err != nil {
		return fmt.Errorf("sending accept signal: %w", err)
	}
	logger.Debug("accept signal sent", "workflowID", workflowID)
	return nil
}

// sendCancelSignal sends a review-cancel signal to the workflow.
func sendCancelSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewCancelSignal) error {
	logger.Debug("sending cancel signal", "workflowID", workflowID, "runID", runID, "reviewer", signal.Reviewer)
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-cancel", signal)
	if err != nil {
		return fmt.Errorf("sending cancel signal: %w", err)
	}
	logger.Debug("cancel signal sent", "workflowID", workflowID)
	return nil
}
