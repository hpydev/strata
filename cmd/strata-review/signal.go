package main

import (
	"context"
	"fmt"

	"go.temporal.io/sdk/client"
)

// sendAcceptSignal sends a review-accept signal to the workflow.
func sendAcceptSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewAcceptSignal) error {
	logger.Debug("sending accept signal", "workflowID", workflowID, "runID", runID, "reviewer", signal.Reviewer, "exceptions", len(signal.Exceptions))
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-accept", signal)
	if err != nil {
		return fmt.Errorf("sending accept signal: %w", err)
	}
	logger.Debug("accept signal sent", "workflowID", workflowID)
	return nil
}

// sendRejectSignal sends a review-reject signal to the workflow.
func sendRejectSignal(ctx context.Context, c client.Client, workflowID, runID string, signal ReviewRejectSignal) error {
	logger.Debug("sending reject signal", "workflowID", workflowID, "runID", runID, "reviewer", signal.Reviewer)
	err := c.SignalWorkflow(ctx, workflowID, runID, "review-reject", signal)
	if err != nil {
		return fmt.Errorf("sending reject signal: %w", err)
	}
	logger.Debug("reject signal sent", "workflowID", workflowID)
	return nil
}
