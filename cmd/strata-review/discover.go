package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
)

// discoverPendingReviews lists running AMIPipelineWorkflow instances and queries
// each for review-status, returning those awaiting review.
func discoverPendingReviews(ctx context.Context, c client.Client) ([]PendingReview, error) {
	resp, err := c.ListWorkflow(ctx, &workflowservice.ListWorkflowExecutionsRequest{
		Query: "WorkflowType = 'AMIPipelineWorkflow' AND ExecutionStatus = 'Running'",
	})
	if err != nil {
		return nil, fmt.Errorf("listing workflows: %w", err)
	}

	var pending []PendingReview
	for _, exec := range resp.Executions {
		wfID := exec.Execution.WorkflowId
		runID := exec.Execution.RunId

		// Query review-status.
		statusResp, err := c.QueryWorkflow(ctx, wfID, runID, "review-status")
		if err != nil {
			continue // skip workflows that don't support this query (pre-upgrade)
		}
		var status ReviewStatus
		if err := statusResp.Get(&status); err != nil {
			continue
		}
		if status.Status != "awaiting_review" {
			continue
		}

		// Query build-context.
		ctxResp, err := c.QueryWorkflow(ctx, wfID, runID, "build-context")
		if err != nil {
			continue
		}
		var bc BuildContext
		if err := ctxResp.Get(&bc); err != nil {
			continue
		}

		// Query gate-result.
		gateResp, err := c.QueryWorkflow(ctx, wfID, runID, "gate-result")
		if err != nil {
			continue
		}
		var gate GateResult
		if err := gateResp.Get(&gate); err != nil {
			continue
		}

		pending = append(pending, PendingReview{
			WorkflowID:   wfID,
			RunID:        runID,
			BuildContext: bc,
			GateResult:   gate,
			ReviewStatus: status,
		})
	}

	return pending, nil
}

// formatWaitTime returns a human-readable duration since the review started.
func formatWaitTime(waitingSince string) string {
	t, err := time.Parse(time.RFC3339, waitingSince)
	if err != nil {
		return "unknown"
	}
	d := time.Since(t)
	if d < time.Minute {
		return "just now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

// formatCounts returns a summary string like "3 Critical, 2 High".
func formatCounts(gate GateResult) string {
	var parts []string
	if gate.Counts.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%d Critical", gate.Counts.Critical))
	}
	if gate.Counts.High > 0 {
		parts = append(parts, fmt.Sprintf("%d High", gate.Counts.High))
	}
	if gate.Counts.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%d Medium", gate.Counts.Medium))
	}
	if gate.Counts.Low > 0 {
		parts = append(parts, fmt.Sprintf("%d Low", gate.Counts.Low))
	}
	if len(parts) == 0 {
		return "no blocking CVEs"
	}
	return joinParts(parts)
}

func joinParts(parts []string) string {
	result := ""
	for i, p := range parts {
		if i > 0 {
			result += ", "
		}
		result += p
	}
	return result
}

// prettyJSON formats a struct as indented JSON for debugging.
func prettyJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}
