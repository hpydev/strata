package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBuildReviewArtifact(t *testing.T) {
	enriched := []EnrichedFinding{
		{CVEID: "CVE-2024-1234", Severity: "CRITICAL", PackageName: "openssl", PackageVersion: "1.1.1t", FixVersion: "1.1.1u"},
	}
	exceptions := []ReviewException{
		{CVEID: "CVE-2024-1234", Reason: "not reachable", Expires: "2026-06-01", Persist: true},
	}
	accepted := map[string]bool{"CVE-2024-1234": true}

	artifact := buildReviewArtifact(
		"wf-123", "build-abc", "ami-xyz", "alan", "accept",
		enriched, exceptions, accepted,
		"aaa", "bbb",
	)

	if artifact.WorkflowID != "wf-123" {
		t.Errorf("expected wf-123, got %s", artifact.WorkflowID)
	}
	if artifact.Decision != "accept" {
		t.Errorf("expected accept, got %s", artifact.Decision)
	}
	if len(artifact.CVEsReviewed) != 1 {
		t.Fatalf("expected 1 CVE reviewed, got %d", len(artifact.CVEsReviewed))
	}
	if !artifact.CVEsReviewed[0].Accepted {
		t.Error("expected CVE to be accepted")
	}
	if artifact.Checksums.GrypeResultsSHA256 != "aaa" {
		t.Errorf("expected grype hash aaa, got %s", artifact.Checksums.GrypeResultsSHA256)
	}

	// Verify it marshals to valid JSON.
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}

	_ = time.Now() // ensure time import is used
}
