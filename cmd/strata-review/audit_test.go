package main

import (
	"encoding/json"
	"testing"
)

func TestBuildReviewArtifact(t *testing.T) {
	report := &GateReport{
		BuildID:   "build-abc",
		AMIID:     "ami-xyz",
		Timestamp: "2026-03-01T00:00:00Z",
		Passed:    false,
		Actions: []PackageAction{
			{
				PackageType:    "rpm",
				PackageName:    "openssl",
				PackageVersion: "1.1.1t",
				Blocking:       true,
				Modules: []VulnerableModule{
					{
						Name:    "openssl",
						Version: "1.1.1t",
						CVEs: []CVEInfo{
							{ID: "CVE-2024-1234", Severity: "CRITICAL", HasFix: true, FixedVersion: "1.1.1u"},
						},
					},
				},
			},
		},
		Counts: CVECounts{Critical: 1},
	}

	exceptions := []PackageExceptionEntry{
		{
			PackageType: "rpm",
			PackageName: "openssl",
			Reason:      "not reachable",
			Expires:     "2026-06-01",
			CVEsCovered: []CVECoverageEntry{
				{CVEID: "CVE-2024-1234", Severity: "CRITICAL", PackageVersion: "1.1.1t", FixedVersion: "1.1.1u", HasFix: true},
			},
		},
	}

	artifact := buildReviewArtifact(
		"wf-123", "build-abc", "ami-xyz", "alan", "accept",
		report, exceptions, "aaa",
	)

	if artifact.WorkflowID != "wf-123" {
		t.Errorf("expected wf-123, got %s", artifact.WorkflowID)
	}
	if artifact.Decision != "accept" {
		t.Errorf("expected accept, got %s", artifact.Decision)
	}
	if len(artifact.PackagesReviewed) != 1 {
		t.Fatalf("expected 1 package reviewed, got %d", len(artifact.PackagesReviewed))
	}
	if !artifact.PackagesReviewed[0].Accepted {
		t.Error("expected package to be accepted")
	}
	if artifact.PackagesReviewed[0].CVECount != 1 {
		t.Errorf("expected 1 CVE count, got %d", artifact.PackagesReviewed[0].CVECount)
	}
	if artifact.Checksums.GateReportSHA256 != "aaa" {
		t.Errorf("expected gate report hash aaa, got %s", artifact.Checksums.GateReportSHA256)
	}
	if len(artifact.Exceptions) != 1 {
		t.Fatalf("expected 1 exception, got %d", len(artifact.Exceptions))
	}
	if artifact.Exceptions[0].PackageName != "openssl" {
		t.Errorf("expected openssl, got %s", artifact.Exceptions[0].PackageName)
	}

	// Verify it marshals to valid JSON.
	data, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}
