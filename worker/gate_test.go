package main

import (
	"testing"
)

func TestEvaluateGate_AllPass(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: true, State: "active"},
		{CVEID: "CVE-2024-0002", Severity: "MEDIUM", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass with only LOW/MEDIUM findings")
	}
	if len(result.Blocking) != 0 {
		t.Errorf("expected 0 blocking, got %d", len(result.Blocking))
	}
	if result.Counts.Low != 1 {
		t.Errorf("expected 1 LOW, got %d", result.Counts.Low)
	}
	if result.Counts.Medium != 1 {
		t.Errorf("expected 1 MEDIUM, got %d", result.Counts.Medium)
	}
}

func TestEvaluateGate_BlocksOnHighWithFix(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
		{CVEID: "CVE-2024-0002", Severity: "LOW", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail with HIGH finding that has a fix")
	}
	if len(result.Blocking) != 1 {
		t.Errorf("expected 1 blocking, got %d", len(result.Blocking))
	}
	if result.Blocking[0].CVEID != "CVE-2024-0001" {
		t.Errorf("expected CVE-2024-0001, got %s", result.Blocking[0].CVEID)
	}
}

func TestEvaluateGate_CriticalWithFixBlocks(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail with CRITICAL finding that has a fix")
	}
	if result.Counts.Critical != 1 {
		t.Errorf("expected 1 CRITICAL, got %d", result.Counts.Critical)
	}
}

func TestEvaluateGate_HighWithoutFixPasses(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: false, State: "active"},
	}
	exceptions := []CVEException{}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass — HIGH finding has no fix available")
	}
}

func TestEvaluateGate_ExceptionBypasses(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{
		{CVEID: "CVE-2024-0001", Reason: "accepted risk", Expires: "2099-12-31"},
	}

	result := EvaluateFindings(findings, exceptions)

	if !result.Passed {
		t.Error("expected gate to pass — HIGH finding is in exception list")
	}
	// Verify the finding's state was updated to "accepted"
	if result.Findings[0].State != "accepted" {
		t.Errorf("expected state=accepted, got %s", result.Findings[0].State)
	}
}

func TestEvaluateGate_ExpiredException(t *testing.T) {
	findings := []Finding{
		{CVEID: "CVE-2024-0001", Severity: "HIGH", HasFix: true, State: "active"},
	}
	exceptions := []CVEException{
		{CVEID: "CVE-2024-0001", Reason: "old exception", Expires: "2020-01-01"},
	}

	result := EvaluateFindings(findings, exceptions)

	if result.Passed {
		t.Error("expected gate to fail — exception has expired")
	}
}
