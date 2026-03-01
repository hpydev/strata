package main

import (
	"testing"
)

// ---------------------------------------------------------------------------
// EvaluateGateReport tests
// ---------------------------------------------------------------------------

func TestEvaluateGateReport_PassesWithNoBlocking(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{
			CVEID:          "CVE-2024-1000",
			Severity:       "LOW",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			HasFix:         false,
			State:          "active",
		},
	}

	report := EvaluateGateReport("build-1", "ami-001", findings, nil, doc)

	if !report.Passed {
		t.Error("expected gate to pass with only a LOW finding")
	}
	if report.BuildID != "build-1" {
		t.Errorf("expected BuildID=build-1, got %s", report.BuildID)
	}
	if report.AMIID != "ami-001" {
		t.Errorf("expected AMIID=ami-001, got %s", report.AMIID)
	}
}

func TestEvaluateGateReport_BlocksOnHighWithFix(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{
			CVEID:          "CVE-2024-2000",
			Severity:       "HIGH",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
	}

	report := EvaluateGateReport("build-2", "ami-002", findings, nil, doc)

	if report.Passed {
		t.Error("expected gate to fail with HIGH finding that has a fix")
	}

	hasBlocking := false
	for _, a := range report.Actions {
		if a.Blocking {
			hasBlocking = true
			break
		}
	}
	if !hasBlocking {
		t.Error("expected at least one blocking action")
	}
}

func TestEvaluateGateReport_PackageExceptionExcepts(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{
			CVEID:          "CVE-2024-3000",
			Severity:       "HIGH",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
	}
	exceptions := []PackageException{
		{
			ID:          "exc-1",
			PackageType: "rpm",
			PackageName: "amazon-ssm-agent",
			Reason:      "accepted risk for POC",
			Expires:     "2099-12-31",
			Reviewer:    "test-reviewer",
		},
	}

	report := EvaluateGateReport("build-3", "ami-003", findings, exceptions, doc)

	if !report.Passed {
		t.Error("expected gate to pass — exception covers the blocking package")
	}
	if len(report.AppliedExceptions) != 1 {
		t.Fatalf("expected 1 applied exception, got %d", len(report.AppliedExceptions))
	}
	if report.AppliedExceptions[0].ID != "exc-1" {
		t.Errorf("expected applied exception ID=exc-1, got %s", report.AppliedExceptions[0].ID)
	}

	// Verify action is marked excepted and not blocking.
	foundExcepted := false
	for _, a := range report.Actions {
		if a.PackageType == "rpm" && a.PackageName == "amazon-ssm-agent" {
			foundExcepted = true
			if !a.Excepted {
				t.Error("expected action to be marked Excepted=true")
			}
			if a.Blocking {
				t.Error("expected action to be Blocking=false after exception")
			}
		}
	}
	if !foundExcepted {
		t.Error("expected to find an excepted action for rpm:amazon-ssm-agent")
	}
}

func TestEvaluateGateReport_ExpiredExceptionDoesNotApply(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{
			CVEID:          "CVE-2024-4000",
			Severity:       "HIGH",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
	}
	exceptions := []PackageException{
		{
			ID:          "exc-old",
			PackageType: "rpm",
			PackageName: "amazon-ssm-agent",
			Reason:      "old exception",
			Expires:     "2020-01-01",
			Reviewer:    "test-reviewer",
		},
	}

	report := EvaluateGateReport("build-4", "ami-004", findings, exceptions, doc)

	if report.Passed {
		t.Error("expected gate to fail — exception has expired")
	}
}

func TestEvaluateGateReport_CountsAllFindings(t *testing.T) {
	doc := loadTestSBOM(t)
	findings := []Finding{
		{
			CVEID:          "CVE-2024-5001",
			Severity:       "HIGH",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
		{
			CVEID:          "CVE-2024-5002",
			Severity:       "CRITICAL",
			PackageName:    "cryptography",
			PackageVersion: "41.0.7",
			FixedVersion:   "42.0.0",
			HasFix:         true,
			State:          "active",
		},
		{
			CVEID:          "CVE-2024-5003",
			Severity:       "LOW",
			PackageName:    "linux-kernel",
			PackageVersion: "6.12.68",
			HasFix:         false,
			State:          "active",
		},
	}

	report := EvaluateGateReport("build-5", "ami-005", findings, nil, doc)

	if report.Counts.High != 1 {
		t.Errorf("expected High=1, got %d", report.Counts.High)
	}
	if report.Counts.Critical != 1 {
		t.Errorf("expected Critical=1, got %d", report.Counts.Critical)
	}
	if report.Counts.Low != 1 {
		t.Errorf("expected Low=1, got %d", report.Counts.Low)
	}
	if report.Counts.Medium != 0 {
		t.Errorf("expected Medium=0, got %d", report.Counts.Medium)
	}
	if report.Counts.Unknown != 0 {
		t.Errorf("expected Unknown=0, got %d", report.Counts.Unknown)
	}
}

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
