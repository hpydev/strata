package main

import (
	"encoding/json"
	"testing"
)

func TestGateReport_JSONRoundTrip(t *testing.T) {
	excID := "exc-001"
	original := GateReport{
		BuildID:   "build-123",
		AMIID:     "ami-abc",
		Timestamp: "2026-03-01T00:00:00Z",
		Passed:    false,
		Actions: []PackageAction{
			{
				PackageType:    "rpm",
				PackageName:    "openssl",
				PackageVersion: "3.0.8",
				UpdateHint:     "3.0.15",
				Modules: []VulnerableModule{
					{
						Name:    "openssl-libs",
						Version: "3.0.8",
						Purl:    "pkg:rpm/amzn/openssl-libs@3.0.8",
						CVEs: []CVEInfo{
							{
								ID:           "CVE-2024-0001",
								Severity:     "HIGH",
								FixedVersion: "3.0.15",
								HasFix:       true,
								State:        "active",
							},
						},
					},
				},
				SeverityCounts: map[string]int{"HIGH": 1},
				HasFixable:     true,
				HasUnfixable:   false,
				Blocking:       true,
				Excepted:       false,
				ExceptionID:    nil,
			},
			{
				PackageType:    "rpm",
				PackageName:    "curl",
				PackageVersion: "8.5.0",
				UpdateHint:     "8.5.1",
				Modules: []VulnerableModule{
					{
						Name:    "curl",
						Version: "8.5.0",
						Purl:    "pkg:rpm/amzn/curl@8.5.0",
						CVEs: []CVEInfo{
							{
								ID:       "CVE-2024-0002",
								Severity: "MEDIUM",
								HasFix:   false,
								State:    "accepted",
							},
						},
					},
				},
				SeverityCounts: map[string]int{"MEDIUM": 1},
				HasFixable:     false,
				HasUnfixable:   true,
				Blocking:       false,
				Excepted:       true,
				ExceptionID:    &excID,
			},
		},
		Counts: CVECounts{
			Critical: 0,
			High:     1,
			Medium:   1,
			Low:      0,
			Unknown:  0,
		},
		Findings: []Finding{
			{CVEID: "CVE-2024-0001", Severity: "HIGH", PackageName: "openssl", HasFix: true, State: "active"},
		},
		AppliedExceptions: []AppliedPackageException{
			{
				ID:          "exc-001",
				PackageType: "rpm",
				PackageName: "curl",
				Reason:      "accepted risk",
				Expires:     "2026-12-31",
				Reviewer:    "alice",
				CVEsCovered: 1,
			},
		},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("failed to marshal GateReport: %v", err)
	}

	var decoded GateReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal GateReport: %v", err)
	}

	// Verify top-level fields
	if decoded.BuildID != original.BuildID {
		t.Errorf("BuildID: got %q, want %q", decoded.BuildID, original.BuildID)
	}
	if decoded.AMIID != original.AMIID {
		t.Errorf("AMIID: got %q, want %q", decoded.AMIID, original.AMIID)
	}
	if decoded.Passed != original.Passed {
		t.Errorf("Passed: got %v, want %v", decoded.Passed, original.Passed)
	}
	if decoded.Timestamp != original.Timestamp {
		t.Errorf("Timestamp: got %q, want %q", decoded.Timestamp, original.Timestamp)
	}

	// Verify actions count
	if len(decoded.Actions) != 2 {
		t.Fatalf("expected 2 actions, got %d", len(decoded.Actions))
	}

	// Verify blocking action
	if !decoded.Actions[0].Blocking {
		t.Error("expected first action to be blocking")
	}
	if decoded.Actions[0].Excepted {
		t.Error("expected first action to not be excepted")
	}
	if decoded.Actions[0].ExceptionID != nil {
		t.Error("expected first action ExceptionID to be nil")
	}

	// Verify excepted action
	if decoded.Actions[1].Blocking {
		t.Error("expected second action to not be blocking")
	}
	if !decoded.Actions[1].Excepted {
		t.Error("expected second action to be excepted")
	}
	if decoded.Actions[1].ExceptionID == nil {
		t.Fatal("expected second action ExceptionID to be non-nil")
	}
	if *decoded.Actions[1].ExceptionID != excID {
		t.Errorf("ExceptionID: got %q, want %q", *decoded.Actions[1].ExceptionID, excID)
	}

	// Verify counts
	if decoded.Counts.High != 1 {
		t.Errorf("Counts.High: got %d, want 1", decoded.Counts.High)
	}
	if decoded.Counts.Medium != 1 {
		t.Errorf("Counts.Medium: got %d, want 1", decoded.Counts.Medium)
	}

	// Verify applied exceptions
	if len(decoded.AppliedExceptions) != 1 {
		t.Fatalf("expected 1 applied exception, got %d", len(decoded.AppliedExceptions))
	}
	if decoded.AppliedExceptions[0].CVEsCovered != 1 {
		t.Errorf("CVEsCovered: got %d, want 1", decoded.AppliedExceptions[0].CVEsCovered)
	}

	// Verify modules survived round-trip
	if len(decoded.Actions[0].Modules) != 1 {
		t.Fatalf("expected 1 module in first action, got %d", len(decoded.Actions[0].Modules))
	}
	if len(decoded.Actions[0].Modules[0].CVEs) != 1 {
		t.Fatalf("expected 1 CVE in first module, got %d", len(decoded.Actions[0].Modules[0].CVEs))
	}
	if decoded.Actions[0].Modules[0].CVEs[0].ID != "CVE-2024-0001" {
		t.Errorf("CVE ID: got %q, want %q", decoded.Actions[0].Modules[0].CVEs[0].ID, "CVE-2024-0001")
	}
}

func TestPackageExceptionFile_JSONRoundTrip(t *testing.T) {
	original := PackageExceptionFile{
		Reviewer:  "alice",
		Timestamp: "2026-03-01T12:00:00Z",
		BuildID:   "build-456",
		Exceptions: []PackageExceptionEntry{
			{
				PackageType: "rpm",
				PackageName: "openssl",
				Reason:      "no fix available, mitigated by WAF",
				Expires:     "2026-06-30",
				CVEsCovered: []CVECoverageEntry{
					{
						CVEID:          "CVE-2024-5555",
						Severity:       "HIGH",
						PackageVersion: "3.0.8",
						FixedVersion:   "3.0.15",
						HasFix:         true,
					},
				},
			},
		},
	}

	data, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("failed to marshal PackageExceptionFile: %v", err)
	}

	var decoded PackageExceptionFile
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("failed to unmarshal PackageExceptionFile: %v", err)
	}

	if decoded.Reviewer != original.Reviewer {
		t.Errorf("Reviewer: got %q, want %q", decoded.Reviewer, original.Reviewer)
	}
	if decoded.Timestamp != original.Timestamp {
		t.Errorf("Timestamp: got %q, want %q", decoded.Timestamp, original.Timestamp)
	}
	if decoded.BuildID != original.BuildID {
		t.Errorf("BuildID: got %q, want %q", decoded.BuildID, original.BuildID)
	}

	if len(decoded.Exceptions) != 1 {
		t.Fatalf("expected 1 exception, got %d", len(decoded.Exceptions))
	}

	exc := decoded.Exceptions[0]
	if exc.PackageType != "rpm" {
		t.Errorf("PackageType: got %q, want %q", exc.PackageType, "rpm")
	}
	if exc.PackageName != "openssl" {
		t.Errorf("PackageName: got %q, want %q", exc.PackageName, "openssl")
	}
	if exc.Reason != original.Exceptions[0].Reason {
		t.Errorf("Reason: got %q, want %q", exc.Reason, original.Exceptions[0].Reason)
	}
	if exc.Expires != "2026-06-30" {
		t.Errorf("Expires: got %q, want %q", exc.Expires, "2026-06-30")
	}

	if len(exc.CVEsCovered) != 1 {
		t.Fatalf("expected 1 CVECoverageEntry, got %d", len(exc.CVEsCovered))
	}

	cve := exc.CVEsCovered[0]
	if cve.CVEID != "CVE-2024-5555" {
		t.Errorf("CVEID: got %q, want %q", cve.CVEID, "CVE-2024-5555")
	}
	if cve.Severity != "HIGH" {
		t.Errorf("Severity: got %q, want %q", cve.Severity, "HIGH")
	}
	if cve.PackageVersion != "3.0.8" {
		t.Errorf("PackageVersion: got %q, want %q", cve.PackageVersion, "3.0.8")
	}
	if cve.FixedVersion != "3.0.15" {
		t.Errorf("FixedVersion: got %q, want %q", cve.FixedVersion, "3.0.15")
	}
	if !cve.HasFix {
		t.Error("expected HasFix to be true")
	}
}

func TestPackageException_ExceptionKey(t *testing.T) {
	exc := PackageException{
		PackageType: "rpm",
		PackageName: "openssl",
	}

	got := exc.ExceptionKey()
	want := "rpm:openssl"
	if got != want {
		t.Errorf("ExceptionKey(): got %q, want %q", got, want)
	}
}
