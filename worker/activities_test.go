package main

import (
	"encoding/json"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// Ensure imports are used.
var _ = aws.String
var _ ec2types.Tag

func TestAmiTagsForStatus(t *testing.T) {
	tests := []struct {
		name     string
		status   string
		reviewer string
		gate     GateReport
		wantTag  string
		wantVal  string
	}{
		{
			name:    "staged uses approved tag",
			status:  "staged",
			wantTag: "pipeline:approved",
			wantVal: "true",
		},
		{
			name:     "risk_accepted uses approved tag with reviewer",
			status:   "risk_accepted",
			reviewer: "alan",
			wantTag:  "pipeline:risk-accepted-by",
			wantVal:  "alan",
		},
		{
			name:     "rejected uses rejected-by tag",
			status:   "rejected",
			reviewer: "alan",
			wantTag:  "pipeline:rejected-by",
			wantVal:  "alan",
		},
		{
			name:    "review_timeout uses status tag",
			status:  "review_timeout",
			wantTag: "pipeline:status",
			wantVal: "review_timeout",
		},
		{
			name:   "gate_failed uses status tag",
			status: "gate_failed",
			gate: GateReport{
				Counts: CVECounts{Critical: 1},
				Actions: []PackageAction{
					{
						Blocking: true,
						Modules: []VulnerableModule{
							{CVEs: []CVEInfo{{ID: "CVE-1", Severity: "CRITICAL"}}},
						},
					},
				},
			},
			wantTag: "pipeline:status",
			wantVal: "gate_failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tags := amiTagsForStatus(tt.status, tt.reviewer, tt.gate)
			found := false
			for _, tag := range tags {
				if *tag.Key == tt.wantTag && *tag.Value == tt.wantVal {
					found = true
				}
			}
			if !found {
				keys := make([]string, len(tags))
				for i, tag := range tags {
					keys[i] = *tag.Key + "=" + *tag.Value
				}
				t.Errorf("expected tag %s=%s for status %s, got tags: %v", tt.wantTag, tt.wantVal, tt.status, keys)
			}
		})
	}
}

func TestParseExceptionsFile(t *testing.T) {
	// Verify PackageExceptionFile JSON round-trip (replaces old file-based test).
	file := PackageExceptionFile{
		Reviewer:  "alan",
		Timestamp: "2026-03-01T00:00:00Z",
		BuildID:   "build-001",
		Exceptions: []PackageExceptionEntry{
			{
				PackageType: "rpm",
				PackageName: "openssl",
				Reason:      "not reachable",
				Expires:     "2026-06-01",
				CVEsCovered: []CVECoverageEntry{
					{CVEID: "CVE-2024-1111", Severity: "HIGH", PackageVersion: "1.1.1", HasFix: true},
				},
			},
		},
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got PackageExceptionFile
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if got.Reviewer != "alan" {
		t.Errorf("expected reviewer 'alan', got %s", got.Reviewer)
	}
	if len(got.Exceptions) != 1 {
		t.Fatalf("expected 1 exception, got %d", len(got.Exceptions))
	}
	if got.Exceptions[0].PackageName != "openssl" {
		t.Errorf("expected package 'openssl', got %s", got.Exceptions[0].PackageName)
	}
	if len(got.Exceptions[0].CVEsCovered) != 1 {
		t.Fatalf("expected 1 CVE covered, got %d", len(got.Exceptions[0].CVEsCovered))
	}
	if got.Exceptions[0].CVEsCovered[0].CVEID != "CVE-2024-1111" {
		t.Errorf("expected CVE-2024-1111, got %s", got.Exceptions[0].CVEsCovered[0].CVEID)
	}
}
