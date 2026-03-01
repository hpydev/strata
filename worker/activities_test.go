package main

import (
	"encoding/json"
	"os"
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
		gate     GateResult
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
			name:    "gate_failed uses status tag",
			status:  "gate_failed",
			gate:    GateResult{Blocking: []Finding{{CVEID: "CVE-1"}}, Counts: CVECounts{Critical: 1}},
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

func TestPersistExceptions(t *testing.T) {
	// Create a temp exceptions file with one existing entry
	tmpFile, err := os.CreateTemp("", "exceptions-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	existing := ExceptionsFile{
		Exceptions: []CVEException{
			{CVEID: "CVE-2024-0000", Reason: "existing", Expires: "2099-12-31"},
		},
	}
	data, _ := json.MarshalIndent(existing, "", "  ")
	os.WriteFile(tmpFile.Name(), data, 0644)

	// Persist two new exceptions — one with Persist=true, one with Persist=false
	newExceptions := []ReviewException{
		{CVEID: "CVE-2024-1111", Reason: "not reachable", Expires: "2026-06-01", Persist: true},
		{CVEID: "CVE-2024-2222", Reason: "one-time only", Expires: "", Persist: false},
	}

	err = persistExceptionsToFile(tmpFile.Name(), newExceptions)
	if err != nil {
		t.Fatalf("persistExceptionsToFile: %v", err)
	}

	// Read back and verify
	result, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	var got ExceptionsFile
	json.Unmarshal(result, &got)

	// Should have 2 entries: original + the one with Persist=true (Persist=false skipped)
	if len(got.Exceptions) != 2 {
		t.Fatalf("expected 2 exceptions, got %d", len(got.Exceptions))
	}
	if got.Exceptions[0].CVEID != "CVE-2024-0000" {
		t.Errorf("expected CVE-2024-0000 at index 0, got %s", got.Exceptions[0].CVEID)
	}
	if got.Exceptions[1].CVEID != "CVE-2024-1111" {
		t.Errorf("expected CVE-2024-1111 at index 1, got %s", got.Exceptions[1].CVEID)
	}
	if got.Exceptions[1].Reason != "not reachable" {
		t.Errorf("expected 'not reachable', got %s", got.Exceptions[1].Reason)
	}
	if got.Exceptions[1].Expires != "2026-06-01" {
		t.Errorf("expected '2026-06-01', got %s", got.Exceptions[1].Expires)
	}
}
