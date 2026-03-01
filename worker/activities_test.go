package main

import (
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
