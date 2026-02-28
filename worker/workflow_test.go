package main

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/sdk/testsuite"
)

func TestAMIPipelineWorkflow_HappyPath(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	// Mock BuildAMI
	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test123",
		BuildDate: "2026-02-27",
		SBOMS3URI: "s3://test-bucket/build-001/sbom.cdx.json",
	}, nil)

	// Mock ScanSBOM — return one LOW finding (should pass gate)
	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	// Mock EvaluateGate — gate passes
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed:   true,
		Blocking: nil,
		Counts:   CVECounts{Low: 1},
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	// Mock WriteMetadata
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// Mock UpdateKarpenter
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var result PipelineResult
	require.NoError(t, env.GetWorkflowResult(&result))
	require.Equal(t, "ami-test123", result.AMIID)
	require.True(t, result.GatePassed)
	require.Equal(t, 1, result.CVECounts.Low)
}

func TestAMIPipelineWorkflow_GateFails(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test456",
		BuildDate: "2026-02-27",
		SBOMS3URI: "s3://test-bucket/build-002/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateResult{
		Passed: false,
		Blocking: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
		Counts: CVECounts{Critical: 1},
		Findings: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	// WriteMetadata is called but returns non-retryable error (gate failed)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(
		fmt.Errorf("Quality gate failed. 1 blocking CVEs. AMI deregistered."))

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())

	// UpdateKarpenter should NOT have been called
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}
