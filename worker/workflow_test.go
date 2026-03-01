package main

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/sdk/testsuite"
)

func TestAMIPipelineWorkflow_HappyPath(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test123",
		BuildDate: "2026-02-27",
		SBOMS3URI: "s3://test-bucket/build-001/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateReport{
		Passed: true,
		Counts: CVECounts{Low: 1},
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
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

func TestAMIPipelineWorkflow_GateFailAcceptRisk(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test789",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-003/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-3", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateReport{
		Passed: false,
		Counts: CVECounts{Critical: 1},
		Actions: []PackageAction{
			{
				PackageName: "test-pkg",
				Blocking:    true,
				Modules: []VulnerableModule{
					{CVEs: []CVEInfo{{ID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"}}},
				},
			},
		},
		Findings: []Finding{
			{SnapshotID: "snap-3", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("PersistExceptions", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	// Send accept signal after workflow starts waiting
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignal{
			Reviewer: "alan",
			Exceptions: []ReviewException{
				{CVEID: "CVE-2024-9999", Reason: "Not reachable", Expires: "2026-06-01", Persist: true},
			},
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var result PipelineResult
	require.NoError(t, env.GetWorkflowResult(&result))
	require.Equal(t, "ami-test789", result.AMIID)
	require.False(t, result.GatePassed)
}

func TestAMIPipelineWorkflow_GateFailReject(t *testing.T) {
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

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateReport{
		Passed: false,
		Counts: CVECounts{Critical: 1},
		Actions: []PackageAction{
			{
				PackageName: "test-pkg",
				Blocking:    true,
				Modules: []VulnerableModule{
					{CVEs: []CVEInfo{{ID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"}}},
				},
			},
		},
		Findings: []Finding{
			{SnapshotID: "snap-2", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// Send reject signal
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-reject", ReviewRejectSignal{
			Reviewer: "alan",
			Reason:   "Too many critical CVEs",
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "rejected")

	// UpdateKarpenter and PersistExceptions should NOT have been called
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}

func TestAMIPipelineWorkflow_GateFailTimeout(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test-timeout",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-004/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-4", CVEID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateReport{
		Passed: false,
		Counts: CVECounts{High: 1},
		Actions: []PackageAction{
			{
				PackageName: "test-pkg",
				Blocking:    true,
				Modules: []VulnerableModule{
					{CVEs: []CVEInfo{{ID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"}}},
				},
			},
		},
		Findings: []Finding{
			{SnapshotID: "snap-4", CVEID: "CVE-2024-8888", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// No signal sent — let the 24h timer fire.
	// Temporal test env auto-skips timers.

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "review_timeout")

	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}

func TestAMIPipelineWorkflow_GateFailAcceptNoPersist(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	env.OnActivity("BuildAMI", mock.Anything, mock.Anything).Return(BuildAMIOutput{
		AMIID:     "ami-test-nopersist",
		BuildDate: "2026-02-28",
		SBOMS3URI: "s3://test-bucket/build-005/sbom.cdx.json",
	}, nil)

	env.OnActivity("ScanSBOM", mock.Anything, mock.Anything).Return(ScanSBOMOutput{
		Findings: []Finding{
			{SnapshotID: "snap-5", CVEID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(GateReport{
		Passed: false,
		Counts: CVECounts{High: 1},
		Actions: []PackageAction{
			{
				PackageName: "test-pkg",
				Blocking:    true,
				Modules: []VulnerableModule{
					{CVEs: []CVEInfo{{ID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"}}},
				},
			},
		},
		Findings: []Finding{
			{SnapshotID: "snap-5", CVEID: "CVE-2024-7777", Severity: "HIGH", HasFix: true, State: "active"},
		},
	}, nil)

	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	// Accept with no persistent exceptions (empty list)
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignal{
			Reviewer:   "alan",
			Exceptions: []ReviewException{},
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	// PersistExceptions should NOT be called (empty list)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}
