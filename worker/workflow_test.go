package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.temporal.io/sdk/testsuite"
)

// failingGateReport returns a GateReport that fails the gate with one CRITICAL CVE.
func failingGateReport() GateReport {
	return GateReport{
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
			{SnapshotID: "snap-1", CVEID: "CVE-2024-9999", Severity: "CRITICAL", HasFix: true, State: "active"},
		},
	}
}

// passingGateReport returns a GateReport that passes the gate with one LOW CVE.
func passingGateReport() GateReport {
	return GateReport{
		Passed: true,
		Counts: CVECounts{Low: 1},
		Findings: []Finding{
			{SnapshotID: "snap-1", CVEID: "CVE-2024-0001", Severity: "LOW", HasFix: false, State: "active"},
		},
	}
}

func setupCommonMocks(env *testsuite.TestWorkflowEnvironment) {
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
}

// TestAMIPipelineWorkflow_IterativeGate_PassOnFirstEval verifies that when the gate
// passes on the first evaluation, the workflow completes successfully with
// WriteMetadata and UpdateKarpenter called (no review loop entered).
func TestAMIPipelineWorkflow_IterativeGate_PassOnFirstEval(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	setupCommonMocks(env)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(passingGateReport(), nil)
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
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

	// PersistExceptions should NOT be called when gate passes first time.
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}

// TestAMIPipelineWorkflow_IterativeGate_AcceptAndReEval verifies the iterative loop:
// gate fails first, reviewer accepts (uploads exceptions), gate re-evaluates and passes.
func TestAMIPipelineWorkflow_IterativeGate_AcceptAndReEval(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	setupCommonMocks(env)

	// EvaluateGate: first call fails, second call passes.
	evalCount := 0
	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(
		func(ctx context.Context, input EvaluateGateInputV2) (GateReport, error) {
			evalCount++
			if evalCount == 1 {
				return failingGateReport(), nil
			}
			return passingGateReport(), nil
		},
	)

	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("PersistExceptions", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("UpdateKarpenter", mock.Anything, mock.Anything).Return(nil)

	// Send accept signal after workflow starts waiting.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-accept", ReviewAcceptSignalV2{
			Reviewer: "alan",
			BuildID:  "test-build",
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.NoError(t, env.GetWorkflowError())

	var result PipelineResult
	require.NoError(t, env.GetWorkflowResult(&result))
	require.Equal(t, "ami-test123", result.AMIID)
	require.True(t, result.GatePassed)

	// EvaluateGate should have been called twice.
	require.Equal(t, 2, evalCount)

	// PersistExceptions should have been called.
	env.AssertCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}

// TestAMIPipelineWorkflow_IterativeGate_CancelPreservesExceptions verifies that when
// the gate fails and the reviewer cancels, PersistExceptions and UpdateKarpenter
// are NOT called, and WriteMetadata IS called with "cancelled" status.
func TestAMIPipelineWorkflow_IterativeGate_CancelPreservesExceptions(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	setupCommonMocks(env)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(failingGateReport(), nil)
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// Send cancel signal after workflow starts waiting.
	env.RegisterDelayedCallback(func() {
		env.SignalWorkflow("review-cancel", ReviewCancelSignal{
			Reviewer: "alan",
			Reason:   "Too many critical CVEs",
		})
	}, 0)

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "cancelled")

	// PersistExceptions and UpdateKarpenter should NOT have been called.
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
}

// TestAMIPipelineWorkflow_IterativeGate_Timeout verifies that when the gate fails
// and no signal is sent within 24h, the workflow times out and UpdateKarpenter
// is NOT called.
func TestAMIPipelineWorkflow_IterativeGate_Timeout(t *testing.T) {
	testSuite := &testsuite.WorkflowTestSuite{}
	env := testSuite.NewTestWorkflowEnvironment()
	env.RegisterActivity(&Activities{})

	setupCommonMocks(env)

	env.OnActivity("EvaluateGate", mock.Anything, mock.Anything).Return(failingGateReport(), nil)
	env.OnActivity("SaveGateReport", mock.Anything, mock.Anything, mock.Anything).Return(nil)
	env.OnActivity("WriteMetadata", mock.Anything, mock.Anything).Return(nil)

	// No signal sent — let the 24h timer fire.
	// Temporal test env auto-skips timers.

	env.ExecuteWorkflow(AMIPipelineWorkflow, "al2023")

	require.True(t, env.IsWorkflowCompleted())
	require.Error(t, env.GetWorkflowError())
	require.Contains(t, env.GetWorkflowError().Error(), "review_timeout")

	// UpdateKarpenter and PersistExceptions should NOT have been called.
	env.AssertNotCalled(t, "UpdateKarpenter", mock.Anything, mock.Anything)
	env.AssertNotCalled(t, "PersistExceptions", mock.Anything, mock.Anything)
}
