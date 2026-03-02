package main

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/testsuite"
)

func TestEKSAMISBOMPipelineWorkflow_FansOutChildren(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)
	env.RegisterWorkflow(AMISBOMWorkflow)

	env.OnActivity("DiscoverAMIs", mock.Anything, "us-west-2", mock.Anything, mock.Anything).
		Return([]string{"ami-aaa", "ami-bbb"}, nil)

	env.OnWorkflow(AMISBOMWorkflow, mock.Anything, mock.Anything).Return(AMIWorkflowResult{
		AMIID:  "ami-mock",
		Status: "success",
	}, nil)

	env.OnActivity("UploadSummary", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	env.ExecuteWorkflow(EKSAMISBOMPipelineWorkflow, PipelineInput{
		Region:   "us-west-2",
		Workers:  3,
		S3Bucket: "test-bucket",
	})

	assert.True(t, env.IsWorkflowCompleted())
	assert.NoError(t, env.GetWorkflowError())

	var summary PipelineSummary
	assert.NoError(t, env.GetWorkflowResult(&summary))
	assert.Equal(t, 2, summary.TotalAMIs)
	assert.Equal(t, 2, summary.Succeeded)
}

func TestEKSAMISBOMPipelineWorkflow_NoAMIs(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)

	env.OnActivity("DiscoverAMIs", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return([]string{}, nil)

	env.ExecuteWorkflow(EKSAMISBOMPipelineWorkflow, PipelineInput{
		Region:  "us-west-2",
		Workers: 3,
	})

	assert.True(t, env.IsWorkflowCompleted())
	assert.NoError(t, env.GetWorkflowError())

	var summary PipelineSummary
	assert.NoError(t, env.GetWorkflowResult(&summary))
	assert.Equal(t, 0, summary.TotalAMIs)
}

// --- AMISBOMWorkflow (child workflow) tests ---

func testAMIWorkflowInput() AMIWorkflowInput {
	return AMIWorkflowInput{
		AMIID:              "ami-test123",
		Region:             "us-west-2",
		InstanceType:       "m5.large",
		SubnetID:           "subnet-abc",
		IAMInstanceProfile: "sbom-profile",
		S3Bucket:           "test-bucket",
	}
}

func TestAMISBOMWorkflow_HappyPath(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)

	env.OnActivity("LaunchInstance", mock.Anything, mock.Anything).
		Return(LaunchInstanceOutput{InstanceID: "i-abc123"}, nil)
	env.OnActivity("WaitForReady", mock.Anything, mock.Anything).
		Return(nil)
	env.OnActivity("GenerateSBOM", mock.Anything, mock.Anything).
		Return(GenerateSBOMOutput{S3Key: "eks-sboms/ami-test123/sbom.json"}, nil)
	env.OnActivity("TerminateInstance", mock.Anything, mock.Anything).
		Return(nil)

	env.ExecuteWorkflow(AMISBOMWorkflow, testAMIWorkflowInput())

	assert.True(t, env.IsWorkflowCompleted())
	assert.NoError(t, env.GetWorkflowError())

	var result AMIWorkflowResult
	assert.NoError(t, env.GetWorkflowResult(&result))
	assert.Equal(t, "success", result.Status)
	assert.Equal(t, "ami-test123", result.AMIID)
	assert.Equal(t, "i-abc123", result.InstanceID)
	assert.Equal(t, "eks-sboms/ami-test123/sbom.json", result.SBOMS3Key)
}

func TestAMISBOMWorkflow_LaunchFails_NoCleanup(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)

	env.OnActivity("LaunchInstance", mock.Anything, mock.Anything).
		Return(LaunchInstanceOutput{}, temporal.NewNonRetryableApplicationError(
			"LaunchInstance: InvalidAMIID.NotFound",
			"InvalidAMIID.NotFound",
			fmt.Errorf("ami not found"),
		))

	// TerminateInstance should NOT be called — no mock registered.

	env.ExecuteWorkflow(AMISBOMWorkflow, testAMIWorkflowInput())

	assert.True(t, env.IsWorkflowCompleted())
	err := env.GetWorkflowError()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "InvalidAMIID.NotFound")
}

func TestAMISBOMWorkflow_GenerateSBOMFails_CleansUp(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)

	env.OnActivity("LaunchInstance", mock.Anything, mock.Anything).
		Return(LaunchInstanceOutput{InstanceID: "i-abc123"}, nil)
	env.OnActivity("WaitForReady", mock.Anything, mock.Anything).
		Return(nil)
	env.OnActivity("GenerateSBOM", mock.Anything, mock.Anything).
		Return(GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
			"GenerateSBOM: command failed",
			"CommandFailed",
			nil,
		))
	// Deferred cleanup should call TerminateInstance.
	env.OnActivity("TerminateInstance", mock.Anything, mock.Anything).
		Return(nil)

	env.ExecuteWorkflow(AMISBOMWorkflow, testAMIWorkflowInput())

	assert.True(t, env.IsWorkflowCompleted())
	err := env.GetWorkflowError()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "CommandFailed")
}
