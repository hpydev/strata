package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"go.temporal.io/sdk/testsuite"
)

func TestEKSAMISBOMPipelineWorkflow_FansOutChildren(t *testing.T) {
	suite := &testsuite.WorkflowTestSuite{}
	env := suite.NewTestWorkflowEnvironment()

	a := &Activities{}
	env.RegisterActivity(a)
	env.RegisterWorkflow(AMISBOMWorkflow)

	env.OnActivity("DiscoverAMIs", mock.Anything, "us-west-2", mock.Anything).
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

	env.OnActivity("DiscoverAMIs", mock.Anything, mock.Anything, mock.Anything).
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
