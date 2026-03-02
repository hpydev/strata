package main

import (
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const taskQueue = "eks-sbom-pipeline"

// AMISBOMWorkflow processes a single AMI: launches an instance, waits for it to
// become ready, generates an SBOM via SSH, then terminates the instance. A
// deferred cleanup ensures the instance is terminated even on workflow
// cancellation or activity failure.
func AMISBOMWorkflow(ctx workflow.Context, input AMIWorkflowInput) (AMIWorkflowResult, error) {
	logger := workflow.GetLogger(ctx)
	start := workflow.Now(ctx)

	result := AMIWorkflowResult{
		AMIID: input.AMIID,
	}

	// Retry policies.
	standardRetry := &temporal.RetryPolicy{
		InitialInterval:    10 * time.Second,
		BackoffCoefficient: 2.0,
		MaximumInterval:    5 * time.Minute,
		MaximumAttempts:    3,
	}
	cleanupRetry := &temporal.RetryPolicy{
		InitialInterval:    10 * time.Second,
		BackoffCoefficient: 2.0,
		MaximumInterval:    5 * time.Minute,
		MaximumAttempts:    5,
	}

	// Track instance ID for deferred cleanup.
	var instanceID string

	// Deferred cleanup: terminate instance even if workflow is cancelled.
	defer func() {
		if instanceID == "" {
			return
		}
		logger.Warn("Deferred cleanup: terminating instance", "instance_id", instanceID)
		cleanupCtx, _ := workflow.NewDisconnectedContext(ctx)
		cleanupCtx = workflow.WithActivityOptions(cleanupCtx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Minute,
			RetryPolicy:         cleanupRetry,
		})
		_ = workflow.ExecuteActivity(cleanupCtx, "TerminateInstance", TerminateInstanceInput{
			InstanceID: instanceID,
			Region:     input.Region,
		}).Get(cleanupCtx, nil)
	}()

	// Step 1: Launch instance.
	launchCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	var launchOutput LaunchInstanceOutput
	err := workflow.ExecuteActivity(launchCtx, "LaunchInstance", LaunchInstanceInput{
		AMIID:           input.AMIID,
		Region:          input.Region,
		InstanceType:    input.InstanceType,
		SubnetID:        input.SubnetID,
		KeyPairName:     input.KeyPairName,
		SecurityGroupID: input.SecurityGroupID,
	}).Get(ctx, &launchOutput)
	if err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	instanceID = launchOutput.InstanceID
	result.InstanceID = instanceID
	logger.Info("Instance launched", "instance_id", instanceID, "public_ip", launchOutput.PublicIP)

	// Step 2: Wait for instance to be ready (EC2 status + SSH connectivity).
	waitCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		HeartbeatTimeout:    1 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			MaximumAttempts: 1,
		},
	})
	err = workflow.ExecuteActivity(waitCtx, "WaitForReady", WaitForReadyInput{
		InstanceID:    instanceID,
		Region:        input.Region,
		PublicIP:      launchOutput.PublicIP,
		PrivateKeyPEM: input.PrivateKeyPEM,
		SSHUser:       input.SSHUser,
	}).Get(ctx, nil)
	if err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	logger.Info("Instance ready", "instance_id", instanceID)

	// Step 3: Generate SBOM via SSH.
	sbomCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 20 * time.Minute,
		HeartbeatTimeout:    2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    30 * time.Second,
			BackoffCoefficient: 1.5,
			MaximumAttempts:    2,
		},
	})
	var sbomOutput GenerateSBOMOutput
	err = workflow.ExecuteActivity(sbomCtx, "GenerateSBOM", GenerateSBOMInput{
		InstanceID:    instanceID,
		AMIID:         input.AMIID,
		S3Bucket:      input.S3Bucket,
		PublicIP:      launchOutput.PublicIP,
		PrivateKeyPEM: input.PrivateKeyPEM,
		SSHUser:       input.SSHUser,
	}).Get(ctx, &sbomOutput)
	if err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	result.SBOMS3Key = sbomOutput.S3Key
	logger.Info("SBOM generated", "s3_key", sbomOutput.S3Key)

	// Step 4: Explicitly terminate instance.
	terminateCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         cleanupRetry,
	})
	err = workflow.ExecuteActivity(terminateCtx, "TerminateInstance", TerminateInstanceInput{
		InstanceID: instanceID,
		Region:     input.Region,
	}).Get(ctx, nil)
	if err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	// Clear instanceID so deferred cleanup doesn't double-terminate.
	instanceID = ""
	logger.Info("Instance terminated", "ami_id", input.AMIID)

	result.Status = "success"
	result.Duration = workflow.Now(ctx).Sub(start)
	return result, nil
}

// EKSAMISBOMPipelineWorkflow is the root workflow that sets up SSH
// infrastructure, discovers EKS AMIs, fans out child workflows with bounded
// concurrency, and cleans up SSH infrastructure on completion.
func EKSAMISBOMPipelineWorkflow(ctx workflow.Context, input PipelineInput) (PipelineSummary, error) {
	logger := workflow.GetLogger(ctx)

	summary := PipelineSummary{
		RunID:     workflow.GetInfo(ctx).WorkflowExecution.ID,
		Region:    input.Region,
		StartedAt: workflow.Now(ctx).UTC().Format(time.RFC3339),
	}

	// Default concurrency.
	workers := input.Workers
	if workers <= 0 {
		workers = 3
	}

	// Default SSH user.
	sshUser := input.SSHUser
	if sshUser == "" {
		sshUser = "ec2-user"
	}

	infraRetry := &temporal.RetryPolicy{
		InitialInterval:    10 * time.Second,
		BackoffCoefficient: 2.0,
		MaximumInterval:    5 * time.Minute,
		MaximumAttempts:    5,
	}

	// Step 1: Set up SSH infrastructure (key pair + security group).
	setupCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         infraRetry,
	})
	var sshInfra SetupSSHInfraOutput
	err := workflow.ExecuteActivity(setupCtx, "SetupSSHInfra", SetupSSHInfraInput{
		RunID:    summary.RunID,
		SubnetID: input.SubnetID,
		SSHCidr:  input.SSHCidr,
	}).Get(ctx, &sshInfra)
	if err != nil {
		return summary, fmt.Errorf("SetupSSHInfra: %w", err)
	}
	logger.Info("SSH infrastructure created",
		"key_pair", sshInfra.KeyPairName,
		"security_group", sshInfra.SecurityGroupID,
	)

	// Deferred cleanup: always clean up SSH infrastructure.
	defer func() {
		logger.Info("Cleaning up SSH infrastructure")
		cleanupCtx, _ := workflow.NewDisconnectedContext(ctx)
		cleanupCtx = workflow.WithActivityOptions(cleanupCtx, workflow.ActivityOptions{
			StartToCloseTimeout: 2 * time.Minute,
			RetryPolicy:         infraRetry,
		})
		_ = workflow.ExecuteActivity(cleanupCtx, "CleanupSSHInfra", CleanupSSHInfraInput{
			KeyPairName:     sshInfra.KeyPairName,
			SecurityGroupID: sshInfra.SecurityGroupID,
		}).Get(cleanupCtx, nil)
	}()

	// Step 2: Discover AMIs if none were provided explicitly.
	amiIDs := input.AMIIDs
	if len(amiIDs) == 0 {
		namePattern := input.NamePattern
		if namePattern == "" {
			namePattern = "amazon-eks-node-*"
		}
		discoverCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 2 * time.Minute,
			RetryPolicy: &temporal.RetryPolicy{
				InitialInterval:    10 * time.Second,
				BackoffCoefficient: 2.0,
				MaximumInterval:    5 * time.Minute,
				MaximumAttempts:    3,
			},
		})
		err := workflow.ExecuteActivity(discoverCtx, "DiscoverAMIs", input.Region, input.Lookback, namePattern).Get(ctx, &amiIDs)
		if err != nil {
			return summary, fmt.Errorf("DiscoverAMIs: %w", err)
		}
	}

	summary.TotalAMIs = len(amiIDs)
	if len(amiIDs) == 0 {
		logger.Info("No AMIs found, nothing to process")
		summary.CompletedAt = workflow.Now(ctx).UTC().Format(time.RFC3339)
		return summary, nil
	}

	logger.Info("Discovered AMIs", "count", len(amiIDs))

	// Step 3: Fan out child workflows with bounded concurrency.
	sem := workflow.NewSemaphore(ctx, int64(workers))
	var futures []workflow.ChildWorkflowFuture

	for _, amiID := range amiIDs {
		if err := sem.Acquire(ctx, 1); err != nil {
			return summary, fmt.Errorf("semaphore acquire: %w", err)
		}

		childInput := AMIWorkflowInput{
			AMIID:           amiID,
			Region:          input.Region,
			InstanceType:    input.InstanceType,
			SubnetID:        input.SubnetID,
			S3Bucket:        input.S3Bucket,
			KeyPairName:     sshInfra.KeyPairName,
			SecurityGroupID: sshInfra.SecurityGroupID,
			PrivateKeyPEM:   sshInfra.PrivateKeyPEM,
			SSHUser:         sshUser,
		}

		childCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
			WorkflowID: fmt.Sprintf("%s-ami-%s", summary.RunID, amiID),
		})

		future := workflow.ExecuteChildWorkflow(childCtx, AMISBOMWorkflow, childInput)
		futures = append(futures, future)

		// Release semaphore when child completes.
		workflow.Go(ctx, func(gCtx workflow.Context) {
			_ = future.Get(gCtx, nil)
			sem.Release(1)
		})
	}

	// Step 4: Collect results from all child workflows.
	for _, f := range futures {
		var childResult AMIWorkflowResult
		err := f.Get(ctx, &childResult)
		if err != nil {
			// Child workflow failed entirely — record as failed.
			summary.Failed++
			summary.Results = append(summary.Results, AMIWorkflowResult{
				Status: "failed",
				Error:  err.Error(),
			})
		} else {
			summary.Results = append(summary.Results, childResult)
			if childResult.Status == "success" {
				summary.Succeeded++
			} else {
				summary.Failed++
			}
		}
	}

	summary.CompletedAt = workflow.Now(ctx).UTC().Format(time.RFC3339)
	logger.Info("Pipeline complete", "succeeded", summary.Succeeded, "failed", summary.Failed)

	// Step 5: Upload summary to S3 (non-fatal).
	if input.S3Bucket != "" {
		uploadCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 2 * time.Minute,
			RetryPolicy: &temporal.RetryPolicy{
				InitialInterval:    10 * time.Second,
				BackoffCoefficient: 2.0,
				MaximumInterval:    5 * time.Minute,
				MaximumAttempts:    3,
			},
		})
		err := workflow.ExecuteActivity(uploadCtx, "UploadSummary", input.S3Bucket, summary).Get(ctx, nil)
		if err != nil {
			logger.Warn("Failed to upload summary (non-fatal)", "error", err)
		}
	}

	return summary, nil
}
