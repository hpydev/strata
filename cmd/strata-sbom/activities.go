package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

// Activities holds shared AWS clients for all SBOM pipeline activities.
type Activities struct {
	EC2Client *ec2.Client
	SSMClient *ssm.Client
	S3Client  *s3.Client
}

// sbomS3Key returns the S3 key for an AMI's SBOM.
func sbomS3Key(amiID string) string {
	return fmt.Sprintf("eks-sboms/%s/sbom.json", amiID)
}

// classifyEC2Error inspects an error message for non-retryable EC2 error codes
// and returns a temporal.ApplicationError accordingly.
func classifyEC2Error(err error, activityName string) error {
	nonRetryableCodes := []string{
		"InvalidAMIID.NotFound",
		"AuthFailure",
		"UnauthorizedOperation",
		"InsufficientInstanceCapacity",
	}
	msg := err.Error()
	for _, code := range nonRetryableCodes {
		if strings.Contains(msg, code) {
			return temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("%s: %s", activityName, msg),
				code,
				err,
			)
		}
	}
	return fmt.Errorf("%s: %w", activityName, err)
}

// DiscoverAMIs queries EC2 DescribeImages for EKS-optimized AMIs published by
// AWS (owner 602401143452) within the given lookback window. Returns AMI IDs.
func (a *Activities) DiscoverAMIs(ctx context.Context, region string, lookback time.Duration, namePattern string) ([]string, error) {
	cutoff := time.Now().Add(-lookback)

	input := &ec2.DescribeImagesInput{
		Owners: []string{"602401143452"},
		Filters: []ec2types.Filter{
			{
				Name:   aws.String("name"),
				Values: []string{namePattern},
			},
			{
				Name:   aws.String("state"),
				Values: []string{"available"},
			},
		},
	}

	output, err := a.EC2Client.DescribeImages(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("DiscoverAMIs: DescribeImages: %w", err)
	}

	var amiIDs []string
	for _, img := range output.Images {
		created := aws.ToString(img.CreationDate)
		t, parseErr := time.Parse(time.RFC3339, created)
		if parseErr != nil {
			continue
		}
		if t.Before(cutoff) {
			continue
		}
		amiIDs = append(amiIDs, aws.ToString(img.ImageId))
	}

	return amiIDs, nil
}

// LaunchInstance launches a single EC2 instance for SBOM generation.
func (a *Activities) LaunchInstance(ctx context.Context, input LaunchInstanceInput) (LaunchInstanceOutput, error) {
	runInput := &ec2.RunInstancesInput{
		ImageId:      aws.String(input.AMIID),
		InstanceType: ec2types.InstanceType(input.InstanceType),
		MinCount:     aws.Int32(1),
		MaxCount:     aws.Int32(1),
		SubnetId:     aws.String(input.SubnetID),
		IamInstanceProfile: &ec2types.IamInstanceProfileSpecification{
			Name: aws.String(input.IAMInstanceProfile),
		},
		TagSpecifications: []ec2types.TagSpecification{
			{
				ResourceType: ec2types.ResourceTypeInstance,
				Tags: []ec2types.Tag{
					{Key: aws.String("eks-sbom-pipeline"), Value: aws.String("true")},
					{Key: aws.String("ami-id"), Value: aws.String(input.AMIID)},
					{Key: aws.String("Name"), Value: aws.String(fmt.Sprintf("sbom-scan-%s", input.AMIID))},
				},
			},
		},
	}

	result, err := a.EC2Client.RunInstances(ctx, runInput)
	if err != nil {
		return LaunchInstanceOutput{}, classifyEC2Error(err, "LaunchInstance")
	}

	if len(result.Instances) == 0 {
		return LaunchInstanceOutput{}, fmt.Errorf("LaunchInstance: RunInstances returned no instances")
	}

	instanceID := aws.ToString(result.Instances[0].InstanceId)
	return LaunchInstanceOutput{InstanceID: instanceID}, nil
}

// TerminateInstance terminates a single EC2 instance.
func (a *Activities) TerminateInstance(ctx context.Context, input TerminateInstanceInput) error {
	_, err := a.EC2Client.TerminateInstances(ctx, &ec2.TerminateInstancesInput{
		InstanceIds: []string{input.InstanceID},
	})
	if err != nil {
		return fmt.Errorf("TerminateInstance: %w", err)
	}
	return nil
}

// WaitForReady polls until an EC2 instance passes system and instance status
// checks, then waits until the SSM agent reports Online. Heartbeats every 15s.
// Tolerates up to 3 consecutive transient API errors before failing.
func (a *Activities) WaitForReady(ctx context.Context, input WaitForReadyInput) error {
	const maxConsecutiveErrors = 3

	// Phase 1: Wait for EC2 instance status checks to pass.
	consecutiveErrors := 0
phase1:
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		statusOutput, err := a.EC2Client.DescribeInstanceStatus(ctx, &ec2.DescribeInstanceStatusInput{
			InstanceIds: []string{input.InstanceID},
		})
		if err != nil {
			consecutiveErrors++
			if consecutiveErrors > maxConsecutiveErrors {
				return fmt.Errorf("WaitForReady: DescribeInstanceStatus (after %d consecutive errors): %w", consecutiveErrors, err)
			}
			activity.RecordHeartbeat(ctx, "retrying after transient EC2 API error")
			time.Sleep(15 * time.Second)
			continue
		}
		consecutiveErrors = 0

		if len(statusOutput.InstanceStatuses) > 0 {
			status := statusOutput.InstanceStatuses[0]
			systemOK := status.SystemStatus != nil &&
				status.SystemStatus.Status == ec2types.SummaryStatusOk
			instanceOK := status.InstanceStatus != nil &&
				status.InstanceStatus.Status == ec2types.SummaryStatusOk
			if systemOK && instanceOK {
				break phase1
			}
		}

		activity.RecordHeartbeat(ctx, "waiting for instance status checks")
		time.Sleep(15 * time.Second)
	}

	// Phase 2: Wait for SSM agent to report Online.
	consecutiveErrors = 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		infoOutput, err := a.SSMClient.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{
			Filters: []ssmtypes.InstanceInformationStringFilter{
				{
					Key:    aws.String("InstanceIds"),
					Values: []string{input.InstanceID},
				},
			},
		})
		if err != nil {
			consecutiveErrors++
			if consecutiveErrors > maxConsecutiveErrors {
				return fmt.Errorf("WaitForReady: DescribeInstanceInformation (after %d consecutive errors): %w", consecutiveErrors, err)
			}
			activity.RecordHeartbeat(ctx, "retrying after transient SSM API error")
			time.Sleep(15 * time.Second)
			continue
		}
		consecutiveErrors = 0

		if len(infoOutput.InstanceInformationList) > 0 {
			info := infoOutput.InstanceInformationList[0]
			if info.PingStatus == ssmtypes.PingStatusOnline {
				return nil
			}
		}

		activity.RecordHeartbeat(ctx, "waiting for SSM agent online")
		time.Sleep(15 * time.Second)
	}
}

// GenerateSBOM sends an SSM RunShellScript command to install syft, generate an
// SBOM of the root filesystem, and upload the result to S3. It polls until the
// command completes and verifies the S3 object exists.
func (a *Activities) GenerateSBOM(ctx context.Context, input GenerateSBOMInput) (GenerateSBOMOutput, error) {
	s3Key := sbomS3Key(input.AMIID)

	// Build the shell script that runs on the instance.
	script := fmt.Sprintf(`#!/bin/bash
set -euo pipefail
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
sudo syft / -o syft-json=/tmp/sbom.json
aws s3 cp /tmp/sbom.json s3://%s/%s --region %s
`, input.S3Bucket, s3Key, input.Region)

	sendOutput, err := a.SSMClient.SendCommand(ctx, &ssm.SendCommandInput{
		InstanceIds:  []string{input.InstanceID},
		DocumentName: aws.String("AWS-RunShellScript"),
		Parameters: map[string][]string{
			"commands":         {script},
			"executionTimeout": {"1200"},
		},
	})
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: SendCommand: %w", err)
	}

	commandID := aws.ToString(sendOutput.Command.CommandId)

	// Poll for command completion.
	for {
		select {
		case <-ctx.Done():
			return GenerateSBOMOutput{}, ctx.Err()
		default:
		}

		invocation, err := a.SSMClient.GetCommandInvocation(ctx, &ssm.GetCommandInvocationInput{
			CommandId:  aws.String(commandID),
			InstanceId: aws.String(input.InstanceID),
		})
		if err != nil {
			// The invocation may not be available immediately; treat as pending.
			if !strings.Contains(err.Error(), "InvocationDoesNotExist") {
				return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: GetCommandInvocation: %w", err)
			}
		} else {
			switch invocation.Status {
			case ssmtypes.CommandInvocationStatusSuccess:
				// Verify S3 object exists.
				_, headErr := a.S3Client.HeadObject(ctx, &s3.HeadObjectInput{
					Bucket: aws.String(input.S3Bucket),
					Key:    aws.String(s3Key),
				})
				if headErr != nil {
					return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: SBOM not found in S3 after successful command: %w", headErr)
				}
				return GenerateSBOMOutput{S3Key: s3Key}, nil
			case ssmtypes.CommandInvocationStatusFailed:
				return GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
					fmt.Sprintf("GenerateSBOM: command failed: %s", aws.ToString(invocation.StandardErrorContent)),
					"CommandFailed",
					nil,
				)
			case ssmtypes.CommandInvocationStatusTimedOut:
				return GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
					"GenerateSBOM: command timed out",
					"CommandTimedOut",
					nil,
				)
			case ssmtypes.CommandInvocationStatusCancelled:
				return GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
					"GenerateSBOM: command was cancelled",
					"CommandCancelled",
					nil,
				)
			}
		}

		activity.RecordHeartbeat(ctx, fmt.Sprintf("waiting for command %s", commandID))
		time.Sleep(30 * time.Second)
	}
}

// UploadSummary marshals a PipelineSummary to JSON and uploads it to S3.
func (a *Activities) UploadSummary(ctx context.Context, bucket string, summary PipelineSummary) error {
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("UploadSummary: marshal: %w", err)
	}

	key := fmt.Sprintf("eks-sboms/runs/%s/summary.json", summary.RunID)
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("UploadSummary: PutObject: %w", err)
	}

	return nil
}
