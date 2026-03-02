package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

// Activities holds shared AWS clients for all SBOM pipeline activities.
type Activities struct {
	EC2Client *ec2.Client
	S3Client  *s3.Client
	SSHUser   string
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

// SetupSSHInfra creates an ephemeral EC2 key pair and security group for SSH
// access. The key pair and security group are tagged for cleanup.
func (a *Activities) SetupSSHInfra(ctx context.Context, input SetupSSHInfraInput) (SetupSSHInfraOutput, error) {
	keyPairName := fmt.Sprintf("strata-sbom-%s", input.RunID)

	// Create key pair.
	kpOutput, err := a.EC2Client.CreateKeyPair(ctx, &ec2.CreateKeyPairInput{
		KeyName: aws.String(keyPairName),
		TagSpecifications: []ec2types.TagSpecification{
			{
				ResourceType: ec2types.ResourceTypeKeyPair,
				Tags: []ec2types.Tag{
					{Key: aws.String("eks-sbom-pipeline"), Value: aws.String("true")},
				},
			},
		},
	})
	if err != nil {
		return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: CreateKeyPair: %w", err)
	}
	privateKeyPEM := aws.ToString(kpOutput.KeyMaterial)

	// Determine SSH CIDR.
	sshCidr := input.SSHCidr
	if sshCidr == "" {
		ip, err := detectPublicIP()
		if err != nil {
			// Clean up key pair on failure.
			_, _ = a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
				KeyName: aws.String(keyPairName),
			})
			return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: %w", err)
		}
		sshCidr = ip + "/32"
	}

	// Look up VPC ID from subnet.
	subnetOutput, err := a.EC2Client.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{
		SubnetIds: []string{input.SubnetID},
	})
	if err != nil {
		_, _ = a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
			KeyName: aws.String(keyPairName),
		})
		return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: DescribeSubnets: %w", err)
	}
	if len(subnetOutput.Subnets) == 0 {
		_, _ = a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
			KeyName: aws.String(keyPairName),
		})
		return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: subnet %s not found", input.SubnetID)
	}
	vpcID := aws.ToString(subnetOutput.Subnets[0].VpcId)

	// Create security group.
	sgName := fmt.Sprintf("strata-sbom-%s", input.RunID)
	sgOutput, err := a.EC2Client.CreateSecurityGroup(ctx, &ec2.CreateSecurityGroupInput{
		GroupName:   aws.String(sgName),
		Description: aws.String("Ephemeral SSH access for strata-sbom pipeline"),
		VpcId:       aws.String(vpcID),
		TagSpecifications: []ec2types.TagSpecification{
			{
				ResourceType: ec2types.ResourceTypeSecurityGroup,
				Tags: []ec2types.Tag{
					{Key: aws.String("eks-sbom-pipeline"), Value: aws.String("true")},
				},
			},
		},
	})
	if err != nil {
		_, _ = a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
			KeyName: aws.String(keyPairName),
		})
		return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: CreateSecurityGroup: %w", err)
	}
	sgID := aws.ToString(sgOutput.GroupId)

	// Authorize SSH ingress.
	_, err = a.EC2Client.AuthorizeSecurityGroupIngress(ctx, &ec2.AuthorizeSecurityGroupIngressInput{
		GroupId: aws.String(sgID),
		IpPermissions: []ec2types.IpPermission{
			{
				IpProtocol: aws.String("tcp"),
				FromPort:   aws.Int32(22),
				ToPort:     aws.Int32(22),
				IpRanges: []ec2types.IpRange{
					{CidrIp: aws.String(sshCidr), Description: aws.String("strata-sbom pipeline SSH access")},
				},
			},
		},
	})
	if err != nil {
		_, _ = a.EC2Client.DeleteSecurityGroup(ctx, &ec2.DeleteSecurityGroupInput{
			GroupId: aws.String(sgID),
		})
		_, _ = a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
			KeyName: aws.String(keyPairName),
		})
		return SetupSSHInfraOutput{}, fmt.Errorf("SetupSSHInfra: AuthorizeSecurityGroupIngress: %w", err)
	}

	return SetupSSHInfraOutput{
		KeyPairName:     keyPairName,
		PrivateKeyPEM:   privateKeyPEM,
		SecurityGroupID: sgID,
	}, nil
}

// CleanupSSHInfra deletes the ephemeral key pair and security group. Both
// operations are idempotent — missing resources are ignored.
func (a *Activities) CleanupSSHInfra(ctx context.Context, input CleanupSSHInfraInput) error {
	if input.KeyPairName != "" {
		_, err := a.EC2Client.DeleteKeyPair(ctx, &ec2.DeleteKeyPairInput{
			KeyName: aws.String(input.KeyPairName),
		})
		if err != nil && !strings.Contains(err.Error(), "InvalidKeyPair.NotFound") {
			return fmt.Errorf("CleanupSSHInfra: DeleteKeyPair: %w", err)
		}
	}

	if input.SecurityGroupID != "" {
		_, err := a.EC2Client.DeleteSecurityGroup(ctx, &ec2.DeleteSecurityGroupInput{
			GroupId: aws.String(input.SecurityGroupID),
		})
		if err != nil && !strings.Contains(err.Error(), "InvalidGroup.NotFound") {
			return fmt.Errorf("CleanupSSHInfra: DeleteSecurityGroup: %w", err)
		}
	}

	return nil
}

// LaunchInstance launches a single EC2 instance with SSH key pair and security
// group. Uses NetworkInterfaces to guarantee a public IP. Polls until the
// public IP is assigned.
func (a *Activities) LaunchInstance(ctx context.Context, input LaunchInstanceInput) (LaunchInstanceOutput, error) {
	runInput := &ec2.RunInstancesInput{
		ImageId:      aws.String(input.AMIID),
		InstanceType: ec2types.InstanceType(input.InstanceType),
		MinCount:     aws.Int32(1),
		MaxCount:     aws.Int32(1),
		KeyName:      aws.String(input.KeyPairName),
		NetworkInterfaces: []ec2types.InstanceNetworkInterfaceSpecification{
			{
				DeviceIndex:              aws.Int32(0),
				SubnetId:                 aws.String(input.SubnetID),
				AssociatePublicIpAddress: aws.Bool(true),
				Groups:                   []string{input.SecurityGroupID},
			},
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

	// Poll until public IP is assigned.
	for {
		select {
		case <-ctx.Done():
			return LaunchInstanceOutput{}, ctx.Err()
		default:
		}

		descOutput, err := a.EC2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
			InstanceIds: []string{instanceID},
		})
		if err != nil {
			activity.RecordHeartbeat(ctx, "waiting for public IP")
			time.Sleep(5 * time.Second)
			continue
		}

		if len(descOutput.Reservations) > 0 && len(descOutput.Reservations[0].Instances) > 0 {
			publicIP := aws.ToString(descOutput.Reservations[0].Instances[0].PublicIpAddress)
			if publicIP != "" {
				return LaunchInstanceOutput{InstanceID: instanceID, PublicIP: publicIP}, nil
			}
		}

		activity.RecordHeartbeat(ctx, "waiting for public IP")
		time.Sleep(5 * time.Second)
	}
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
// checks, then verifies SSH connectivity. Heartbeats every 15s.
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

	// Phase 2: Wait for SSH connectivity.
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		client, err := sshDial(input.PrivateKeyPEM, input.SSHUser, input.PublicIP)
		if err == nil {
			client.Close()
			return nil
		}

		activity.RecordHeartbeat(ctx, "waiting for SSH connectivity")
		time.Sleep(15 * time.Second)
	}
}

// GenerateSBOM connects to the instance via SSH, uploads and runs the SBOM
// generation script, downloads the result, verifies the checksum, and uploads
// the SBOM to S3.
func (a *Activities) GenerateSBOM(ctx context.Context, input GenerateSBOMInput) (GenerateSBOMOutput, error) {
	s3Key := sbomS3Key(input.AMIID)

	// Connect via SSH.
	client, err := sshDial(input.PrivateKeyPEM, input.SSHUser, input.PublicIP)
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: %w", err)
	}
	defer client.Close()

	// Upload the generate-sbom.sh script.
	script := generateSBOMScript()
	if err := scpUpload(client, script, "/tmp/generate-sbom.sh"); err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: upload script: %w", err)
	}
	activity.RecordHeartbeat(ctx, "script uploaded")

	// Execute the script.
	_, stderr, err := sshRun(client, "chmod +x /tmp/generate-sbom.sh && sudo /tmp/generate-sbom.sh")
	if err != nil {
		return GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("GenerateSBOM: script execution failed: %s", stderr),
			"ScriptFailed",
			err,
		)
	}
	activity.RecordHeartbeat(ctx, "script executed")

	// Download the SBOM and checksum.
	sbomData, err := scpDownload(client, "/tmp/sbom.cdx.json")
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: download SBOM: %w", err)
	}
	activity.RecordHeartbeat(ctx, "SBOM downloaded")

	checksumData, err := scpDownload(client, "/tmp/sbom.cdx.json.sha256")
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: download checksum: %w", err)
	}

	// Verify SHA256 checksum.
	expectedHash := strings.TrimSpace(string(checksumData))
	actualHash := sha256Hex(sbomData)
	if actualHash != expectedHash {
		return GenerateSBOMOutput{}, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("GenerateSBOM: checksum mismatch: expected %s, got %s", expectedHash, actualHash),
			"ChecksumMismatch",
			nil,
		)
	}
	activity.RecordHeartbeat(ctx, "checksum verified")

	// Upload SBOM to S3.
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(input.S3Bucket),
		Key:         aws.String(s3Key),
		Body:        bytes.NewReader(sbomData),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("GenerateSBOM: S3 upload: %w", err)
	}

	return GenerateSBOMOutput{S3Key: s3Key}, nil
}

// generateSBOMScript returns the shell script that runs on the instance.
func generateSBOMScript() []byte {
	return []byte(`#!/bin/bash
set -euo pipefail

echo "Installing Syft..."
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

echo "Generating SBOM..."
syft / -o cyclonedx-json --quiet > /tmp/sbom.cdx.json

echo "Computing SHA256 checksum..."
sha256sum /tmp/sbom.cdx.json | awk '{print $1}' > /tmp/sbom.cdx.json.sha256

echo "SBOM generation complete."
`)
}

// sha256Hex returns the lowercase hex SHA256 digest of data.
func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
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
