# EKS AMI SBOM Pipeline Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build `strata-sbom`, a CLI that discovers all EKS-optimized AMIs in an AWS region, launches EC2 instances, generates SBOMs via syft+SSM, uploads to S3, and terminates instances — orchestrated by Temporal with configurable concurrency.

**Architecture:** New binary at `cmd/strata-sbom/` using cobra for subcommands (`run`, `list-amis`). Single process starts Temporal workers + submits root workflow + waits. Root workflow fans out child workflows per AMI using `workflow.NewSemaphore`. Activities use SSM (not SSH) for remote execution; instances upload SBOMs directly to S3.

**Tech Stack:** Go, Temporal SDK, AWS SDK v2 (EC2, SSM, S3), cobra CLI, charmbracelet/log

**Design doc:** `docs/plans/2026-03-01-eks-ami-sbom-pipeline-design.md`

---

### Task 1: Scaffold CLI with cobra root + version

**Files:**
- Create: `cmd/strata-sbom/main.go`
- Create: `cmd/strata-sbom/version.go`

**Step 1: Write main.go with cobra root command**

```go
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "strata-sbom",
	Short: "EKS AMI SBOM collection pipeline",
	Long:  "Discovers EKS-optimized AMIs, launches instances, generates SBOMs via syft, and uploads to S3.",
}

func init() {
	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("strata-sbom %s (%s, %s)\n", Version, GitCommit, BuildDate)
	},
}
```

**Step 2: Write version.go**

```go
package main

var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildDate = "unknown"
)
```

**Step 3: Add cobra dependency and verify it compiles**

Run: `cd /Users/alan/code/strata && go get github.com/spf13/cobra && go build ./cmd/strata-sbom/`
Expected: clean build, no errors

**Step 4: Verify version subcommand works**

Run: `go run ./cmd/strata-sbom/ version`
Expected: `strata-sbom dev (unknown, unknown)`

**Step 5: Commit**

```bash
git add cmd/strata-sbom/main.go cmd/strata-sbom/version.go go.mod go.sum
git commit -m "feat(strata-sbom): scaffold CLI with cobra root + version command"
```

---

### Task 2: Add config and list-amis subcommand

**Files:**
- Create: `cmd/strata-sbom/config.go`
- Create: `cmd/strata-sbom/list.go`
- Modify: `cmd/strata-sbom/main.go` (add persistent flags)

**Step 1: Write config.go with Config struct and .env loading**

```go
package main

import (
	"bufio"
	"os"
	"strings"
	"time"
)

// Config holds all CLI configuration.
type Config struct {
	Region             string
	Lookback           time.Duration
	InstanceType       string
	SubnetID           string
	IAMInstanceProfile string
	Workers            int
	TemporalHost       string
	S3Bucket           string
	LogLevel           string
	DryRun             bool
	ResumeWorkflowID   string
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k := strings.TrimSpace(key)
		if os.Getenv(k) == "" {
			os.Setenv(k, strings.TrimSpace(val))
		}
	}
}
```

**Step 2: Write list.go with list-amis subcommand and AMI discovery**

```go
package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(listCmd)
}

var listCmd = &cobra.Command{
	Use:   "list-amis",
	Short: "Discover EKS-optimized AMIs without launching instances",
	RunE:  runListAMIs,
}

func runListAMIs(cmd *cobra.Command, args []string) error {
	loadEnvFile(".env")
	cfg := configFromFlags()

	ctx := context.Background()
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}

	ec2Client := ec2.NewFromConfig(awsCfg)
	amis, err := discoverEKSAMIs(ctx, ec2Client, cfg.Region, cfg.Lookback)
	if err != nil {
		return fmt.Errorf("discovering AMIs: %w", err)
	}

	sort.Slice(amis, func(i, j int) bool {
		return amis[i].CreationDate > amis[j].CreationDate
	})

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "AMI ID\tNAME\tCREATED\tARCH\n")
	for _, ami := range amis {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", ami.AMIID, truncate(ami.Name, 60), ami.CreationDate[:10], ami.Arch)
	}
	w.Flush()

	fmt.Printf("\nFound %d EKS AMIs in %s (lookback: %s)\n", len(amis), cfg.Region, cfg.Lookback)
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// discoverEKSAMIs calls DescribeImages to find EKS-optimized AMIs within the lookback window.
func discoverEKSAMIs(ctx context.Context, client *ec2.Client, region string, lookback time.Duration) ([]AMIInfo, error) {
	cutoff := time.Now().UTC().Add(-lookback)

	output, err := client.DescribeImages(ctx, &ec2.DescribeImagesInput{
		Owners: []string{"602401143452"},
		Filters: []ec2types.Filter{
			{Name: aws.String("name"), Values: []string{"amazon-eks-node-*"}},
			{Name: aws.String("state"), Values: []string{"available"}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("DescribeImages: %w", err)
	}

	var results []AMIInfo
	for _, img := range output.Images {
		created, err := time.Parse(time.RFC3339, aws.ToString(img.CreationDate))
		if err != nil {
			log.Warn("skipping AMI with unparseable date", "ami", aws.ToString(img.ImageId))
			continue
		}
		if created.Before(cutoff) {
			continue
		}
		arch := "x86_64"
		if img.Architecture == ec2types.ArchitectureValuesArm64 {
			arch = "arm64"
		}
		results = append(results, AMIInfo{
			AMIID:        aws.ToString(img.ImageId),
			Name:         aws.ToString(img.Name),
			CreationDate: created.Format(time.RFC3339),
			Arch:         arch,
		})
	}

	return results, nil
}
```

**Step 3: Add persistent flags to main.go init()**

Replace `init()` in main.go with:

```go
var (
	flagRegion       string
	flagLookback     time.Duration
	flagInstanceType string
	flagSubnetID     string
	flagIAMProfile   string
	flagWorkers      int
	flagTemporalHost string
	flagS3Bucket     string
	flagLogLevel     string
	flagDryRun       bool
	flagResume       string
)

func init() {
	rootCmd.PersistentFlags().StringVar(&flagRegion, "region", "us-east-1", "AWS region")
	rootCmd.PersistentFlags().DurationVar(&flagLookback, "lookback", 8760*time.Hour, "How far back to search for AMIs")
	rootCmd.PersistentFlags().StringVar(&flagInstanceType, "instance-type", "t3.medium", "EC2 instance type")
	rootCmd.PersistentFlags().StringVar(&flagSubnetID, "subnet-id", "", "Subnet ID for EC2 instances")
	rootCmd.PersistentFlags().StringVar(&flagIAMProfile, "iam-instance-profile", "", "IAM instance profile name")
	rootCmd.PersistentFlags().IntVar(&flagWorkers, "workers", 3, "Number of concurrent instances")
	rootCmd.PersistentFlags().StringVar(&flagTemporalHost, "temporal-host", "localhost:7233", "Temporal server address")
	rootCmd.PersistentFlags().StringVar(&flagS3Bucket, "s3-bucket", "", "S3 bucket for SBOMs")
	rootCmd.PersistentFlags().StringVar(&flagLogLevel, "log-level", "info", "Log level: debug, info, warn, error")
	rootCmd.PersistentFlags().BoolVar(&flagDryRun, "dry-run", false, "Discover AMIs without launching instances")
	rootCmd.PersistentFlags().StringVar(&flagResume, "resume", "", "Resume prior workflow by ID")

	rootCmd.AddCommand(versionCmd)
}

func configFromFlags() Config {
	bucket := flagS3Bucket
	if bucket == "" {
		bucket = envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms")
	}
	return Config{
		Region:             flagRegion,
		Lookback:           flagLookback,
		InstanceType:       flagInstanceType,
		SubnetID:           flagSubnetID,
		IAMInstanceProfile: flagIAMProfile,
		Workers:            flagWorkers,
		TemporalHost:       flagTemporalHost,
		S3Bucket:           bucket,
		LogLevel:           flagLogLevel,
		DryRun:             flagDryRun,
		ResumeWorkflowID:   flagResume,
	}
}
```

Add `"time"` to main.go imports.

**Step 4: Verify it compiles**

Run: `go build ./cmd/strata-sbom/`
Expected: clean build

**Step 5: Commit**

```bash
git add cmd/strata-sbom/config.go cmd/strata-sbom/list.go cmd/strata-sbom/main.go
git commit -m "feat(strata-sbom): add config, flags, and list-amis subcommand"
```

---

### Task 3: Add models

**Files:**
- Create: `cmd/strata-sbom/models.go`

**Step 1: Write models.go**

```go
package main

import "time"

// AMIInfo holds metadata about a discovered EKS AMI.
type AMIInfo struct {
	AMIID        string `json:"ami_id"`
	Name         string `json:"name"`
	CreationDate string `json:"creation_date"`
	Arch         string `json:"arch"`
}

// PipelineInput is the root workflow input.
type PipelineInput struct {
	Region             string   `json:"region"`
	AMIIDs             []string `json:"ami_ids"`
	InstanceType       string   `json:"instance_type"`
	SubnetID           string   `json:"subnet_id"`
	IAMInstanceProfile string   `json:"iam_instance_profile"`
	S3Bucket           string   `json:"s3_bucket"`
	Workers            int      `json:"workers"`
}

// AMIWorkflowInput is the child workflow input for processing a single AMI.
type AMIWorkflowInput struct {
	AMIID              string `json:"ami_id"`
	Region             string `json:"region"`
	InstanceType       string `json:"instance_type"`
	SubnetID           string `json:"subnet_id"`
	IAMInstanceProfile string `json:"iam_instance_profile"`
	S3Bucket           string `json:"s3_bucket"`
}

// AMIWorkflowResult is the output from a single AMI child workflow.
type AMIWorkflowResult struct {
	AMIID      string        `json:"ami_id"`
	Status     string        `json:"status"`
	Error      string        `json:"error,omitempty"`
	InstanceID string        `json:"instance_id,omitempty"`
	SBOMS3Key  string        `json:"sbom_s3_key,omitempty"`
	Duration   time.Duration `json:"duration"`
}

// PipelineSummary aggregates results from all child workflows.
type PipelineSummary struct {
	RunID       string              `json:"run_id"`
	Region      string              `json:"region"`
	StartedAt   string              `json:"started_at"`
	CompletedAt string              `json:"completed_at"`
	TotalAMIs   int                 `json:"total_amis"`
	Succeeded   int                 `json:"succeeded"`
	Failed      int                 `json:"failed"`
	Results     []AMIWorkflowResult `json:"results"`
}

// --- Activity input/output types ---

// LaunchInstanceInput is the input for the LaunchInstance activity.
type LaunchInstanceInput struct {
	AMIID              string `json:"ami_id"`
	Region             string `json:"region"`
	InstanceType       string `json:"instance_type"`
	SubnetID           string `json:"subnet_id"`
	IAMInstanceProfile string `json:"iam_instance_profile"`
}

// LaunchInstanceOutput is the output from the LaunchInstance activity.
type LaunchInstanceOutput struct {
	InstanceID string `json:"instance_id"`
}

// WaitForReadyInput is the input for the WaitForReady activity.
type WaitForReadyInput struct {
	InstanceID string `json:"instance_id"`
	Region     string `json:"region"`
}

// GenerateSBOMInput is the input for the GenerateSBOM activity.
type GenerateSBOMInput struct {
	InstanceID string `json:"instance_id"`
	AMIID      string `json:"ami_id"`
	S3Bucket   string `json:"s3_bucket"`
	Region     string `json:"region"`
}

// GenerateSBOMOutput is the output from the GenerateSBOM activity.
type GenerateSBOMOutput struct {
	S3Key string `json:"s3_key"`
}

// TerminateInstanceInput is the input for the TerminateInstance activity.
type TerminateInstanceInput struct {
	InstanceID string `json:"instance_id"`
	Region     string `json:"region"`
}
```

**Step 2: Verify it compiles**

Run: `go build ./cmd/strata-sbom/`
Expected: clean build

**Step 3: Commit**

```bash
git add cmd/strata-sbom/models.go
git commit -m "feat(strata-sbom): add data models for workflows and activities"
```

---

### Task 4: Write activities — DiscoverAMIs, LaunchInstance, TerminateInstance

**Files:**
- Create: `cmd/strata-sbom/activities.go`
- Create: `cmd/strata-sbom/activities_test.go`

**Step 1: Write the failing test**

`activities_test.go`:

```go
package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSbomS3Key(t *testing.T) {
	assert.Equal(t, "eks-sboms/ami-0abc123/sbom.json", sbomS3Key("ami-0abc123"))
}

func TestClassifyEC2Error_NonRetryable(t *testing.T) {
	err := classifyEC2Error(fmt.Errorf("InvalidAMIID.NotFound: ami-xxx"), "LaunchInstance")
	var appErr *temporal.ApplicationError
	assert.True(t, errors.As(err, &appErr))
	assert.True(t, appErr.NonRetryable())
}

func TestClassifyEC2Error_Retryable(t *testing.T) {
	err := classifyEC2Error(fmt.Errorf("RequestLimitExceeded"), "LaunchInstance")
	var appErr *temporal.ApplicationError
	assert.False(t, errors.As(err, &appErr))
}
```

**Step 2: Run test to verify it fails**

Run: `go test ./cmd/strata-sbom/... -run TestSbomS3Key -v`
Expected: FAIL — function not defined

**Step 3: Write activities.go**

```go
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

// DiscoverAMIs finds all EKS-optimized AMIs within the lookback window.
func (a *Activities) DiscoverAMIs(ctx context.Context, region string, lookback time.Duration) ([]string, error) {
	logger := activity.GetLogger(ctx)
	cutoff := time.Now().UTC().Add(-lookback)

	output, err := a.EC2Client.DescribeImages(ctx, &ec2.DescribeImagesInput{
		Owners: []string{"602401143452"},
		Filters: []ec2types.Filter{
			{Name: aws.String("name"), Values: []string{"amazon-eks-node-*"}},
			{Name: aws.String("state"), Values: []string{"available"}},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("DescribeImages: %w", err)
	}

	var amiIDs []string
	for _, img := range output.Images {
		created, err := time.Parse(time.RFC3339, aws.ToString(img.CreationDate))
		if err != nil {
			logger.Warn("skipping AMI with unparseable date", "ami", aws.ToString(img.ImageId))
			continue
		}
		if created.Before(cutoff) {
			continue
		}
		amiIDs = append(amiIDs, aws.ToString(img.ImageId))
	}

	logger.Info("discovered AMIs", "count", len(amiIDs), "region", region)
	return amiIDs, nil
}

// LaunchInstance starts an EC2 instance from the given AMI with SSM-compatible config.
func (a *Activities) LaunchInstance(ctx context.Context, input LaunchInstanceInput) (LaunchInstanceOutput, error) {
	logger := activity.GetLogger(ctx)

	result, err := a.EC2Client.RunInstances(ctx, &ec2.RunInstancesInput{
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
	})
	if err != nil {
		return LaunchInstanceOutput{}, classifyEC2Error(err, "LaunchInstance")
	}

	if len(result.Instances) == 0 {
		return LaunchInstanceOutput{}, fmt.Errorf("RunInstances returned no instances")
	}

	instanceID := aws.ToString(result.Instances[0].InstanceId)
	logger.Info("instance launched", "instance_id", instanceID, "ami_id", input.AMIID)
	return LaunchInstanceOutput{InstanceID: instanceID}, nil
}

// TerminateInstance terminates an EC2 instance.
func (a *Activities) TerminateInstance(ctx context.Context, input TerminateInstanceInput) error {
	logger := activity.GetLogger(ctx)

	_, err := a.EC2Client.TerminateInstances(ctx, &ec2.TerminateInstancesInput{
		InstanceIds: []string{input.InstanceID},
	})
	if err != nil {
		return fmt.Errorf("TerminateInstances %s: %w", input.InstanceID, err)
	}

	logger.Info("instance terminated", "instance_id", input.InstanceID)
	return nil
}

// classifyEC2Error wraps AWS errors and marks non-retryable ones appropriately.
func classifyEC2Error(err error, activityName string) error {
	errMsg := err.Error()
	nonRetryable := []string{
		"InvalidAMIID.NotFound",
		"AuthFailure",
		"UnauthorizedOperation",
	}
	for _, code := range nonRetryable {
		if strings.Contains(errMsg, code) {
			return temporal.NewNonRetryableApplicationError(
				fmt.Sprintf("%s: %s", activityName, errMsg),
				code,
				err,
			)
		}
	}
	return fmt.Errorf("%s: %w", activityName, err)
}
```

Note: `bytes`, `json`, `ssmtypes` imports are for activities added in later tasks. Include them from the start to avoid churn; the compiler will flag unused imports which should be removed if building incrementally. Alternatively, only include the imports needed for this task and add more in Tasks 5-6.

**Step 4: Run tests**

Run: `go test ./cmd/strata-sbom/... -v`
Expected: PASS

**Step 5: Commit**

```bash
git add cmd/strata-sbom/activities.go cmd/strata-sbom/activities_test.go
git commit -m "feat(strata-sbom): add DiscoverAMIs, LaunchInstance, TerminateInstance activities"
```

---

### Task 5: Add WaitForReady activity (EC2 + SSM polling)

**Files:**
- Modify: `cmd/strata-sbom/activities.go`

**Step 1: Add SSM dependency**

Run: `go get github.com/aws/aws-sdk-go-v2/service/ssm`

**Step 2: Add WaitForReady to activities.go**

```go
// WaitForReady polls EC2 instance status and SSM agent until both report ready.
func (a *Activities) WaitForReady(ctx context.Context, input WaitForReadyInput) error {
	logger := activity.GetLogger(ctx)
	start := time.Now()

	// Phase 1: Wait for EC2 instance status ok/ok.
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		status, err := a.EC2Client.DescribeInstanceStatus(ctx, &ec2.DescribeInstanceStatusInput{
			InstanceIds: []string{input.InstanceID},
		})
		if err != nil {
			return fmt.Errorf("DescribeInstanceStatus: %w", err)
		}

		if len(status.InstanceStatuses) > 0 {
			is := status.InstanceStatuses[0]
			sys := string(is.SystemStatus.Status)
			inst := string(is.InstanceStatus.Status)
			elapsed := time.Since(start).Round(time.Second)
			activity.RecordHeartbeat(ctx, fmt.Sprintf("EC2: sys=%s inst=%s elapsed=%s", sys, inst, elapsed))
			logger.Debug("polling EC2 status", "instance_id", input.InstanceID, "system", sys, "instance", inst)

			if sys == "ok" && inst == "ok" {
				break
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Second):
		}
	}

	// Phase 2: Wait for SSM agent to report online.
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		info, err := a.SSMClient.DescribeInstanceInformation(ctx, &ssm.DescribeInstanceInformationInput{
			Filters: []ssmtypes.InstanceInformationStringFilter{
				{Key: aws.String("InstanceIds"), Values: []string{input.InstanceID}},
			},
		})
		if err != nil {
			return fmt.Errorf("DescribeInstanceInformation: %w", err)
		}

		elapsed := time.Since(start).Round(time.Second)
		if len(info.InstanceInformationList) > 0 && info.InstanceInformationList[0].PingStatus == ssmtypes.PingStatusOnline {
			logger.Info("instance ready", "instance_id", input.InstanceID, "elapsed", elapsed)
			return nil
		}

		activity.RecordHeartbeat(ctx, fmt.Sprintf("SSM: waiting, elapsed=%s", elapsed))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Second):
		}
	}
}
```

**Step 3: Verify it compiles and tests pass**

Run: `go build ./cmd/strata-sbom/ && go test ./cmd/strata-sbom/... -v`
Expected: clean build + PASS

**Step 4: Commit**

```bash
git add cmd/strata-sbom/activities.go go.mod go.sum
git commit -m "feat(strata-sbom): add WaitForReady activity with EC2 + SSM polling"
```

---

### Task 6: Add GenerateSBOM + UploadSummary activities

**Files:**
- Modify: `cmd/strata-sbom/activities.go`

**Step 1: Add GenerateSBOM to activities.go**

```go
// GenerateSBOM installs syft on the instance via SSM, scans the root filesystem,
// and has the instance upload the SBOM directly to S3.
func (a *Activities) GenerateSBOM(ctx context.Context, input GenerateSBOMInput) (GenerateSBOMOutput, error) {
	logger := activity.GetLogger(ctx)
	s3Key := sbomS3Key(input.AMIID)

	script := fmt.Sprintf(`#!/bin/bash
set -euo pipefail
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin
sudo syft / -o syft-json=/tmp/sbom.json 2>/dev/null
aws s3 cp /tmp/sbom.json s3://%s/%s --region %s
echo "SBOM uploaded to s3://%s/%s"
`, input.S3Bucket, s3Key, input.Region, input.S3Bucket, s3Key)

	sendOutput, err := a.SSMClient.SendCommand(ctx, &ssm.SendCommandInput{
		InstanceIds:  []string{input.InstanceID},
		DocumentName: aws.String("AWS-RunShellScript"),
		Parameters: map[string][]string{
			"commands":         {script},
			"executionTimeout": {"1200"},
		},
	})
	if err != nil {
		return GenerateSBOMOutput{}, fmt.Errorf("SendCommand: %w", err)
	}

	commandID := aws.ToString(sendOutput.Command.CommandId)
	logger.Info("SSM command sent", "command_id", commandID, "instance_id", input.InstanceID, "ami_id", input.AMIID)

	// Poll for command completion.
	for {
		if ctx.Err() != nil {
			return GenerateSBOMOutput{}, ctx.Err()
		}

		invocation, err := a.SSMClient.GetCommandInvocation(ctx, &ssm.GetCommandInvocationInput{
			CommandId:  aws.String(commandID),
			InstanceId: aws.String(input.InstanceID),
		})
		if err != nil {
			logger.Debug("waiting for invocation", "command_id", commandID, "err", err)
			activity.RecordHeartbeat(ctx, "SSM: waiting for invocation")
			select {
			case <-ctx.Done():
				return GenerateSBOMOutput{}, ctx.Err()
			case <-time.After(15 * time.Second):
			}
			continue
		}

		status := invocation.Status
		activity.RecordHeartbeat(ctx, fmt.Sprintf("SSM: %s", status))

		switch status {
		case ssmtypes.CommandInvocationStatusSuccess:
			// Verify S3 object exists.
			_, err := a.S3Client.HeadObject(ctx, &s3.HeadObjectInput{
				Bucket: aws.String(input.S3Bucket),
				Key:    aws.String(s3Key),
			})
			if err != nil {
				return GenerateSBOMOutput{}, fmt.Errorf("SBOM not found in S3 after upload: %w", err)
			}
			logger.Info("SBOM generated", "ami_id", input.AMIID, "s3_key", s3Key)
			return GenerateSBOMOutput{S3Key: s3Key}, nil

		case ssmtypes.CommandInvocationStatusFailed,
			ssmtypes.CommandInvocationStatusTimedOut,
			ssmtypes.CommandInvocationStatusCancelled:
			stderr := aws.ToString(invocation.StandardErrorContent)
			return GenerateSBOMOutput{}, fmt.Errorf("SSM command %s: %s (stderr: %s)", status, commandID, truncate(stderr, 500))
		}

		select {
		case <-ctx.Done():
			return GenerateSBOMOutput{}, ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
}

// UploadSummary uploads the pipeline summary JSON to S3.
func (a *Activities) UploadSummary(ctx context.Context, bucket string, summary PipelineSummary) error {
	logger := activity.GetLogger(ctx)
	key := fmt.Sprintf("eks-sboms/runs/%s/summary.json", summary.RunID)

	data, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("marshaling summary: %w", err)
	}

	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("PutObject: %w", err)
	}

	logger.Info("summary uploaded", "key", key)
	return nil
}
```

Make sure `"bytes"` and `"encoding/json"` are in the import block.

**Step 2: Verify it compiles and tests pass**

Run: `go build ./cmd/strata-sbom/ && go test ./cmd/strata-sbom/... -v`
Expected: clean build + PASS

**Step 3: Commit**

```bash
git add cmd/strata-sbom/activities.go
git commit -m "feat(strata-sbom): add GenerateSBOM and UploadSummary activities"
```

---

### Task 7: Write child workflow (AMISBOMWorkflow)

**Files:**
- Create: `cmd/strata-sbom/workflow.go`

**Step 1: Write workflow.go with AMISBOMWorkflow**

```go
package main

import (
	"fmt"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"
)

const taskQueue = "eks-sbom-pipeline"

// AMISBOMWorkflow processes a single AMI: launch -> wait -> sbom -> terminate.
func AMISBOMWorkflow(ctx workflow.Context, input AMIWorkflowInput) (AMIWorkflowResult, error) {
	logger := workflow.GetLogger(ctx)
	start := workflow.Now(ctx)

	result := AMIWorkflowResult{AMIID: input.AMIID}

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

	// Deferred cleanup: always terminate instance.
	var instanceID string
	defer func() {
		if instanceID == "" {
			return
		}
		cleanupCtx, _ := workflow.NewDisconnectedContext(ctx)
		cleanupCtx = workflow.WithActivityOptions(cleanupCtx, workflow.ActivityOptions{
			StartToCloseTimeout: 5 * time.Minute,
			RetryPolicy:         cleanupRetry,
		})
		err := workflow.ExecuteActivity(cleanupCtx, "TerminateInstance", TerminateInstanceInput{
			InstanceID: instanceID,
			Region:     input.Region,
		}).Get(cleanupCtx, nil)
		if err != nil {
			logger.Error("cleanup terminate failed", "instance_id", instanceID, "error", err)
		}
	}()

	// Step 1: Launch instance.
	launchCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         standardRetry,
	})
	var launchOutput LaunchInstanceOutput
	if err := workflow.ExecuteActivity(launchCtx, "LaunchInstance", LaunchInstanceInput{
		AMIID:              input.AMIID,
		Region:             input.Region,
		InstanceType:       input.InstanceType,
		SubnetID:           input.SubnetID,
		IAMInstanceProfile: input.IAMInstanceProfile,
	}).Get(ctx, &launchOutput); err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	instanceID = launchOutput.InstanceID
	result.InstanceID = instanceID

	// Step 2: Wait for ready.
	waitCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 10 * time.Minute,
		HeartbeatTimeout:    1 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 1},
	})
	if err := workflow.ExecuteActivity(waitCtx, "WaitForReady", WaitForReadyInput{
		InstanceID: instanceID,
		Region:     input.Region,
	}).Get(ctx, nil); err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}

	// Step 3: Generate SBOM.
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
	if err := workflow.ExecuteActivity(sbomCtx, "GenerateSBOM", GenerateSBOMInput{
		InstanceID: instanceID,
		AMIID:      input.AMIID,
		S3Bucket:   input.S3Bucket,
		Region:     input.Region,
	}).Get(ctx, &sbomOutput); err != nil {
		result.Status = "failed"
		result.Error = err.Error()
		result.Duration = workflow.Now(ctx).Sub(start)
		return result, err
	}
	result.SBOMS3Key = sbomOutput.S3Key

	// Step 4: Terminate instance (explicit, before defer).
	termCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 5 * time.Minute,
		RetryPolicy:         cleanupRetry,
	})
	if err := workflow.ExecuteActivity(termCtx, "TerminateInstance", TerminateInstanceInput{
		InstanceID: instanceID,
		Region:     input.Region,
	}).Get(ctx, nil); err != nil {
		logger.Warn("explicit terminate failed, defer will retry", "instance_id", instanceID)
	} else {
		instanceID = "" // clear so defer doesn't double-terminate
	}

	result.Status = "success"
	result.Duration = workflow.Now(ctx).Sub(start)
	logger.Info("AMI SBOM complete", "ami_id", input.AMIID, "duration", result.Duration)
	return result, nil
}
```

**Step 2: Verify it compiles**

Run: `go build ./cmd/strata-sbom/`
Expected: clean build

**Step 3: Commit**

```bash
git add cmd/strata-sbom/workflow.go
git commit -m "feat(strata-sbom): add AMISBOMWorkflow child workflow with deferred cleanup"
```

---

### Task 8: Write and test root workflow (EKSAMISBOMPipelineWorkflow)

**Files:**
- Modify: `cmd/strata-sbom/workflow.go`
- Create: `cmd/strata-sbom/workflow_test.go`

**Step 1: Write the failing test**

`workflow_test.go`:

```go
package main

import (
	"testing"
	"time"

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

	env.OnWorkflow(AMISBOMWorkflow, mock.Anything).Return(AMIWorkflowResult{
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
```

**Step 2: Run test to verify it fails**

Run: `go test ./cmd/strata-sbom/... -run TestEKSAMISBOM -v`
Expected: FAIL — `EKSAMISBOMPipelineWorkflow` not defined

**Step 3: Add root workflow to workflow.go**

```go
// EKSAMISBOMPipelineWorkflow is the root workflow that fans out child workflows per AMI.
func EKSAMISBOMPipelineWorkflow(ctx workflow.Context, input PipelineInput) (PipelineSummary, error) {
	logger := workflow.GetLogger(ctx)
	startTime := workflow.Now(ctx)

	summary := PipelineSummary{
		RunID:     workflow.GetInfo(ctx).WorkflowExecution.ID,
		Region:    input.Region,
		StartedAt: startTime.UTC().Format(time.RFC3339),
	}

	// Step 1: Discover AMIs if not provided.
	amiIDs := input.AMIIDs
	if len(amiIDs) == 0 {
		discoverCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
			StartToCloseTimeout: 2 * time.Minute,
			RetryPolicy: &temporal.RetryPolicy{
				InitialInterval:    10 * time.Second,
				BackoffCoefficient: 2.0,
				MaximumAttempts:    3,
			},
		})
		if err := workflow.ExecuteActivity(discoverCtx, "DiscoverAMIs", input.Region, input.Lookback).
			Get(ctx, &amiIDs); err != nil {
			return summary, fmt.Errorf("DiscoverAMIs: %w", err)
		}
	}

	summary.TotalAMIs = len(amiIDs)
	logger.Info("pipeline starting", "total_amis", len(amiIDs), "workers", input.Workers)

	if len(amiIDs) == 0 {
		summary.CompletedAt = workflow.Now(ctx).UTC().Format(time.RFC3339)
		return summary, nil
	}

	// Step 2: Fan out child workflows with semaphore.
	workers := input.Workers
	if workers <= 0 {
		workers = 3
	}
	sem := workflow.NewSemaphore(ctx, int64(workers))

	var futures []workflow.Future
	for _, amiID := range amiIDs {
		if err := sem.Acquire(ctx, 1); err != nil {
			return summary, err
		}

		childCtx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
			TaskQueue: taskQueue,
		})
		f := workflow.ExecuteChildWorkflow(childCtx, AMISBOMWorkflow, AMIWorkflowInput{
			AMIID:              amiID,
			Region:             input.Region,
			InstanceType:       input.InstanceType,
			SubnetID:           input.SubnetID,
			IAMInstanceProfile: input.IAMInstanceProfile,
			S3Bucket:           input.S3Bucket,
		})
		futures = append(futures, f)

		workflow.Go(ctx, func(gCtx workflow.Context) {
			_ = f.Get(gCtx, nil)
			sem.Release(1)
		})
	}

	// Step 3: Collect results.
	for _, f := range futures {
		var result AMIWorkflowResult
		if err := f.Get(ctx, &result); err != nil {
			result.Status = "failed"
			result.Error = err.Error()
			summary.Failed++
		} else if result.Status == "success" {
			summary.Succeeded++
		} else {
			summary.Failed++
		}
		summary.Results = append(summary.Results, result)
	}

	summary.CompletedAt = workflow.Now(ctx).UTC().Format(time.RFC3339)

	// Upload summary to S3 (non-fatal).
	uploadCtx := workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy: &temporal.RetryPolicy{
			InitialInterval:    10 * time.Second,
			BackoffCoefficient: 2.0,
			MaximumAttempts:    3,
		},
	})
	if err := workflow.ExecuteActivity(uploadCtx, "UploadSummary", input.S3Bucket, summary).Get(ctx, nil); err != nil {
		logger.Warn("failed to upload summary", "error", err)
	}

	logger.Info("pipeline complete", "succeeded", summary.Succeeded, "failed", summary.Failed)
	return summary, nil
}
```

Note: add `Lookback time.Duration` field to `PipelineInput` in models.go if not already present.

**Step 4: Run tests**

Run: `go test ./cmd/strata-sbom/... -v`
Expected: PASS

**Step 5: Commit**

```bash
git add cmd/strata-sbom/workflow.go cmd/strata-sbom/workflow_test.go cmd/strata-sbom/models.go
git commit -m "feat(strata-sbom): add root workflow with semaphore fan-out and summary upload"
```

---

### Task 9: Wire up the `run` subcommand

**Files:**
- Create: `cmd/strata-sbom/run.go`

**Step 1: Write run.go**

```go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func init() {
	rootCmd.AddCommand(runCmd)
}

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the full EKS AMI SBOM collection pipeline",
	RunE:  runPipeline,
}

func runPipeline(cmd *cobra.Command, args []string) error {
	loadEnvFile(".env")
	cfg := configFromFlags()

	logger := log.NewWithOptions(os.Stderr, log.Options{})
	switch cfg.LogLevel {
	case "debug":
		logger.SetLevel(log.DebugLevel)
	case "warn":
		logger.SetLevel(log.WarnLevel)
	case "error":
		logger.SetLevel(log.ErrorLevel)
	default:
		logger.SetLevel(log.InfoLevel)
	}

	if cfg.SubnetID == "" {
		return fmt.Errorf("--subnet-id is required")
	}
	if cfg.IAMInstanceProfile == "" {
		return fmt.Errorf("--iam-instance-profile is required")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Warn("received interrupt, shutting down...")
		cancel()
	}()

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}

	activities := &Activities{
		EC2Client: ec2.NewFromConfig(awsCfg),
		SSMClient: ssm.NewFromConfig(awsCfg),
		S3Client:  s3.NewFromConfig(awsCfg),
	}

	// Dry run: just list AMIs and exit.
	if cfg.DryRun {
		amis, err := discoverEKSAMIs(ctx, activities.EC2Client, cfg.Region, cfg.Lookback)
		if err != nil {
			return fmt.Errorf("discovering AMIs: %w", err)
		}
		logger.Info("dry run complete", "amis_found", len(amis))
		for _, ami := range amis {
			fmt.Printf("  %s  %s  %s\n", ami.AMIID, ami.Name, ami.CreationDate[:10])
		}
		return nil
	}

	tc, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalHost,
		Namespace: "default",
	})
	if err != nil {
		return fmt.Errorf("connecting to Temporal: %w", err)
	}
	defer tc.Close()

	w := worker.New(tc, taskQueue, worker.Options{})
	w.RegisterWorkflow(EKSAMISBOMPipelineWorkflow)
	w.RegisterWorkflow(AMISBOMWorkflow)
	w.RegisterActivity(activities)

	if err := w.Start(); err != nil {
		return fmt.Errorf("starting worker: %w", err)
	}
	defer w.Stop()

	logger.Info("worker started", "task_queue", taskQueue, "temporal", cfg.TemporalHost)

	workflowID := cfg.ResumeWorkflowID
	if workflowID == "" {
		workflowID = fmt.Sprintf("eks-sbom-%s-%s", cfg.Region, time.Now().UTC().Format("20060102T150405Z"))
	}

	input := PipelineInput{
		Region:             cfg.Region,
		Lookback:           cfg.Lookback,
		InstanceType:       cfg.InstanceType,
		SubnetID:           cfg.SubnetID,
		IAMInstanceProfile: cfg.IAMInstanceProfile,
		S3Bucket:           cfg.S3Bucket,
		Workers:            cfg.Workers,
	}

	var run client.WorkflowRun
	if cfg.ResumeWorkflowID != "" {
		run = tc.GetWorkflow(ctx, workflowID, "")
		logger.Info("resuming workflow", "workflow_id", workflowID)
	} else {
		run, err = tc.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
			ID:        workflowID,
			TaskQueue: taskQueue,
		}, EKSAMISBOMPipelineWorkflow, input)
		if err != nil {
			return fmt.Errorf("starting workflow: %w", err)
		}
		logger.Info("workflow started", "workflow_id", workflowID, "run_id", run.GetRunID())
	}

	var summary PipelineSummary
	if err := run.Get(ctx, &summary); err != nil {
		return fmt.Errorf("workflow failed: %w", err)
	}

	summaryJSON, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(summaryJSON))

	return nil
}
```

**Step 2: Verify it compiles**

Run: `go build ./cmd/strata-sbom/`
Expected: clean build

**Step 3: Verify help output**

Run: `go run ./cmd/strata-sbom/ run --help`
Expected: shows all inherited flags + run description

**Step 4: Commit**

```bash
git add cmd/strata-sbom/run.go
git commit -m "feat(strata-sbom): add run subcommand with worker + workflow orchestration"
```

---

### Task 10: Add Taskfile entries

**Files:**
- Modify: `Taskfile.yml`

**Step 1: Add SBOM_VERSION var**

Add to the `vars` section:

```yaml
  SBOM_VERSION:
    sh: git tag -l 'strata-sbom/v*' --sort=-v:refname | head -n1 | sed 's|strata-sbom/||' || echo dev
```

**Step 2: Add sbom tasks**

Add after the review section:

```yaml
  # ─── SBOM Pipeline ─────────────────────────────────────────
  sbom:build:
    desc: Build strata-sbom binary
    cmds:
      - >-
        go build
        -ldflags "-X main.Version={{.SBOM_VERSION}} -X main.GitCommit={{.GIT_COMMIT}} -X main.BuildDate={{.BUILD_DATE}}"
        -o dist/strata-sbom ./cmd/strata-sbom/
    sources: [cmd/strata-sbom/**/*.go, go.mod, go.sum]
    generates: [dist/strata-sbom]

  sbom:test:
    desc: Run strata-sbom tests
    cmds:
      - go test ./cmd/strata-sbom/... -v -race

  sbom:run:
    desc: Build and run strata-sbom locally
    deps: [sbom:build]
    cmds:
      - ./dist/strata-sbom {{.CLI_ARGS}}
```

**Step 3: Add versioning tasks**

```yaml
  sbom:bump:patch:
    desc: Bump strata-sbom patch version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-sbom, BUMP: patch }

  sbom:bump:minor:
    desc: Bump strata-sbom minor version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-sbom, BUMP: minor }

  sbom:bump:major:
    desc: Bump strata-sbom major version
    cmds:
      - task: _bump
        vars: { COMPONENT: strata-sbom, BUMP: major }
```

**Step 4: Update aggregate tasks**

- `build` deps: add `sbom:build`
- `test` deps: add `sbom:test`
- `version` cmds: add `'echo "strata-sbom:  {{.SBOM_VERSION}} ({{.GIT_COMMIT}})"'`

**Step 5: Verify**

Run: `task sbom:build && task sbom:test`
Expected: builds and tests pass

**Step 6: Commit**

```bash
git add Taskfile.yml
git commit -m "feat(strata-sbom): add Taskfile build, test, version tasks"
```

---

### Task 11: Final integration verification

**Step 1: Run full build**

Run: `task build`
Expected: all components build

**Step 2: Run full test suite**

Run: `task test`
Expected: all test suites pass

**Step 3: Verify binary CLI**

Run: `./dist/strata-sbom version && ./dist/strata-sbom run --help && ./dist/strata-sbom list-amis --help`
Expected: version output, run help with all flags, list-amis help

**Step 4: Commit any final fixes if needed**
