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

var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the full EKS AMI SBOM collection pipeline",
	RunE:  runPipeline,
}

func init() {
	rootCmd.AddCommand(runCmd)
}

func runPipeline(cmd *cobra.Command, args []string) error {
	loadEnvFile(".env")
	cfg := configFromFlags()

	if err := validateFilterFlags(cfg.OS, cfg.Arch, cfg.Variant); err != nil {
		return err
	}

	// Configure charmbracelet/log logger.
	logger := log.NewWithOptions(os.Stderr, log.Options{
		ReportTimestamp: true,
	})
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

	// Context with graceful shutdown on SIGINT/SIGTERM.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		logger.Warn("Received signal, shutting down", "signal", sig)
		cancel()
	}()

	// Load AWS config and create clients.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}

	acts := &Activities{
		EC2Client: ec2.NewFromConfig(awsCfg),
		SSMClient: ssm.NewFromConfig(awsCfg),
		S3Client:  s3.NewFromConfig(awsCfg),
	}

	// Dry run mode: discover AMIs and print, then exit.
	if cfg.DryRun {
		logger.Info("Dry run mode: discovering AMIs only")
		namePattern := buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion)
		amis, err := discoverEKSAMIs(ctx, acts.EC2Client, cfg.Region, cfg.Lookback, namePattern)
		if err != nil {
			return fmt.Errorf("discovering AMIs: %w", err)
		}
		data, err := json.MarshalIndent(amis, "", "  ")
		if err != nil {
			return fmt.Errorf("marshaling AMI list: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	// Validate required flags (not needed for dry run).
	if cfg.SubnetID == "" {
		return fmt.Errorf("--subnet-id is required")
	}
	if cfg.IAMInstanceProfile == "" {
		return fmt.Errorf("--iam-instance-profile is required")
	}

	// Connect to Temporal.
	tc, err := client.Dial(client.Options{
		HostPort: cfg.TemporalHost,
	})
	if err != nil {
		return fmt.Errorf("connecting to Temporal at %s: %w", cfg.TemporalHost, err)
	}
	defer tc.Close()

	// Create and start worker.
	w := worker.New(tc, taskQueue, worker.Options{})
	w.RegisterWorkflow(EKSAMISBOMPipelineWorkflow)
	w.RegisterWorkflow(AMISBOMWorkflow)
	w.RegisterActivity(acts)

	if err := w.Start(); err != nil {
		return fmt.Errorf("starting Temporal worker: %w", err)
	}
	defer w.Stop()

	logger.Info("Worker started", "task_queue", taskQueue, "temporal_host", cfg.TemporalHost)

	// Build workflow ID.
	workflowID := fmt.Sprintf("eks-sbom-%s-%s", cfg.Region, time.Now().UTC().Format("20060102T150405Z"))

	var run client.WorkflowRun

	if cfg.ResumeWorkflowID != "" {
		// Attach to an existing workflow execution.
		logger.Info("Resuming workflow", "workflow_id", cfg.ResumeWorkflowID)
		run = tc.GetWorkflow(ctx, cfg.ResumeWorkflowID, "")
	} else {
		// Start a new workflow execution.
		input := PipelineInput{
			Region:             cfg.Region,
			InstanceType:       cfg.InstanceType,
			SubnetID:           cfg.SubnetID,
			IAMInstanceProfile: cfg.IAMInstanceProfile,
			S3Bucket:           cfg.S3Bucket,
			Workers:            cfg.Workers,
			Lookback:           cfg.Lookback,
			NamePattern:        buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion),
		}

		logger.Info("Starting workflow",
			"workflow_id", workflowID,
			"region", cfg.Region,
			"instance_type", cfg.InstanceType,
			"workers", cfg.Workers,
		)

		run, err = tc.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
			ID:        workflowID,
			TaskQueue: taskQueue,
		}, EKSAMISBOMPipelineWorkflow, input)
		if err != nil {
			return fmt.Errorf("starting workflow: %w", err)
		}
	}

	logger.Info("Waiting for workflow to complete", "workflow_id", run.GetID(), "run_id", run.GetRunID())

	// Wait for workflow result.
	var summary PipelineSummary
	if err := run.Get(ctx, &summary); err != nil {
		return fmt.Errorf("workflow failed: %w", err)
	}

	// Print summary as indented JSON to stdout.
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling summary: %w", err)
	}
	fmt.Println(string(data))

	return nil
}
