package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/charmbracelet/log"
	"go.temporal.io/sdk/client"
)

var logger = log.NewWithOptions(os.Stderr, log.Options{
	Level: log.InfoLevel,
})

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			fmt.Printf("strata-review %s (%s, %s)\n", Version, GitCommit, BuildDate)
			os.Exit(0)
		}
	}

	// Enable debug logging via --debug flag or DEBUG env var.
	for _, arg := range os.Args[1:] {
		if arg == "--debug" || arg == "-debug" {
			logger.SetLevel(log.DebugLevel)
		}
	}

	loadEnvFile(".env")

	if os.Getenv("DEBUG") != "" {
		logger.SetLevel(log.DebugLevel)
	}

	cfg := Config{
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
	}
	logger.Debug("config loaded", "temporalAddress", cfg.TemporalAddress, "sbomBucket", cfg.SBOMBucket, "awsRegion", cfg.AWSRegion)

	ctx := context.Background()

	fmt.Println(titleStyle.Render("strata-review -- AMI pipeline review tool"))
	fmt.Println()

	// Step 1: Connect to Temporal.
	fmt.Printf("  Connecting to Temporal (%s)...\n", cfg.TemporalAddress)
	tc, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddress,
		Namespace: "default",
	})
	if err != nil {
		logger.Fatalf("Failed to connect to Temporal: %v", err)
	}
	defer tc.Close()
	logger.Debug("temporal connected", "address", cfg.TemporalAddress)

	// Step 2: Set up S3 client.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
	if err != nil {
		logger.Fatalf("Failed to load AWS config: %v", err)
	}
	s3Client := s3.NewFromConfig(awsCfg)
	logger.Debug("s3 client initialized", "region", cfg.AWSRegion)

	// Step 3: Discover pending reviews.
	pending, err := discoverPendingReviews(ctx, tc)
	if err != nil {
		logger.Fatalf("Failed to discover pending reviews: %v", err)
	}
	logger.Debug("discovery complete", "pending", len(pending))

	// Step 4: Select a review.
	pr, err := selectPendingReview(pending)
	if err != nil {
		logger.Fatalf("Selection failed: %v", err)
	}
	logger.Debug("review selected", "workflowID", pr.WorkflowID, "buildID", pr.BuildContext.BuildID, "amiID", pr.BuildContext.AMIID)

	buildID := pr.BuildContext.BuildID
	bucket := cfg.SBOMBucket

	// Step 5: Download gate-report.json from S3.
	fmt.Printf("  Downloading gate report from s3://%s/%s/gate-report.json...\n", bucket, buildID)
	report, gateReportHash, err := DownloadGateReport(ctx, s3Client, bucket, buildID)
	if err != nil {
		logger.Fatalf("Failed to download gate report: %v", err)
	}
	fmt.Printf("  SHA256: %s\n", dimStyle.Render(gateReportHash))
	fmt.Printf("  Actions: %d packages, %d blocking\n", len(report.Actions), countBlocking(report.Actions))
	fmt.Println()

	// Step 6: Show package action summary.
	if err := showGateReportSummary(pr, report); err != nil {
		logger.Fatalf("Summary display failed: %v", err)
	}

	// Step 7: Choose action.
	action, err := chooseAction()
	if err != nil {
		logger.Fatalf("Action selection failed: %v", err)
	}
	logger.Debug("action selected", "action", action)

	// Get reviewer name.
	reviewer := os.Getenv("USER")
	if reviewer == "" {
		if u, err := user.Current(); err == nil {
			reviewer = u.Username
		}
	}

	var exceptions []PackageExceptionEntry
	var cancelReason string

	if action == "accept" {
		// Step 8a: Walk through blocking packages.
		exceptions, err = walkThroughPackages(report.Actions)
		if err != nil {
			logger.Fatalf("Package walkthrough failed: %v", err)
		}
		logger.Debug("package walkthrough complete", "exceptions", len(exceptions))

		if len(exceptions) == 0 {
			fmt.Println(errorStyle.Render("  No packages accepted. Cannot proceed with accept signal."))
			return
		}
	} else {
		// Step 8b: Collect cancellation reason.
		cancelReason, err = collectCancellation()
		if err != nil {
			logger.Fatalf("Cancellation failed: %v", err)
		}
		logger.Debug("cancellation collected", "reasonLen", len(cancelReason))
	}

	// Step 9: Confirm.
	confirmed, err := confirmDecision(action, pr.WorkflowID, exceptions, cancelReason)
	if err != nil {
		logger.Fatalf("Confirmation failed: %v", err)
	}
	if !confirmed {
		fmt.Println(dimStyle.Render("  Cancelled."))
		return
	}

	// Step 10: Upload exceptions.json to S3 (accept only).
	if action == "accept" {
		exFile := PackageExceptionFile{
			Reviewer:   reviewer,
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
			BuildID:    buildID,
			Exceptions: exceptions,
		}
		fmt.Printf("  Uploading exceptions to s3://%s/%s/exceptions.json...\n", bucket, buildID)
		if err := UploadExceptionsFile(ctx, s3Client, bucket, buildID, exFile); err != nil {
			logger.Fatalf("Failed to upload exceptions: %v", err)
		}
	}

	// Step 11: Upload audit artifact.
	artifact := buildReviewArtifact(
		pr.WorkflowID, buildID, report.AMIID, reviewer, action,
		report, exceptions, gateReportHash,
	)
	if action == "cancel" {
		artifact.CancelReason = cancelReason
	}
	fmt.Printf("  Uploading audit artifact to s3://%s/%s/review-artifact.json...\n", bucket, buildID)
	if err := uploadAuditArtifact(ctx, s3Client, bucket, buildID, artifact); err != nil {
		logger.Fatalf("Failed to upload audit artifact: %v", err)
	}

	// Step 12: Send signal.
	if action == "accept" {
		err = sendAcceptSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewAcceptSignalV2{
			Reviewer: reviewer,
			BuildID:  buildID,
		})
	} else {
		err = sendCancelSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewCancelSignal{
			Reviewer: reviewer,
			Reason:   cancelReason,
		})
	}
	if err != nil {
		logger.Fatalf("Failed to send signal: %v", err)
	}

	fmt.Println()
	if action == "accept" {
		fmt.Println(successStyle.Render("  Accept signal sent. Workflow will re-evaluate gate with new exceptions."))
	} else {
		fmt.Println(successStyle.Render("  Cancel signal sent. Workflow will terminate."))
	}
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
			logger.Debug("env loaded", "key", k)
		}
	}
}
