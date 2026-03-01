package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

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

	fmt.Println(titleStyle.Render("strata-review — AMI pipeline review tool"))
	fmt.Println()

	// Connect to Temporal.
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

	// Set up S3 client.
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
	if err != nil {
		logger.Fatalf("Failed to load AWS config: %v", err)
	}
	s3Client := s3.NewFromConfig(awsCfg)
	logger.Debug("s3 client initialized", "region", cfg.AWSRegion)

	// Step 1: Discover pending reviews.
	pending, err := discoverPendingReviews(ctx, tc)
	if err != nil {
		logger.Fatalf("Failed to discover pending reviews: %v", err)
	}
	logger.Debug("discovery complete", "pending", len(pending))

	// Step 2: Select a review.
	pr, err := selectPendingReview(pending)
	if err != nil {
		logger.Fatalf("Selection failed: %v", err)
	}
	logger.Debug("review selected", "workflowID", pr.WorkflowID, "buildID", pr.BuildContext.BuildID, "amiID", pr.BuildContext.AMIID, "blockingCVEs", len(pr.GateResult.Blocking))

	// Step 3: Download Grype results + SBOM from S3.
	buildID := pr.BuildContext.BuildID
	bucket := cfg.SBOMBucket

	tmpDir, err := os.MkdirTemp("", "strata-review-*")
	if err != nil {
		logger.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	logger.Debug("temp dir created", "path", tmpDir)

	grypeKey := fmt.Sprintf("%s/grype-results.json", buildID)
	grypeLocal := filepath.Join(tmpDir, "grype-results.json")
	fmt.Printf("  Downloading grype results from s3://%s/%s...\n", bucket, grypeKey)
	grypeHash, err := downloadFromS3(ctx, s3Client, bucket, grypeKey, grypeLocal)
	if err != nil {
		logger.Fatalf("Failed to download grype results: %v", err)
	}
	fmt.Printf("  SHA256: %s\n", dimStyle.Render(grypeHash))

	sbomBucket, sbomKey, err := parseBucketAndKey(pr.BuildContext.SBOMS3URI)
	if err != nil {
		logger.Fatalf("Failed to parse SBOM URI: %v", err)
	}
	sbomLocal := filepath.Join(tmpDir, "sbom.cdx.json")
	fmt.Printf("  Downloading SBOM from s3://%s/%s...\n", sbomBucket, sbomKey)
	sbomHash, err := downloadFromS3(ctx, s3Client, sbomBucket, sbomKey, sbomLocal)
	if err != nil {
		logger.Fatalf("Failed to download SBOM: %v", err)
	}
	fmt.Printf("  SHA256: %s\n", dimStyle.Render(sbomHash))
	fmt.Println()

	// Step 4: Parse and enrich.
	grype, err := parseGrypeResults(grypeLocal)
	if err != nil {
		logger.Fatalf("Failed to parse grype results: %v", err)
	}
	sbom, err := parseSBOM(sbomLocal)
	if err != nil {
		logger.Fatalf("Failed to parse SBOM: %v", err)
	}
	enriched := enrichFindings(pr.GateResult.Blocking, grype, sbom)
	logger.Debug("enrichment complete", "findings", len(enriched))

	// Step 5: Show summary + optional detail.
	if err := showSummary(pr, enriched); err != nil {
		logger.Fatalf("Summary display failed: %v", err)
	}

	// Step 6: Choose action.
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

	var exceptions []ReviewException
	var accepted map[string]bool
	var rejectReason string

	if action == "accept" {
		// Step 7a: Walk through each CVE.
		exceptions, accepted, err = walkThroughCVEs(enriched)
		if err != nil {
			logger.Fatalf("CVE walkthrough failed: %v", err)
		}
	} else {
		// Step 7b: Collect rejection reason.
		rejectReason, err = collectRejection()
		if err != nil {
			logger.Fatalf("Rejection failed: %v", err)
		}
		accepted = make(map[string]bool)
	}
	if action == "accept" {
		logger.Debug("cve walkthrough complete", "exceptions", len(exceptions), "accepted", len(accepted))
	} else {
		logger.Debug("rejection collected", "reasonLen", len(rejectReason))
	}

	// Step 8: Confirm.
	confirmed, err := confirmDecision(action, pr.WorkflowID, exceptions, rejectReason)
	if err != nil {
		logger.Fatalf("Confirmation failed: %v", err)
	}
	if !confirmed {
		fmt.Println(dimStyle.Render("  Cancelled."))
		return
	}

	// Step 9: Upload audit artifact.
	artifact := buildReviewArtifact(
		pr.WorkflowID, buildID, pr.BuildContext.AMIID, reviewer, action,
		enriched, exceptions, accepted,
		grypeHash, sbomHash,
	)
	if action == "reject" {
		artifact.RejectReason = rejectReason
	}
	fmt.Printf("  Uploading audit artifact to s3://%s/%s/review-artifact.json...\n", bucket, buildID)
	if err := uploadAuditArtifact(ctx, s3Client, bucket, buildID, artifact); err != nil {
		logger.Fatalf("Failed to upload audit artifact: %v", err)
	}

	// Step 10: Send signal.
	if action == "accept" {
		err = sendAcceptSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewAcceptSignal{
			Reviewer:   reviewer,
			Exceptions: exceptions,
		})
	} else {
		err = sendRejectSignal(ctx, tc, pr.WorkflowID, pr.RunID, ReviewRejectSignal{
			Reviewer: reviewer,
			Reason:   rejectReason,
		})
	}
	if err != nil {
		logger.Fatalf("Failed to send signal: %v", err)
	}

	fmt.Println()
	if action == "accept" {
		fmt.Println(successStyle.Render("  ✓ Accept signal sent. Workflow will continue to promote AMI."))
	} else {
		fmt.Println(successStyle.Render("  ✓ Reject signal sent. Workflow will terminate."))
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
