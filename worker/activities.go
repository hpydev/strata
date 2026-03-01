package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.temporal.io/sdk/activity"
	"go.temporal.io/sdk/temporal"
)

// Activities holds shared clients used across activity implementations.
type Activities struct {
	S3Client  *s3.Client
	EC2Client *ec2.Client
	Config    Config
}

// NewActivities creates a new Activities instance with initialized AWS clients.
func NewActivities(ctx context.Context, cfg Config) (*Activities, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.AWSRegion))
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	return &Activities{
		S3Client:  s3.NewFromConfig(awsCfg),
		EC2Client: ec2.NewFromConfig(awsCfg),
		Config:    cfg,
	}, nil
}

// BuildAMI runs Packer to build the AMI. Heartbeats every line of output
// so Temporal knows the activity is alive during the long build.
func (a *Activities) BuildAMI(ctx context.Context, input BuildAMIInput) (BuildAMIOutput, error) {
	logger := activity.GetLogger(ctx)

	gitSha, err := exec.CommandContext(ctx, "git", "rev-parse", "HEAD").Output()
	if err != nil {
		// Non-fatal: use "unknown" if not in a git repo
		gitSha = []byte("unknown")
	}

	// Ensure Packer plugins are installed
	initCmd := exec.CommandContext(ctx, "packer", "init", "packer/al2023.pkr.hcl")
	if out, err := initCmd.CombinedOutput(); err != nil {
		return BuildAMIOutput{}, fmt.Errorf("packer init failed: %s: %w", string(out), err)
	}

	cmd := exec.CommandContext(ctx, "packer", "build",
		"-var", fmt.Sprintf("build_id=%s", input.BuildID),
		"-var", fmt.Sprintf("git_sha=%s", strings.TrimSpace(string(gitSha))),
		"-var", fmt.Sprintf("sbom_bucket=%s", a.Config.SBOMBucket),
		"-var", fmt.Sprintf("aws_region=%s", a.Config.AWSRegion),
		"-var", fmt.Sprintf("aws_access_key=%s", os.Getenv("AWS_ACCESS_KEY_ID")),
		"-var", fmt.Sprintf("aws_secret_key=%s", os.Getenv("AWS_SECRET_ACCESS_KEY")),
		"-machine-readable",
		"packer/al2023.pkr.hcl",
	)
	cmd.Env = append(os.Environ(), "PACKER_LOG=0")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return BuildAMIOutput{}, fmt.Errorf("creating stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return BuildAMIOutput{}, fmt.Errorf("starting packer: %w", err)
	}

	var amiID string
	var lastLines []string
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		logger.Info("packer", "output", truncate(line, 200))
		activity.RecordHeartbeat(ctx, fmt.Sprintf("Packer: %s", truncate(line, 80)))

		// Keep last 20 lines for error context
		lastLines = append(lastLines, line)
		if len(lastLines) > 20 {
			lastLines = lastLines[1:]
		}

		// Extract AMI ID from Packer machine-readable output
		if strings.Contains(line, "artifact,0,id") {
			parts := strings.Split(line, ",")
			if len(parts) >= 5 {
				amiID = strings.TrimSpace(strings.Split(parts[4], ":")[len(strings.Split(parts[4], ":"))-1])
			}
		}
	}

	if err := cmd.Wait(); err != nil {
		tail := strings.Join(lastLines, "\n")
		stderr := stderrBuf.String()
		return BuildAMIOutput{}, temporal.NewApplicationError(
			fmt.Sprintf("Packer build failed: %v\nStderr: %s\nLast output:\n%s", err, truncate(stderr, 500), truncate(tail, 1000)),
			"PackerBuildFailed", err)
	}

	if amiID == "" {
		return BuildAMIOutput{}, temporal.NewNonRetryableApplicationError(
			"could not extract AMI ID from Packer output", "NoAMIID", nil)
	}

	buildDate := time.Now().UTC().Format("2006-01-02")
	logger.Info("Packer build complete", "ami_id", amiID)

	// Upload SBOM to S3 with integrity verification:
	// 1. Read checksum produced on the EC2 instance
	// 2. Verify downloaded SBOM matches (detects tampering in transit)
	// 3. Upload to S3 with ChecksumSHA256 (S3 verifies on receipt)
	sbomLocal := fmt.Sprintf("sbom-%s.cdx.json", input.BuildID)
	checksumLocal := sbomLocal + ".sha256"
	defer os.Remove(sbomLocal)
	defer os.Remove(checksumLocal)

	expectedHash, err := os.ReadFile(checksumLocal)
	if err != nil {
		return BuildAMIOutput{}, fmt.Errorf("reading SBOM checksum file: %w", err)
	}

	sbomData, err := os.ReadFile(sbomLocal)
	if err != nil {
		return BuildAMIOutput{}, fmt.Errorf("reading downloaded SBOM: %w", err)
	}

	actualHash := sha256.Sum256(sbomData)
	actualHashHex := fmt.Sprintf("%x", actualHash)
	if actualHashHex != strings.TrimSpace(string(expectedHash)) {
		return BuildAMIOutput{}, temporal.NewNonRetryableApplicationError(
			fmt.Sprintf("SBOM integrity check failed: expected %s, got %s", strings.TrimSpace(string(expectedHash)), actualHashHex),
			"SBOMIntegrityFailed", nil)
	}
	logger.Info("SBOM integrity verified", "sha256", actualHashHex)

	// Upload with S3 checksum verification — S3 rejects if content doesn't match
	sbomKey := fmt.Sprintf("%s/sbom.cdx.json", input.BuildID)
	checksumB64 := base64.StdEncoding.EncodeToString(actualHash[:])
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:            aws.String(a.Config.SBOMBucket),
		Key:               aws.String(sbomKey),
		Body:              bytes.NewReader(sbomData),
		ChecksumAlgorithm: s3types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(checksumB64),
	})
	if err != nil {
		return BuildAMIOutput{}, fmt.Errorf("uploading SBOM to S3: %w", err)
	}

	sbomS3URI := fmt.Sprintf("s3://%s/%s", a.Config.SBOMBucket, sbomKey)
	logger.Info("SBOM uploaded with integrity checksum", "uri", sbomS3URI)

	return BuildAMIOutput{
		AMIID:     amiID,
		BuildDate: buildDate,
		SBOMS3URI: sbomS3URI,
	}, nil
}

// ScanSBOM downloads the SBOM from S3, runs Grype, and returns structured findings.
func (a *Activities) ScanSBOM(ctx context.Context, input ScanSBOMInput) (ScanSBOMOutput, error) {
	logger := activity.GetLogger(ctx)
	sbomLocal := "/tmp/sbom.cdx.json"
	sbomKey := fmt.Sprintf("%s/sbom.cdx.json", input.BuildID)

	logger.Info("Downloading SBOM", "build_id", input.BuildID)
	resp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(a.Config.SBOMBucket),
		Key:    aws.String(sbomKey),
	})
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("downloading SBOM from S3: %w", err)
	}
	defer resp.Body.Close()

	f, err := os.Create(sbomLocal)
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("creating local SBOM file: %w", err)
	}
	if _, err := f.ReadFrom(resp.Body); err != nil {
		f.Close()
		return ScanSBOMOutput{}, fmt.Errorf("writing SBOM to disk: %w", err)
	}
	f.Close()

	activity.RecordHeartbeat(ctx, "Running Grype scan...")
	cmd := exec.CommandContext(ctx, "grype", fmt.Sprintf("sbom:%s", sbomLocal),
		"-o", "json", "--quiet")
	grypeOutput, err := cmd.Output()
	if err != nil {
		return ScanSBOMOutput{}, temporal.NewApplicationError(
			fmt.Sprintf("Grype scan failed: %v", err), "GrypeScanFailed", err)
	}

	// Upload raw results to S3
	resultsKey := fmt.Sprintf("%s/grype-results.json", input.BuildID)
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(a.Config.SBOMBucket),
		Key:    aws.String(resultsKey),
		Body:   strings.NewReader(string(grypeOutput)),
	})
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("uploading grype results to S3: %w", err)
	}

	// Parse Grype JSON output
	var grypeResult struct {
		Matches []struct {
			Vulnerability struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
				Fix      struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(grypeOutput, &grypeResult); err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("parsing grype output: %w", err)
	}

	var findings []Finding
	for _, match := range grypeResult.Matches {
		fixedVersion := ""
		hasFix := len(match.Vulnerability.Fix.Versions) > 0
		if hasFix {
			fixedVersion = match.Vulnerability.Fix.Versions[0]
		}
		findings = append(findings, Finding{
			SnapshotID:     uuid.New().String(),
			CVEID:          match.Vulnerability.ID,
			Severity:       strings.ToUpper(match.Vulnerability.Severity),
			PackageName:    match.Artifact.Name,
			PackageVersion: match.Artifact.Version,
			FixedVersion:   fixedVersion,
			HasFix:         hasFix,
			State:          "active",
		})
	}

	logger.Info("Scan complete", "findings", len(findings))
	return ScanSBOMOutput{Findings: findings}, nil
}

// EvaluateGate reads the exception list and evaluates the quality gate.
func (a *Activities) EvaluateGate(ctx context.Context, input EvaluateGateInput) (GateResult, error) {
	logger := activity.GetLogger(ctx)

	data, err := os.ReadFile("worker/exceptions.json")
	if err != nil {
		return GateResult{}, fmt.Errorf("reading exceptions.json: %w", err)
	}
	var exceptionsFile ExceptionsFile
	if err := json.Unmarshal(data, &exceptionsFile); err != nil {
		return GateResult{}, fmt.Errorf("parsing exceptions.json: %w", err)
	}

	result := EvaluateFindings(input.Findings, exceptionsFile.Exceptions)
	logger.Info("Gate evaluated",
		"passed", result.Passed,
		"blocking", len(result.Blocking),
		"counts", result.Counts)

	return result, nil
}

// WriteMetadata dual-writes to PostgreSQL (hot tier) and S3 Parquet (Trino tier).
// It uses the explicit Status field from the input — the workflow controls flow.
func (a *Activities) WriteMetadata(ctx context.Context, input WriteMetadataInput) error {
	logger := activity.GetLogger(ctx)
	status := input.Status
	eventType := status
	if status == "staged" {
		eventType = "gate_passed"
	}
	scanTS := time.Now().UTC()

	// 1. PostgreSQL (hot tier)
	conn, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, `
		INSERT INTO image_record
			(build_id, os_family, ami_id, status, sbom_s3_uri,
			 cve_critical, cve_high, cve_medium, cve_low)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (build_id) DO UPDATE SET
			status=EXCLUDED.status, ami_id=EXCLUDED.ami_id,
			cve_critical=EXCLUDED.cve_critical, cve_high=EXCLUDED.cve_high,
			cve_medium=EXCLUDED.cve_medium, cve_low=EXCLUDED.cve_low`,
		input.BuildID, input.OSFamily, input.AMIID, status, input.SBOMS3URI,
		input.GateResult.Counts.Critical, input.GateResult.Counts.High,
		input.GateResult.Counts.Medium, input.GateResult.Counts.Low,
	)
	if err != nil {
		return fmt.Errorf("inserting image_record: %w", err)
	}

	_, err = conn.Exec(ctx, `
		INSERT INTO image_lifecycle_event_hot
			(build_id, event_type, target_env, initiated_by)
		VALUES ($1, $2, $3, $4)`,
		input.BuildID, eventType, nil, "pipeline",
	)
	if err != nil {
		return fmt.Errorf("inserting lifecycle event: %w", err)
	}

	// 2. S3 Parquet (Trino tier)
	var vulnRows []VulnSnapshotRow
	for _, f := range input.GateResult.Findings {
		vulnRows = append(vulnRows, VulnSnapshotRow{
			SnapshotID:     f.SnapshotID,
			BuildID:        input.BuildID,
			ScanTimestamp:  toMillis(scanTS),
			Scanner:        "grype",
			CVEID:          f.CVEID,
			Severity:       f.Severity,
			PackageName:    f.PackageName,
			PackageVersion: f.PackageVersion,
			FixedVersion:   f.FixedVersion,
			State:          f.State,
		})
	}
	if err := UploadVulnSnapshotParquet(ctx, a.S3Client, vulnRows, input.BuildID, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading vuln snapshot parquet: %w", err)
	}

	eventRow := LifecycleEventRow{
		EventID:        uuid.New().String(),
		BuildID:        input.BuildID,
		Cloud:          "aws",
		Region:         a.Config.AWSRegion,
		EventType:      eventType,
		EventTimestamp: toMillis(scanTS),
		InitiatedBy:    "pipeline",
	}
	if err := UploadLifecycleEventParquet(ctx, a.S3Client, eventRow, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading lifecycle event parquet: %w", err)
	}

	// Tag AMI based on outcome
	tags := amiTagsForStatus(status, input.Reviewer, input.GateResult)
	if len(tags) > 0 {
		_, err := a.EC2Client.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{input.AMIID},
			Tags:      tags,
		})
		if err != nil {
			logger.Warn("Failed to tag AMI", "ami_id", input.AMIID, "error", err)
		}
	}

	logger.Info("Metadata written", "status", status, "vulns", len(vulnRows))
	return nil
}

// UpdateKarpenter is stubbed for now — logs the intent but does not patch any NodeClass.
// Real implementation requires an EKS cluster with Karpenter installed.
func (a *Activities) UpdateKarpenter(ctx context.Context, input UpdateKarpenterInput) error {
	logger := activity.GetLogger(ctx)

	// Tag AMI as approved
	_, err := a.EC2Client.CreateTags(ctx, &ec2.CreateTagsInput{
		Resources: []string{input.AMIID},
		Tags: []ec2types.Tag{
			{Key: aws.String("pipeline:approved"), Value: aws.String("true")},
			{Key: aws.String("pipeline:env"), Value: aws.String("nonprod")},
		},
	})
	if err != nil {
		return fmt.Errorf("tagging AMI as approved: %w", err)
	}

	// STUB: In production, this would:
	// 1. aws eks update-kubeconfig --name <cluster> --region <region>
	// 2. kubectl patch ec2nodeclass default --type=merge -p='...'
	logger.Info("STUB: Karpenter NodeClass update skipped (no EKS cluster configured)",
		"ami_id", input.AMIID, "build_date", input.BuildDate)

	// Write promoted lifecycle event to both sinks
	conn, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, `
		INSERT INTO image_lifecycle_event_hot
			(build_id, event_type, target_env, target_type, target_id, initiated_by)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		input.BuildID, "promoted", "nonprod", "eks", a.Config.EKSClusterName, "pipeline",
	)
	if err != nil {
		return fmt.Errorf("inserting promoted event: %w", err)
	}

	eventRow := LifecycleEventRow{
		EventID:        uuid.New().String(),
		BuildID:        input.BuildID,
		Cloud:          "aws",
		Region:         a.Config.AWSRegion,
		EventType:      "promoted",
		EventTimestamp: toMillis(time.Now().UTC()),
		TargetEnv:      "nonprod",
		TargetType:     "eks",
		TargetID:       a.Config.EKSClusterName,
		InitiatedBy:    "pipeline",
	}
	if err := UploadLifecycleEventParquet(ctx, a.S3Client, eventRow, a.Config.SBOMBucket); err != nil {
		return fmt.Errorf("uploading promoted event parquet: %w", err)
	}

	logger.Info("AMI approved for nonprod", "ami_id", input.AMIID)
	return nil
}

// amiTagsForStatus returns the EC2 tags to apply based on pipeline outcome.
func amiTagsForStatus(status, reviewer string, gate GateResult) []ec2types.Tag {
	switch status {
	case "staged", "risk_accepted":
		tags := []ec2types.Tag{
			{Key: aws.String("pipeline:approved"), Value: aws.String("true")},
			{Key: aws.String("pipeline:env"), Value: aws.String("nonprod")},
		}
		if reviewer != "" {
			tags = append(tags, ec2types.Tag{
				Key: aws.String("pipeline:risk-accepted-by"), Value: aws.String(reviewer),
			})
		}
		return tags
	case "rejected":
		tags := []ec2types.Tag{
			{Key: aws.String("pipeline:status"), Value: aws.String("rejected")},
		}
		if reviewer != "" {
			tags = append(tags, ec2types.Tag{
				Key: aws.String("pipeline:rejected-by"), Value: aws.String(reviewer),
			})
		}
		return tags
	default: // gate_failed, review_timeout
		return []ec2types.Tag{
			{Key: aws.String("pipeline:status"), Value: aws.String(status)},
			{Key: aws.String("pipeline:blocking-cves"), Value: aws.String(fmt.Sprintf("%d", len(gate.Blocking)))},
			{Key: aws.String("pipeline:cve-critical"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.Critical))},
			{Key: aws.String("pipeline:cve-high"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.High))},
		}
	}
}

// persistExceptionsToFile reads the existing exceptions file, appends new persistent entries,
// and writes atomically via temp file + rename.
func persistExceptionsToFile(path string, exceptions []ReviewException) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading exceptions file: %w", err)
	}
	var file ExceptionsFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("parsing exceptions file: %w", err)
	}

	for _, e := range exceptions {
		if !e.Persist {
			continue
		}
		file.Exceptions = append(file.Exceptions, CVEException{
			CVEID:   e.CVEID,
			Reason:  e.Reason,
			Expires: e.Expires,
		})
	}

	out, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling exceptions: %w", err)
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0644); err != nil {
		return fmt.Errorf("writing temp file: %w", err)
	}
	return os.Rename(tmp, path)
}

// PersistExceptionsInput is the input for the PersistExceptions activity.
type PersistExceptionsInput struct {
	Exceptions []ReviewException `json:"exceptions"`
}

// PersistExceptions appends reviewer-approved exceptions to the exceptions.json file.
func (a *Activities) PersistExceptions(ctx context.Context, input PersistExceptionsInput) error {
	return persistExceptionsToFile("worker/exceptions.json", input.Exceptions)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
