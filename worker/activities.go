package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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

	findings, err := parseGrypeJSON(grypeOutput)
	if err != nil {
		return ScanSBOMOutput{}, fmt.Errorf("parsing grype output: %w", err)
	}

	logger.Info("Scan complete", "findings", len(findings))
	return ScanSBOMOutput{Findings: findings}, nil
}

// EvaluateGate downloads Grype results and SBOM from S3, loads exceptions from
// PostgreSQL, and produces a full GateReport with package-level actions.
func (a *Activities) EvaluateGate(ctx context.Context, input EvaluateGateInputV2) (GateReport, error) {
	bucket := a.Config.SBOMBucket

	// Download Grype results from S3
	grypeKey := fmt.Sprintf("%s/grype-results.json", input.BuildID)
	grypeResp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(grypeKey),
	})
	if err != nil {
		return GateReport{}, fmt.Errorf("downloading grype results: %w", err)
	}
	grypeData, err := io.ReadAll(grypeResp.Body)
	grypeResp.Body.Close()
	if err != nil {
		return GateReport{}, fmt.Errorf("reading grype results: %w", err)
	}

	findings, err := parseGrypeJSON(grypeData)
	if err != nil {
		return GateReport{}, fmt.Errorf("parsing grype results: %w", err)
	}

	// Download and parse SBOM
	sbomKey := fmt.Sprintf("%s/sbom.cdx.json", input.BuildID)
	sbomResp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(sbomKey),
	})
	if err != nil {
		return GateReport{}, fmt.Errorf("downloading SBOM: %w", err)
	}
	sbomData, err := io.ReadAll(sbomResp.Body)
	sbomResp.Body.Close()
	if err != nil {
		return GateReport{}, fmt.Errorf("reading SBOM: %w", err)
	}

	doc, err := ParseSBOM(sbomData)
	if err != nil {
		return GateReport{}, fmt.Errorf("parsing SBOM: %w", err)
	}

	// Load active exceptions from PostgreSQL
	exceptions, err := a.LoadActiveExceptions(ctx)
	if err != nil {
		return GateReport{}, fmt.Errorf("loading exceptions: %w", err)
	}

	report := EvaluateGateReport(input.BuildID, input.AMIID, findings, exceptions, doc)
	return report, nil
}

// LoadActiveExceptions reads all non-expired package exceptions from PostgreSQL.
func (a *Activities) LoadActiveExceptions(ctx context.Context) ([]PackageException, error) {
	db, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}
	defer db.Close(ctx)

	rows, err := db.Query(ctx, `
		SELECT id, package_type, package_name, reason,
		       expires::text, reviewer, created_at::text, COALESCE(build_id, '')
		FROM package_exception
		WHERE expires >= CURRENT_DATE
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("querying exceptions: %w", err)
	}
	defer rows.Close()

	var exceptions []PackageException
	for rows.Next() {
		var e PackageException
		if err := rows.Scan(&e.ID, &e.PackageType, &e.PackageName, &e.Reason,
			&e.Expires, &e.Reviewer, &e.CreatedAt, &e.BuildID); err != nil {
			return nil, fmt.Errorf("scanning exception row: %w", err)
		}
		exceptions = append(exceptions, e)
	}
	return exceptions, rows.Err()
}

// SaveGateReport serializes a GateReport to JSON and uploads it to S3.
func (a *Activities) SaveGateReport(ctx context.Context, report GateReport) error {
	data, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshaling gate report: %w", err)
	}
	key := fmt.Sprintf("%s/gate-report.json", report.BuildID)
	_, err = a.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(a.Config.SBOMBucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("uploading gate report to S3: %w", err)
	}
	return nil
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
		input.GateReport.Counts.Critical, input.GateReport.Counts.High,
		input.GateReport.Counts.Medium, input.GateReport.Counts.Low,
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
	for _, f := range input.GateReport.Findings {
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
	tags := amiTagsForStatus(status, input.Reviewer, input.GateReport)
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

	// AMI is already tagged by WriteMetadata via amiTagsForStatus.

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
func amiTagsForStatus(status, reviewer string, gate GateReport) []ec2types.Tag {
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
		blockingCVEs := countBlockingCVEs(gate)
		return []ec2types.Tag{
			{Key: aws.String("pipeline:status"), Value: aws.String(status)},
			{Key: aws.String("pipeline:blocking-cves"), Value: aws.String(fmt.Sprintf("%d", blockingCVEs))},
			{Key: aws.String("pipeline:cve-critical"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.Critical))},
			{Key: aws.String("pipeline:cve-high"), Value: aws.String(fmt.Sprintf("%d", gate.Counts.High))},
		}
	}
}

// countBlockingCVEs counts the total number of blocking CVEs across all actions in a GateReport.
func countBlockingCVEs(report GateReport) int {
	count := 0
	for _, action := range report.Actions {
		if action.Blocking {
			for _, m := range action.Modules {
				count += len(m.CVEs)
			}
		}
	}
	return count
}

// PersistExceptions downloads an exceptions file from S3 (uploaded by strata-review),
// upserts each exception into PostgreSQL, records CVE coverage rows, and writes
// both tables to S3 as Parquet for Trino.
func (a *Activities) PersistExceptions(ctx context.Context, input PersistExceptionsInputV2) error {
	logger := activity.GetLogger(ctx)

	// 1. Download exceptions.json from S3: {buildID}/exceptions.json
	bucket := a.Config.SBOMBucket
	excKey := fmt.Sprintf("%s/exceptions.json", input.BuildID)
	resp, err := a.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(excKey),
	})
	if err != nil {
		return fmt.Errorf("downloading exceptions from S3: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading exceptions body: %w", err)
	}

	// 2. Unmarshal into PackageExceptionFile
	var file PackageExceptionFile
	if err := json.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("parsing exceptions file: %w", err)
	}

	// 3. If no exceptions, return nil
	if len(file.Exceptions) == 0 {
		logger.Info("No exceptions to persist", "build_id", input.BuildID)
		return nil
	}

	// 4. Connect to PostgreSQL
	conn, err := pgx.Connect(ctx, a.Config.DatabaseURL)
	if err != nil {
		return fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(ctx)

	now := time.Now().UTC()
	var exceptionRows []PackageExceptionRow
	var coverageRows []ExceptionCVECoverageRow

	// 5. Wrap all inserts in a transaction for atomicity
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	for _, exc := range file.Exceptions {
		// 5a. INSERT INTO package_exception ... ON CONFLICT DO UPDATE
		var exceptionID string
		err := tx.QueryRow(ctx, `
			INSERT INTO package_exception
				(package_type, package_name, reason, expires, reviewer, build_id)
			VALUES ($1, $2, $3, $4::date, $5, $6)
			ON CONFLICT (package_type, package_name) DO UPDATE SET
				reason = EXCLUDED.reason,
				expires = EXCLUDED.expires,
				reviewer = EXCLUDED.reviewer,
				build_id = EXCLUDED.build_id
			RETURNING id::text`,
			exc.PackageType, exc.PackageName, exc.Reason, exc.Expires, file.Reviewer, file.BuildID,
		).Scan(&exceptionID)
		if err != nil {
			return fmt.Errorf("upserting package exception %s:%s: %w", exc.PackageType, exc.PackageName, err)
		}

		exceptionRows = append(exceptionRows, PackageExceptionRow{
			ID:          exceptionID,
			PackageType: exc.PackageType,
			PackageName: exc.PackageName,
			Reason:      exc.Reason,
			Expires:     exc.Expires,
			Reviewer:    file.Reviewer,
			CreatedAt:   toMillis(now),
			BuildID:     file.BuildID,
		})

		// 5b. For each CVE in cves_covered, insert coverage row
		for _, cve := range exc.CVEsCovered {
			var coverageID string
			err := tx.QueryRow(ctx, `
				INSERT INTO exception_cve_coverage
					(exception_id, cve_id, severity, package_version, fixed_version, has_fix)
				VALUES ($1::uuid, $2, $3, $4, $5, $6)
				ON CONFLICT DO NOTHING
				RETURNING id::text`,
				exceptionID, cve.CVEID, cve.Severity, cve.PackageVersion, cve.FixedVersion, cve.HasFix,
			).Scan(&coverageID)
			if err != nil {
				if err == pgx.ErrNoRows {
					// ON CONFLICT DO NOTHING — row already exists, skip
					continue
				}
				return fmt.Errorf("inserting CVE coverage for %s: %w", cve.CVEID, err)
			}

			coverageRows = append(coverageRows, ExceptionCVECoverageRow{
				ID:             coverageID,
				ExceptionID:    exceptionID,
				CVEID:          cve.CVEID,
				Severity:       cve.Severity,
				PackageVersion: cve.PackageVersion,
				FixedVersion:   cve.FixedVersion,
				HasFix:         cve.HasFix,
			})
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	// 6. Upload Parquet to S3 (both tables)
	if err := UploadPackageExceptionParquet(ctx, a.S3Client, exceptionRows, bucket); err != nil {
		return fmt.Errorf("uploading package exception parquet: %w", err)
	}
	if err := UploadExceptionCVECoverageParquet(ctx, a.S3Client, coverageRows, bucket); err != nil {
		return fmt.Errorf("uploading exception CVE coverage parquet: %w", err)
	}

	logger.Info("Exceptions persisted", "build_id", input.BuildID,
		"exceptions", len(exceptionRows), "cve_coverage", len(coverageRows))
	return nil
}

// parseGrypeJSON parses Grype JSON output into a slice of Finding structs.
func parseGrypeJSON(data []byte) ([]Finding, error) {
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
	if err := json.Unmarshal(data, &grypeResult); err != nil {
		return nil, fmt.Errorf("parsing grype JSON: %w", err)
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
	return findings, nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
