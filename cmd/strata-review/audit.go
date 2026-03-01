package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// buildReviewArtifact constructs the audit artifact from package-level review decisions.
func buildReviewArtifact(
	workflowID, buildID, amiID, reviewer, decision string,
	report *GateReport,
	exceptions []PackageExceptionEntry,
	gateReportHash string,
) ReviewArtifact {
	// Build per-package review entries from the gate report actions.
	acceptedPkgs := make(map[string]bool)
	for _, ex := range exceptions {
		acceptedPkgs[ex.PackageType+"/"+ex.PackageName] = true
	}

	var reviewed []PackageReviewEntry
	for _, a := range report.Actions {
		if !a.Blocking {
			continue
		}
		totalCVEs := 0
		for _, m := range a.Modules {
			totalCVEs += len(m.CVEs)
		}
		reviewed = append(reviewed, PackageReviewEntry{
			PackageType:    a.PackageType,
			PackageName:    a.PackageName,
			PackageVersion: a.PackageVersion,
			CVECount:       totalCVEs,
			Blocking:       a.Blocking,
			Accepted:       acceptedPkgs[a.PackageType+"/"+a.PackageName],
		})
	}

	logger.Debug("audit artifact built", "decision", decision, "packagesReviewed", len(reviewed), "exceptions", len(exceptions))

	return ReviewArtifact{
		WorkflowID:       workflowID,
		BuildID:          buildID,
		AMIID:            amiID,
		Reviewer:         reviewer,
		Decision:         decision,
		Timestamp:        time.Now().UTC(),
		PackagesReviewed: reviewed,
		Exceptions:       exceptions,
		Checksums: ArtifactChecksums{
			GateReportSHA256: gateReportHash,
		},
	}
}

// uploadAuditArtifact uploads the review artifact to S3 with checksum verification.
func uploadAuditArtifact(ctx context.Context, client *s3.Client, bucket, buildID string, artifact ReviewArtifact) error {
	data, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling audit artifact: %w", err)
	}

	hash := sha256.Sum256(data)
	checksumB64 := base64.StdEncoding.EncodeToString(hash[:])

	key := fmt.Sprintf("%s/review-artifact.json", buildID)
	logger.Debug("audit artifact uploading", "bucket", bucket, "key", key, "bytes", len(data))
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		Body:              bytes.NewReader(data),
		ChecksumAlgorithm: s3types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(checksumB64),
	})
	if err != nil {
		return fmt.Errorf("uploading audit artifact to s3://%s/%s: %w", bucket, key, err)
	}
	logger.Debug("audit artifact uploaded", "bucket", bucket, "key", key)

	return nil
}
