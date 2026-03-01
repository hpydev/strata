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

// buildReviewArtifact constructs the audit artifact from review decisions.
func buildReviewArtifact(
	workflowID, buildID, amiID, reviewer, decision string,
	enriched []EnrichedFinding,
	exceptions []ReviewException,
	accepted map[string]bool,
	grypeHash, sbomHash string,
) ReviewArtifact {
	var reviewed []CVEReviewEntry
	for _, ef := range enriched {
		reviewed = append(reviewed, CVEReviewEntry{
			CVEID:      ef.CVEID,
			Severity:   ef.Severity,
			Package:    ef.PackageName,
			Version:    ef.PackageVersion,
			FixVersion: ef.FixVersion,
			Accepted:   accepted[ef.CVEID],
		})
	}

	logger.Debug("audit artifact built", "decision", decision, "cvesReviewed", len(reviewed), "exceptions", len(exceptions))

	return ReviewArtifact{
		WorkflowID:   workflowID,
		BuildID:      buildID,
		AMIID:        amiID,
		Reviewer:     reviewer,
		Decision:     decision,
		Timestamp:    time.Now().UTC(),
		Exceptions:   exceptions,
		CVEsReviewed: reviewed,
		Checksums: ArtifactChecksums{
			GrypeResultsSHA256: grypeHash,
			SBOMSHA256:         sbomHash,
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
