package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// downloadFromS3 downloads a file from S3 to a local path and returns its SHA256 hash.
func downloadFromS3(ctx context.Context, client *s3.Client, bucket, key, localPath string) (string, error) {
	logger.Debug("s3 download starting", "bucket", bucket, "key", key)
	resp, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return "", fmt.Errorf("downloading s3://%s/%s: %w", bucket, key, err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return "", fmt.Errorf("reading S3 object: %w", err)
	}

	data := buf.Bytes()
	hash := sha256.Sum256(data)
	hashHex := fmt.Sprintf("%x", hash)

	logger.Debug("s3 download complete", "bucket", bucket, "key", key, "bytes", len(data), "sha256", hashHex)

	if err := os.WriteFile(localPath, data, 0644); err != nil {
		return "", fmt.Errorf("writing %s: %w", localPath, err)
	}

	return hashHex, nil
}

// DownloadGateReport downloads and parses gate-report.json from S3.
func DownloadGateReport(ctx context.Context, client *s3.Client, bucket, buildID string) (*GateReport, string, error) {
	key := fmt.Sprintf("%s/gate-report.json", buildID)
	logger.Debug("downloading gate report", "bucket", bucket, "key", key)

	resp, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, "", fmt.Errorf("downloading s3://%s/%s: %w", bucket, key, err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return nil, "", fmt.Errorf("reading gate report: %w", err)
	}

	data := buf.Bytes()
	hash := sha256.Sum256(data)
	hashHex := fmt.Sprintf("%x", hash)

	var report GateReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, "", fmt.Errorf("parsing gate report: %w", err)
	}

	logger.Debug("gate report downloaded", "bucket", bucket, "key", key, "actions", len(report.Actions), "sha256", hashHex)
	return &report, hashHex, nil
}

// UploadExceptionsFile uploads the exceptions.json to S3 with checksum verification.
func UploadExceptionsFile(ctx context.Context, client *s3.Client, bucket, buildID string, exFile PackageExceptionFile) error {
	data, err := json.MarshalIndent(exFile, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling exceptions file: %w", err)
	}

	hash := sha256.Sum256(data)
	checksumB64 := base64.StdEncoding.EncodeToString(hash[:])

	key := fmt.Sprintf("%s/exceptions.json", buildID)
	logger.Debug("uploading exceptions file", "bucket", bucket, "key", key, "bytes", len(data))

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:            aws.String(bucket),
		Key:               aws.String(key),
		Body:              bytes.NewReader(data),
		ChecksumAlgorithm: s3types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(checksumB64),
	})
	if err != nil {
		return fmt.Errorf("uploading exceptions to s3://%s/%s: %w", bucket, key, err)
	}

	logger.Debug("exceptions file uploaded", "bucket", bucket, "key", key)
	return nil
}

// verifySHA256 computes the SHA256 hash of a local file and returns it.
func verifySHA256(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", path, err)
	}
	hash := sha256.Sum256(data)
	return fmt.Sprintf("%x", hash), nil
}

// parseBucketAndKey extracts bucket and key from an S3 URI (s3://bucket/key).
func parseBucketAndKey(s3URI string) (bucket, key string, err error) {
	s3URI = strings.TrimPrefix(s3URI, "s3://")
	parts := strings.SplitN(s3URI, "/", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid S3 URI: %s", s3URI)
	}
	logger.Debug("s3 uri parsed", "bucket", parts[0], "key", parts[1])
	return parts[0], parts[1], nil
}
