package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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
