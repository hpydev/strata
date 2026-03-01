package main

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
	parquetgo "github.com/parquet-go/parquet-go"
)

// WriteVulnSnapshotToBuffer writes vulnerability snapshot rows as Parquet to a buffer.
func WriteVulnSnapshotToBuffer(rows []VulnSnapshotRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[VulnSnapshotRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// WriteLifecycleEventToBuffer writes lifecycle event rows as Parquet to a buffer.
func WriteLifecycleEventToBuffer(rows []LifecycleEventRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[LifecycleEventRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// UploadVulnSnapshotParquet writes vulnerability snapshot rows as Parquet to S3,
// partitioned by severity to match the Trino table definition.
func UploadVulnSnapshotParquet(ctx context.Context, s3Client *s3.Client, rows []VulnSnapshotRow, buildID, bucket string) error {
	if len(rows) == 0 {
		return nil
	}

	// Group by severity for partitioning
	bySeverity := make(map[string][]VulnSnapshotRow)
	for _, r := range rows {
		bySeverity[r.Severity] = append(bySeverity[r.Severity], r)
	}

	for severity, sevRows := range bySeverity {
		buf, err := WriteVulnSnapshotToBuffer(sevRows)
		if err != nil {
			return fmt.Errorf("writing severity=%s partition: %w", severity, err)
		}
		key := fmt.Sprintf("lake/image_vuln_snapshot/severity=%s/%s-%s.parquet",
			severity, buildID, uuid.New().String()[:8])
		_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
			Body:   bytes.NewReader(buf.Bytes()),
		})
		if err != nil {
			return fmt.Errorf("uploading severity=%s parquet to S3: %w", severity, err)
		}
	}
	return nil
}

// WritePackageExceptionToBuffer writes package exception rows as Parquet to a buffer.
func WritePackageExceptionToBuffer(rows []PackageExceptionRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[PackageExceptionRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// WriteExceptionCVECoverageToBuffer writes exception CVE coverage rows as Parquet to a buffer.
func WriteExceptionCVECoverageToBuffer(rows []ExceptionCVECoverageRow) (*bytes.Buffer, error) {
	buf := new(bytes.Buffer)
	writer := parquetgo.NewGenericWriter[ExceptionCVECoverageRow](buf)
	if _, err := writer.Write(rows); err != nil {
		return nil, fmt.Errorf("writing parquet rows: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("closing parquet writer: %w", err)
	}
	return buf, nil
}

// UploadPackageExceptionParquet writes package exception rows as Parquet to S3.
func UploadPackageExceptionParquet(ctx context.Context, s3Client *s3.Client, rows []PackageExceptionRow, bucket string) error {
	if len(rows) == 0 {
		return nil
	}
	buf, err := WritePackageExceptionToBuffer(rows)
	if err != nil {
		return fmt.Errorf("writing package exception parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/package_exception/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	if err != nil {
		return fmt.Errorf("uploading package exception parquet to S3: %w", err)
	}
	return nil
}

// UploadExceptionCVECoverageParquet writes exception CVE coverage rows as Parquet to S3.
func UploadExceptionCVECoverageParquet(ctx context.Context, s3Client *s3.Client, rows []ExceptionCVECoverageRow, bucket string) error {
	if len(rows) == 0 {
		return nil
	}
	buf, err := WriteExceptionCVECoverageToBuffer(rows)
	if err != nil {
		return fmt.Errorf("writing exception CVE coverage parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/exception_cve_coverage/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	if err != nil {
		return fmt.Errorf("uploading exception CVE coverage parquet to S3: %w", err)
	}
	return nil
}

// UploadLifecycleEventParquet writes a lifecycle event row as Parquet to S3.
func UploadLifecycleEventParquet(ctx context.Context, s3Client *s3.Client, row LifecycleEventRow, bucket string) error {
	buf, err := WriteLifecycleEventToBuffer([]LifecycleEventRow{row})
	if err != nil {
		return fmt.Errorf("writing lifecycle event parquet: %w", err)
	}
	ts := time.Now().UTC().Format("20060102T150405")
	key := fmt.Sprintf("lake/image_lifecycle_event/%s-%s.parquet", ts, uuid.New().String()[:8])
	_, err = s3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(buf.Bytes()),
	})
	if err != nil {
		return fmt.Errorf("uploading lifecycle event parquet to S3: %w", err)
	}
	return nil
}
