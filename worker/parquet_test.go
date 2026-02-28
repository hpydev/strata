package main

import (
	"bytes"
	"io"
	"testing"
	"time"

	parquetgo "github.com/parquet-go/parquet-go"
)

func TestWriteVulnSnapshotParquet(t *testing.T) {
	rows := []VulnSnapshotRow{
		{
			SnapshotID:     "snap-001",
			BuildID:        "build-001",
			ScanTimestamp:  toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
			Scanner:        "grype",
			CVEID:          "CVE-2024-1234",
			Severity:       "HIGH",
			PackageName:    "openssl",
			PackageVersion: "3.0.1",
			FixedVersion:   "3.0.2",
			State:          "active",
		},
		{
			SnapshotID:     "snap-002",
			BuildID:        "build-001",
			ScanTimestamp:  toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
			Scanner:        "grype",
			CVEID:          "CVE-2024-5678",
			Severity:       "MEDIUM",
			PackageName:    "curl",
			PackageVersion: "7.80.0",
			FixedVersion:   "",
			State:          "active",
		},
	}

	buf, err := WriteVulnSnapshotToBuffer(rows)
	if err != nil {
		t.Fatalf("WriteVulnSnapshotToBuffer() error: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected non-empty parquet output")
	}

	// Read back and verify
	reader := parquetgo.NewGenericReader[VulnSnapshotRow](bytes.NewReader(buf.Bytes()))
	defer reader.Close()

	readRows := make([]VulnSnapshotRow, reader.NumRows())
	n, err := reader.Read(readRows)
	if err != nil && err != io.EOF {
		t.Fatalf("Read() error: %v", err)
	}
	readRows = readRows[:n]

	if len(readRows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(readRows))
	}
	if readRows[0].CVEID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", readRows[0].CVEID)
	}
	if readRows[1].PackageName != "curl" {
		t.Errorf("expected curl, got %s", readRows[1].PackageName)
	}
}

func TestWriteLifecycleEventParquet(t *testing.T) {
	row := LifecycleEventRow{
		EventID:        "evt-001",
		BuildID:        "build-001",
		Cloud:          "aws",
		Region:         "us-east-1",
		EventType:      "gate_passed",
		EventTimestamp: toMillis(time.Date(2026, 2, 27, 12, 0, 0, 0, time.UTC)),
		TargetEnv:      "",
		TargetType:     "",
		TargetID:       "",
		InitiatedBy:    "pipeline",
	}

	buf, err := WriteLifecycleEventToBuffer([]LifecycleEventRow{row})
	if err != nil {
		t.Fatalf("WriteLifecycleEventToBuffer() error: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected non-empty parquet output")
	}

	reader := parquetgo.NewGenericReader[LifecycleEventRow](bytes.NewReader(buf.Bytes()))
	defer reader.Close()

	readRows := make([]LifecycleEventRow, reader.NumRows())
	n, err := reader.Read(readRows)
	if err != nil && err != io.EOF {
		t.Fatalf("Read() error: %v", err)
	}
	readRows = readRows[:n]

	if len(readRows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(readRows))
	}
	if readRows[0].EventType != "gate_passed" {
		t.Errorf("expected gate_passed, got %s", readRows[0].EventType)
	}
}
