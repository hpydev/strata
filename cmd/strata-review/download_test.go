package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestVerifySHA256(t *testing.T) {
	// Create a temp file with known content
	tmp, err := os.CreateTemp("", "checksum-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp.Name())

	content := []byte("hello world")
	os.WriteFile(tmp.Name(), content, 0644)

	expectedHash := fmt.Sprintf("%x", sha256.Sum256(content))

	// Should pass with correct hash
	gotHash, err := verifySHA256(tmp.Name())
	if err != nil {
		t.Fatalf("verifySHA256 failed: %v", err)
	}
	if gotHash != expectedHash {
		t.Errorf("expected %s, got %s", expectedHash, gotHash)
	}
}

func TestParseBucketAndKey(t *testing.T) {
	tests := []struct {
		name       string
		uri        string
		wantBucket string
		wantKey    string
		wantErr    bool
	}{
		{
			name:       "valid S3 URI",
			uri:        "s3://my-bucket/path/to/file.json",
			wantBucket: "my-bucket",
			wantKey:    "path/to/file.json",
		},
		{
			name:       "valid S3 URI single key",
			uri:        "s3://my-bucket/file.json",
			wantBucket: "my-bucket",
			wantKey:    "file.json",
		},
		{
			name:    "invalid URI no key",
			uri:     "s3://my-bucket",
			wantErr: true,
		},
		{
			name:    "invalid URI empty",
			uri:     "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bucket, key, err := parseBucketAndKey(tt.uri)
			if tt.wantErr {
				if err == nil {
					t.Errorf("expected error for URI %q, got nil", tt.uri)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if bucket != tt.wantBucket {
				t.Errorf("bucket: expected %q, got %q", tt.wantBucket, bucket)
			}
			if key != tt.wantKey {
				t.Errorf("key: expected %q, got %q", tt.wantKey, key)
			}
		})
	}
}
