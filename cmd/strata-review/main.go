package main

import (
	"bufio"
	"context"
	"fmt"
	_ "log"
	"os"
	"strings"
)

func main() {
	loadEnvFile(".env")

	cfg := Config{
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
	}

	ctx := context.Background()
	_ = cfg
	_ = ctx
	fmt.Println("strata-review — AMI pipeline review tool")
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
		if os.Getenv(strings.TrimSpace(key)) == "" {
			os.Setenv(strings.TrimSpace(key), strings.TrimSpace(val))
		}
	}
}
