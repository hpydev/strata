package main

import (
	"bufio"
	"os"
	"strings"
	"time"
)

// Config holds all runtime configuration for strata-sbom.
type Config struct {
	Region             string
	Lookback           time.Duration
	InstanceType       string
	SubnetID           string
	IAMInstanceProfile string
	Workers            int
	TemporalHost       string
	S3Bucket           string
	LogLevel           string
	DryRun             bool
	ResumeWorkflowID   string
	OS                 string
	Arch               string
	Variant            string
	K8sVersion         string
}

// envOrDefault returns the value of the environment variable key, or fallback
// if the variable is empty or unset.
func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadEnvFile reads a .env file and sets any variables not already in the
// environment. Missing files are silently ignored.
func loadEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return // missing .env is fine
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
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		// Don't override existing env vars.
		if os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}
}
