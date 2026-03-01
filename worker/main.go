package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			fmt.Printf("strata-worker %s (%s, %s)\n", Version, GitCommit, BuildDate)
			os.Exit(0)
		}
	}

	loadEnvFile(".env")

	cfg := Config{
		SBOMBucket:      envOrDefault("SBOM_BUCKET", "ami-pipeline-poc-sboms"),
		AWSRegion:       envOrDefault("AWS_REGION", "us-east-1"),
		DatabaseURL:     envOrDefault("DATABASE_URL", "postgres://temporal:temporal@localhost:5432/ami_pipeline"),
		EKSClusterName:  envOrDefault("EKS_CLUSTER_NAME", ""),
		TemporalAddress: envOrDefault("TEMPORAL_ADDRESS", "localhost:7233"),
	}

	ctx := context.Background()

	activities, err := NewActivities(ctx, cfg)
	if err != nil {
		log.Fatalf("Failed to create activities: %v", err)
	}

	c, err := client.Dial(client.Options{
		HostPort:  cfg.TemporalAddress,
		Namespace: "default",
	})
	if err != nil {
		log.Fatalf("Failed to create Temporal client: %v", err)
	}
	defer c.Close()

	w := worker.New(c, "ami-pipeline", worker.Options{})
	w.RegisterWorkflow(AMIPipelineWorkflow)
	w.RegisterActivity(activities)

	log.Printf("Starting AMI pipeline worker (Temporal: %s, Task Queue: ami-pipeline)", cfg.TemporalAddress)
	if err := w.Run(worker.InterruptCh()); err != nil {
		log.Fatalf("Worker failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// loadEnvFile reads a .env file and sets any variables not already in the environment.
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
		// Don't override existing env vars
		if os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}
}
