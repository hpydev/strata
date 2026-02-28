package main

import (
	"context"
	"log"
	"os"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
)

func main() {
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
