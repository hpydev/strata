package main

import (
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "strata-sbom",
	Short: "EKS AMI SBOM collection pipeline",
	Long:  "Discovers EKS-optimized AMIs, launches instances, generates SBOMs via syft, and uploads to S3.",
}

var (
	flagRegion       string
	flagLookback     time.Duration
	flagInstanceType string
	flagSubnetID     string
	flagWorkers      int
	flagTemporalHost string
	flagS3Bucket     string
	flagLogLevel     string
	flagDryRun       bool
	flagResume       string
	flagOS           string
	flagArch         string
	flagVariant      string
	flagK8sVersion   string
	flagSSHUser      string
	flagSSHCidr      string
)

func init() {
	rootCmd.PersistentFlags().StringVar(&flagRegion, "region", "us-east-1", "AWS region")
	rootCmd.PersistentFlags().DurationVar(&flagLookback, "lookback", 8760*time.Hour, "How far back to search for AMIs")
	rootCmd.PersistentFlags().StringVar(&flagInstanceType, "instance-type", "t3.medium", "EC2 instance type")
	rootCmd.PersistentFlags().StringVar(&flagSubnetID, "subnet-id", "", "Subnet ID for EC2 instances")
	rootCmd.PersistentFlags().IntVar(&flagWorkers, "workers", 3, "Number of concurrent instances")
	rootCmd.PersistentFlags().StringVar(&flagTemporalHost, "temporal-host", "localhost:7233", "Temporal server address")
	rootCmd.PersistentFlags().StringVar(&flagS3Bucket, "s3-bucket", "", "S3 bucket for SBOMs")
	rootCmd.PersistentFlags().StringVar(&flagLogLevel, "log-level", "info", "Log level: debug, info, warn, error")
	rootCmd.PersistentFlags().BoolVar(&flagDryRun, "dry-run", false, "Discover AMIs without launching instances")
	rootCmd.PersistentFlags().StringVar(&flagResume, "resume", "", "Resume prior workflow by ID")
	rootCmd.PersistentFlags().StringVar(&flagOS, "os", "al2023", "OS family filter (al2023, al2, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagArch, "arch", "x86_64", "Architecture filter (x86_64, arm64, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagVariant, "variant", "standard", "AMI variant filter (standard, nvidia, neuron, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagK8sVersion, "k8s-version", "", "Kubernetes version filter (e.g. 1.35)")
	rootCmd.PersistentFlags().StringVar(&flagSSHUser, "ssh-user", "ec2-user", "SSH username for instances")
	rootCmd.PersistentFlags().StringVar(&flagSSHCidr, "ssh-cidr", "", "Override CIDR for SSH security group ingress (auto-detected if empty)")

	rootCmd.AddCommand(versionCmd)
}

func configFromFlags() Config {
	bucket := flagS3Bucket
	if bucket == "" {
		bucket = envOrDefault("SBOM_BUCKET", "hpydev-ami-pipeline-poc-sboms")
	}
	return Config{
		Region:           flagRegion,
		Lookback:         flagLookback,
		InstanceType:     flagInstanceType,
		SubnetID:         flagSubnetID,
		Workers:          flagWorkers,
		TemporalHost:     flagTemporalHost,
		S3Bucket:         bucket,
		LogLevel:         flagLogLevel,
		DryRun:           flagDryRun,
		ResumeWorkflowID: flagResume,
		OS:               flagOS,
		Arch:             flagArch,
		Variant:          flagVariant,
		K8sVersion:       flagK8sVersion,
		SSHUser:          flagSSHUser,
		SSHCidr:          flagSSHCidr,
	}
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("strata-sbom %s (%s, %s)\n", Version, GitCommit, BuildDate)
	},
}
