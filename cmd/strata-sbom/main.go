package main

import (
	"fmt"
	"os"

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

func init() {
	rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("strata-sbom %s (%s, %s)\n", Version, GitCommit, BuildDate)
	},
}
