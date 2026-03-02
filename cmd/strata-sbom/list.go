package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/spf13/cobra"
)

var listCmd = &cobra.Command{
	Use:   "list-amis",
	Short: "List available EKS-optimized AMIs",
	Long:  "Discovers EKS-optimized AMIs published by AWS within the configured lookback window.",
	RunE:  runListAMIs,
}

func init() {
	rootCmd.AddCommand(listCmd)
}

func runListAMIs(cmd *cobra.Command, args []string) error {
	loadEnvFile(".env")
	cfg := configFromFlags()

	if err := validateFilterFlags(cfg.OS, cfg.Arch, cfg.Variant); err != nil {
		return err
	}

	ctx := context.Background()

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return fmt.Errorf("loading AWS config: %w", err)
	}
	client := ec2.NewFromConfig(awsCfg)

	namePattern := buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion)
	amis, err := discoverEKSAMIs(ctx, client, cfg.Region, cfg.Lookback, namePattern)
	if err != nil {
		return fmt.Errorf("discovering AMIs: %w", err)
	}

	// Sort by creation date descending (newest first).
	sort.Slice(amis, func(i, j int) bool {
		return amis[i].CreationDate > amis[j].CreationDate
	})

	fmt.Printf("Filters: os=%s arch=%s variant=%s k8s-version=%s\n",
		valueOrAll(cfg.OS), valueOrAll(cfg.Arch), valueOrAll(cfg.Variant), valueOrAll(cfg.K8sVersion))

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "AMI ID\tNAME\tCREATED\tARCH")
	for _, ami := range amis {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n",
			ami.AMIID,
			truncate(ami.Name, 60),
			ami.CreationDate,
			ami.Arch,
		)
	}
	w.Flush()
	fmt.Printf("\n%d AMIs found\n", len(amis))
	return nil
}

// truncate returns s shortened to n characters with an ellipsis if it exceeds n.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

// discoverEKSAMIs queries EC2 DescribeImages for EKS-optimized AMIs published
// by AWS (owner 602401143452) within the given lookback window.
func discoverEKSAMIs(ctx context.Context, client *ec2.Client, region string, lookback time.Duration, namePattern string) ([]AMIInfo, error) {
	cutoff := time.Now().Add(-lookback)

	input := &ec2.DescribeImagesInput{
		Owners: []string{"602401143452"},
		Filters: []ec2types.Filter{
			{
				Name:   aws.String("name"),
				Values: []string{namePattern},
			},
			{
				Name:   aws.String("state"),
				Values: []string{"available"},
			},
		},
	}

	output, err := client.DescribeImages(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("DescribeImages: %w", err)
	}

	var amis []AMIInfo
	for _, img := range output.Images {
		created := aws.ToString(img.CreationDate)
		t, err := time.Parse(time.RFC3339, created)
		if err != nil {
			// Skip images with unparseable creation dates.
			continue
		}
		if t.Before(cutoff) {
			continue
		}

		arch := "x86_64"
		if img.Architecture == ec2types.ArchitectureValuesArm64 {
			arch = "arm64"
		}

		amis = append(amis, AMIInfo{
			AMIID:        aws.ToString(img.ImageId),
			Name:         aws.ToString(img.Name),
			CreationDate: created,
			Arch:         arch,
		})
	}

	return amis, nil
}
