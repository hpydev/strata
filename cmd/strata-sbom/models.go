package main

import "time"

type AMIInfo struct {
	AMIID        string `json:"ami_id"`
	Name         string `json:"name"`
	CreationDate string `json:"creation_date"`
	Arch         string `json:"arch"`
}

type PipelineInput struct {
	Region             string        `json:"region"`
	AMIIDs             []string      `json:"ami_ids"`
	InstanceType       string        `json:"instance_type"`
	SubnetID           string        `json:"subnet_id"`
	IAMInstanceProfile string        `json:"iam_instance_profile"`
	S3Bucket           string        `json:"s3_bucket"`
	Workers            int           `json:"workers"`
	Lookback           time.Duration `json:"lookback"`
	NamePattern        string        `json:"name_pattern"`
}

type AMIWorkflowInput struct {
	AMIID              string `json:"ami_id"`
	Region             string `json:"region"`
	InstanceType       string `json:"instance_type"`
	SubnetID           string `json:"subnet_id"`
	IAMInstanceProfile string `json:"iam_instance_profile"`
	S3Bucket           string `json:"s3_bucket"`
}

type AMIWorkflowResult struct {
	AMIID      string        `json:"ami_id"`
	Status     string        `json:"status"`
	Error      string        `json:"error,omitempty"`
	InstanceID string        `json:"instance_id,omitempty"`
	SBOMS3Key  string        `json:"sbom_s3_key,omitempty"`
	Duration   time.Duration `json:"duration"`
}

type PipelineSummary struct {
	RunID       string              `json:"run_id"`
	Region      string              `json:"region"`
	StartedAt   string              `json:"started_at"`
	CompletedAt string              `json:"completed_at"`
	TotalAMIs   int                 `json:"total_amis"`
	Succeeded   int                 `json:"succeeded"`
	Failed      int                 `json:"failed"`
	Results     []AMIWorkflowResult `json:"results"`
}

type LaunchInstanceInput struct {
	AMIID              string `json:"ami_id"`
	Region             string `json:"region"`
	InstanceType       string `json:"instance_type"`
	SubnetID           string `json:"subnet_id"`
	IAMInstanceProfile string `json:"iam_instance_profile"`
}

type LaunchInstanceOutput struct {
	InstanceID string `json:"instance_id"`
}

type WaitForReadyInput struct {
	InstanceID string `json:"instance_id"`
	Region     string `json:"region"`
}

type GenerateSBOMInput struct {
	InstanceID string `json:"instance_id"`
	AMIID      string `json:"ami_id"`
	S3Bucket   string `json:"s3_bucket"`
	Region     string `json:"region"`
}

type GenerateSBOMOutput struct {
	S3Key string `json:"s3_key"`
}

type TerminateInstanceInput struct {
	InstanceID string `json:"instance_id"`
	Region     string `json:"region"`
}
