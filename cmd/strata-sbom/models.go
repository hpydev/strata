package main

import "time"

type AMIInfo struct {
	AMIID        string `json:"ami_id"`
	Name         string `json:"name"`
	CreationDate string `json:"creation_date"`
	Arch         string `json:"arch"`
}

type PipelineInput struct {
	Region       string        `json:"region"`
	AMIIDs       []string      `json:"ami_ids"`
	InstanceType string        `json:"instance_type"`
	SubnetID     string        `json:"subnet_id"`
	S3Bucket     string        `json:"s3_bucket"`
	Workers      int           `json:"workers"`
	Lookback     time.Duration `json:"lookback"`
	NamePattern  string        `json:"name_pattern"`
	SSHUser      string        `json:"ssh_user"`
	SSHCidr      string        `json:"ssh_cidr"`
}

type AMIWorkflowInput struct {
	AMIID           string `json:"ami_id"`
	Region          string `json:"region"`
	InstanceType    string `json:"instance_type"`
	SubnetID        string `json:"subnet_id"`
	S3Bucket        string `json:"s3_bucket"`
	KeyPairName     string `json:"key_pair_name"`
	SecurityGroupID string `json:"security_group_id"`
	PrivateKeyPEM   string `json:"private_key_pem"`
	SSHUser         string `json:"ssh_user"`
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

type SetupSSHInfraInput struct {
	RunID    string `json:"run_id"`
	SubnetID string `json:"subnet_id"`
	SSHCidr  string `json:"ssh_cidr"`
}

type SetupSSHInfraOutput struct {
	KeyPairName     string `json:"key_pair_name"`
	PrivateKeyPEM   string `json:"private_key_pem"`
	SecurityGroupID string `json:"security_group_id"`
}

type CleanupSSHInfraInput struct {
	KeyPairName     string `json:"key_pair_name"`
	SecurityGroupID string `json:"security_group_id"`
}

type LaunchInstanceInput struct {
	AMIID           string `json:"ami_id"`
	Region          string `json:"region"`
	InstanceType    string `json:"instance_type"`
	SubnetID        string `json:"subnet_id"`
	KeyPairName     string `json:"key_pair_name"`
	SecurityGroupID string `json:"security_group_id"`
}

type LaunchInstanceOutput struct {
	InstanceID string `json:"instance_id"`
	PublicIP   string `json:"public_ip"`
}

type WaitForReadyInput struct {
	InstanceID    string `json:"instance_id"`
	Region        string `json:"region"`
	PublicIP      string `json:"public_ip"`
	PrivateKeyPEM string `json:"private_key_pem"`
	SSHUser       string `json:"ssh_user"`
}

type GenerateSBOMInput struct {
	InstanceID    string `json:"instance_id"`
	AMIID         string `json:"ami_id"`
	S3Bucket      string `json:"s3_bucket"`
	PublicIP      string `json:"public_ip"`
	PrivateKeyPEM string `json:"private_key_pem"`
	SSHUser       string `json:"ssh_user"`
}

type GenerateSBOMOutput struct {
	S3Key string `json:"s3_key"`
}

type TerminateInstanceInput struct {
	InstanceID string `json:"instance_id"`
	Region     string `json:"region"`
}
