packer {
  required_plugins {
    amazon = {
      version = ">= 1.2.0"
      source  = "github.com/hashicorp/amazon"
    }
    ansible = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/ansible"
    }
  }
}

variable "build_id" {
  type = string
}

variable "git_sha" {
  type = string
}

variable "sbom_bucket" {
  type = string
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "aws_access_key" {
  type      = string
  sensitive = true
}

variable "aws_secret_key" {
  type      = string
  sensitive = true
}

source "amazon-ebs" "al2023" {
  access_key = var.aws_access_key
  secret_key = var.aws_secret_key
  region     = var.aws_region
  source_ami_filter {
    filters = {
      name                = "al2023-ami-2023*-x86_64"
      root-device-type    = "ebs"
      virtualization-type = "hvm"
    }
    owners      = ["amazon"]
    most_recent = true
  }
  instance_type = "t3.medium"
  ssh_username  = "ec2-user"
  ami_name      = "al2023-${formatdate("YYYYMMDD", timestamp())}-${substr(var.build_id, 0, 8)}"
  tags = {
    "ami:family"        = "al2023"
    "ami:build-id"      = var.build_id
    "ami:git-sha"       = var.git_sha
    "ami:build-date"    = formatdate("YYYY-MM-DD", timestamp())
    "pipeline:approved" = "false"
    "pipeline:env"      = "pending"
  }
}

build {
  sources = ["source.amazon-ebs.al2023"]

  provisioner "ansible" {
    playbook_file   = "ansible/harden.yml"
    extra_arguments = ["--extra-vars", "build_id=${var.build_id}"]
  }

  # Reboot after dnf update + hardening so the new kernel is active
  # when syft generates the SBOM (otherwise it scans the old kernel modules)
  provisioner "shell" {
    expect_disconnect = true
    inline            = ["sudo reboot"]
  }

  provisioner "shell" {
    pause_before = "30s"
    inline       = ["echo 'Rebooted — running kernel: '$(uname -r)"]
  }

  provisioner "shell" {
    environment_vars = [
      "BUILD_ID=${var.build_id}"
    ]
    script = "scripts/generate-sbom.sh"
  }

  provisioner "file" {
    source      = "/tmp/sbom.cdx.json"
    destination = "sbom-${var.build_id}.cdx.json"
    direction   = "download"
  }

  provisioner "file" {
    source      = "/tmp/sbom.cdx.json.sha256"
    destination = "sbom-${var.build_id}.cdx.json.sha256"
    direction   = "download"
  }
}
