#!/bin/bash
set -euo pipefail
# Runs INSIDE the Packer build (shell provisioner on the AMI being built).
# Generates a CycloneDX SBOM of the filesystem and uploads to S3.

echo "Installing Syft..."
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin

echo "Generating SBOM for build ${BUILD_ID}..."
sudo syft / -o cyclonedx-json --quiet > /tmp/sbom.cdx.json

echo "Computing SHA256 checksum..."
sha256sum /tmp/sbom.cdx.json | awk '{print $1}' > /tmp/sbom.cdx.json.sha256

echo "SBOM generation complete. Files at /tmp/sbom.cdx.json{,.sha256} (will be downloaded by worker)."
