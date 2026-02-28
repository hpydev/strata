#!/bin/bash
set -euo pipefail
# Runs INSIDE the Packer build (shell provisioner on the AMI being built).
# Generates a CycloneDX SBOM of the filesystem and uploads to S3.

echo "Installing Syft..."
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

echo "Generating SBOM for build ${BUILD_ID}..."
syft / -o cyclonedx-json --quiet > /tmp/sbom.cdx.json

echo "Uploading SBOM to s3://${SBOM_BUCKET}/${BUILD_ID}/sbom.cdx.json..."
aws s3 cp /tmp/sbom.cdx.json "s3://${SBOM_BUCKET}/${BUILD_ID}/sbom.cdx.json"

echo "SBOM generation complete."
