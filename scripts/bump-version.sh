#!/usr/bin/env bash
# Usage: bump-version.sh <component> <patch|minor|major>
# Reads latest git tag for component, bumps the specified part, prints new version.
# If no tag exists, starts at v0.1.0.
set -euo pipefail

COMPONENT="$1"
BUMP_TYPE="$2"

# Get latest tag for this component.
LATEST=$(git tag -l "${COMPONENT}/v*" --sort=-v:refname | head -n1)

if [ -z "$LATEST" ]; then
  echo "v0.1.0"
  exit 0
fi

# Strip prefix: "strata-worker/v1.2.3" → "1.2.3"
VERSION="${LATEST#${COMPONENT}/v}"

IFS='.' read -r MAJOR MINOR PATCH <<< "$VERSION"

case "$BUMP_TYPE" in
  patch) PATCH=$((PATCH + 1)) ;;
  minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
  major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
  *) echo "Usage: $0 <component> <patch|minor|major>" >&2; exit 1 ;;
esac

echo "v${MAJOR}.${MINOR}.${PATCH}"
