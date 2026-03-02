# AMI Filtering for strata-sbom

## Problem

`strata-sbom list-amis` and `run` discover all EKS-optimized AMIs (~1,600) with no way to narrow results. For the POC experiment, only AL2023 x86_64 standard images matter. Without filtering, the pipeline would launch instances for nvidia, neuron, arm64, and legacy AL2 AMIs that aren't relevant.

## AMI Naming Convention

AWS EKS AMIs follow a stable naming pattern:

```
amazon-eks-node-{os}-{arch}-{variant}-{k8s_version}-{release_date}
```

Observed variants (with counts from current us-east-1 inventory):

| Pattern | Count |
|---|---|
| `al2023-x86_64-standard` | 289 |
| `al2023-x86_64-nvidia` | 289 |
| `al2023-x86_64-neuron` | 289 |
| `al2023-arm64-standard` | 289 |
| `al2023-arm64-nvidia` | 273 |
| `amazon-eks-node-{version}` (legacy AL2) | 197 |

## Design

### New CLI Flags

Four persistent flags on the root command with opinionated defaults:

| Flag | Type | Default | Description |
|---|---|---|---|
| `--os` | string | `al2023` | OS family (`al2023`, `al2`, or `""` for all) |
| `--arch` | string | `x86_64` | Architecture (`x86_64`, `arm64`, or `""` for all) |
| `--variant` | string | `standard` | AMI variant (`standard`, `nvidia`, `neuron`, or `""` for all) |
| `--k8s-version` | string | `""` | K8s minor version (e.g., `1.35`). Empty = all versions |

To restore old "show everything" behavior: `--os "" --arch "" --variant ""`.

### Server-Side Filtering

Flags compose into an EC2 `DescribeImages` name filter pattern:

```go
// Build: amazon-eks-node-{os}-{arch}-{variant}-{k8s_version}-*
// Empty segments become "*"
pattern := fmt.Sprintf("amazon-eks-node-%s-%s-%s-%s-*",
    orWildcard(os), orWildcard(arch), orWildcard(variant), orWildcard(k8sVersion))
```

With defaults this produces `amazon-eks-node-al2023-x86_64-standard-*-*`, which the EC2 API evaluates server-side. Only matching AMIs are returned.

When all filter flags are empty, the pattern falls back to `amazon-eks-node-*` (current behavior).

### Affected Code Paths

1. **`discoverEKSAMIs()`** — signature adds `namePattern string` parameter; uses it as the EC2 name filter instead of the hard-coded `amazon-eks-node-*`
2. **`list-amis` command** — constructs name pattern from flags, passes to `discoverEKSAMIs()`
3. **`run --dry-run`** — same path as `list-amis`
4. **`run` (full pipeline)** — filter fields added to `PipelineInput`; `DiscoverAMIs` activity receives them and applies the same pattern

### Data Model Changes

**Config struct** — four new fields: `OS`, `Arch`, `Variant`, `K8sVersion`

**PipelineInput struct** — same four fields so the Temporal workflow can pass them to the `DiscoverAMIs` activity

**`discoverEKSAMIs()` signature** — changes from `(ctx, client, region, lookback)` to `(ctx, client, region, lookback, namePattern)`

### Display Enhancement

`list-amis` prints active filters before the table:

```
Filters: os=al2023 arch=x86_64 variant=standard
AMI ID                 NAME                                                   CREATED                   ARCH
ami-062164294b28aeb99  amazon-eks-node-al2023-x86_64-standard-1.35-v20260224  2026-02-24T08:31:35.000Z  x86_64
...
289 AMIs found
```

## Decisions

- **Server-side over client-side filtering** — pushes work to the EC2 API, returns fewer results, faster
- **Opinionated defaults** — `al2023/x86_64/standard` matches the experiment's needs out of the box
- **Single K8s version** — simpler flag; run the pipeline twice for two versions
- **Both commands** — `list-amis` and `run` share the same filter flags so "what you see is what you process"
