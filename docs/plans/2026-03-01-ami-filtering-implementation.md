# AMI Filtering Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add `--os`, `--arch`, `--variant`, and `--k8s-version` flags to strata-sbom that filter AMIs server-side via EC2 name patterns, defaulting to `al2023/x86_64/standard`.

**Architecture:** Four new persistent flags compose into an EC2 `DescribeImages` name filter pattern. The `buildAMINamePattern()` helper constructs the glob. Both `list-amis` and `run` (including dry-run) share the same filtering. The `DiscoverAMIs` activity receives the pattern via `PipelineInput`.

**Tech Stack:** Go, Cobra CLI, AWS EC2 SDK

---

### Task 1: Add `buildAMINamePattern` helper with tests

**Files:**
- Create: `cmd/strata-sbom/filter.go`
- Create: `cmd/strata-sbom/filter_test.go`

**Step 1: Write the failing tests**

Create `cmd/strata-sbom/filter_test.go`:

```go
package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBuildAMINamePattern_AllDefaults(t *testing.T) {
	got := buildAMINamePattern("al2023", "x86_64", "standard", "")
	assert.Equal(t, "amazon-eks-node-al2023-x86_64-standard-*", got)
}

func TestBuildAMINamePattern_WithK8sVersion(t *testing.T) {
	got := buildAMINamePattern("al2023", "x86_64", "standard", "1.35")
	assert.Equal(t, "amazon-eks-node-al2023-x86_64-standard-1.35-*", got)
}

func TestBuildAMINamePattern_AllEmpty(t *testing.T) {
	got := buildAMINamePattern("", "", "", "")
	assert.Equal(t, "amazon-eks-node-*", got)
}

func TestBuildAMINamePattern_OnlyArch(t *testing.T) {
	got := buildAMINamePattern("", "arm64", "", "")
	assert.Equal(t, "amazon-eks-node-*-arm64-*", got)
}

func TestBuildAMINamePattern_OnlyOS(t *testing.T) {
	got := buildAMINamePattern("al2023", "", "", "")
	assert.Equal(t, "amazon-eks-node-al2023-*", got)
}

func TestBuildAMINamePattern_OSAndArch(t *testing.T) {
	got := buildAMINamePattern("al2023", "arm64", "", "")
	assert.Equal(t, "amazon-eks-node-al2023-arm64-*", got)
}

func TestBuildAMINamePattern_VariantRequiresOSAndArch(t *testing.T) {
	// When variant is set but os/arch are empty, wildcards fill in.
	got := buildAMINamePattern("", "", "nvidia", "")
	assert.Equal(t, "amazon-eks-node-*-*-nvidia-*", got)
}

func TestBuildAMINamePattern_K8sVersionOnly(t *testing.T) {
	got := buildAMINamePattern("", "", "", "1.35")
	assert.Equal(t, "amazon-eks-node-*-*-*-1.35-*", got)
}
```

**Step 2: Run tests to verify they fail**

Run: `go test ./cmd/strata-sbom/... -run TestBuildAMINamePattern -v`
Expected: FAIL — `buildAMINamePattern` not defined

**Step 3: Write the implementation**

Create `cmd/strata-sbom/filter.go`:

```go
package main

// buildAMINamePattern constructs an EC2 DescribeImages name filter pattern from
// the filter flags. Empty values become wildcards. When all values are empty,
// returns the broadest pattern "amazon-eks-node-*".
func buildAMINamePattern(os, arch, variant, k8sVersion string) string {
	// If everything is empty, return the broad pattern.
	if os == "" && arch == "" && variant == "" && k8sVersion == "" {
		return "amazon-eks-node-*"
	}

	// Build segments from left to right. We only extend the pattern as far
	// as there are non-empty segments (or a later segment forces wildcards
	// for earlier ones).
	//
	// The AMI name format is:
	//   amazon-eks-node-{os}-{arch}-{variant}-{k8s_version}-v{date}
	//
	// Strategy: find the rightmost non-empty segment, then build the pattern
	// up to that point with wildcards for empty segments, and a trailing *.
	segments := []string{os, arch, variant, k8sVersion}
	rightmost := -1
	for i, s := range segments {
		if s != "" {
			rightmost = i
		}
	}

	pattern := "amazon-eks-node"
	for i := 0; i <= rightmost; i++ {
		seg := segments[i]
		if seg == "" {
			seg = "*"
		}
		pattern += "-" + seg
	}
	pattern += "-*"

	return pattern
}
```

**Step 4: Run tests to verify they pass**

Run: `go test ./cmd/strata-sbom/... -run TestBuildAMINamePattern -v`
Expected: All 8 tests PASS

**Step 5: Commit**

```bash
git add cmd/strata-sbom/filter.go cmd/strata-sbom/filter_test.go
git commit -m "feat(strata-sbom): add buildAMINamePattern helper with tests"
```

---

### Task 2: Add filter flags and config fields

**Files:**
- Modify: `cmd/strata-sbom/main.go:24-72` (flag vars + init + configFromFlags)
- Modify: `cmd/strata-sbom/config.go:11-23` (Config struct)

**Step 1: Add flag variables to `main.go`**

In the `var` block at `main.go:24-36`, add four new flag vars after `flagResume`:

```go
	flagOS         string
	flagArch       string
	flagVariant    string
	flagK8sVersion string
```

In `init()` at `main.go:38-52`, add four new persistent flags after the `resume` flag:

```go
	rootCmd.PersistentFlags().StringVar(&flagOS, "os", "al2023", "OS family filter (al2023, al2, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagArch, "arch", "x86_64", "Architecture filter (x86_64, arm64, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagVariant, "variant", "standard", "AMI variant filter (standard, nvidia, neuron, or empty for all)")
	rootCmd.PersistentFlags().StringVar(&flagK8sVersion, "k8s-version", "", "Kubernetes version filter (e.g. 1.35)")
```

**Step 2: Add fields to Config struct**

In `config.go:11-23`, add four fields to Config:

```go
	OS         string
	Arch       string
	Variant    string
	K8sVersion string
```

**Step 3: Wire flags to config in `configFromFlags()`**

In `main.go:54-72`, add the four fields to the Config return:

```go
		OS:                 flagOS,
		Arch:               flagArch,
		Variant:            flagVariant,
		K8sVersion:         flagK8sVersion,
```

**Step 4: Verify compilation**

Run: `go build ./cmd/strata-sbom/...`
Expected: Compiles successfully

**Step 5: Commit**

```bash
git add cmd/strata-sbom/main.go cmd/strata-sbom/config.go
git commit -m "feat(strata-sbom): add --os, --arch, --variant, --k8s-version flags"
```

---

### Task 3: Wire filtering into `discoverEKSAMIs` and `list-amis`

**Files:**
- Modify: `cmd/strata-sbom/list.go:41,79-94` (caller + function signature + name filter)

**Step 1: Update `discoverEKSAMIs` signature**

Change `discoverEKSAMIs` at `list.go:79` to accept a `namePattern` parameter:

```go
func discoverEKSAMIs(ctx context.Context, client *ec2.Client, region string, lookback time.Duration, namePattern string) ([]AMIInfo, error) {
```

Update the name filter at `list.go:86-88` to use the parameter:

```go
			{
				Name:   aws.String("name"),
				Values: []string{namePattern},
			},
```

**Step 2: Update `runListAMIs` caller**

At `list.go:41`, build the name pattern and pass it:

```go
	namePattern := buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion)
	amis, err := discoverEKSAMIs(ctx, client, cfg.Region, cfg.Lookback, namePattern)
```

**Step 3: Add filter display before the table**

Before the tabwriter at `list.go:51`, print active filters:

```go
	fmt.Printf("Filters: os=%s arch=%s variant=%s k8s-version=%s\n",
		valueOrAll(cfg.OS), valueOrAll(cfg.Arch), valueOrAll(cfg.Variant), valueOrAll(cfg.K8sVersion))
```

Add the helper to `filter.go`:

```go
// valueOrAll returns v if non-empty, otherwise "(all)".
func valueOrAll(v string) string {
	if v == "" {
		return "(all)"
	}
	return v
}
```

**Step 4: Verify compilation**

Run: `go build ./cmd/strata-sbom/...`
Expected: Fails — `run.go:78` also calls `discoverEKSAMIs` with old signature. That's expected; we fix it in Task 4.

**Step 5: Commit** (defer to Task 4 — both callers must be updated together for compilation)

---

### Task 4: Wire filtering into `run` command and `DiscoverAMIs` activity

**Files:**
- Modify: `cmd/strata-sbom/run.go:78,131-139` (dry-run caller + PipelineInput construction)
- Modify: `cmd/strata-sbom/models.go:12-21` (PipelineInput struct)
- Modify: `cmd/strata-sbom/activities.go:57-72` (DiscoverAMIs activity signature + name filter)
- Modify: `cmd/strata-sbom/workflow.go:169-181` (DiscoverAMIs call in pipeline workflow)

**Step 1: Add filter fields to PipelineInput**

In `models.go:12-21`, add a `NamePattern` field to `PipelineInput`:

```go
	NamePattern        string        `json:"name_pattern"`
```

**Step 2: Update dry-run caller in `run.go`**

At `run.go:78`, build the name pattern and pass it:

```go
		namePattern := buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion)
		amis, err := discoverEKSAMIs(ctx, acts.EC2Client, cfg.Region, cfg.Lookback, namePattern)
```

**Step 3: Pass NamePattern in PipelineInput**

At `run.go:131-139`, add NamePattern to the PipelineInput:

```go
		input := PipelineInput{
			Region:             cfg.Region,
			InstanceType:       cfg.InstanceType,
			SubnetID:           cfg.SubnetID,
			IAMInstanceProfile: cfg.IAMInstanceProfile,
			S3Bucket:           cfg.S3Bucket,
			Workers:            cfg.Workers,
			Lookback:           cfg.Lookback,
			NamePattern:        buildAMINamePattern(cfg.OS, cfg.Arch, cfg.Variant, cfg.K8sVersion),
		}
```

**Step 4: Update DiscoverAMIs activity**

Change `activities.go:57` to accept a `namePattern` parameter:

```go
func (a *Activities) DiscoverAMIs(ctx context.Context, region string, lookback time.Duration, namePattern string) ([]string, error) {
```

Update the name filter at `activities.go:64-66`:

```go
			{
				Name:   aws.String("name"),
				Values: []string{namePattern},
			},
```

**Step 5: Update workflow caller**

At `workflow.go:181`, pass `input.NamePattern` as the third argument:

```go
		err := workflow.ExecuteActivity(discoverCtx, "DiscoverAMIs", input.Region, input.Lookback, input.NamePattern).Get(ctx, &amiIDs)
```

**Step 6: Verify compilation**

Run: `go build ./cmd/strata-sbom/...`
Expected: Compiles successfully

**Step 7: Commit Tasks 3 + 4 together**

```bash
git add cmd/strata-sbom/list.go cmd/strata-sbom/run.go cmd/strata-sbom/models.go cmd/strata-sbom/activities.go cmd/strata-sbom/workflow.go cmd/strata-sbom/filter.go
git commit -m "feat(strata-sbom): wire AMI filtering into list-amis, run, and DiscoverAMIs activity"
```

---

### Task 5: Update existing workflow tests for new DiscoverAMIs signature

**Files:**
- Modify: `cmd/strata-sbom/workflow_test.go:21-22,53-54`

**Step 1: Update the mock expectations**

The `DiscoverAMIs` mock in `TestEKSAMISBOMPipelineWorkflow_FansOutChildren` at `workflow_test.go:21-22` needs a third `mock.Anything` for the new `namePattern` parameter:

```go
	env.OnActivity("DiscoverAMIs", mock.Anything, "us-west-2", mock.Anything, mock.Anything).
		Return([]string{"ami-aaa", "ami-bbb"}, nil)
```

Same for `TestEKSAMISBOMPipelineWorkflow_NoAMIs` at `workflow_test.go:53-54`:

```go
	env.OnActivity("DiscoverAMIs", mock.Anything, mock.Anything, mock.Anything, mock.Anything).
		Return([]string{}, nil)
```

**Step 2: Run tests to verify they pass**

Run: `go test ./cmd/strata-sbom/... -v -race`
Expected: All tests PASS (existing + new filter tests)

**Step 3: Commit**

```bash
git add cmd/strata-sbom/workflow_test.go
git commit -m "test(strata-sbom): update workflow tests for DiscoverAMIs namePattern parameter"
```

---

### Task 6: Build, manual smoke test, and final commit

**Files:**
- None new

**Step 1: Build the binary**

Run: `task sbom:build`
Expected: Binary at `dist/strata-sbom`

**Step 2: Smoke test with defaults**

Run: `./dist/strata-sbom list-amis --lookback 720h`
Expected: Output shows `Filters: os=al2023 arch=x86_64 variant=standard k8s-version=(all)` header, and only `al2023-x86_64-standard` AMIs appear.

**Step 3: Smoke test with all-empty filters**

Run: `./dist/strata-sbom list-amis --os "" --arch "" --variant "" --lookback 720h`
Expected: Shows all AMI variants (al2023-x86_64-standard, al2023-x86_64-nvidia, al2023-arm64-standard, etc.)

**Step 4: Smoke test with specific k8s version**

Run: `./dist/strata-sbom list-amis --k8s-version 1.35 --lookback 720h`
Expected: Only 1.35 AMIs for al2023/x86_64/standard

**Step 5: Smoke test dry-run**

Run: `./dist/strata-sbom run --dry-run --lookback 720h`
Expected: JSON output of only al2023/x86_64/standard AMIs
