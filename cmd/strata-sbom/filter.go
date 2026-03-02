package main

import "fmt"

// validOS lists accepted values for --os (empty string means "all").
var validOS = map[string]bool{"": true, "al2023": true, "al2": true}

// validArch lists accepted values for --arch (empty string means "all").
var validArch = map[string]bool{"": true, "x86_64": true, "arm64": true}

// validVariant lists accepted values for --variant (empty string means "all").
var validVariant = map[string]bool{"": true, "standard": true, "nvidia": true, "neuron": true}

// validateFilterFlags checks that --os, --arch, and --variant contain recognized
// values. --k8s-version is freeform (new versions ship regularly).
func validateFilterFlags(os, arch, variant string) error {
	if !validOS[os] {
		return fmt.Errorf("invalid --os value %q (valid: al2023, al2, or empty for all)", os)
	}
	if !validArch[arch] {
		return fmt.Errorf("invalid --arch value %q (valid: x86_64, arm64, or empty for all)", arch)
	}
	if !validVariant[variant] {
		return fmt.Errorf("invalid --variant value %q (valid: standard, nvidia, neuron, or empty for all)", variant)
	}
	return nil
}

// valueOrAll returns v if non-empty, otherwise "(all)".
func valueOrAll(v string) string {
	if v == "" {
		return "(all)"
	}
	return v
}

// buildAMINamePattern constructs an EC2 DescribeImages name filter pattern from
// the filter flags. Empty values become wildcards. When all values are empty,
// returns the broadest pattern "amazon-eks-node-*".
func buildAMINamePattern(os, arch, variant, k8sVersion string) string {
	// If everything is empty, return the broad pattern.
	if os == "" && arch == "" && variant == "" && k8sVersion == "" {
		return "amazon-eks-node-*"
	}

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
