package main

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
