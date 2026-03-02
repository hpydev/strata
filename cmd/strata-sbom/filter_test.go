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
	got := buildAMINamePattern("", "", "nvidia", "")
	assert.Equal(t, "amazon-eks-node-*-*-nvidia-*", got)
}

func TestBuildAMINamePattern_K8sVersionOnly(t *testing.T) {
	got := buildAMINamePattern("", "", "", "1.35")
	assert.Equal(t, "amazon-eks-node-*-*-*-1.35-*", got)
}
