package main

import (
	"testing"
)

func TestResolveSystemPackageFromType_RPM(t *testing.T) {
	binaryToRPM := map[string]RPMInfo{
		"/usr/bin/ssm-agent-worker": {
			Name:    "amazon-ssm-agent",
			Version: "3.3.3598.0",
			Purl:    "pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0",
		},
	}
	finding := Finding{
		PackageName:    "github.com/aws/amazon-ssm-agent",
		PackageVersion: "3.3.3598.0",
	}

	rp := ResolveSystemPackageFromType(finding, "go-module", "/usr/bin/ssm-agent-worker", binaryToRPM)

	if rp.PackageType != "rpm" {
		t.Errorf("expected type=rpm, got %q", rp.PackageType)
	}
	if rp.PackageName != "amazon-ssm-agent" {
		t.Errorf("expected name=amazon-ssm-agent, got %q", rp.PackageName)
	}
	if rp.UpdateHint != "dnf update amazon-ssm-agent" {
		t.Errorf("expected hint='dnf update amazon-ssm-agent', got %q", rp.UpdateHint)
	}
	if rp.Key != "rpm:amazon-ssm-agent" {
		t.Errorf("expected key=rpm:amazon-ssm-agent, got %q", rp.Key)
	}
}

func TestResolveSystemPackageFromType_Pip(t *testing.T) {
	finding := Finding{
		PackageName:    "cryptography",
		PackageVersion: "41.0.7",
	}

	rp := ResolveSystemPackageFromType(finding, "python", "", nil)

	if rp.PackageType != "pip" {
		t.Errorf("expected type=pip, got %q", rp.PackageType)
	}
	if rp.PackageName != "cryptography" {
		t.Errorf("expected name=cryptography, got %q", rp.PackageName)
	}
	if rp.UpdateHint != "pip install --upgrade cryptography" {
		t.Errorf("expected hint='pip install --upgrade cryptography', got %q", rp.UpdateHint)
	}
}

func TestResolveSystemPackageFromType_Kernel(t *testing.T) {
	finding := Finding{
		PackageName:    "linux-kernel",
		PackageVersion: "6.12.68",
	}

	rp := ResolveSystemPackageFromType(finding, "linux-kernel", "", nil)

	if rp.PackageType != "kernel" {
		t.Errorf("expected type=kernel, got %q", rp.PackageType)
	}
	if rp.PackageName != "linux-kernel" {
		t.Errorf("expected name=linux-kernel, got %q", rp.PackageName)
	}
	if rp.UpdateHint != "dnf update kernel" {
		t.Errorf("expected hint='dnf update kernel', got %q", rp.UpdateHint)
	}
}

func TestResolveSystemPackageFromType_StandaloneBinary(t *testing.T) {
	finding := Finding{
		PackageName:    "github.com/example/custom-tool",
		PackageVersion: "1.0.0",
	}

	rp := ResolveSystemPackageFromType(finding, "go-module", "/usr/local/bin/custom-tool", nil)

	if rp.PackageType != "binary" {
		t.Errorf("expected type=binary, got %q", rp.PackageType)
	}
	if rp.PackageName != "custom-tool" {
		t.Errorf("expected name=custom-tool, got %q", rp.PackageName)
	}
}

func TestConsolidateFindings(t *testing.T) {
	doc := loadTestSBOM(t)

	findings := []Finding{
		{
			CVEID:          "CVE-2025-1",
			Severity:       "HIGH",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
		{
			CVEID:          "CVE-2025-2",
			Severity:       "CRITICAL",
			PackageName:    "stdlib",
			PackageVersion: "go1.24.11",
			FixedVersion:   "go1.24.12",
			HasFix:         true,
			State:          "active",
		},
		{
			CVEID:          "CVE-2025-3",
			Severity:       "HIGH",
			PackageName:    "cryptography",
			PackageVersion: "41.0.7",
			FixedVersion:   "42.0.0",
			HasFix:         true,
			State:          "active",
		},
		{
			CVEID:          "CVE-2025-4",
			Severity:       "HIGH",
			PackageName:    "linux-kernel",
			PackageVersion: "6.12.68",
			HasFix:         false,
			State:          "active",
		},
	}

	actions := ConsolidateFindings(findings, doc)

	if len(actions) < 3 {
		t.Fatalf("expected at least 3 actions, got %d", len(actions))
	}

	// Build a lookup by key (type:name).
	byKey := make(map[string]PackageAction)
	for _, a := range actions {
		key := a.PackageType + ":" + a.PackageName
		byKey[key] = a
	}

	// RPM action for amazon-ssm-agent should have 2 CVEs total (stdlib maps to ssm-agent-worker binary -> RPM).
	rpmAction, ok := byKey["rpm:amazon-ssm-agent"]
	if !ok {
		t.Fatal("expected RPM action for amazon-ssm-agent")
	}
	totalCVEs := 0
	for _, mod := range rpmAction.Modules {
		totalCVEs += len(mod.CVEs)
	}
	if totalCVEs != 2 {
		t.Errorf("expected 2 CVEs for amazon-ssm-agent, got %d", totalCVEs)
	}
	if !rpmAction.HasFixable {
		t.Error("expected HasFixable=true for amazon-ssm-agent")
	}

	// pip action for cryptography should exist.
	pipAction, ok := byKey["pip:cryptography"]
	if !ok {
		t.Fatal("expected pip action for cryptography")
	}
	if !pipAction.Blocking {
		t.Error("expected cryptography to be blocking (HIGH with fix)")
	}

	// kernel action should have HasFixable=false, HasUnfixable=true.
	kernelAction, ok := byKey["kernel:linux-kernel"]
	if !ok {
		t.Fatal("expected kernel action for linux-kernel")
	}
	if kernelAction.HasFixable {
		t.Error("expected HasFixable=false for kernel")
	}
	if !kernelAction.HasUnfixable {
		t.Error("expected HasUnfixable=true for kernel")
	}
}
