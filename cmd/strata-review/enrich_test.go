package main

import (
	"testing"
)

func TestEnrichFindings(t *testing.T) {
	grype := &GrypeOutput{
		Matches: []GrypeMatch{
			{
				Vulnerability: GrypeVuln{
					ID:          "CVE-2024-1234",
					Severity:    "Critical",
					Description: "Bad vulnerability",
					CVSS: []struct {
						Version string  `json:"version"`
						Vector  string  `json:"vector"`
						Metrics struct {
							BaseScore float64 `json:"baseScore"`
						} `json:"metrics"`
					}{
						{Metrics: struct {
							BaseScore float64 `json:"baseScore"`
						}{BaseScore: 9.8}},
					},
					EPSS: []struct {
						CVE        string  `json:"cve"`
						EPSS       float64 `json:"epss"`
						Percentile float64 `json:"percentile"`
					}{
						{EPSS: 0.95},
					},
					Fix: struct {
						Versions []string `json:"versions"`
						State    string   `json:"state"`
					}{Versions: []string{"2.0.0"}, State: "fixed"},
					Risk: 75.0,
					URLs: []string{"https://example.com/advisory"},
				},
				Artifact: GrypeArtifact{
					Name:    "libfoo",
					Version: "1.0.0",
					PURL:    "pkg:pypi/libfoo@1.0.0",
				},
			},
		},
	}

	sbom := &SBOM{
		Components: []SBOMComponent{
			{
				BomRef:  "pkg:pypi/libfoo@1.0.0?package-id=abc",
				Type:    "library",
				Name:    "libfoo",
				Version: "1.0.0",
				PURL:    "pkg:pypi/libfoo@1.0.0",
				Properties: []SBOMProperty{
					{Name: "syft:package:foundBy", Value: "python-installed-package-cataloger"},
					{Name: "syft:location:0:path", Value: "/usr/lib/python3.9/site-packages/libfoo"},
				},
			},
		},
		Dependencies: []SBOMDependency{
			{Ref: "pkg:pypi/myapp@1.0.0?package-id=xyz", DependsOn: []string{"pkg:pypi/libfoo@1.0.0?package-id=abc"}},
		},
	}

	blocking := []Finding{
		{CVEID: "CVE-2024-1234", Severity: "CRITICAL", PackageName: "libfoo", PackageVersion: "1.0.0", HasFix: true},
	}

	enriched := enrichFindings(blocking, grype, sbom)

	if len(enriched) != 1 {
		t.Fatalf("expected 1 enriched finding, got %d", len(enriched))
	}
	e := enriched[0]
	if e.CVEID != "CVE-2024-1234" {
		t.Errorf("expected CVE-2024-1234, got %s", e.CVEID)
	}
	if e.Description != "Bad vulnerability" {
		t.Errorf("expected 'Bad vulnerability', got %s", e.Description)
	}
	if e.CVSSScore != 9.8 {
		t.Errorf("expected CVSS 9.8, got %f", e.CVSSScore)
	}
	if e.EPSSScore != 0.95 {
		t.Errorf("expected EPSS 0.95, got %f", e.EPSSScore)
	}
	if e.FixVersion != "2.0.0" {
		t.Errorf("expected fix 2.0.0, got %s", e.FixVersion)
	}
	if e.InstalledVia != "pip/system" {
		t.Errorf("expected 'pip/system', got %s", e.InstalledVia)
	}
	if len(e.DiskLocations) != 1 || e.DiskLocations[0] != "/usr/lib/python3.9/site-packages/libfoo" {
		t.Errorf("expected disk location, got %v", e.DiskLocations)
	}
	if len(e.RequiredBy) != 1 || e.RequiredBy[0] != "myapp" {
		t.Errorf("expected required by myapp, got %v", e.RequiredBy)
	}
}

func TestInstallMethodLabel(t *testing.T) {
	tests := []struct {
		foundBy string
		want    string
	}{
		{"python-installed-package-cataloger", "pip/system"},
		{"go-module-binary-cataloger", "Go binary"},
		{"linux-kernel-cataloger", "kernel"},
		{"rpm-db-cataloger", "rpm"},
		{"dpkg-db-cataloger", "dpkg"},
		{"some-unknown-cataloger", "some-unknown-cataloger"},
	}
	for _, tt := range tests {
		got := installMethodLabel(tt.foundBy)
		if got != tt.want {
			t.Errorf("installMethodLabel(%s) = %s, want %s", tt.foundBy, got, tt.want)
		}
	}
}
