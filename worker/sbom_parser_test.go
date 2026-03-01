package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// loadTestSBOM reads the test fixture and returns a parsed SBOMDocument.
func loadTestSBOM(t *testing.T) *SBOMDocument {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	fixturePath := filepath.Join(filepath.Dir(thisFile), "testdata", "test-sbom.cdx.json")
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("failed to read test fixture: %v", err)
	}
	doc, err := ParseSBOM(data)
	if err != nil {
		t.Fatalf("failed to parse test SBOM: %v", err)
	}
	return doc
}

func TestParseSBOM(t *testing.T) {
	doc := loadTestSBOM(t)

	if got := len(doc.Components); got != 5 {
		t.Errorf("expected 5 components, got %d", got)
	}
	if got := len(doc.Dependencies); got != 5 {
		t.Errorf("expected 5 dependencies, got %d", got)
	}
	if doc.BomFormat != "CycloneDX" {
		t.Errorf("expected BomFormat=CycloneDX, got %q", doc.BomFormat)
	}
	if doc.SpecVersion != "1.5" {
		t.Errorf("expected SpecVersion=1.5, got %q", doc.SpecVersion)
	}
}

func TestGetComponentProperty(t *testing.T) {
	doc := loadTestSBOM(t)

	// First component is the RPM.
	rpmComp := doc.Components[0]
	got := GetComponentProperty(rpmComp, "syft:package:type")
	if got != "rpm" {
		t.Errorf("expected syft:package:type=rpm, got %q", got)
	}

	// Missing property returns "".
	got = GetComponentProperty(rpmComp, "nonexistent:property")
	if got != "" {
		t.Errorf("expected empty string for missing property, got %q", got)
	}
}

func TestGetComponentLocations(t *testing.T) {
	doc := loadTestSBOM(t)

	// go-ssm-worker is the second component.
	goComp := doc.Components[1]
	locs := GetComponentLocations(goComp)
	if len(locs) != 1 {
		t.Fatalf("expected 1 location, got %d", len(locs))
	}
	if locs[0] != "/usr/bin/ssm-agent-worker" {
		t.Errorf("expected /usr/bin/ssm-agent-worker, got %q", locs[0])
	}

	// RPM component has no locations.
	rpmComp := doc.Components[0]
	rpmLocs := GetComponentLocations(rpmComp)
	if len(rpmLocs) != 0 {
		t.Errorf("expected 0 locations for RPM, got %d", len(rpmLocs))
	}
}

func TestBuildBinaryToRPMIndex(t *testing.T) {
	doc := loadTestSBOM(t)

	index := BuildBinaryToRPMIndex(doc)

	rpm, ok := index["/usr/bin/ssm-agent-worker"]
	if !ok {
		t.Fatal("expected /usr/bin/ssm-agent-worker in index")
	}
	if rpm.Name != "amazon-ssm-agent" {
		t.Errorf("expected RPM name=amazon-ssm-agent, got %q", rpm.Name)
	}
	if rpm.Version != "3.3.3598.0" {
		t.Errorf("expected RPM version=3.3.3598.0, got %q", rpm.Version)
	}
	if rpm.Purl != "pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0" {
		t.Errorf("expected RPM purl=pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0, got %q", rpm.Purl)
	}
}

func TestBuildBinaryToRPMIndex_SkipsLocalBin(t *testing.T) {
	doc := &SBOMDocument{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Components: []SBOMComponent{
			{
				BomRef:  "rpm-foo",
				Type:    "library",
				Name:    "foo",
				Version: "1.0.0",
				Purl:    "pkg:rpm/amzn/foo@1.0.0",
				Properties: []SBOMProperty{
					{Name: "syft:package:type", Value: "rpm"},
					{Name: "syft:package:foundBy", Value: "rpm-db-cataloger"},
				},
			},
			{
				BomRef:  "go-foo-bin",
				Type:    "library",
				Name:    "github.com/example/foo",
				Version: "1.0.0",
				Purl:    "pkg:golang/github.com/example/foo@1.0.0",
				Properties: []SBOMProperty{
					{Name: "syft:package:type", Value: "go-module"},
					{Name: "syft:package:foundBy", Value: "go-module-binary-cataloger"},
					{Name: "syft:metadata:mainModule", Value: "github.com/example/foo"},
					{Name: "syft:location:0:path", Value: "/usr/local/bin/foo"},
				},
			},
		},
	}

	index := BuildBinaryToRPMIndex(doc)

	if _, ok := index["/usr/local/bin/foo"]; ok {
		t.Error("expected /usr/local/bin/foo to be skipped (under /usr/local/)")
	}
	if len(index) != 0 {
		t.Errorf("expected empty index, got %d entries", len(index))
	}
}

func TestMapInstallMethod(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"python-installed-package-cataloger", "pip/system"},
		{"go-module-binary-cataloger", "Go binary"},
		{"linux-kernel-cataloger", "kernel"},
		{"rpm-db-cataloger", "rpm"},
		{"unknown-cataloger", "unknown-cataloger"},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := MapInstallMethod(tt.input)
			if got != tt.want {
				t.Errorf("MapInstallMethod(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
