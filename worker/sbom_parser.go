package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

// SBOMDocument represents a CycloneDX BOM document.
type SBOMDocument struct {
	BomFormat    string           `json:"bomFormat"`
	SpecVersion  string           `json:"specVersion"`
	Components   []SBOMComponent  `json:"components"`
	Dependencies []SBOMDependency `json:"dependencies"`
}

// SBOMComponent represents a single component in a CycloneDX BOM.
type SBOMComponent struct {
	BomRef     string         `json:"bom-ref"`
	Type       string         `json:"type"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	Purl       string         `json:"purl"`
	Properties []SBOMProperty `json:"properties"`
}

// SBOMProperty is a name/value pair attached to a CycloneDX component.
type SBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SBOMDependency represents a dependency relationship in a CycloneDX BOM.
type SBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// RPMInfo holds metadata about an RPM package for binary-to-RPM mapping.
type RPMInfo struct {
	Name    string
	Version string
	Purl    string
}

// MapInstallMethod maps a syft cataloger name to a human-readable install method label.
func MapInstallMethod(foundBy string) string {
	switch foundBy {
	case "python-installed-package-cataloger":
		return "pip/system"
	case "go-module-binary-cataloger":
		return "Go binary"
	case "linux-kernel-cataloger":
		return "kernel"
	case "rpm-db-cataloger":
		return "rpm"
	default:
		return foundBy
	}
}

// ParseSBOM unmarshals JSON data into an SBOMDocument and validates that
// the bomFormat is "CycloneDX".
func ParseSBOM(data []byte) (*SBOMDocument, error) {
	var doc SBOMDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("unmarshal SBOM: %w", err)
	}
	if doc.BomFormat != "CycloneDX" {
		return nil, fmt.Errorf("unsupported BOM format: %q (expected CycloneDX)", doc.BomFormat)
	}
	return &doc, nil
}

// GetComponentProperty returns the value of the first property matching the
// given name, or "" if not found.
func GetComponentProperty(comp SBOMComponent, name string) string {
	for _, p := range comp.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// GetComponentLocations returns all property values whose names match the
// pattern "syft:location:*:path".
func GetComponentLocations(comp SBOMComponent) []string {
	var locs []string
	for _, p := range comp.Properties {
		if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
			locs = append(locs, p.Value)
		}
	}
	return locs
}

// goBinaryInfo aggregates paths and mainModule for a Go binary discovered by syft.
type goBinaryInfo struct {
	mainModule string
	paths      []string
}

// BuildBinaryToRPMIndex builds a mapping from Go binary filesystem paths to the
// RPM package that owns each binary. The algorithm:
//
//  1. Collect all RPM components by name.
//  2. Collect Go module binary metadata (mainModule + paths) grouped by mainModule.
//  3. For each binary path, attempt to match an owning RPM:
//     a. Skip paths under /usr/local/ (locally-installed, not RPM-owned).
//     b. Try exact basename match (e.g. /usr/bin/foo -> RPM "foo").
//     c. Try the last segment of mainModule (e.g. github.com/aws/amazon-ssm-agent -> "amazon-ssm-agent").
//     d. Try substring match: mainModule contains RPM name.
func BuildBinaryToRPMIndex(doc *SBOMDocument) map[string]RPMInfo {
	// Step 1: collect RPMs by name.
	rpms := make(map[string]RPMInfo)
	for _, comp := range doc.Components {
		if GetComponentProperty(comp, "syft:package:type") == "rpm" {
			rpms[comp.Name] = RPMInfo{
				Name:    comp.Name,
				Version: comp.Version,
				Purl:    comp.Purl,
			}
		}
	}

	// Step 2: collect Go binary metadata grouped by mainModule.
	binaries := make(map[string]*goBinaryInfo) // keyed by mainModule
	for _, comp := range doc.Components {
		pkgType := GetComponentProperty(comp, "syft:package:type")
		foundBy := GetComponentProperty(comp, "syft:package:foundBy")
		if pkgType != "go-module" || foundBy != "go-module-binary-cataloger" {
			continue
		}
		mainModule := GetComponentProperty(comp, "syft:metadata:mainModule")
		if mainModule == "" {
			continue
		}
		paths := GetComponentLocations(comp)
		if len(paths) == 0 {
			continue
		}
		if info, ok := binaries[mainModule]; ok {
			// Deduplicate paths.
			existing := make(map[string]bool)
			for _, p := range info.paths {
				existing[p] = true
			}
			for _, p := range paths {
				if !existing[p] {
					info.paths = append(info.paths, p)
				}
			}
		} else {
			binaries[mainModule] = &goBinaryInfo{
				mainModule: mainModule,
				paths:      paths,
			}
		}
	}

	// Step 3: for each binary path, try to find the owning RPM.
	index := make(map[string]RPMInfo)
	for mainModule, info := range binaries {
		for _, path := range info.paths {
			// 3a. Skip /usr/local/ paths.
			if strings.HasPrefix(path, "/usr/local/") {
				continue
			}

			// 3b. Exact basename match.
			base := filepath.Base(path)
			if rpm, ok := rpms[base]; ok {
				index[path] = rpm
				continue
			}

			// 3c. Last segment of mainModule.
			parts := strings.Split(mainModule, "/")
			lastSegment := parts[len(parts)-1]
			if rpm, ok := rpms[lastSegment]; ok {
				index[path] = rpm
				continue
			}

			// 3d. mainModule contains RPM name.
			for rpmName, rpm := range rpms {
				if strings.Contains(mainModule, rpmName) {
					index[path] = rpm
					break
				}
			}
		}
	}

	return index
}
