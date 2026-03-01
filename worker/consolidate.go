package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// ResolvedPackage captures which system-level package owns a given finding.
type ResolvedPackage struct {
	PackageType    string
	PackageName    string
	PackageVersion string
	UpdateHint     string
	BinaryPath     string
	Key            string // "type:name" for grouping
}

// severityWeight maps severity labels to numeric weights for impact scoring.
var severityWeight = map[string]int{
	"CRITICAL":   4,
	"HIGH":       3,
	"MEDIUM":     2,
	"LOW":        1,
	"NEGLIGIBLE": 0,
	"UNKNOWN":    0,
}

// ResolveSystemPackageFromType determines which system-level package owns a
// finding based on the SBOM component type, binary path, and RPM index.
func ResolveSystemPackageFromType(finding Finding, sbomType string, binaryPath string, binaryToRPM map[string]RPMInfo) ResolvedPackage {
	var rp ResolvedPackage

	switch sbomType {
	case "linux-kernel":
		rp.PackageType = "kernel"
		rp.PackageName = "linux-kernel"
		rp.PackageVersion = finding.PackageVersion
		rp.UpdateHint = "dnf update kernel"

	case "python":
		rp.PackageType = "pip"
		rp.PackageName = finding.PackageName
		rp.PackageVersion = finding.PackageVersion
		rp.UpdateHint = fmt.Sprintf("pip install --upgrade %s", finding.PackageName)

	case "go-module":
		// Check if the binary lives outside /usr/local/ and has an RPM owner.
		if binaryPath != "" && !strings.HasPrefix(binaryPath, "/usr/local/") {
			if rpm, ok := binaryToRPM[binaryPath]; ok {
				rp.PackageType = "rpm"
				rp.PackageName = rpm.Name
				rp.PackageVersion = rpm.Version
				rp.UpdateHint = fmt.Sprintf("dnf update %s", rpm.Name)
				rp.BinaryPath = binaryPath
				rp.Key = rp.PackageType + ":" + rp.PackageName
				return rp
			}
		}
		// Standalone binary — not RPM-owned.
		rp.PackageType = "binary"
		if binaryPath != "" {
			rp.PackageName = filepath.Base(binaryPath)
		} else {
			rp.PackageName = finding.PackageName
		}
		rp.PackageVersion = finding.PackageVersion
		rp.BinaryPath = binaryPath

	case "rpm":
		rp.PackageType = "rpm"
		rp.PackageName = finding.PackageName
		rp.PackageVersion = finding.PackageVersion
		rp.UpdateHint = fmt.Sprintf("dnf update %s", finding.PackageName)

	default:
		rp.PackageType = "binary"
		rp.PackageName = finding.PackageName
		rp.PackageVersion = finding.PackageVersion
	}

	rp.Key = rp.PackageType + ":" + rp.PackageName
	return rp
}

// actionGroup accumulates findings for a single resolved system package.
type actionGroup struct {
	resolved    ResolvedPackage
	modules     map[string]*VulnerableModule // keyed by "name@version"
	binaryPaths map[string]bool
}

// ConsolidateFindings maps each CVE finding to its owning system package and
// returns a sorted slice of PackageActions grouped by that package.
func ConsolidateFindings(findings []Finding, doc *SBOMDocument) []PackageAction {
	binaryToRPM := BuildBinaryToRPMIndex(doc)

	// Build a component index: package name -> []SBOMComponent.
	compIndex := make(map[string][]SBOMComponent)
	for _, comp := range doc.Components {
		compIndex[comp.Name] = append(compIndex[comp.Name], comp)
	}

	// Group findings by resolved package key.
	groups := make(map[string]*actionGroup)

	for _, f := range findings {
		// Look up the SBOM component for this finding.
		var sbomType, binaryPath string
		comps := compIndex[f.PackageName]
		if len(comps) > 0 {
			comp := comps[0]
			sbomType = GetComponentProperty(comp, "syft:package:type")
			locs := GetComponentLocations(comp)
			if len(locs) > 0 {
				binaryPath = locs[0]
			}
		}

		resolved := ResolveSystemPackageFromType(f, sbomType, binaryPath, binaryToRPM)

		grp, ok := groups[resolved.Key]
		if !ok {
			grp = &actionGroup{
				resolved:    resolved,
				modules:     make(map[string]*VulnerableModule),
				binaryPaths: make(map[string]bool),
			}
			groups[resolved.Key] = grp
		}

		// Track binary paths.
		if resolved.BinaryPath != "" {
			grp.binaryPaths[resolved.BinaryPath] = true
		}

		// Find the purl for this module from the SBOM component.
		var purl string
		if len(comps) > 0 {
			purl = comps[0].Purl
		}

		// Accumulate CVE into the module.
		moduleKey := f.PackageName + "@" + f.PackageVersion
		mod, ok := grp.modules[moduleKey]
		if !ok {
			mod = &VulnerableModule{
				Name:    f.PackageName,
				Version: f.PackageVersion,
				Purl:    purl,
			}
			grp.modules[moduleKey] = mod
		}

		mod.CVEs = append(mod.CVEs, CVEInfo{
			ID:           f.CVEID,
			Severity:     f.Severity,
			FixedVersion: f.FixedVersion,
			HasFix:       f.HasFix,
			State:        f.State,
		})
	}

	// Convert groups to PackageAction slice.
	actions := make([]PackageAction, 0, len(groups))
	for _, grp := range groups {
		pa := PackageAction{
			PackageType:    grp.resolved.PackageType,
			PackageName:    grp.resolved.PackageName,
			PackageVersion: grp.resolved.PackageVersion,
			UpdateHint:     grp.resolved.UpdateHint,
			SeverityCounts: make(map[string]int),
		}

		// Collect binary paths.
		if len(grp.binaryPaths) > 0 {
			for p := range grp.binaryPaths {
				pa.BinaryPaths = append(pa.BinaryPaths, p)
			}
			sort.Strings(pa.BinaryPaths)
		}

		// Collect and sort modules.
		for _, mod := range grp.modules {
			pa.Modules = append(pa.Modules, *mod)
		}
		sort.Slice(pa.Modules, func(i, j int) bool {
			return pa.Modules[i].Name < pa.Modules[j].Name
		})

		// Aggregate severity counts and fix status.
		for _, mod := range pa.Modules {
			for _, cve := range mod.CVEs {
				pa.SeverityCounts[cve.Severity]++
				if cve.HasFix {
					pa.HasFixable = true
				} else {
					pa.HasUnfixable = true
				}

				// Blocking = has HIGH or CRITICAL with a fix AND state is "active".
				if cve.HasFix && cve.State == "active" &&
					(cve.Severity == "HIGH" || cve.Severity == "CRITICAL") {
					pa.Blocking = true
				}
			}
		}

		actions = append(actions, pa)
	}

	// Sort by impact score descending.
	sort.Slice(actions, func(i, j int) bool {
		return impactScore(actions[i]) > impactScore(actions[j])
	})

	return actions
}

// impactScore computes a weighted sum of severity counts for sorting.
func impactScore(a PackageAction) int {
	score := 0
	for sev, count := range a.SeverityCounts {
		score += severityWeight[sev] * count
	}
	return score
}
