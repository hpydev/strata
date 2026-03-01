package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// parseGrypeResults reads and parses a Grype results JSON file.
func parseGrypeResults(path string) (*GrypeOutput, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading grype results: %w", err)
	}
	var out GrypeOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parsing grype results: %w", err)
	}
	logger.Debug("grype results parsed", "matches", len(out.Matches))
	return &out, nil
}

// parseSBOM reads and parses a CycloneDX SBOM JSON file.
func parseSBOM(path string) (*SBOM, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading SBOM: %w", err)
	}
	var out SBOM
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parsing SBOM: %w", err)
	}
	logger.Debug("sbom parsed", "components", len(out.Components), "dependencies", len(out.Dependencies))
	return &out, nil
}

// enrichFindings cross-references blocking CVEs with Grype match details and SBOM context.
func enrichFindings(blocking []Finding, grype *GrypeOutput, sbom *SBOM) []EnrichedFinding {
	// Index Grype matches by CVE ID + package name for lookup.
	type matchKey struct {
		cveID   string
		pkgName string
	}
	grypeIndex := make(map[matchKey]*GrypeMatch)
	for i := range grype.Matches {
		m := &grype.Matches[i]
		key := matchKey{cveID: m.Vulnerability.ID, pkgName: m.Artifact.Name}
		grypeIndex[key] = m
		// Also index by related vulnerability IDs (e.g., GHSA -> CVE mapping).
		for _, rv := range m.RelatedVulnerabilities {
			relKey := matchKey{cveID: rv.ID, pkgName: m.Artifact.Name}
			grypeIndex[relKey] = m
		}
	}

	logger.Debug("grype index built", "entries", len(grypeIndex))

	// Index SBOM components by purl (strip version qualifiers for fuzzy match).
	sbomByPURL := make(map[string]*SBOMComponent)
	// Also index by name+version for fallback when PURL is unavailable.
	type nameVersion struct{ name, version string }
	sbomByNameVer := make(map[nameVersion]*SBOMComponent)
	for i := range sbom.Components {
		c := &sbom.Components[i]
		if c.PURL != "" {
			sbomByPURL[stripPURLQualifiers(c.PURL)] = c
		}
		if c.Name != "" {
			sbomByNameVer[nameVersion{c.Name, c.Version}] = c
		}
	}

	logger.Debug("sbom index built", "byPURL", len(sbomByPURL), "byNameVersion", len(sbomByNameVer))

	// Build reverse dependency map: component bom-ref -> list of component names that depend on it.
	reverseDeps := make(map[string][]string)
	bomRefToName := make(map[string]string)
	for i := range sbom.Components {
		bomRefToName[sbom.Components[i].BomRef] = sbom.Components[i].Name
	}
	for _, dep := range sbom.Dependencies {
		parentName := bomRefToName[dep.Ref]
		if parentName == "" {
			// Fallback: extract name from PURL-style bom-ref (e.g., "pkg:pypi/myapp@1.0.0?...").
			parentName = nameFromPURL(dep.Ref)
		}
		for _, childRef := range dep.DependsOn {
			if parentName != "" {
				reverseDeps[childRef] = append(reverseDeps[childRef], parentName)
			}
		}
	}

	logger.Debug("reverse deps built", "entries", len(reverseDeps))

	var enriched []EnrichedFinding
	for _, f := range blocking {
		ef := EnrichedFinding{
			CVEID:          f.CVEID,
			Severity:       f.Severity,
			PackageName:    f.PackageName,
			PackageVersion: f.PackageVersion,
			FixVersion:     f.FixedVersion,
		}

		// Enrich from Grype match.
		key := matchKey{cveID: f.CVEID, pkgName: f.PackageName}
		if m, ok := grypeIndex[key]; ok {
			ef.Description = m.Vulnerability.Description
			ef.Risk = m.Vulnerability.Risk
			ef.URLs = m.Vulnerability.URLs
			ef.PURL = m.Artifact.PURL
			if len(m.Vulnerability.CVSS) > 0 {
				ef.CVSSScore = m.Vulnerability.CVSS[0].Metrics.BaseScore
			}
			if len(m.Vulnerability.EPSS) > 0 {
				ef.EPSSScore = m.Vulnerability.EPSS[0].EPSS
			}
			if ef.FixVersion == "" && len(m.Vulnerability.Fix.Versions) > 0 {
				ef.FixVersion = m.Vulnerability.Fix.Versions[0]
			}
			if ef.PURL == "" {
				ef.PURL = m.Artifact.PURL
			}
		}

		// Enrich from SBOM: try PURL match first, fall back to name+version.
		var comp *SBOMComponent
		if ef.PURL != "" {
			comp = sbomByPURL[stripPURLQualifiers(ef.PURL)]
		}
		if comp == nil {
			comp = sbomByNameVer[nameVersion{f.PackageName, f.PackageVersion}]
		}
		if comp != nil {
			ef.InstalledVia = installMethodLabel(getProperty(comp, "syft:package:foundBy"))
			ef.DiskLocations = getLocationProperties(comp)
			if deps, ok := reverseDeps[comp.BomRef]; ok {
				ef.RequiredBy = deps
			}
		}

		enriched = append(enriched, ef)
	}

	logger.Debug("enrichment complete", "input", len(blocking), "output", len(enriched))
	return enriched
}

// installMethodLabel maps syft cataloger names to human-readable labels.
func installMethodLabel(foundBy string) string {
	switch foundBy {
	case "python-installed-package-cataloger":
		return "pip/system"
	case "go-module-binary-cataloger":
		return "Go binary"
	case "linux-kernel-cataloger":
		return "kernel"
	case "rpm-db-cataloger":
		return "rpm"
	case "dpkg-db-cataloger":
		return "dpkg"
	default:
		return foundBy
	}
}

// getProperty returns the value of a named property on an SBOM component.
func getProperty(comp *SBOMComponent, name string) string {
	for _, p := range comp.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// getLocationProperties returns all syft:location:N:path values from an SBOM component.
func getLocationProperties(comp *SBOMComponent) []string {
	var locs []string
	for _, p := range comp.Properties {
		if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
			locs = append(locs, p.Value)
		}
	}
	return locs
}

// stripPURLQualifiers removes the ?qualifiers from a purl for fuzzy matching.
// "pkg:pypi/foo@1.0?package-id=abc" -> "pkg:pypi/foo@1.0"
func stripPURLQualifiers(purl string) string {
	if idx := strings.Index(purl, "?"); idx != -1 {
		return purl[:idx]
	}
	return purl
}

// nameFromPURL extracts the package name from a PURL string.
// "pkg:pypi/myapp@1.0.0?package-id=xyz" -> "myapp"
func nameFromPURL(purl string) string {
	// Strip qualifiers.
	s := stripPURLQualifiers(purl)
	// Find the last "/" to get "name@version" or just "name".
	if idx := strings.LastIndex(s, "/"); idx != -1 {
		s = s[idx+1:]
	}
	// Strip version.
	if idx := strings.Index(s, "@"); idx != -1 {
		s = s[:idx]
	}
	return s
}
