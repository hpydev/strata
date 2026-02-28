# Gowno — Grype Results Viewer

**Date:** 2026-02-28
**Status:** Approved (v2 — with SBOM integration)

## Overview

Gowno is a client-side SPA that takes a Grype scan results JSON and a CycloneDX SBOM, cross-references them, and provides an interactive interface for triaging CVE findings. It answers three questions: "what vulnerabilities do I have?", "where do they come from?", and "what should I do about them?"

## Stack

- React 19 + TypeScript
- Vite (build tooling)
- Tailwind CSS (styling)
- No backend — fully client-side, runs from `npm run dev` or static hosting

## Data Input

Both files are required together. Drop zone accepts two files:
1. Grype results JSON (`*-results.json` or similar)
2. CycloneDX SBOM JSON (`*.cdx.json` or similar)

Files are auto-detected by format (`bomFormat: "CycloneDX"` vs `matches[]`). Both are parsed and cross-referenced entirely in the browser. No data leaves the client.

## Architecture

### Data Flow

1. User drops/picks both a Grype results JSON and a CycloneDX SBOM JSON
2. Both files are parsed client-side into typed structures
3. A cross-referencing layer links Grype matches to SBOM components via `purl`, building a dependency graph
4. A processing layer derives computed data: groups findings by root remediation action (collapsing transitive deps), calculates aggregate stats
5. React state holds the parsed + computed data; views read from it
6. Exceptions are stored in-memory, exportable as `exceptions.json`

### Cross-Referencing: Grype ↔ SBOM

The key join is `artifact.purl` (Grype) → `component.purl` (SBOM). This enriches each finding with:
- **Install method**: `syft:package:foundBy` property (e.g., `python-installed-package-cataloger`, `go-module-binary-cataloger`, `linux-kernel-cataloger`)
- **Disk location**: `syft:location:*:path` properties (e.g., `/usr/lib64/python3.9/site-packages/`)
- **Dependency chain**: SBOM `dependencies[]` graph — who depends on this package, and what does it depend on
- **Root package detection**: Walk the dependency graph upward to find packages nothing else depends on — these are the "root" packages you'd actually upgrade

### Project Structure

```
gowno/
├── src/
│   ├── App.tsx                    # Root: file upload → loaded state
│   ├── types.ts                   # TypeScript types for Grype + SBOM JSON
│   ├── parser.ts                  # Parse Grype results + compute derived data
│   ├── sbom.ts                    # Parse SBOM, build dep graph, cross-reference
│   ├── components/
│   │   ├── FileDropZone.tsx       # Drag-and-drop / file picker (2 files)
│   │   ├── DashboardHeader.tsx    # Summary stats bar
│   │   ├── FindingsTable.tsx      # Filterable/sortable CVE table
│   │   ├── FindingDetail.tsx      # Expanded row detail (with SBOM context)
│   │   ├── ActionsView.tsx        # Remediation actions grouped by root pkg
│   │   ├── ExceptionsPanel.tsx    # Mark/export exceptions
│   │   ├── AcceptRiskDialog.tsx   # Modal for adding exception with reason
│   │   ├── FilterBar.tsx          # Filter/sort/search controls
│   │   └── ViewToggle.tsx         # Switch between Findings/Actions
│   └── hooks/
│       ├── useGrypeData.ts        # Parse files, hold state, cross-ref
│       └── useFilters.ts          # Filter/sort/search state
├── index.html
├── package.json
├── tsconfig.json
└── vite.config.ts
```

No routing library — view switching via tab toggle.

## Views

### Dashboard Header

Compact stats bar visible on both views:

- **Severity breakdown:** 4 colored badges (Critical, High, Medium, Low) with counts
- **Fix coverage:** "X of Y fixable (Z%)" with progress bar
- **Top risk:** Highest EPSS score and its CVE ID
- **Source info:** Distro name/version, Grype version, scan target

Stats update to reflect active filters.

### Findings Table

Filterable, sortable table of all matches.

**Columns:**

| Column | Source | Sortable |
|--------|--------|----------|
| Severity | `vulnerability.severity` | Yes (Critical > High > Medium > Low) |
| CVE ID | `vulnerability.id` | Yes |
| Package | `artifact.name` | Yes |
| Version | `artifact.version` | No |
| Type | `artifact.type` | No |
| Installed via | SBOM `syft:package:foundBy` (mapped to human label) | No |
| Fix | `vulnerability.fix.state` → shows fix version or "No fix" | Yes |
| Risk | `vulnerability.risk` | Yes |
| EPSS | `vulnerability.epss[0].epss` | Yes |

**Install method labels:**
- `python-installed-package-cataloger` → "pip/system"
- `go-module-binary-cataloger` → "Go binary"
- `linux-kernel-cataloger` → "kernel"

**Filters:**

- Severity: multi-select checkboxes (Critical, High, Medium, Low)
- Fix state: Has fix / No fix / All
- Package type: multi-select (python, go-module, linux-kernel)
- Search: free text matching CVE ID or package name

**Row expansion:** Click to expand inline detail panel showing:
- Full description
- CVSS vector breakdown
- Related vulnerabilities
- Advisory URLs (clickable)
- **Required by:** list of packages that depend on this one (from SBOM dep graph)
- **Disk location:** file path on the AMI where this package is installed
- "Accept risk" button

**Default sort:** Severity descending, then risk score descending.

### Actions View

Groups findings by root remediation action to answer "what do I do?" Transitive dependencies are collapsed into their root package action.

**Grouping logic:**

1. For each vulnerable package, walk the SBOM dependency graph upward to find its "root" — the package nothing else depends on.
2. **Fixable root packages** are grouped by `(root package name, suggested fix version)`. All transitive CVEs roll up into the root action.
   - Example: "Upgrade `requests` 2.25.1 → X.X.X" groups CVEs from `requests` itself plus `urllib3` and `idna` (its transitive deps).
3. **Direct packages with no dependants** (e.g., `cryptography`, `setuptools`) remain their own action.
4. **Unfixable:** Grouped by package name under a "No Fix Available" section.

**Each action card shows:**

- Root package name + current version → fix version
- If transitive deps are included: "Also fixes: urllib3, idna" sub-line
- CVE count by severity (e.g., "3 Critical, 5 High, 4 Medium")
- Aggregate risk reduction (sum of risk scores)
- Install method badge (pip/system, Go binary, kernel)
- Expandable list of individual CVEs (grouped by package when transitive)

**Sort order:** Impact score = severity weight (Critical=4, High=3, Medium=2, Low=1) × count. Highest-impact upgrades first.

## Exceptions

Slide-out panel for managing risk acceptances.

**Adding exceptions:**
- From any finding, click "Accept risk" → opens a dialog
- Required: CVE ID (auto-filled), reason (free text)
- Optional: expiry date

**Viewing exceptions:**
- Panel lists all accepted CVEs with reasons
- Can remove exceptions

**Import/Export:**
- Export downloads `exceptions.json`:
  ```json
  [
    {"id": "CVE-2023-0286", "reason": "Not reachable in our usage", "expires": "2026-06-01"}
  ]
  ```
- Import loads existing `exceptions.json` to pre-populate

**Visual treatment:**
- Excepted findings shown dimmed with "Risk Accepted" badge
- Can be filtered out via a toggle

## Data Schemas

### Grype JSON (Key Fields)

Based on Grype 0.109.0 output:

```
matches[]: {
  vulnerability: { id, severity, description, fix: { state, versions[] }, risk, epss[], cvss[], urls[], cwes[] }
  relatedVulnerabilities[]: { id, severity, description, cvss[], epss[] }
  matchDetails[]: { type, matcher, fix: { suggestedVersion } }
  artifact: { name, version, type, language, locations[], purl }
}
source: { type, target }
distro: { name, version }
descriptor: { name, version }
```

Artifact types in scope: `python`, `go-module`, `linux-kernel`.

### CycloneDX SBOM (Key Fields)

Based on Syft CycloneDX 1.6 output:

```
components[]: {
  bom-ref: string (unique ID, often purl-based)
  type: "library" | "operating-system" | "file"
  name, version, purl, cpe
  licenses[]: { license: { name } }
  properties[]: { name, value }
    - syft:package:foundBy → install method
    - syft:package:type → package ecosystem
    - syft:package:language → language
    - syft:location:N:path → disk location
}
dependencies[]: {
  ref: string (bom-ref of the package)
  dependsOn: string[] (bom-refs of its dependencies)
}
metadata: { timestamp, tools, component }
```

Only `type: "library"` components (1,796 of 42,613) have purls and are relevant for CVE cross-referencing. The 40,816 `type: "file"` entries are individual files cataloged by Syft.

## Changes from v1

1. **Both files required** — Drop zone accepts Grype results + CycloneDX SBOM together, auto-detected by format
2. **New `sbom.ts` module** — Parses SBOM, builds dependency graph, cross-references with Grype via `purl`
3. **"Installed via" column** in Findings Table — Shows how the package got onto the AMI (pip/system, Go binary, kernel)
4. **Expanded detail enriched** — Shows "required by" (reverse deps) and disk location from SBOM
5. **Actions View collapses transitive deps** — Walks dep graph upward to find root packages. "Upgrade requests" becomes one action that also fixes urllib3 + idna CVEs
6. **Install method badges** on action cards — So you know if the fix is `yum update`, `pip install --upgrade`, or rebuilding the Go binary
