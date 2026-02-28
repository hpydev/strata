# Gowno — Grype Results Viewer

**Date:** 2026-02-28
**Status:** Approved

## Overview

Gowno is a client-side SPA that takes a Grype scan results JSON file and provides an interactive interface for triaging CVE findings. It answers two questions: "what vulnerabilities do I have?" and "what should I do about them?"

## Stack

- React 19 + TypeScript
- Vite (build tooling)
- Tailwind CSS (styling)
- No backend — fully client-side, runs from `npm run dev` or static hosting

## Data Input

File drag-and-drop or file picker. The JSON is parsed and processed entirely in the browser. No data leaves the client.

## Architecture

### Data Flow

1. User drops/picks a `grype-results.json` file
2. File is parsed client-side into typed structures
3. A processing layer derives computed data: groups findings by remediation action, calculates aggregate stats, deduplicates related vulnerabilities
4. React state holds the parsed + computed data; views read from it
5. Exceptions are stored in-memory, exportable as `exceptions.json`

### Project Structure

```
gowno/
├── src/
│   ├── App.tsx                    # Root: file upload → loaded state
│   ├── types.ts                   # TypeScript types for Grype JSON
│   ├── parser.ts                  # Parse + validate + compute derived data
│   ├── components/
│   │   ├── FileDropZone.tsx       # Drag-and-drop / file picker
│   │   ├── DashboardHeader.tsx    # Summary stats bar
│   │   ├── FindingsTable.tsx      # Filterable/sortable CVE table
│   │   ├── FindingDetail.tsx      # Expanded row detail
│   │   ├── ActionsView.tsx        # Remediation actions grouped
│   │   ├── ExceptionsPanel.tsx    # Mark/export exceptions
│   │   └── ViewToggle.tsx         # Switch between Findings/Actions
│   └── hooks/
│       ├── useGrypeData.ts        # Parse file, hold state
│       └── useFilters.ts          # Filter/sort/search state
├── index.html
├── package.json
├── tailwind.config.js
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
| Fix | `vulnerability.fix.state` → shows fix version or "No fix" | Yes |
| Risk | `vulnerability.risk` | Yes |
| EPSS | `vulnerability.epss[0].epss` | Yes |

**Filters:**

- Severity: multi-select checkboxes (Critical, High, Medium, Low)
- Fix state: Has fix / No fix / All
- Package type: multi-select (python, go-module, linux-kernel)
- Search: free text matching CVE ID or package name

**Row expansion:** Click to expand inline detail panel showing full description, CVSS vector breakdown, related vulnerabilities, advisory URLs (clickable), and "Accept risk" button.

**Default sort:** Severity descending, then risk score descending.

### Actions View

Groups findings by remediation action to answer "what do I do?"

**Grouping logic:**

1. **Fixable:** Grouped by `(package name, suggested fix version)`. Example: "Upgrade cryptography 36.0.1 → 39.0.1" groups all CVEs sharing that fix.
2. **Unfixable:** Grouped by package name under a "No Fix Available" section.

**Each action card shows:**

- Package name + current version → fix version
- CVE count by severity (e.g., "3 Critical, 5 High, 4 Medium")
- Aggregate risk reduction (sum of risk scores)
- Expandable list of individual CVEs

**Sort order:** Impact score = severity weight (Critical=4, High=3, Medium=2, Low=1) × count. Highest-impact upgrades first.

## Exceptions

Slide-out panel for managing risk acceptances.

**Adding exceptions:**
- From any finding, click "Accept risk"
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

## Grype JSON Schema (Key Fields)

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
