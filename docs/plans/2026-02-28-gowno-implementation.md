# Gowno Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a client-side React SPA that cross-references Grype scan results with a CycloneDX SBOM to provide actionable CVE triage — with dependency-aware remediation grouping, interactive exceptions, and provenance context.

**Architecture:** Fully client-side React 19 + TypeScript + Vite + Tailwind CSS. User drops both a Grype results JSON and CycloneDX SBOM. Parser extracts typed data, SBOM module builds a dependency graph and cross-references via `purl`. Two views (Findings Table / Actions View) share state via hooks. Exceptions stored in-memory, importable/exportable as JSON.

**Tech Stack:** React 19, TypeScript, Vite 6, Tailwind CSS 4, Vitest (testing)

**Design doc:** `docs/plans/2026-02-28-gowno-design.md`

---

### Task 1: Scaffold Vite + React + Tailwind project

**Files:**
- Create: `gowno/package.json`
- Create: `gowno/vite.config.ts`
- Create: `gowno/tsconfig.json`
- Create: `gowno/tsconfig.app.json`
- Create: `gowno/tsconfig.node.json`
- Create: `gowno/index.html`
- Create: `gowno/src/main.tsx`
- Create: `gowno/src/App.tsx`
- Create: `gowno/src/index.css`
- Create: `gowno/.gitignore`

**Step 1: Create the Vite project**

Run:
```bash
cd /Users/alan/code/strata
npm create vite@latest gowno -- --template react-ts
```

**Step 2: Install Tailwind CSS v4**

Check Context7 docs for Tailwind CSS v4 + Vite setup. Use the Vite plugin approach (`@tailwindcss/vite`).

Run:
```bash
cd /Users/alan/code/strata/gowno
npm install
npm install -D tailwindcss @tailwindcss/vite
```

**Step 3: Configure Tailwind with Vite plugin**

Edit `gowno/vite.config.ts`:
```ts
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
  ],
})
```

Edit `gowno/src/index.css` — replace contents with:
```css
@import "tailwindcss";
```

Remove `tailwind.config.js` and `postcss.config.js` if scaffolded — Tailwind v4 doesn't need them with the Vite plugin.

**Step 4: Install Vitest**

Run:
```bash
cd /Users/alan/code/strata/gowno
npm install -D vitest @testing-library/react @testing-library/jest-dom jsdom
```

Add test config to `gowno/vite.config.ts`:
```ts
/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
  ],
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: './src/test-setup.ts',
  },
})
```

Create `gowno/src/test-setup.ts`:
```ts
import '@testing-library/jest-dom'
```

**Step 5: Clean up default Vite scaffold**

Replace `gowno/src/App.tsx` with:
```tsx
function App() {
  return <div className="min-h-screen bg-gray-950 text-gray-100">gowno</div>
}

export default App
```

Delete `gowno/src/App.css` if it exists.

**Step 6: Verify dev server starts**

Run: `cd /Users/alan/code/strata/gowno && npm run dev -- --port 5199 &`
Run: `curl -s http://localhost:5199 | head -20`
Expected: HTML response with Vite script tags.
Kill dev server.

**Step 7: Verify tests run**

Create `gowno/src/App.test.tsx`:
```tsx
import { render, screen } from '@testing-library/react'
import App from './App'

test('renders app', () => {
  render(<App />)
  expect(screen.getByText('gowno')).toBeInTheDocument()
})
```

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: 1 test passes.

**Step 8: Commit**

```bash
git add gowno/
git commit -m "feat(gowno): scaffold Vite + React + Tailwind + Vitest project"
```

---

### Task 2: TypeScript types for Grype JSON and CycloneDX SBOM

**Files:**
- Create: `gowno/src/types.ts`
- Test: `gowno/src/types.test.ts`

**Step 1: Write the test**

Create `gowno/src/types.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import type {
  GrypeResults, GrypeMatch, Vulnerability, Artifact, Fix, CVSS, EPSS,
  CWE, MatchDetail, RelatedVulnerability, Exception, RemediationAction,
  DashboardStats, SbomDocument, SbomComponent, SbomDependency,
  PackageContext, EnrichedMatch,
} from './types'

describe('types', () => {
  it('GrypeMatch satisfies shape', () => {
    const match: GrypeMatch = {
      vulnerability: {
        id: 'CVE-2023-0286',
        dataSource: 'https://nvd.nist.gov/vuln/detail/CVE-2023-0286',
        namespace: 'nvd:cpe',
        severity: 'High',
        urls: ['https://example.com'],
        description: 'Test vuln',
        cvss: [{ type: 'Primary', version: '3.1', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H',
          metrics: { baseScore: 7.4, exploitabilityScore: 2.3, impactScore: 5.2 }, source: 'nvd@nist.gov', vendorMetadata: {} }],
        epss: [{ cve: 'CVE-2023-0286', epss: 0.89, percentile: 0.99, date: '2026-02-27' }],
        cwes: [{ cve: 'CVE-2023-0286', cwe: 'CWE-843', source: 'nvd', type: 'Primary' }],
        fix: { versions: ['39.0.1'], state: 'fixed', available: [{ version: '39.0.1', date: '2026-02-12', kind: 'first-observed' }] },
        advisories: [],
        risk: 66.37,
      },
      relatedVulnerabilities: [],
      matchDetails: [{ type: 'exact-direct-match', matcher: 'python-matcher',
        searchedBy: { language: 'python', namespace: 'github:language:python', package: { name: 'cryptography', version: '36.0.1' }, cpes: [] },
        found: { vulnerabilityID: 'CVE-2023-0286', versionConstraint: '>=0.8.1,<39.0.1 (python)' },
        fix: { suggestedVersion: '39.0.1' } }],
      artifact: { id: 'abc123', name: 'cryptography', version: '36.0.1', type: 'python',
        locations: [], language: 'python', licenses: [], cpes: [], purl: 'pkg:pypi/cryptography@36.0.1', upstreams: [] },
    }
    expect(match.vulnerability.id).toBe('CVE-2023-0286')
  })

  it('SbomComponent satisfies shape', () => {
    const comp: SbomComponent = {
      'bom-ref': 'pkg:pypi/cryptography@36.0.1?package-id=abc',
      type: 'library',
      name: 'cryptography',
      version: '36.0.1',
      purl: 'pkg:pypi/cryptography@36.0.1',
      properties: [
        { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
        { name: 'syft:location:0:path', value: 'usr/lib64/python3.9/site-packages/cryptography-36.0.1-py3.9.egg-info/PKG-INFO' },
      ],
    }
    expect(comp.purl).toBe('pkg:pypi/cryptography@36.0.1')
  })

  it('Exception satisfies shape', () => {
    const exc: Exception = { id: 'CVE-2023-0286', reason: 'Not reachable', expires: '2026-06-01' }
    expect(exc.id).toBe('CVE-2023-0286')
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/types.test.ts`
Expected: FAIL — cannot find module `./types`

**Step 3: Write the types**

Create `gowno/src/types.ts`:
```ts
// === Grype JSON input types ===

export interface GrypeResults {
  matches: GrypeMatch[]
  source: { type: string; target: string }
  distro: { name: string; version: string; idLike?: string[] }
  descriptor: { name: string; version: string }
}

export interface GrypeMatch {
  vulnerability: Vulnerability
  relatedVulnerabilities: RelatedVulnerability[]
  matchDetails: MatchDetail[]
  artifact: Artifact
}

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Negligible' | 'Unknown'

export interface Vulnerability {
  id: string
  dataSource: string
  namespace: string
  severity: Severity
  urls: string[]
  description: string
  cvss: CVSS[]
  epss: EPSS[]
  cwes: CWE[]
  fix: Fix
  advisories: string[]
  risk: number
}

export interface Fix {
  versions: string[]
  state: string
  available?: { version: string; date: string; kind: string }[]
}

export interface CVSS {
  type?: string; source?: string; version: string; vector: string
  metrics: { baseScore: number; exploitabilityScore: number; impactScore: number }
  vendorMetadata?: Record<string, unknown>
}

export interface EPSS { cve: string; epss: number; percentile: number; date: string }
export interface CWE { cve: string; cwe: string; source: string; type: string }

export interface MatchDetail {
  type: string; matcher: string
  searchedBy: { language?: string; namespace: string; package?: { name: string; version: string }; cpes?: string[] }
  found: { vulnerabilityID: string; versionConstraint: string; cpes?: string[] }
  fix?: { suggestedVersion: string }
}

export interface RelatedVulnerability {
  id: string; dataSource: string; namespace: string; severity: Severity
  urls: string[]; description: string; cvss: CVSS[]; epss: EPSS[]; cwes?: CWE[]
}

export interface Artifact {
  id: string; name: string; version: string; type: string
  locations: { path: string }[]; language: string; licenses: string[]
  cpes: string[]; purl: string; upstreams: { name: string }[]
}

// === CycloneDX SBOM types ===

export interface SbomDocument {
  bomFormat: string
  specVersion: string
  components: SbomComponent[]
  dependencies: SbomDependency[]
  metadata: { timestamp?: string; tools?: unknown; component?: unknown }
}

export interface SbomComponent {
  'bom-ref': string
  type: string
  name: string
  version: string
  purl?: string
  cpe?: string
  licenses?: { license: { name: string } }[]
  properties?: { name: string; value: string }[]
}

export interface SbomDependency {
  ref: string
  dependsOn: string[]
}

// === Derived / enriched types ===

export interface PackageContext {
  installMethod: string   // human label: "pip/system", "Go binary", "kernel"
  locations: string[]     // disk paths from syft:location:N:path
  dependedOnBy: string[]  // package names that depend on this one
  dependsOn: string[]     // package names this one depends on
}

export interface EnrichedMatch extends GrypeMatch {
  packageContext: PackageContext
}

export interface Exception {
  id: string
  reason: string
  expires?: string
}

export interface RemediationAction {
  packageName: string
  currentVersion: string
  fixVersion: string | null
  artifactType: string
  installMethod: string
  matches: EnrichedMatch[]           // direct CVEs for this package
  transitiveMatches: EnrichedMatch[] // CVEs from transitive deps rolled up
  transitivePackages: string[]       // names of transitive deps included
  severityCounts: Record<Severity, number>
  totalRisk: number
  impactScore: number
}

export interface DashboardStats {
  totalMatches: number
  severityCounts: Record<Severity, number>
  fixableCount: number
  unfixableCount: number
  topEpss: { cve: string; epss: number } | null
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/types.test.ts`
Expected: PASS — 3 tests

**Step 5: Commit**

```bash
git add gowno/src/types.ts gowno/src/types.test.ts
git commit -m "feat(gowno): add TypeScript types for Grype JSON and CycloneDX SBOM"
```

---

### Task 3: SBOM parser — dependency graph and cross-referencing

**Files:**
- Create: `gowno/src/sbom.ts`
- Test: `gowno/src/sbom.test.ts`

This is the new core module. It parses the SBOM, builds forward/reverse dependency graphs, and provides a function to enrich Grype matches with SBOM context.

**Step 1: Write the test**

Create `gowno/src/sbom.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import { parseSbom, buildDepGraph, enrichMatch, findRootPackage, mapInstallMethod } from './sbom'
import type { SbomDocument, GrypeMatch } from './types'

function makeSbom(overrides?: Partial<SbomDocument>): SbomDocument {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {},
    components: [
      { 'bom-ref': 'pkg:pypi/requests@2.25.1?id=1', type: 'library', name: 'requests', version: '2.25.1',
        purl: 'pkg:pypi/requests@2.25.1',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
          { name: 'syft:location:0:path', value: 'usr/lib/python3.9/site-packages/requests-2.25.1.egg-info/PKG-INFO' },
        ] },
      { 'bom-ref': 'pkg:pypi/urllib3@1.25.10?id=2', type: 'library', name: 'urllib3', version: '1.25.10',
        purl: 'pkg:pypi/urllib3@1.25.10',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
          { name: 'syft:location:0:path', value: 'usr/lib/python3.9/site-packages/urllib3-1.25.10.egg-info/PKG-INFO' },
        ] },
      { 'bom-ref': 'pkg:pypi/idna@2.10?id=3', type: 'library', name: 'idna', version: '2.10',
        purl: 'pkg:pypi/idna@2.10',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
        ] },
      { 'bom-ref': 'pkg:pypi/cryptography@36.0.1?id=4', type: 'library', name: 'cryptography', version: '36.0.1',
        purl: 'pkg:pypi/cryptography@36.0.1',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
        ] },
      { 'bom-ref': 'pkg:golang/stdlib@1.24.11?id=5', type: 'library', name: 'stdlib', version: '1.24.11',
        purl: 'pkg:golang/stdlib@1.24.11',
        properties: [
          { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
        ] },
      { 'bom-ref': 'file-entry', type: 'file', name: '/etc/passwd', version: '' },
    ],
    dependencies: [
      { ref: 'pkg:pypi/requests@2.25.1?id=1', dependsOn: ['pkg:pypi/urllib3@1.25.10?id=2', 'pkg:pypi/idna@2.10?id=3'] },
      { ref: 'pkg:pypi/urllib3@1.25.10?id=2', dependsOn: [] },
      { ref: 'pkg:pypi/idna@2.10?id=3', dependsOn: [] },
    ],
    ...overrides,
  }
}

function makeGrypeMatch(purl: string, name: string, version: string): GrypeMatch {
  return {
    vulnerability: { id: `CVE-${name}`, dataSource: '', namespace: '', severity: 'High',
      urls: [], description: 'test', cvss: [], epss: [], cwes: [],
      fix: { versions: ['9.9.9'], state: 'fixed' }, advisories: [], risk: 50 },
    relatedVulnerabilities: [],
    matchDetails: [{ type: 'exact', matcher: 'test', searchedBy: { namespace: 'test' },
      found: { vulnerabilityID: `CVE-${name}`, versionConstraint: '' },
      fix: { suggestedVersion: '9.9.9' } }],
    artifact: { id: '1', name, version, type: 'python', locations: [],
      language: 'python', licenses: [], cpes: [], purl, upstreams: [] },
  }
}

describe('parseSbom', () => {
  it('parses valid SBOM JSON string', () => {
    const sbom = makeSbom()
    const parsed = parseSbom(JSON.stringify(sbom))
    expect(parsed.components.length).toBeGreaterThan(0)
    expect(parsed.bomFormat).toBe('CycloneDX')
  })

  it('throws on missing bomFormat', () => {
    expect(() => parseSbom(JSON.stringify({ components: [] }))).toThrow('bomFormat')
  })
})

describe('buildDepGraph', () => {
  it('builds forward and reverse dependency maps keyed by purl', () => {
    const sbom = makeSbom()
    const graph = buildDepGraph(sbom)

    expect(graph.purlToComponent.has('pkg:pypi/requests@2.25.1')).toBe(true)
    expect(graph.purlToComponent.has('pkg:pypi/urllib3@1.25.10')).toBe(true)
    // file components should be excluded
    expect(graph.purlToComponent.size).toBe(5)
  })

  it('maps forward deps (dependsOn) by purl', () => {
    const graph = buildDepGraph(makeSbom())
    expect(graph.dependsOn.get('pkg:pypi/requests@2.25.1')).toEqual(
      expect.arrayContaining(['pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    )
  })

  it('maps reverse deps (dependedOnBy) by purl', () => {
    const graph = buildDepGraph(makeSbom())
    expect(graph.dependedOnBy.get('pkg:pypi/urllib3@1.25.10')).toEqual(['pkg:pypi/requests@2.25.1'])
    expect(graph.dependedOnBy.get('pkg:pypi/idna@2.10')).toEqual(['pkg:pypi/requests@2.25.1'])
  })
})

describe('mapInstallMethod', () => {
  it('maps python-installed-package-cataloger to pip/system', () => {
    expect(mapInstallMethod('python-installed-package-cataloger')).toBe('pip/system')
  })
  it('maps go-module-binary-cataloger to Go binary', () => {
    expect(mapInstallMethod('go-module-binary-cataloger')).toBe('Go binary')
  })
  it('maps linux-kernel-cataloger to kernel', () => {
    expect(mapInstallMethod('linux-kernel-cataloger')).toBe('kernel')
  })
  it('returns raw value for unknown catalogers', () => {
    expect(mapInstallMethod('rpm-db-cataloger')).toBe('rpm-db-cataloger')
  })
})

describe('enrichMatch', () => {
  it('adds install method and locations from SBOM', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/requests@2.25.1', 'requests', '2.25.1')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.installMethod).toBe('pip/system')
    expect(enriched.packageContext.locations).toContain('usr/lib/python3.9/site-packages/requests-2.25.1.egg-info/PKG-INFO')
  })

  it('adds reverse dependency info', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/urllib3@1.25.10', 'urllib3', '1.25.10')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.dependedOnBy).toContain('requests')
  })

  it('handles packages not in SBOM gracefully', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/unknown@1.0.0', 'unknown', '1.0.0')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.installMethod).toBe('unknown')
    expect(enriched.packageContext.locations).toEqual([])
  })
})

describe('findRootPackage', () => {
  it('returns self for packages nothing depends on', () => {
    const graph = buildDepGraph(makeSbom())
    const vulnerablePurls = new Set(['pkg:pypi/requests@2.25.1', 'pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    expect(findRootPackage('pkg:pypi/requests@2.25.1', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
    expect(findRootPackage('pkg:pypi/cryptography@36.0.1', graph, vulnerablePurls)).toBe('pkg:pypi/cryptography@36.0.1')
  })

  it('returns vulnerable parent for transitive deps', () => {
    const graph = buildDepGraph(makeSbom())
    const vulnerablePurls = new Set(['pkg:pypi/requests@2.25.1', 'pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    expect(findRootPackage('pkg:pypi/urllib3@1.25.10', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
    expect(findRootPackage('pkg:pypi/idna@2.10', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
  })

  it('returns self when parent is not vulnerable', () => {
    const graph = buildDepGraph(makeSbom())
    // Only urllib3 is vulnerable, not requests
    const vulnerablePurls = new Set(['pkg:pypi/urllib3@1.25.10'])
    expect(findRootPackage('pkg:pypi/urllib3@1.25.10', graph, vulnerablePurls)).toBe('pkg:pypi/urllib3@1.25.10')
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/sbom.test.ts`
Expected: FAIL — cannot find module `./sbom`

**Step 3: Write the SBOM module**

Create `gowno/src/sbom.ts`:
```ts
import type { SbomDocument, SbomComponent, GrypeMatch, EnrichedMatch, PackageContext } from './types'

const INSTALL_METHOD_MAP: Record<string, string> = {
  'python-installed-package-cataloger': 'pip/system',
  'go-module-binary-cataloger': 'Go binary',
  'linux-kernel-cataloger': 'kernel',
}

export function mapInstallMethod(foundBy: string): string {
  return INSTALL_METHOD_MAP[foundBy] ?? foundBy
}

export function parseSbom(jsonString: string): SbomDocument {
  const data = JSON.parse(jsonString)
  if (!data.bomFormat) {
    throw new Error('Invalid SBOM: missing bomFormat field')
  }
  return data as SbomDocument
}

export interface DepGraph {
  purlToComponent: Map<string, SbomComponent>
  refToPurl: Map<string, string>
  dependsOn: Map<string, string[]>     // purl -> purls it depends on
  dependedOnBy: Map<string, string[]>  // purl -> purls that depend on it
}

export function buildDepGraph(sbom: SbomDocument): DepGraph {
  const purlToComponent = new Map<string, SbomComponent>()
  const refToPurl = new Map<string, string>()

  // Index library components by purl (skip file entries)
  for (const comp of sbom.components) {
    if (comp.purl) {
      purlToComponent.set(comp.purl, comp)
      refToPurl.set(comp['bom-ref'], comp.purl)
    }
  }

  // Build dependency maps keyed by purl
  const dependsOn = new Map<string, string[]>()
  const dependedOnBy = new Map<string, string[]>()

  for (const dep of sbom.dependencies) {
    const parentPurl = refToPurl.get(dep.ref)
    if (!parentPurl) continue

    const childPurls: string[] = []
    for (const childRef of dep.dependsOn) {
      const childPurl = refToPurl.get(childRef)
      if (!childPurl) continue
      childPurls.push(childPurl)

      if (!dependedOnBy.has(childPurl)) dependedOnBy.set(childPurl, [])
      dependedOnBy.get(childPurl)!.push(parentPurl)
    }
    dependsOn.set(parentPurl, childPurls)
  }

  return { purlToComponent, refToPurl, dependsOn, dependedOnBy }
}

function getProperty(comp: SbomComponent, name: string): string | undefined {
  return comp.properties?.find(p => p.name === name)?.value
}

function getLocations(comp: SbomComponent): string[] {
  return (comp.properties ?? [])
    .filter(p => p.name.match(/^syft:location:\d+:path$/))
    .map(p => p.value)
}

function purlToName(purl: string): string {
  // pkg:pypi/requests@2.25.1 -> requests
  // pkg:golang/github.com/go-git/go-git/v5@v5.15.0 -> github.com/go-git/go-git/v5
  const withoutScheme = purl.replace(/^pkg:[^/]+\//, '')
  return withoutScheme.split('@')[0]
}

export function enrichMatch(match: GrypeMatch, graph: DepGraph): EnrichedMatch {
  const purl = match.artifact.purl
  const comp = graph.purlToComponent.get(purl)

  const context: PackageContext = {
    installMethod: comp ? mapInstallMethod(getProperty(comp, 'syft:package:foundBy') ?? 'unknown') : 'unknown',
    locations: comp ? getLocations(comp) : [],
    dependedOnBy: (graph.dependedOnBy.get(purl) ?? []).map(purlToName),
    dependsOn: (graph.dependsOn.get(purl) ?? []).map(purlToName),
  }

  return { ...match, packageContext: context }
}

export function findRootPackage(purl: string, graph: DepGraph, vulnerablePurls: Set<string>): string {
  const parents = graph.dependedOnBy.get(purl) ?? []
  // Find a parent that is itself vulnerable — that's the root we roll up into
  for (const parent of parents) {
    if (vulnerablePurls.has(parent)) {
      // Recurse: the parent might also have a vulnerable parent
      return findRootPackage(parent, graph, vulnerablePurls)
    }
  }
  // No vulnerable parent found — this package is its own root
  return purl
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/sbom.test.ts`
Expected: PASS — all tests

**Step 5: Commit**

```bash
git add gowno/src/sbom.ts gowno/src/sbom.test.ts
git commit -m "feat(gowno): add SBOM parser with dependency graph and cross-referencing"
```

---

### Task 4: Grype parser — stats and dependency-aware remediation actions

**Files:**
- Create: `gowno/src/parser.ts`
- Test: `gowno/src/parser.test.ts`
- Create: `gowno/src/test-fixtures.ts`

**Step 1: Create test fixtures**

Create `gowno/src/test-fixtures.ts`:
```ts
import type { GrypeMatch, GrypeResults, Severity, EnrichedMatch, PackageContext } from './types'

export function makeMatch(overrides: {
  id?: string; severity?: Severity; packageName?: string; packageVersion?: string
  packageType?: string; language?: string; fixState?: string; fixVersion?: string
  risk?: number; epss?: number; description?: string; purl?: string
} = {}): GrypeMatch {
  const {
    id = 'CVE-2024-0001', severity = 'High', packageName = 'test-pkg',
    packageVersion = '1.0.0', packageType = 'python', language = 'python',
    fixState = 'fixed', fixVersion = '2.0.0', risk = 50.0, epss = 0.5,
    description = 'Test vulnerability',
    purl = `pkg:pypi/${packageName ?? 'test-pkg'}@${packageVersion ?? '1.0.0'}`,
  } = overrides

  return {
    vulnerability: {
      id, dataSource: `https://nvd.nist.gov/vuln/detail/${id}`, namespace: 'nvd:cpe',
      severity, urls: [], description,
      cvss: [{ version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        metrics: { baseScore: 9.8, exploitabilityScore: 3.9, impactScore: 5.9 } }],
      epss: [{ cve: id, epss, percentile: 0.95, date: '2026-02-27' }],
      cwes: [],
      fix: { versions: fixState === 'fixed' ? [fixVersion] : [], state: fixState,
        available: fixState === 'fixed' ? [{ version: fixVersion, date: '2026-01-01', kind: 'first-observed' }] : [] },
      advisories: [], risk,
    },
    relatedVulnerabilities: [],
    matchDetails: [{ type: 'exact-direct-match', matcher: `${language}-matcher`,
      searchedBy: { language, namespace: `github:language:${language}`, package: { name: packageName, version: packageVersion }, cpes: [] },
      found: { vulnerabilityID: id, versionConstraint: `<${fixVersion} (${language})` },
      fix: fixState === 'fixed' ? { suggestedVersion: fixVersion } : undefined }],
    artifact: { id: `${packageName}-${packageVersion}`, name: packageName, version: packageVersion,
      type: packageType, locations: [], language, licenses: [], cpes: [], purl, upstreams: [] },
  }
}

export function makeEnrichedMatch(
  matchOverrides: Parameters<typeof makeMatch>[0] = {},
  context: Partial<PackageContext> = {},
): EnrichedMatch {
  return {
    ...makeMatch(matchOverrides),
    packageContext: {
      installMethod: 'pip/system', locations: [], dependedOnBy: [], dependsOn: [],
      ...context,
    },
  }
}

export function makeResults(matches: GrypeMatch[]): GrypeResults {
  return {
    matches,
    source: { type: 'file', target: '/' },
    distro: { name: 'amazonlinux', version: '2023' },
    descriptor: { name: 'grype', version: '0.109.0' },
  }
}
```

**Step 2: Write the parser test**

Create `gowno/src/parser.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import { parseGrypeResults, computeStats, computeActions } from './parser'
import { makeMatch, makeEnrichedMatch, makeResults } from './test-fixtures'

describe('parseGrypeResults', () => {
  it('parses valid JSON string', () => {
    const results = makeResults([makeMatch()])
    const parsed = parseGrypeResults(JSON.stringify(results))
    expect(parsed.matches).toHaveLength(1)
    expect(parsed.distro.name).toBe('amazonlinux')
  })

  it('throws on invalid JSON', () => {
    expect(() => parseGrypeResults('not json')).toThrow()
  })

  it('throws on missing matches field', () => {
    expect(() => parseGrypeResults(JSON.stringify({ source: {} }))).toThrow('missing matches')
  })
})

describe('computeStats', () => {
  it('computes severity counts and fix coverage', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-1', severity: 'Critical' }),
      makeEnrichedMatch({ id: 'CVE-2', severity: 'High' }),
      makeEnrichedMatch({ id: 'CVE-3', severity: 'High' }),
      makeEnrichedMatch({ id: 'CVE-4', severity: 'Medium', fixState: '' }),
    ]
    const stats = computeStats(matches)
    expect(stats.totalMatches).toBe(4)
    expect(stats.severityCounts.Critical).toBe(1)
    expect(stats.severityCounts.High).toBe(2)
    expect(stats.fixableCount).toBe(3)
    expect(stats.unfixableCount).toBe(1)
  })

  it('finds top EPSS', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-1', epss: 0.3 }),
      makeEnrichedMatch({ id: 'CVE-2', epss: 0.9 }),
    ]
    const stats = computeStats(matches)
    expect(stats.topEpss).toEqual({ cve: 'CVE-2', epss: 0.9 })
  })

  it('handles empty matches', () => {
    expect(computeStats([]).totalMatches).toBe(0)
    expect(computeStats([]).topEpss).toBeNull()
  })
})

describe('computeActions', () => {
  it('groups fixable matches by package+fixVersion', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-1', packageName: 'cryptography', packageVersion: '36.0.1', fixVersion: '39.0.1', severity: 'High', risk: 66 }),
      makeEnrichedMatch({ id: 'CVE-2', packageName: 'cryptography', packageVersion: '36.0.1', fixVersion: '39.0.1', severity: 'Critical', risk: 80 }),
    ]
    const actions = computeActions(matches, new Map())
    const crypto = actions.find(a => a.packageName === 'cryptography')!
    expect(crypto.fixVersion).toBe('39.0.1')
    expect(crypto.matches).toHaveLength(2)
    expect(crypto.severityCounts.Critical).toBe(1)
    expect(crypto.severityCounts.High).toBe(1)
  })

  it('rolls transitive dep CVEs into root package action', () => {
    // requests depends on urllib3 and idna
    const rootMap = new Map([
      ['pkg:pypi/urllib3@1.25.10', 'pkg:pypi/requests@2.25.1'],
      ['pkg:pypi/idna@2.10', 'pkg:pypi/requests@2.25.1'],
      ['pkg:pypi/requests@2.25.1', 'pkg:pypi/requests@2.25.1'],
    ])
    const matches = [
      makeEnrichedMatch({ id: 'CVE-R1', packageName: 'requests', packageVersion: '2.25.1', purl: 'pkg:pypi/requests@2.25.1', fixVersion: '2.32.0', severity: 'Medium', risk: 20 }),
      makeEnrichedMatch({ id: 'CVE-U1', packageName: 'urllib3', packageVersion: '1.25.10', purl: 'pkg:pypi/urllib3@1.25.10', fixVersion: '2.0.0', severity: 'High', risk: 60 }),
      makeEnrichedMatch({ id: 'CVE-I1', packageName: 'idna', packageVersion: '2.10', purl: 'pkg:pypi/idna@2.10', fixVersion: '3.7', severity: 'Medium', risk: 10 }),
    ]
    const actions = computeActions(matches, rootMap)

    // Should be 1 action card for requests, not 3 separate ones
    expect(actions).toHaveLength(1)
    const action = actions[0]
    expect(action.packageName).toBe('requests')
    expect(action.matches).toHaveLength(1) // direct CVEs
    expect(action.transitiveMatches).toHaveLength(2) // urllib3 + idna CVEs
    expect(action.transitivePackages).toEqual(expect.arrayContaining(['urllib3', 'idna']))
    expect(action.totalRisk).toBeCloseTo(90) // 20 + 60 + 10
  })

  it('sorts by impact score descending', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-1', packageName: 'low', fixVersion: '2.0.0', severity: 'Low', risk: 1 }),
      makeEnrichedMatch({ id: 'CVE-2', packageName: 'high', fixVersion: '3.0.0', severity: 'Critical', risk: 90 }),
    ]
    const actions = computeActions(matches, new Map())
    expect(actions[0].packageName).toBe('high')
  })

  it('groups unfixable matches separately with null fixVersion', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-1', packageName: 'linux-kernel', fixState: '', severity: 'High' }),
      makeEnrichedMatch({ id: 'CVE-2', packageName: 'linux-kernel', fixState: '', severity: 'Medium' }),
    ]
    const actions = computeActions(matches, new Map())
    expect(actions).toHaveLength(1)
    expect(actions[0].fixVersion).toBeNull()
  })
})
```

**Step 3: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/parser.test.ts`
Expected: FAIL

**Step 4: Write the parser**

Create `gowno/src/parser.ts`:
```ts
import type { GrypeResults, EnrichedMatch, Severity, RemediationAction, DashboardStats } from './types'

const SEVERITY_WEIGHT: Record<Severity, number> = {
  Critical: 4, High: 3, Medium: 2, Low: 1, Negligible: 0, Unknown: 0,
}

const EMPTY_SEVERITY_COUNTS: Record<Severity, number> = {
  Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0,
}

export function parseGrypeResults(jsonString: string): GrypeResults {
  const data = JSON.parse(jsonString)
  if (!data.matches || !Array.isArray(data.matches)) {
    throw new Error('Invalid Grype results: missing matches array')
  }
  return data as GrypeResults
}

export function computeStats(matches: EnrichedMatch[]): DashboardStats {
  const severityCounts = { ...EMPTY_SEVERITY_COUNTS }
  let fixableCount = 0
  let unfixableCount = 0
  let topEpss: { cve: string; epss: number } | null = null

  for (const match of matches) {
    severityCounts[match.vulnerability.severity] = (severityCounts[match.vulnerability.severity] || 0) + 1
    if (match.vulnerability.fix.state === 'fixed') fixableCount++
    else unfixableCount++
    const epssEntry = match.vulnerability.epss[0]
    if (epssEntry && (!topEpss || epssEntry.epss > topEpss.epss)) {
      topEpss = { cve: match.vulnerability.id, epss: epssEntry.epss }
    }
  }

  return { totalMatches: matches.length, severityCounts, fixableCount, unfixableCount, topEpss }
}

export function computeActions(
  matches: EnrichedMatch[],
  rootMap: Map<string, string>, // purl -> root purl
): RemediationAction[] {
  const groups = new Map<string, RemediationAction>()

  for (const match of matches) {
    const purl = match.artifact.purl
    const isFixed = match.vulnerability.fix.state === 'fixed'
    const suggestedVersion = match.matchDetails[0]?.fix?.suggestedVersion ?? null
    const fixVersion = isFixed ? (suggestedVersion ?? match.vulnerability.fix.versions[0] ?? null) : null

    // Find the root package this should roll up into
    const rootPurl = rootMap.get(purl) ?? purl
    const isTransitive = rootPurl !== purl

    // For the group key, use the root package info
    let rootName: string
    let rootVersion: string
    let rootFixVersion: string | null

    if (isTransitive) {
      // Find the root match to get its info
      const rootMatch = matches.find(m => m.artifact.purl === rootPurl)
      if (rootMatch) {
        rootName = rootMatch.artifact.name
        rootVersion = rootMatch.artifact.version
        rootFixVersion = rootMatch.vulnerability.fix.state === 'fixed'
          ? (rootMatch.matchDetails[0]?.fix?.suggestedVersion ?? rootMatch.vulnerability.fix.versions[0] ?? null)
          : null
      } else {
        // Root not in matches — treat as own action
        rootName = match.artifact.name
        rootVersion = match.artifact.version
        rootFixVersion = fixVersion
      }
    } else {
      rootName = match.artifact.name
      rootVersion = match.artifact.version
      rootFixVersion = fixVersion
    }

    const key = rootFixVersion
      ? `${rootName}@${rootVersion}->${rootFixVersion}`
      : `${rootName}@${rootVersion}->unfixed`

    if (!groups.has(key)) {
      groups.set(key, {
        packageName: rootName,
        currentVersion: rootVersion,
        fixVersion: rootFixVersion,
        artifactType: match.artifact.type,
        installMethod: match.packageContext.installMethod,
        matches: [],
        transitiveMatches: [],
        transitivePackages: [],
        severityCounts: { ...EMPTY_SEVERITY_COUNTS },
        totalRisk: 0,
        impactScore: 0,
      })
    }

    const action = groups.get(key)!
    if (isTransitive) {
      action.transitiveMatches.push(match)
      if (!action.transitivePackages.includes(match.artifact.name)) {
        action.transitivePackages.push(match.artifact.name)
      }
    } else {
      action.matches.push(match)
    }
    action.severityCounts[match.vulnerability.severity]++
    action.totalRisk += match.vulnerability.risk
  }

  for (const action of groups.values()) {
    action.impactScore = Object.entries(action.severityCounts).reduce(
      (sum, [sev, count]) => sum + SEVERITY_WEIGHT[sev as Severity] * count, 0
    )
  }

  return Array.from(groups.values()).sort((a, b) => b.impactScore - a.impactScore)
}
```

**Step 5: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/parser.test.ts`
Expected: PASS

**Step 6: Commit**

```bash
git add gowno/src/parser.ts gowno/src/parser.test.ts gowno/src/test-fixtures.ts
git commit -m "feat(gowno): add Grype parser with dependency-aware action grouping"
```

---

### Task 5: useGrypeData hook — dual file loading, cross-referencing, and exceptions

**Files:**
- Create: `gowno/src/hooks/useGrypeData.ts`
- Test: `gowno/src/hooks/useGrypeData.test.ts`

**Step 1: Write the test**

Create `gowno/src/hooks/useGrypeData.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useGrypeData } from './useGrypeData'
import { makeMatch, makeResults } from '../test-fixtures'
import type { SbomDocument } from '../types'

const minimalSbom: SbomDocument = {
  bomFormat: 'CycloneDX', specVersion: '1.6', metadata: {},
  components: [
    { 'bom-ref': 'ref1', type: 'library', name: 'test-pkg', version: '1.0.0', purl: 'pkg:pypi/test-pkg@1.0.0',
      properties: [{ name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' }] },
  ],
  dependencies: [],
}

describe('useGrypeData', () => {
  it('starts in empty state', () => {
    const { result } = renderHook(() => useGrypeData())
    expect(result.current.results).toBeNull()
    expect(result.current.enrichedMatches).toEqual([])
    expect(result.current.actions).toEqual([])
  })

  it('loads both files and enriches matches', () => {
    const { result } = renderHook(() => useGrypeData())
    const grypeJson = JSON.stringify(makeResults([makeMatch()]))
    const sbomJson = JSON.stringify(minimalSbom)

    act(() => result.current.loadData(grypeJson, sbomJson))

    expect(result.current.results).not.toBeNull()
    expect(result.current.enrichedMatches).toHaveLength(1)
    expect(result.current.enrichedMatches[0].packageContext.installMethod).toBe('pip/system')
    expect(result.current.stats!.totalMatches).toBe(1)
    expect(result.current.error).toBeNull()
  })

  it('sets error on invalid Grype JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => result.current.loadData('bad', JSON.stringify(minimalSbom)))
    expect(result.current.error).toBeTruthy()
  })

  it('sets error on invalid SBOM JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    const grypeJson = JSON.stringify(makeResults([makeMatch()]))
    act(() => result.current.loadData(grypeJson, 'bad'))
    expect(result.current.error).toBeTruthy()
  })

  it('manages exceptions: add, remove, import, export, isExcepted', () => {
    const { result } = renderHook(() => useGrypeData())

    act(() => result.current.addException({ id: 'CVE-1', reason: 'OK' }))
    expect(result.current.exceptions).toHaveLength(1)
    expect(result.current.isExcepted('CVE-1')).toBe(true)
    expect(result.current.isExcepted('CVE-2')).toBe(false)

    act(() => result.current.removeException('CVE-1'))
    expect(result.current.exceptions).toHaveLength(0)

    act(() => result.current.importExceptions(JSON.stringify([{ id: 'CVE-A', reason: 'test' }])))
    expect(result.current.exceptions).toHaveLength(1)

    const exported = result.current.exportExceptions()
    expect(JSON.parse(exported)).toHaveLength(1)
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useGrypeData.test.ts`

**Step 3: Write the hook**

Create `gowno/src/hooks/useGrypeData.ts`:
```ts
import { useState, useCallback, useMemo } from 'react'
import type { GrypeResults, SbomDocument, Exception, EnrichedMatch, RemediationAction, DashboardStats } from '../types'
import { parseGrypeResults, computeActions, computeStats } from '../parser'
import { parseSbom, buildDepGraph, enrichMatch, findRootPackage, type DepGraph } from '../sbom'

export function useGrypeData() {
  const [results, setResults] = useState<GrypeResults | null>(null)
  const [sbom, setSbom] = useState<SbomDocument | null>(null)
  const [depGraph, setDepGraph] = useState<DepGraph | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [exceptions, setExceptions] = useState<Exception[]>([])

  const loadData = useCallback((grypeJson: string, sbomJson: string) => {
    try {
      const parsedGrype = parseGrypeResults(grypeJson)
      const parsedSbom = parseSbom(sbomJson)
      const graph = buildDepGraph(parsedSbom)
      setResults(parsedGrype)
      setSbom(parsedSbom)
      setDepGraph(graph)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse files')
      setResults(null)
      setSbom(null)
      setDepGraph(null)
    }
  }, [])

  const enrichedMatches: EnrichedMatch[] = useMemo(() => {
    if (!results || !depGraph) return []
    return results.matches.map(m => enrichMatch(m, depGraph))
  }, [results, depGraph])

  const rootMap: Map<string, string> = useMemo(() => {
    if (!depGraph) return new Map()
    const vulnerablePurls = new Set(enrichedMatches.map(m => m.artifact.purl))
    const map = new Map<string, string>()
    for (const purl of vulnerablePurls) {
      map.set(purl, findRootPackage(purl, depGraph, vulnerablePurls))
    }
    return map
  }, [enrichedMatches, depGraph])

  const stats: DashboardStats | null = useMemo(
    () => enrichedMatches.length > 0 ? computeStats(enrichedMatches) : null,
    [enrichedMatches]
  )

  const actions: RemediationAction[] = useMemo(
    () => enrichedMatches.length > 0 ? computeActions(enrichedMatches, rootMap) : [],
    [enrichedMatches, rootMap]
  )

  const addException = useCallback((exc: Exception) => {
    setExceptions(prev => prev.some(e => e.id === exc.id) ? prev : [...prev, exc])
  }, [])

  const removeException = useCallback((id: string) => {
    setExceptions(prev => prev.filter(e => e.id !== id))
  }, [])

  const importExceptions = useCallback((jsonString: string) => {
    setExceptions(JSON.parse(jsonString) as Exception[])
  }, [])

  const exportExceptions = useCallback(() => JSON.stringify(exceptions, null, 2), [exceptions])

  const isExcepted = useCallback((id: string) => exceptions.some(e => e.id === id), [exceptions])

  return {
    results, sbom, error, stats, actions, enrichedMatches, exceptions,
    loadData, addException, removeException, importExceptions, exportExceptions, isExcepted,
  }
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useGrypeData.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/hooks/useGrypeData.ts gowno/src/hooks/useGrypeData.test.ts
git commit -m "feat(gowno): add useGrypeData hook with dual file loading and cross-ref"
```

---

### Task 6: useFilters hook — filter, sort, search

**Files:**
- Create: `gowno/src/hooks/useFilters.ts`
- Test: `gowno/src/hooks/useFilters.test.ts`

**Step 1: Write the test**

Create `gowno/src/hooks/useFilters.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useFilters } from './useFilters'
import { makeEnrichedMatch } from '../test-fixtures'

const testMatches = [
  makeEnrichedMatch({ id: 'CVE-1', severity: 'Critical', packageName: 'crypto', packageType: 'python', fixState: 'fixed', risk: 90, epss: 0.9 }),
  makeEnrichedMatch({ id: 'CVE-2', severity: 'High', packageName: 'requests', packageType: 'python', fixState: 'fixed', risk: 50, epss: 0.5 }),
  makeEnrichedMatch({ id: 'CVE-3', severity: 'Medium', packageName: 'stdlib', packageType: 'go-module', fixState: '', risk: 20, epss: 0.1 }),
  makeEnrichedMatch({ id: 'CVE-4', severity: 'Low', packageName: 'kernel', packageType: 'linux-kernel', fixState: '', risk: 5, epss: 0.01 }),
]

describe('useFilters', () => {
  it('returns all matches with no filters', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    expect(result.current.filtered).toHaveLength(4)
  })

  it('filters by severity', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSeverities(new Set(['Critical', 'High'])))
    expect(result.current.filtered).toHaveLength(2)
  })

  it('filters by fix state', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setFixFilter('unfixed'))
    expect(result.current.filtered).toHaveLength(2)
  })

  it('filters by package type', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setPackageTypes(new Set(['go-module'])))
    expect(result.current.filtered).toHaveLength(1)
  })

  it('searches by CVE ID or package name', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSearch('request'))
    expect(result.current.filtered).toHaveLength(1)
  })

  it('sorts by severity descending by default', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    const sevs = result.current.filtered.map(m => m.vulnerability.severity)
    expect(sevs).toEqual(['Critical', 'High', 'Medium', 'Low'])
  })

  it('sorts by EPSS', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSort('epss'))
    expect(result.current.filtered[0].vulnerability.epss[0].epss).toBe(0.9)
  })

  it('hides excepted matches', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set(['CVE-1', 'CVE-3'])))
    act(() => result.current.setHideExcepted(true))
    expect(result.current.filtered).toHaveLength(2)
  })

  it('combines multiple filters', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => {
      result.current.setSeverities(new Set(['Critical', 'High']))
      result.current.setFixFilter('fixed')
    })
    expect(result.current.filtered).toHaveLength(2)
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useFilters.test.ts`

**Step 3: Write the hook**

Create `gowno/src/hooks/useFilters.ts`:
```ts
import { useState, useMemo } from 'react'
import type { EnrichedMatch, Severity } from '../types'

export type SortField = 'severity' | 'id' | 'package' | 'risk' | 'epss' | 'fix'
export type FixFilter = 'all' | 'fixed' | 'unfixed'

const SEVERITY_ORDER: Record<string, number> = {
  Critical: 0, High: 1, Medium: 2, Low: 3, Negligible: 4, Unknown: 5,
}

export function useFilters(matches: EnrichedMatch[], exceptedIds: Set<string>) {
  const [severities, setSeverities] = useState<Set<Severity>>(new Set())
  const [fixFilter, setFixFilter] = useState<FixFilter>('all')
  const [packageTypes, setPackageTypes] = useState<Set<string>>(new Set())
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<SortField>('severity')
  const [sortAsc, setSortAsc] = useState(false)
  const [hideExcepted, setHideExcepted] = useState(false)

  const filtered = useMemo(() => {
    let result = [...matches]

    if (severities.size > 0)
      result = result.filter(m => severities.has(m.vulnerability.severity))
    if (fixFilter === 'fixed')
      result = result.filter(m => m.vulnerability.fix.state === 'fixed')
    else if (fixFilter === 'unfixed')
      result = result.filter(m => m.vulnerability.fix.state !== 'fixed')
    if (packageTypes.size > 0)
      result = result.filter(m => packageTypes.has(m.artifact.type))
    if (search) {
      const q = search.toLowerCase()
      result = result.filter(m =>
        m.vulnerability.id.toLowerCase().includes(q) || m.artifact.name.toLowerCase().includes(q))
    }
    if (hideExcepted)
      result = result.filter(m => !exceptedIds.has(m.vulnerability.id))

    result.sort((a, b) => {
      let cmp = 0
      switch (sort) {
        case 'severity':
          cmp = SEVERITY_ORDER[a.vulnerability.severity] - SEVERITY_ORDER[b.vulnerability.severity]
          if (cmp === 0) cmp = b.vulnerability.risk - a.vulnerability.risk
          break
        case 'id': cmp = a.vulnerability.id.localeCompare(b.vulnerability.id); break
        case 'package': cmp = a.artifact.name.localeCompare(b.artifact.name); break
        case 'risk': cmp = b.vulnerability.risk - a.vulnerability.risk; break
        case 'epss': cmp = (b.vulnerability.epss[0]?.epss ?? 0) - (a.vulnerability.epss[0]?.epss ?? 0); break
        case 'fix': cmp = (a.vulnerability.fix.state === 'fixed' ? 0 : 1) - (b.vulnerability.fix.state === 'fixed' ? 0 : 1); break
      }
      return sortAsc ? -cmp : cmp
    })
    return result
  }, [matches, severities, fixFilter, packageTypes, search, sort, sortAsc, hideExcepted, exceptedIds])

  return {
    filtered, severities, setSeverities, fixFilter, setFixFilter,
    packageTypes, setPackageTypes, search, setSearch,
    sort, setSort, sortAsc, setSortAsc, hideExcepted, setHideExcepted,
  }
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useFilters.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/hooks/useFilters.ts gowno/src/hooks/useFilters.test.ts
git commit -m "feat(gowno): add useFilters hook for filter/sort/search"
```

---

### Task 7: FileDropZone component (two files)

**Files:**
- Create: `gowno/src/components/FileDropZone.tsx`
- Test: `gowno/src/components/FileDropZone.test.tsx`

Drop zone that accepts two files, auto-detects which is Grype results and which is SBOM.

**Step 1: Write the test**

Create `gowno/src/components/FileDropZone.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FileDropZone } from './FileDropZone'

describe('FileDropZone', () => {
  it('renders drop zone with instructions for two files', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} />)
    expect(screen.getByText(/drop.*grype.*sbom/i)).toBeInTheDocument()
  })

  it('shows error message when provided', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} error="Bad JSON" />)
    expect(screen.getByText('Bad JSON')).toBeInTheDocument()
  })

  it('shows file status indicators', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} />)
    expect(screen.getByText(/grype results/i)).toBeInTheDocument()
    expect(screen.getByText(/cyclonedx sbom/i)).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FileDropZone.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/FileDropZone.tsx`:
```tsx
import { useCallback, useRef, useState } from 'react'

interface FileDropZoneProps {
  onFilesLoad: (grypeJson: string, sbomJson: string) => void
  error?: string | null
}

function detectFileType(content: string): 'grype' | 'sbom' | 'unknown' {
  try {
    const data = JSON.parse(content)
    if (data.bomFormat === 'CycloneDX') return 'sbom'
    if (Array.isArray(data.matches)) return 'grype'
  } catch { /* ignore */ }
  return 'unknown'
}

export function FileDropZone({ onFilesLoad, error }: FileDropZoneProps) {
  const [isDragOver, setIsDragOver] = useState(false)
  const [grypeContent, setGrypeContent] = useState<string | null>(null)
  const [sbomContent, setSbomContent] = useState<string | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const processFile = useCallback((content: string, grype: string | null, sbom: string | null) => {
    const type = detectFileType(content)
    let nextGrype = grype
    let nextSbom = sbom

    if (type === 'grype') nextGrype = content
    else if (type === 'sbom') nextSbom = content
    else {
      setFileError('Could not detect file type. Expected Grype results or CycloneDX SBOM.')
      return { grype: nextGrype, sbom: nextSbom }
    }
    setFileError(null)

    if (nextGrype && nextSbom) {
      onFilesLoad(nextGrype, nextSbom)
    }
    return { grype: nextGrype, sbom: nextSbom }
  }, [onFilesLoad])

  const handleFiles = useCallback((files: FileList) => {
    let currentGrype = grypeContent
    let currentSbom = sbomContent

    Array.from(files).forEach(file => {
      const reader = new FileReader()
      reader.onload = (e) => {
        const text = e.target?.result
        if (typeof text === 'string') {
          const result = processFile(text, currentGrype, currentSbom)
          currentGrype = result.grype
          currentSbom = result.sbom
          setGrypeContent(result.grype)
          setSbomContent(result.sbom)
        }
      }
      reader.readAsText(file)
    })
  }, [grypeContent, sbomContent, processFile])

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragOver(false)
    handleFiles(e.dataTransfer.files)
  }, [handleFiles])

  const handleInputChange = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) handleFiles(e.target.files)
  }, [handleFiles])

  return (
    <div className="flex min-h-screen items-center justify-center p-8">
      <div
        data-testid="drop-zone"
        onDrop={handleDrop}
        onDragOver={(e) => { e.preventDefault(); setIsDragOver(true) }}
        onDragLeave={() => setIsDragOver(false)}
        onClick={() => fileInputRef.current?.click()}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-16 transition-colors ${
          isDragOver ? 'border-blue-400 bg-blue-950/30' : 'border-gray-600 hover:border-gray-400'
        }`}
      >
        <svg className="mb-4 h-12 w-12 text-gray-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
        </svg>
        <p className="text-lg text-gray-300">Drop Grype results + SBOM files here</p>
        <p className="mt-1 text-sm text-gray-500">or click to browse (select both files)</p>

        <div className="mt-6 flex gap-6">
          <div className={`flex items-center gap-2 text-sm ${grypeContent ? 'text-green-400' : 'text-gray-500'}`}>
            <span>{grypeContent ? '\u2713' : '\u25CB'}</span> Grype results
          </div>
          <div className={`flex items-center gap-2 text-sm ${sbomContent ? 'text-green-400' : 'text-gray-500'}`}>
            <span>{sbomContent ? '\u2713' : '\u25CB'}</span> CycloneDX SBOM
          </div>
        </div>

        {(error || fileError) && <p className="mt-4 text-sm text-red-400">{error || fileError}</p>}
        <input ref={fileInputRef} type="file" accept=".json" multiple onChange={handleInputChange} className="hidden" />
      </div>
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FileDropZone.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/FileDropZone.tsx gowno/src/components/FileDropZone.test.tsx
git commit -m "feat(gowno): add FileDropZone for dual file input with auto-detection"
```

---

### Task 8: DashboardHeader component

**Files:**
- Create: `gowno/src/components/DashboardHeader.tsx`
- Test: `gowno/src/components/DashboardHeader.test.tsx`

**Step 1: Write the test**

Create `gowno/src/components/DashboardHeader.test.tsx`:
```tsx
import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { DashboardHeader } from './DashboardHeader'
import type { DashboardStats, GrypeResults } from '../types'

const stats: DashboardStats = {
  totalMatches: 433,
  severityCounts: { Critical: 6, High: 126, Medium: 281, Low: 20, Negligible: 0, Unknown: 0 },
  fixableCount: 275, unfixableCount: 158,
  topEpss: { cve: 'CVE-2023-0286', epss: 0.891 },
}

const results: GrypeResults = {
  matches: [],
  source: { type: 'file', target: '/' },
  distro: { name: 'amazonlinux', version: '2023' },
  descriptor: { name: 'grype', version: '0.109.0' },
}

describe('DashboardHeader', () => {
  it('renders severity badges with counts', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText('6')).toBeInTheDocument()
    expect(screen.getByText('126')).toBeInTheDocument()
    expect(screen.getByText('281')).toBeInTheDocument()
    expect(screen.getByText('20')).toBeInTheDocument()
  })

  it('renders fix coverage', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/275.*433/)).toBeInTheDocument()
  })

  it('renders top EPSS', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/CVE-2023-0286/)).toBeInTheDocument()
  })

  it('renders source info', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/amazonlinux/)).toBeInTheDocument()
    expect(screen.getByText(/grype.*0\.109/)).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/DashboardHeader.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/DashboardHeader.tsx`:
```tsx
import type { DashboardStats, GrypeResults } from '../types'

interface DashboardHeaderProps {
  stats: DashboardStats
  results: GrypeResults
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'bg-red-600', High: 'bg-orange-500', Medium: 'bg-yellow-500', Low: 'bg-blue-500',
}

export function DashboardHeader({ stats, results }: DashboardHeaderProps) {
  const fixPercent = stats.totalMatches > 0 ? Math.round((stats.fixableCount / stats.totalMatches) * 100) : 0

  return (
    <div className="border-b border-gray-800 bg-gray-900 px-6 py-4">
      <div className="flex flex-wrap items-center gap-6">
        <div className="flex items-center gap-2">
          {(['Critical', 'High', 'Medium', 'Low'] as const).map(sev => (
            <span key={sev} className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium text-white ${SEVERITY_COLORS[sev]}`}>
              {sev}
              <span className="rounded-full bg-black/20 px-1.5 py-0.5 text-xs">{stats.severityCounts[sev]}</span>
            </span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-sm text-gray-400">Fixable:</span>
          <span className="text-sm font-medium text-gray-200">{stats.fixableCount} of {stats.totalMatches} ({fixPercent}%)</span>
          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-gray-700">
            <div className="h-full rounded-full bg-green-500" style={{ width: `${fixPercent}%` }} />
          </div>
        </div>
        {stats.topEpss && (
          <div className="flex items-center gap-2">
            <span className="text-sm text-gray-400">Top EPSS:</span>
            <span className="text-sm font-medium text-gray-200">{stats.topEpss.cve} ({(stats.topEpss.epss * 100).toFixed(1)}%)</span>
          </div>
        )}
        <div className="ml-auto flex items-center gap-3 text-xs text-gray-500">
          <span>{results.distro.name} {results.distro.version}</span>
          <span>grype {results.descriptor.version}</span>
        </div>
      </div>
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/DashboardHeader.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/DashboardHeader.tsx gowno/src/components/DashboardHeader.test.tsx
git commit -m "feat(gowno): add DashboardHeader with severity badges and stats"
```

---

### Task 9: ViewToggle, FilterBar, AcceptRiskDialog components

Three small components bundled into one task.

**Files:**
- Create: `gowno/src/components/ViewToggle.tsx`
- Create: `gowno/src/components/FilterBar.tsx`
- Create: `gowno/src/components/AcceptRiskDialog.tsx`
- Test: `gowno/src/components/ViewToggle.test.tsx`
- Test: `gowno/src/components/FilterBar.test.tsx`
- Test: `gowno/src/components/AcceptRiskDialog.test.tsx`

**Step 1: Write all three tests**

Create `gowno/src/components/ViewToggle.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ViewToggle } from './ViewToggle'

describe('ViewToggle', () => {
  it('renders both view options', () => {
    render(<ViewToggle activeView="findings" onViewChange={vi.fn()} />)
    expect(screen.getByText('Findings')).toBeInTheDocument()
    expect(screen.getByText('Actions')).toBeInTheDocument()
  })

  it('highlights active view', () => {
    render(<ViewToggle activeView="findings" onViewChange={vi.fn()} />)
    expect(screen.getByText('Findings').className).toContain('bg-gray-700')
  })

  it('calls onViewChange when clicking inactive tab', () => {
    const onViewChange = vi.fn()
    render(<ViewToggle activeView="findings" onViewChange={onViewChange} />)
    fireEvent.click(screen.getByText('Actions'))
    expect(onViewChange).toHaveBeenCalledWith('actions')
  })
})
```

Create `gowno/src/components/FilterBar.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FilterBar } from './FilterBar'
import type { FixFilter } from '../hooks/useFilters'

describe('FilterBar', () => {
  const props = {
    severities: new Set<string>(), onSeveritiesChange: vi.fn(),
    fixFilter: 'all' as FixFilter, onFixFilterChange: vi.fn(),
    packageTypes: new Set<string>(), availablePackageTypes: ['python', 'go-module', 'linux-kernel'],
    onPackageTypesChange: vi.fn(), search: '', onSearchChange: vi.fn(),
    hideExcepted: false, onHideExceptedChange: vi.fn(), exceptionsCount: 0,
  }

  it('renders search input', () => {
    render(<FilterBar {...props} />)
    expect(screen.getByPlaceholderText(/search/i)).toBeInTheDocument()
  })

  it('renders severity checkboxes', () => {
    render(<FilterBar {...props} />)
    expect(screen.getByLabelText('Critical')).toBeInTheDocument()
    expect(screen.getByLabelText('High')).toBeInTheDocument()
  })

  it('calls onSearchChange on input', () => {
    render(<FilterBar {...props} />)
    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: 'CVE-2023' } })
    expect(props.onSearchChange).toHaveBeenCalledWith('CVE-2023')
  })
})
```

Create `gowno/src/components/AcceptRiskDialog.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { AcceptRiskDialog } from './AcceptRiskDialog'

describe('AcceptRiskDialog', () => {
  it('renders with CVE ID', () => {
    render(<AcceptRiskDialog cveId="CVE-2023-0001" onConfirm={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByText(/CVE-2023-0001/)).toBeInTheDocument()
  })

  it('disables confirm when reason is empty', () => {
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByText(/confirm/i)).toBeDisabled()
  })

  it('calls onConfirm with reason', () => {
    const onConfirm = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={onConfirm} onCancel={vi.fn()} />)
    fireEvent.change(screen.getByPlaceholderText(/reason/i), { target: { value: 'Not reachable' } })
    fireEvent.click(screen.getByText(/confirm/i))
    expect(onConfirm).toHaveBeenCalledWith('Not reachable', '')
  })

  it('calls onCancel', () => {
    const onCancel = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={vi.fn()} onCancel={onCancel} />)
    fireEvent.click(screen.getByText(/cancel/i))
    expect(onCancel).toHaveBeenCalled()
  })
})
```

**Step 2: Run tests to verify they fail**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ViewToggle.test.tsx src/components/FilterBar.test.tsx src/components/AcceptRiskDialog.test.tsx`

**Step 3: Write all three components**

Create `gowno/src/components/ViewToggle.tsx`:
```tsx
export type View = 'findings' | 'actions'

interface ViewToggleProps { activeView: View; onViewChange: (view: View) => void }

export function ViewToggle({ activeView, onViewChange }: ViewToggleProps) {
  return (
    <div className="flex gap-1 rounded-lg bg-gray-800 p-1">
      {(['findings', 'actions'] as const).map(view => (
        <button key={view} onClick={() => onViewChange(view)}
          className={`rounded-md px-4 py-1.5 text-sm font-medium transition-colors ${
            activeView === view ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-gray-200'}`}>
          {view === 'findings' ? 'Findings' : 'Actions'}
        </button>
      ))}
    </div>
  )
}
```

Create `gowno/src/components/FilterBar.tsx`:
```tsx
import type { Severity } from '../types'
import type { FixFilter } from '../hooks/useFilters'

interface FilterBarProps {
  severities: Set<string>; onSeveritiesChange: (s: Set<Severity>) => void
  fixFilter: FixFilter; onFixFilterChange: (f: FixFilter) => void
  packageTypes: Set<string>; availablePackageTypes: string[]; onPackageTypesChange: (t: Set<string>) => void
  search: string; onSearchChange: (s: string) => void
  hideExcepted: boolean; onHideExceptedChange: (h: boolean) => void; exceptionsCount: number
}

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low']
const SEV_COLORS: Record<string, string> = { Critical: 'accent-red-500', High: 'accent-orange-500', Medium: 'accent-yellow-500', Low: 'accent-blue-500' }

export function FilterBar({
  severities, onSeveritiesChange, fixFilter, onFixFilterChange,
  packageTypes, availablePackageTypes, onPackageTypesChange,
  search, onSearchChange, hideExcepted, onHideExceptedChange, exceptionsCount,
}: FilterBarProps) {
  const toggleSev = (sev: Severity) => {
    const next = new Set(severities) as Set<Severity>
    if (next.has(sev)) next.delete(sev); else next.add(sev)
    onSeveritiesChange(next)
  }
  const toggleType = (type: string) => {
    const next = new Set(packageTypes)
    if (next.has(type)) next.delete(type); else next.add(type)
    onPackageTypesChange(next)
  }

  return (
    <div className="flex flex-wrap items-center gap-4 border-b border-gray-800 bg-gray-900/50 px-6 py-3">
      <input type="text" placeholder="Search CVE or package..." value={search}
        onChange={e => onSearchChange(e.target.value)}
        className="rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none" />
      <div className="flex items-center gap-2">
        {SEVERITIES.map(sev => (
          <label key={sev} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input type="checkbox" checked={severities.has(sev)} onChange={() => toggleSev(sev)} className={`rounded ${SEV_COLORS[sev]}`} />
            {sev}
          </label>
        ))}
      </div>
      <div className="flex rounded-md bg-gray-800">
        {([['all', 'All'], ['fixed', 'Has Fix'], ['unfixed', 'No Fix']] as [FixFilter, string][]).map(([v, l]) => (
          <button key={v} onClick={() => onFixFilterChange(v)}
            className={`px-2.5 py-1 text-xs ${fixFilter === v ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-gray-200'}`}>{l}</button>
        ))}
      </div>
      <div className="flex items-center gap-2">
        {availablePackageTypes.map(type => (
          <label key={type} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input type="checkbox" checked={packageTypes.has(type)} onChange={() => toggleType(type)} className="rounded accent-gray-500" />
            {type}
          </label>
        ))}
      </div>
      {exceptionsCount > 0 && (
        <label className="ml-auto flex cursor-pointer items-center gap-1 text-xs text-gray-400">
          <input type="checkbox" checked={hideExcepted} onChange={e => onHideExceptedChange(e.target.checked)} className="rounded accent-gray-500" />
          Hide excepted ({exceptionsCount})
        </label>
      )}
    </div>
  )
}
```

Create `gowno/src/components/AcceptRiskDialog.tsx`:
```tsx
import { useState } from 'react'

interface AcceptRiskDialogProps {
  cveId: string; onConfirm: (reason: string, expires: string) => void; onCancel: () => void
}

export function AcceptRiskDialog({ cveId, onConfirm, onCancel }: AcceptRiskDialogProps) {
  const [reason, setReason] = useState('')
  const [expires, setExpires] = useState('')

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div className="w-full max-w-md rounded-lg border border-gray-700 bg-gray-900 p-6">
        <h3 className="mb-1 text-sm font-semibold text-gray-200">Accept Risk</h3>
        <p className="mb-4 font-mono text-xs text-gray-400">{cveId}</p>
        <label className="mb-1 block text-xs text-gray-500">Reason (required)</label>
        <textarea placeholder="Reason for accepting risk..." value={reason} onChange={e => setReason(e.target.value)}
          className="mb-3 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none" rows={2} />
        <label className="mb-1 block text-xs text-gray-500">Expiry date (optional)</label>
        <input type="date" value={expires} onChange={e => setExpires(e.target.value)}
          className="mb-4 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 focus:border-blue-500 focus:outline-none" />
        <div className="flex justify-end gap-2">
          <button onClick={onCancel} className="rounded px-3 py-1.5 text-xs text-gray-400 hover:text-gray-200">Cancel</button>
          <button onClick={() => onConfirm(reason, expires)} disabled={!reason.trim()}
            className="rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50">Confirm</button>
        </div>
      </div>
    </div>
  )
}
```

**Step 4: Run tests to verify they pass**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ViewToggle.test.tsx src/components/FilterBar.test.tsx src/components/AcceptRiskDialog.test.tsx`
Expected: PASS — all tests

**Step 5: Commit**

```bash
git add gowno/src/components/ViewToggle.tsx gowno/src/components/ViewToggle.test.tsx \
  gowno/src/components/FilterBar.tsx gowno/src/components/FilterBar.test.tsx \
  gowno/src/components/AcceptRiskDialog.tsx gowno/src/components/AcceptRiskDialog.test.tsx
git commit -m "feat(gowno): add ViewToggle, FilterBar, and AcceptRiskDialog components"
```

---

### Task 10: FindingDetail component (with SBOM context)

**Files:**
- Create: `gowno/src/components/FindingDetail.tsx`
- Test: `gowno/src/components/FindingDetail.test.tsx`

Expanded detail panel with SBOM-enriched "required by" and "disk location" sections.

**Step 1: Write the test**

Create `gowno/src/components/FindingDetail.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingDetail } from './FindingDetail'
import { makeEnrichedMatch } from '../test-fixtures'

describe('FindingDetail', () => {
  it('renders description', () => {
    const match = makeEnrichedMatch({ description: 'A buffer overflow vulnerability' })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('A buffer overflow vulnerability')).toBeInTheDocument()
  })

  it('renders CVSS breakdown', () => {
    const match = makeEnrichedMatch()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/Base Score/i)).toBeInTheDocument()
    expect(screen.getByText('9.8')).toBeInTheDocument()
  })

  it('renders "Required by" from SBOM context', () => {
    const match = makeEnrichedMatch({}, { dependedOnBy: ['requests', 'awscli'] })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/Required by/i)).toBeInTheDocument()
    expect(screen.getByText(/requests/)).toBeInTheDocument()
    expect(screen.getByText(/awscli/)).toBeInTheDocument()
  })

  it('renders disk location from SBOM context', () => {
    const match = makeEnrichedMatch({}, { locations: ['usr/lib64/python3.9/site-packages/crypto'] })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/usr\/lib64\/python3\.9/)).toBeInTheDocument()
  })

  it('renders Accept Risk button when not excepted', () => {
    const match = makeEnrichedMatch({ id: 'CVE-1234' })
    const onAcceptRisk = vi.fn()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={onAcceptRisk} />)
    fireEvent.click(screen.getByText('Accept Risk'))
    expect(onAcceptRisk).toHaveBeenCalledWith('CVE-1234')
  })

  it('hides Accept Risk button when excepted', () => {
    render(<FindingDetail match={makeEnrichedMatch()} isExcepted={true} onAcceptRisk={vi.fn()} />)
    expect(screen.queryByText('Accept Risk')).not.toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingDetail.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/FindingDetail.tsx`:
```tsx
import type { EnrichedMatch } from '../types'

interface FindingDetailProps {
  match: EnrichedMatch
  isExcepted: boolean
  onAcceptRisk: (id: string) => void
}

export function FindingDetail({ match, isExcepted, onAcceptRisk }: FindingDetailProps) {
  const v = match.vulnerability
  const ctx = match.packageContext
  const cvss = v.cvss[0]

  return (
    <div className="space-y-4 py-4">
      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Description</h4>
        <p className="text-sm text-gray-300">{v.description}</p>
      </div>

      {cvss && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">CVSS {cvss.version}</h4>
          <div className="flex gap-6 text-sm">
            <div><span className="text-gray-500">Base Score: </span><span className="font-medium text-gray-200">{cvss.metrics.baseScore}</span></div>
            <div><span className="text-gray-500">Exploitability: </span><span className="text-gray-200">{cvss.metrics.exploitabilityScore}</span></div>
            <div><span className="text-gray-500">Impact: </span><span className="text-gray-200">{cvss.metrics.impactScore}</span></div>
          </div>
          <p className="mt-1 font-mono text-xs text-gray-500">{cvss.vector}</p>
        </div>
      )}

      {ctx.dependedOnBy.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Required by</h4>
          <div className="flex flex-wrap gap-2">
            {ctx.dependedOnBy.map(name => (
              <span key={name} className="rounded bg-gray-800 px-2 py-1 font-mono text-xs text-gray-300">{name}</span>
            ))}
          </div>
        </div>
      )}

      {ctx.locations.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Disk Location</h4>
          {ctx.locations.map(loc => (
            <p key={loc} className="font-mono text-xs text-gray-400">{loc}</p>
          ))}
        </div>
      )}

      {match.relatedVulnerabilities.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Related Vulnerabilities</h4>
          <div className="flex flex-wrap gap-2">
            {match.relatedVulnerabilities.map(rv => (
              <span key={rv.id} className="rounded bg-gray-800 px-2 py-1 font-mono text-xs text-gray-300">{rv.id}</span>
            ))}
          </div>
        </div>
      )}

      {v.urls.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">References</h4>
          <ul className="space-y-0.5">
            {v.urls.slice(0, 5).map(url => (
              <li key={url}><a href={url} target="_blank" rel="noopener noreferrer" className="text-xs text-blue-400 hover:underline">{url}</a></li>
            ))}
            {v.urls.length > 5 && <li className="text-xs text-gray-500">+{v.urls.length - 5} more</li>}
          </ul>
        </div>
      )}

      {!isExcepted && (
        <button onClick={(e) => { e.stopPropagation(); onAcceptRisk(v.id) }}
          className="rounded bg-gray-700 px-3 py-1.5 text-xs font-medium text-gray-300 hover:bg-gray-600">Accept Risk</button>
      )}
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingDetail.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/FindingDetail.tsx gowno/src/components/FindingDetail.test.tsx
git commit -m "feat(gowno): add FindingDetail with SBOM context (required by, disk location)"
```

---

### Task 11: FindingsTable component

**Files:**
- Create: `gowno/src/components/FindingsTable.tsx`
- Test: `gowno/src/components/FindingsTable.test.tsx`

**Step 1: Write the test**

Create `gowno/src/components/FindingsTable.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingsTable } from './FindingsTable'
import { makeEnrichedMatch } from '../test-fixtures'

const matches = [
  makeEnrichedMatch({ id: 'CVE-2023-0001', severity: 'Critical', packageName: 'cryptography',
    packageVersion: '36.0.1', fixVersion: '39.0.1', risk: 66.37, epss: 0.89 },
    { installMethod: 'pip/system' }),
  makeEnrichedMatch({ id: 'CVE-2023-0002', severity: 'Medium', packageName: 'requests',
    packageVersion: '2.25.1', fixState: '', risk: 10.5, epss: 0.05 },
    { installMethod: 'pip/system' }),
]

describe('FindingsTable', () => {
  it('renders column headers including Installed via', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('Severity')).toBeInTheDocument()
    expect(screen.getByText('Installed via')).toBeInTheDocument()
    expect(screen.getByText('EPSS')).toBeInTheDocument()
  })

  it('renders match rows with install method', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getAllByText('pip/system')).toHaveLength(2)
  })

  it('expands row detail on click', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    fireEvent.click(screen.getByText('CVE-2023-0001'))
    expect(screen.getByText(/Test vulnerability/)).toBeInTheDocument()
  })

  it('shows Risk Accepted badge for excepted CVEs', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set(['CVE-2023-0001'])} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('Risk Accepted')).toBeInTheDocument()
  })

  it('calls onSortChange on header click', () => {
    const onSortChange = vi.fn()
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={onSortChange} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    fireEvent.click(screen.getByText('Risk'))
    expect(onSortChange).toHaveBeenCalledWith('risk')
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingsTable.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/FindingsTable.tsx`:
```tsx
import { useState } from 'react'
import type { EnrichedMatch } from '../types'
import type { SortField } from '../hooks/useFilters'
import { FindingDetail } from './FindingDetail'

interface FindingsTableProps {
  matches: EnrichedMatch[]
  sort: SortField; sortAsc: boolean
  onSortChange: (field: SortField) => void
  exceptedIds: Set<string>
  onAcceptRisk: (id: string) => void
}

const SEV_COLORS: Record<string, string> = {
  Critical: 'text-red-400', High: 'text-orange-400', Medium: 'text-yellow-400',
  Low: 'text-blue-400', Negligible: 'text-gray-400', Unknown: 'text-gray-500',
}

export function FindingsTable({ matches, sort, sortAsc, onSortChange, exceptedIds, onAcceptRisk }: FindingsTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const toggle = (id: string) => setExpandedId(prev => prev === id ? null : id)
  const indicator = (field: SortField) => sort === field ? (sortAsc ? ' \u2191' : ' \u2193') : ''

  const sortableHeader = (label: string, field: SortField, align = 'text-left') => (
    <th key={field} className={`cursor-pointer px-4 py-3 hover:text-gray-200 ${align}`}
      onClick={() => onSortChange(field)}>{label}{indicator(field)}</th>
  )

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-gray-700 text-xs uppercase text-gray-400">
          <tr>
            {sortableHeader('Severity', 'severity')}
            {sortableHeader('CVE ID', 'id')}
            {sortableHeader('Package', 'package')}
            <th className="px-4 py-3">Version</th>
            <th className="px-4 py-3">Type</th>
            <th className="px-4 py-3">Installed via</th>
            {sortableHeader('Fix', 'fix', 'text-right')}
            {sortableHeader('Risk', 'risk', 'text-right')}
            {sortableHeader('EPSS', 'epss', 'text-right')}
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-800">
          {matches.map(match => {
            const v = match.vulnerability
            const a = match.artifact
            const isExcepted = exceptedIds.has(v.id)
            const isExpanded = expandedId === v.id
            const fixDisplay = v.fix.state === 'fixed' ? (v.fix.versions[0] ?? 'Yes') : 'No fix'
            return (
              <Fragment key={`${v.id}-${a.name}`}>
                <tr className={`cursor-pointer transition-colors hover:bg-gray-800/50 ${isExcepted ? 'opacity-50' : ''}`}
                  onClick={() => toggle(v.id)}>
                  <td className={`px-4 py-3 font-medium ${SEV_COLORS[v.severity]}`}>{v.severity}</td>
                  <td className="px-4 py-3 font-mono text-xs">
                    {v.id}
                    {isExcepted && <span className="ml-2 rounded bg-gray-700 px-1.5 py-0.5 text-xs text-gray-400">Risk Accepted</span>}
                  </td>
                  <td className="px-4 py-3">{a.name}</td>
                  <td className="px-4 py-3 text-gray-400">{a.version}</td>
                  <td className="px-4 py-3 text-gray-400">{a.type}</td>
                  <td className="px-4 py-3 text-gray-400">{match.packageContext.installMethod}</td>
                  <td className={`px-4 py-3 text-right ${v.fix.state === 'fixed' ? 'text-green-400' : 'text-gray-500'}`}>{fixDisplay}</td>
                  <td className="px-4 py-3 text-right font-mono text-xs">{v.risk.toFixed(1)}</td>
                  <td className="px-4 py-3 text-right font-mono text-xs">
                    {v.epss[0] ? (v.epss[0].epss * 100).toFixed(1) + '%' : '-'}
                  </td>
                </tr>
                {isExpanded && (
                  <tr><td colSpan={9} className="bg-gray-900 px-4 py-0">
                    <FindingDetail match={match} isExcepted={isExcepted} onAcceptRisk={onAcceptRisk} />
                  </td></tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      {matches.length === 0 && <div className="py-12 text-center text-gray-500">No matches found</div>}
    </div>
  )
}

// Need Fragment import
import { Fragment } from 'react'
```

Note: move the `Fragment` import to the top of the file when implementing.

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingsTable.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/FindingsTable.tsx gowno/src/components/FindingsTable.test.tsx
git commit -m "feat(gowno): add FindingsTable with Installed via column from SBOM"
```

---

### Task 12: ActionsView component (with transitive dep rollup)

**Files:**
- Create: `gowno/src/components/ActionsView.tsx`
- Test: `gowno/src/components/ActionsView.test.tsx`

**Step 1: Write the test**

Create `gowno/src/components/ActionsView.test.tsx`:
```tsx
import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ActionsView } from './ActionsView'
import type { RemediationAction, Severity } from '../types'
import { makeEnrichedMatch } from '../test-fixtures'

const empty: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 }

const actions: RemediationAction[] = [
  {
    packageName: 'requests', currentVersion: '2.25.1', fixVersion: '2.32.0',
    artifactType: 'python', installMethod: 'pip/system',
    matches: [makeEnrichedMatch({ id: 'CVE-R1', severity: 'Medium', packageName: 'requests' })],
    transitiveMatches: [
      makeEnrichedMatch({ id: 'CVE-U1', severity: 'High', packageName: 'urllib3' }),
      makeEnrichedMatch({ id: 'CVE-I1', severity: 'Medium', packageName: 'idna' }),
    ],
    transitivePackages: ['urllib3', 'idna'],
    severityCounts: { ...empty, High: 1, Medium: 2 },
    totalRisk: 90, impactScore: 7,
  },
  {
    packageName: 'linux-kernel', currentVersion: '6.12.68', fixVersion: null,
    artifactType: 'linux-kernel', installMethod: 'kernel',
    matches: [makeEnrichedMatch({ id: 'CVE-K1', severity: 'High', packageName: 'linux-kernel', fixState: '' })],
    transitiveMatches: [], transitivePackages: [],
    severityCounts: { ...empty, High: 1 },
    totalRisk: 20, impactScore: 3,
  },
]

describe('ActionsView', () => {
  it('renders fixable action cards', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/requests/)).toBeInTheDocument()
    expect(screen.getByText(/2\.25\.1/)).toBeInTheDocument()
    expect(screen.getByText(/2\.32\.0/)).toBeInTheDocument()
  })

  it('shows "Also fixes" for transitive deps', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/Also fixes.*urllib3.*idna/)).toBeInTheDocument()
  })

  it('shows install method badge', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText('pip/system')).toBeInTheDocument()
    expect(screen.getByText('kernel')).toBeInTheDocument()
  })

  it('separates unfixable actions', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/No Fix Available/i)).toBeInTheDocument()
    expect(screen.getByText(/linux-kernel/)).toBeInTheDocument()
  })

  it('expands to show CVE list grouped by package', () => {
    render(<ActionsView actions={actions} />)
    fireEvent.click(screen.getByText(/requests/))
    expect(screen.getByText('CVE-R1')).toBeInTheDocument()
    expect(screen.getByText('CVE-U1')).toBeInTheDocument()
    expect(screen.getByText('CVE-I1')).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ActionsView.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/ActionsView.tsx`:
```tsx
import { useState } from 'react'
import type { RemediationAction, EnrichedMatch, Severity } from '../types'

interface ActionsViewProps { actions: RemediationAction[] }

const SEV_COLORS: Record<string, string> = {
  Critical: 'text-red-400', High: 'text-orange-400', Medium: 'text-yellow-400', Low: 'text-blue-400',
}

export function ActionsView({ actions }: ActionsViewProps) {
  const fixable = actions.filter(a => a.fixVersion !== null)
  const unfixable = actions.filter(a => a.fixVersion === null)

  return (
    <div className="space-y-6 p-6">
      {fixable.length > 0 && (
        <div className="space-y-3">
          {fixable.map(a => <ActionCard key={`${a.packageName}-${a.fixVersion}`} action={a} />)}
        </div>
      )}
      {unfixable.length > 0 && (
        <div>
          <h3 className="mb-3 text-sm font-semibold uppercase text-gray-500">No Fix Available</h3>
          <div className="space-y-3">
            {unfixable.map(a => <ActionCard key={a.packageName} action={a} />)}
          </div>
        </div>
      )}
    </div>
  )
}

function ActionCard({ action }: { action: RemediationAction }) {
  const [expanded, setExpanded] = useState(false)
  const sevDisplay = (['Critical', 'High', 'Medium', 'Low'] as Severity[])
    .filter(s => action.severityCounts[s] > 0)
    .map(s => `${action.severityCounts[s]} ${s}`)
  const allMatches = [...action.matches, ...action.transitiveMatches]

  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900">
      <button className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-gray-800/50"
        onClick={() => setExpanded(!expanded)}>
        <div>
          <div className="flex items-center gap-3">
            <span className="font-medium text-gray-200">{action.packageName}</span>
            <span className="text-gray-500">
              {action.currentVersion}
              {action.fixVersion && <> → <span className="text-green-400">{action.fixVersion}</span></>}
            </span>
            <span className="rounded bg-gray-800 px-2 py-0.5 text-xs text-gray-400">{action.installMethod}</span>
          </div>
          {action.transitivePackages.length > 0 && (
            <p className="mt-1 text-xs text-gray-500">Also fixes: {action.transitivePackages.join(', ')}</p>
          )}
        </div>
        <div className="flex items-center gap-4">
          <div className="flex gap-2 text-xs">
            {sevDisplay.map(s => {
              const sev = s.split(' ')[1]
              return <span key={s} className={SEV_COLORS[sev]}>{s}</span>
            })}
          </div>
          <span className="text-xs text-gray-500">Risk: {action.totalRisk.toFixed(1)}</span>
          <span className="text-gray-500">{expanded ? '\u25B2' : '\u25BC'}</span>
        </div>
      </button>
      {expanded && (
        <div className="border-t border-gray-800 px-4 py-3">
          <CveTable matches={allMatches} />
        </div>
      )}
    </div>
  )
}

function CveTable({ matches }: { matches: EnrichedMatch[] }) {
  // Group by package name for display
  const groups = new Map<string, EnrichedMatch[]>()
  for (const m of matches) {
    const name = m.artifact.name
    if (!groups.has(name)) groups.set(name, [])
    groups.get(name)!.push(m)
  }

  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-gray-500">
          <th className="pb-1 text-left">CVE</th>
          <th className="pb-1 text-left">Package</th>
          <th className="pb-1 text-left">Severity</th>
          <th className="pb-1 text-right">Risk</th>
          <th className="pb-1 text-right">EPSS</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-gray-800/50">
        {Array.from(groups.entries()).map(([pkgName, pkgMatches]) =>
          pkgMatches.map(m => (
            <tr key={m.vulnerability.id}>
              <td className="py-1 font-mono">{m.vulnerability.id}</td>
              <td className="py-1 text-gray-400">{pkgName}</td>
              <td className={`py-1 ${SEV_COLORS[m.vulnerability.severity]}`}>{m.vulnerability.severity}</td>
              <td className="py-1 text-right">{m.vulnerability.risk.toFixed(1)}</td>
              <td className="py-1 text-right">
                {m.vulnerability.epss[0] ? (m.vulnerability.epss[0].epss * 100).toFixed(1) + '%' : '-'}
              </td>
            </tr>
          ))
        )}
      </tbody>
    </table>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ActionsView.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/ActionsView.tsx gowno/src/components/ActionsView.test.tsx
git commit -m "feat(gowno): add ActionsView with transitive dependency rollup"
```

---

### Task 13: ExceptionsPanel component

**Files:**
- Create: `gowno/src/components/ExceptionsPanel.tsx`
- Test: `gowno/src/components/ExceptionsPanel.test.tsx`

**Step 1: Write the test**

Create `gowno/src/components/ExceptionsPanel.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ExceptionsPanel } from './ExceptionsPanel'

const exceptions = [
  { id: 'CVE-2023-0001', reason: 'Not reachable' },
  { id: 'CVE-2023-0002', reason: 'Accepted risk', expires: '2026-06-01' },
]

describe('ExceptionsPanel', () => {
  it('renders exception list when open', () => {
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getByText('Not reachable')).toBeInTheDocument()
  })

  it('does not render when closed', () => {
    render(<ExceptionsPanel isOpen={false} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.queryByText('CVE-2023-0001')).not.toBeInTheDocument()
  })

  it('calls onRemove', () => {
    const onRemove = vi.fn()
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={onRemove} onImport={vi.fn()} onExport={vi.fn()} />)
    fireEvent.click(screen.getAllByText('Remove')[0])
    expect(onRemove).toHaveBeenCalledWith('CVE-2023-0001')
  })

  it('calls onExport', () => {
    const onExport = vi.fn()
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={onExport} />)
    fireEvent.click(screen.getByText(/Export/))
    expect(onExport).toHaveBeenCalled()
  })

  it('shows empty state', () => {
    render(<ExceptionsPanel isOpen={true} exceptions={[]}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.getByText(/no exceptions/i)).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ExceptionsPanel.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/ExceptionsPanel.tsx`:
```tsx
import { useRef } from 'react'
import type { Exception } from '../types'

interface ExceptionsPanelProps {
  isOpen: boolean; exceptions: Exception[]
  onClose: () => void; onRemove: (id: string) => void
  onImport: (json: string) => void; onExport: () => void
}

export function ExceptionsPanel({ isOpen, exceptions, onClose, onRemove, onImport, onExport }: ExceptionsPanelProps) {
  const fileInputRef = useRef<HTMLInputElement>(null)

  if (!isOpen) return null

  const handleImport = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (ev) => { if (typeof ev.target?.result === 'string') onImport(ev.target.result) }
    reader.readAsText(file)
  }

  return (
    <div className="fixed inset-y-0 right-0 z-50 flex w-96 flex-col border-l border-gray-800 bg-gray-900 shadow-xl">
      <div className="flex items-center justify-between border-b border-gray-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-gray-200">Exceptions ({exceptions.length})</h2>
        <button onClick={onClose} className="text-gray-500 hover:text-gray-300">&times;</button>
      </div>
      <div className="flex gap-2 border-b border-gray-800 px-4 py-2">
        <button onClick={() => fileInputRef.current?.click()}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">Import</button>
        <button onClick={onExport}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">Export</button>
        <input ref={fileInputRef} type="file" accept=".json" onChange={handleImport} className="hidden" />
      </div>
      <div className="flex-1 overflow-y-auto">
        {exceptions.length === 0 ? (
          <div className="py-8 text-center text-sm text-gray-500">No exceptions added</div>
        ) : (
          <div className="divide-y divide-gray-800">
            {exceptions.map(exc => (
              <div key={exc.id} className="px-4 py-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="font-mono text-xs text-gray-200">{exc.id}</span>
                    <p className="mt-0.5 text-xs text-gray-400">{exc.reason}</p>
                    {exc.expires && <p className="mt-0.5 text-xs text-gray-500">Expires: {exc.expires}</p>}
                  </div>
                  <button onClick={() => onRemove(exc.id)} className="text-xs text-red-400 hover:text-red-300">Remove</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ExceptionsPanel.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/ExceptionsPanel.tsx gowno/src/components/ExceptionsPanel.test.tsx
git commit -m "feat(gowno): add ExceptionsPanel with import/export"
```

---

### Task 14: Wire up App.tsx — integrate all components

**Files:**
- Modify: `gowno/src/App.tsx`
- Modify: `gowno/src/App.test.tsx`

**Step 1: Update the App test**

Replace `gowno/src/App.test.tsx`:
```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import App from './App'

describe('App', () => {
  it('shows file drop zone initially', () => {
    render(<App />)
    expect(screen.getByText(/drop.*grype.*sbom/i)).toBeInTheDocument()
  })

  it('shows both file status indicators', () => {
    render(<App />)
    expect(screen.getByText(/grype results/i)).toBeInTheDocument()
    expect(screen.getByText(/cyclonedx sbom/i)).toBeInTheDocument()
  })
})
```

**Step 2: Write the App component**

Replace `gowno/src/App.tsx`:
```tsx
import { useState, useMemo, useCallback } from 'react'
import { FileDropZone } from './components/FileDropZone'
import { DashboardHeader } from './components/DashboardHeader'
import { ViewToggle, type View } from './components/ViewToggle'
import { FilterBar } from './components/FilterBar'
import { FindingsTable } from './components/FindingsTable'
import { ActionsView } from './components/ActionsView'
import { ExceptionsPanel } from './components/ExceptionsPanel'
import { AcceptRiskDialog } from './components/AcceptRiskDialog'
import { useGrypeData } from './hooks/useGrypeData'
import { useFilters } from './hooks/useFilters'

function App() {
  const data = useGrypeData()
  const [activeView, setActiveView] = useState<View>('findings')
  const [exceptionsOpen, setExceptionsOpen] = useState(false)
  const [acceptRiskCve, setAcceptRiskCve] = useState<string | null>(null)

  const exceptedIds = useMemo(() => new Set(data.exceptions.map(e => e.id)), [data.exceptions])
  const filters = useFilters(data.enrichedMatches, exceptedIds)

  const availablePackageTypes = useMemo(() => {
    const types = new Set(data.enrichedMatches.map(m => m.artifact.type))
    return Array.from(types).sort()
  }, [data.enrichedMatches])

  const handleConfirmAcceptRisk = useCallback((reason: string, expires: string) => {
    if (acceptRiskCve) {
      data.addException({ id: acceptRiskCve, reason, ...(expires ? { expires } : {}) })
      setAcceptRiskCve(null)
    }
  }, [acceptRiskCve, data])

  const handleExport = useCallback(() => {
    const json = data.exportExceptions()
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = 'exceptions.json'; a.click()
    URL.revokeObjectURL(url)
  }, [data])

  if (!data.results) {
    return (
      <div className="min-h-screen bg-gray-950 text-gray-100">
        <FileDropZone onFilesLoad={data.loadData} error={data.error} />
      </div>
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-gray-950 text-gray-100">
      <DashboardHeader stats={data.stats!} results={data.results} />

      <div className="flex items-center justify-between border-b border-gray-800 px-6 py-2">
        <ViewToggle activeView={activeView} onViewChange={setActiveView} />
        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-500">{filters.filtered.length} findings</span>
          <button onClick={() => setExceptionsOpen(true)}
            className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">
            Exceptions ({data.exceptions.length})
          </button>
        </div>
      </div>

      {activeView === 'findings' && (
        <FilterBar severities={filters.severities} onSeveritiesChange={filters.setSeverities}
          fixFilter={filters.fixFilter} onFixFilterChange={filters.setFixFilter}
          packageTypes={filters.packageTypes} availablePackageTypes={availablePackageTypes}
          onPackageTypesChange={filters.setPackageTypes} search={filters.search}
          onSearchChange={filters.setSearch} hideExcepted={filters.hideExcepted}
          onHideExceptedChange={filters.setHideExcepted} exceptionsCount={data.exceptions.length} />
      )}

      <div className="flex-1">
        {activeView === 'findings' ? (
          <FindingsTable matches={filters.filtered} sort={filters.sort} sortAsc={filters.sortAsc}
            onSortChange={(field) => {
              if (filters.sort === field) filters.setSortAsc(!filters.sortAsc)
              else { filters.setSort(field); filters.setSortAsc(false) }
            }}
            exceptedIds={exceptedIds} onAcceptRisk={setAcceptRiskCve} />
        ) : (
          <ActionsView actions={data.actions} />
        )}
      </div>

      <ExceptionsPanel isOpen={exceptionsOpen} exceptions={data.exceptions}
        onClose={() => setExceptionsOpen(false)} onRemove={data.removeException}
        onImport={data.importExceptions} onExport={handleExport} />

      {acceptRiskCve && (
        <AcceptRiskDialog cveId={acceptRiskCve}
          onConfirm={handleConfirmAcceptRisk} onCancel={() => setAcceptRiskCve(null)} />
      )}
    </div>
  )
}

export default App
```

**Step 3: Run all tests**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: All tests pass

**Step 4: Commit**

```bash
git add gowno/src/App.tsx gowno/src/App.test.tsx
git commit -m "feat(gowno): wire up App with all components and SBOM integration"
```

---

### Task 15: Manual smoke test with real data

**Files:** None — verification task.

**Step 1: Start dev server**

Run: `cd /Users/alan/code/strata/gowno && npm run dev`

**Step 2: Smoke test checklist**

Open `http://localhost:5173` and verify:
1. Drop zone shows two file status indicators (Grype results, CycloneDX SBOM)
2. Drop both `grype-results.json` and `sbom.cdx.json` from project root
3. Dashboard header: 6 Critical, 126 High, 281 Medium, 20 Low
4. Fix coverage: 275 of 433 (63%)
5. Findings Table shows "Installed via" column (pip/system, Go binary, kernel)
6. Expand a row — see "Required by" and "Disk Location" sections
7. Switch to Actions view — verify `requests` action card shows "Also fixes: urllib3, idna"
8. Verify actions are sorted by impact (highest first)
9. Click "Accept Risk" — dialog appears with reason field
10. Check Exceptions panel — lists accepted CVE
11. Test filter by severity, fix state, search

**Step 3: Fix any issues found**

**Step 4: Commit fixes (if any)**

```bash
git add gowno/
git commit -m "fix(gowno): address smoke test findings"
```

---

### Task 16: Type check and production build

**Step 1: Run type check**

Run: `cd /Users/alan/code/strata/gowno && npx tsc --noEmit`
Expected: No errors

**Step 2: Run all tests**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: All pass

**Step 3: Run production build**

Run: `cd /Users/alan/code/strata/gowno && npm run build`
Expected: Successful build in `gowno/dist/`

**Step 4: Commit any cleanup**

```bash
git add gowno/
git commit -m "chore(gowno): final type check and build verification"
```
