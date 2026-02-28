# Gowno Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a client-side React SPA that visualizes Grype scan results with a findings table, remediation actions view, and interactive exceptions management.

**Architecture:** Fully client-side React 19 + TypeScript + Vite + Tailwind CSS. User drops a `grype-results.json` file, parser extracts typed data, two views (Findings Table / Actions View) share state via hooks. Exceptions stored in-memory, importable/exportable as JSON.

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
- Create: `gowno/tailwind.config.js`
- Create: `gowno/postcss.config.js`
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

Add to `gowno/vite.config.ts`:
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

### Task 2: TypeScript types for Grype JSON

**Files:**
- Create: `gowno/src/types.ts`
- Test: `gowno/src/types.test.ts`

The types model the Grype JSON schema. These are input types (what the JSON looks like) and derived types (what we compute from it).

**Step 1: Write the test**

Create `gowno/src/types.test.ts`:
```ts
import { describe, it, expect } from 'vitest'
import type {
  GrypeResults,
  GrypeMatch,
  Vulnerability,
  Artifact,
  Fix,
  CVSS,
  EPSS,
  CWE,
  MatchDetail,
  RelatedVulnerability,
  Exception,
  RemediationAction,
  DashboardStats,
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
        cvss: [{
          type: 'Primary',
          version: '3.1',
          vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H',
          metrics: { baseScore: 7.4, exploitabilityScore: 2.3, impactScore: 5.2 },
          source: 'nvd@nist.gov',
          vendorMetadata: {},
        }],
        epss: [{ cve: 'CVE-2023-0286', epss: 0.89, percentile: 0.99, date: '2026-02-27' }],
        cwes: [{ cve: 'CVE-2023-0286', cwe: 'CWE-843', source: 'nvd', type: 'Primary' }],
        fix: { versions: ['39.0.1'], state: 'fixed', available: [{ version: '39.0.1', date: '2026-02-12', kind: 'first-observed' }] },
        advisories: [],
        risk: 66.37,
      },
      relatedVulnerabilities: [],
      matchDetails: [{
        type: 'exact-direct-match',
        matcher: 'python-matcher',
        searchedBy: { language: 'python', namespace: 'github:language:python', package: { name: 'cryptography', version: '36.0.1' }, cpes: [] },
        found: { vulnerabilityID: 'CVE-2023-0286', versionConstraint: '>=0.8.1,<39.0.1 (python)' },
        fix: { suggestedVersion: '39.0.1' },
      }],
      artifact: {
        id: 'abc123',
        name: 'cryptography',
        version: '36.0.1',
        type: 'python',
        locations: [],
        language: 'python',
        licenses: [],
        cpes: [],
        purl: 'pkg:pypi/cryptography@36.0.1',
        upstreams: [],
      },
    }
    expect(match.vulnerability.id).toBe('CVE-2023-0286')
    expect(match.artifact.name).toBe('cryptography')
  })

  it('Exception satisfies shape', () => {
    const exc: Exception = {
      id: 'CVE-2023-0286',
      reason: 'Not reachable',
      expires: '2026-06-01',
    }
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
// Grype JSON input types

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
  type?: string
  source?: string
  version: string
  vector: string
  metrics: {
    baseScore: number
    exploitabilityScore: number
    impactScore: number
  }
  vendorMetadata?: Record<string, unknown>
}

export interface EPSS {
  cve: string
  epss: number
  percentile: number
  date: string
}

export interface CWE {
  cve: string
  cwe: string
  source: string
  type: string
}

export interface MatchDetail {
  type: string
  matcher: string
  searchedBy: {
    language?: string
    namespace: string
    package?: { name: string; version: string }
    cpes?: string[]
  }
  found: {
    vulnerabilityID: string
    versionConstraint: string
    cpes?: string[]
  }
  fix?: { suggestedVersion: string }
}

export interface RelatedVulnerability {
  id: string
  dataSource: string
  namespace: string
  severity: Severity
  urls: string[]
  description: string
  cvss: CVSS[]
  epss: EPSS[]
  cwes?: CWE[]
}

export interface Artifact {
  id: string
  name: string
  version: string
  type: string
  locations: { path: string }[]
  language: string
  licenses: string[]
  cpes: string[]
  purl: string
  upstreams: { name: string }[]
}

// Derived types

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
  matches: GrypeMatch[]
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
Expected: PASS — 2 tests

**Step 5: Commit**

```bash
git add gowno/src/types.ts gowno/src/types.test.ts
git commit -m "feat(gowno): add TypeScript types for Grype JSON schema"
```

---

### Task 3: Parser — parse, validate, and compute derived data

**Files:**
- Create: `gowno/src/parser.ts`
- Test: `gowno/src/parser.test.ts`
- Create: `gowno/src/test-fixtures.ts` (shared test data)

The parser takes raw JSON, validates it has the expected shape, computes `RemediationAction[]` and `DashboardStats`.

**Step 1: Create test fixtures**

Create `gowno/src/test-fixtures.ts` with a factory function that creates minimal valid `GrypeMatch` objects:

```ts
import type { GrypeMatch, GrypeResults, Severity } from './types'

export function makeMatch(overrides: {
  id?: string
  severity?: Severity
  packageName?: string
  packageVersion?: string
  packageType?: string
  language?: string
  fixState?: string
  fixVersion?: string
  risk?: number
  epss?: number
  description?: string
} = {}): GrypeMatch {
  const {
    id = 'CVE-2024-0001',
    severity = 'High',
    packageName = 'test-pkg',
    packageVersion = '1.0.0',
    packageType = 'python',
    language = 'python',
    fixState = 'fixed',
    fixVersion = '2.0.0',
    risk = 50.0,
    epss = 0.5,
    description = 'Test vulnerability',
  } = overrides

  return {
    vulnerability: {
      id,
      dataSource: `https://nvd.nist.gov/vuln/detail/${id}`,
      namespace: 'nvd:cpe',
      severity,
      urls: [],
      description,
      cvss: [{ version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', metrics: { baseScore: 9.8, exploitabilityScore: 3.9, impactScore: 5.9 } }],
      epss: [{ cve: id, epss, percentile: 0.95, date: '2026-02-27' }],
      cwes: [],
      fix: {
        versions: fixState === 'fixed' ? [fixVersion] : [],
        state: fixState,
        available: fixState === 'fixed' ? [{ version: fixVersion, date: '2026-01-01', kind: 'first-observed' }] : [],
      },
      advisories: [],
      risk,
    },
    relatedVulnerabilities: [],
    matchDetails: [{
      type: 'exact-direct-match',
      matcher: `${language}-matcher`,
      searchedBy: { language, namespace: `github:language:${language}`, package: { name: packageName, version: packageVersion }, cpes: [] },
      found: { vulnerabilityID: id, versionConstraint: `<${fixVersion} (${language})` },
      fix: fixState === 'fixed' ? { suggestedVersion: fixVersion } : undefined,
    }],
    artifact: {
      id: `${packageName}-${packageVersion}`,
      name: packageName,
      version: packageVersion,
      type: packageType,
      locations: [],
      language,
      licenses: [],
      cpes: [],
      purl: `pkg:${packageType}/${packageName}@${packageVersion}`,
      upstreams: [],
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
import { parseGrypeResults, computeActions, computeStats } from './parser'
import { makeMatch, makeResults } from './test-fixtures'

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
  it('computes severity counts', () => {
    const matches = [
      makeMatch({ id: 'CVE-1', severity: 'Critical' }),
      makeMatch({ id: 'CVE-2', severity: 'High' }),
      makeMatch({ id: 'CVE-3', severity: 'High' }),
      makeMatch({ id: 'CVE-4', severity: 'Medium', fixState: '' }),
    ]
    const stats = computeStats(matches)
    expect(stats.totalMatches).toBe(4)
    expect(stats.severityCounts.Critical).toBe(1)
    expect(stats.severityCounts.High).toBe(2)
    expect(stats.severityCounts.Medium).toBe(1)
    expect(stats.fixableCount).toBe(3)
    expect(stats.unfixableCount).toBe(1)
  })

  it('finds top EPSS', () => {
    const matches = [
      makeMatch({ id: 'CVE-1', epss: 0.3 }),
      makeMatch({ id: 'CVE-2', epss: 0.9 }),
      makeMatch({ id: 'CVE-3', epss: 0.1 }),
    ]
    const stats = computeStats(matches)
    expect(stats.topEpss).toEqual({ cve: 'CVE-2', epss: 0.9 })
  })

  it('handles empty matches', () => {
    const stats = computeStats([])
    expect(stats.totalMatches).toBe(0)
    expect(stats.topEpss).toBeNull()
  })
})

describe('computeActions', () => {
  it('groups fixable matches by package+fixVersion', () => {
    const matches = [
      makeMatch({ id: 'CVE-1', packageName: 'cryptography', packageVersion: '36.0.1', fixVersion: '39.0.1', severity: 'High', risk: 66 }),
      makeMatch({ id: 'CVE-2', packageName: 'cryptography', packageVersion: '36.0.1', fixVersion: '39.0.1', severity: 'Critical', risk: 80 }),
      makeMatch({ id: 'CVE-3', packageName: 'requests', packageVersion: '2.25.1', fixVersion: '2.32.0', severity: 'Medium', risk: 20 }),
    ]
    const actions = computeActions(matches)
    expect(actions).toHaveLength(2)

    const crypto = actions.find(a => a.packageName === 'cryptography')!
    expect(crypto.fixVersion).toBe('39.0.1')
    expect(crypto.matches).toHaveLength(2)
    expect(crypto.severityCounts.High).toBe(1)
    expect(crypto.severityCounts.Critical).toBe(1)
    expect(crypto.totalRisk).toBeCloseTo(146)
  })

  it('groups unfixable matches by package (null fixVersion)', () => {
    const matches = [
      makeMatch({ id: 'CVE-1', packageName: 'linux-kernel', fixState: '', severity: 'High' }),
      makeMatch({ id: 'CVE-2', packageName: 'linux-kernel', fixState: '', severity: 'Medium' }),
    ]
    const actions = computeActions(matches)
    expect(actions).toHaveLength(1)
    expect(actions[0].fixVersion).toBeNull()
    expect(actions[0].matches).toHaveLength(2)
  })

  it('sorts by impact score descending', () => {
    const matches = [
      makeMatch({ id: 'CVE-1', packageName: 'low-impact', fixVersion: '2.0.0', severity: 'Low', risk: 1 }),
      makeMatch({ id: 'CVE-2', packageName: 'high-impact', fixVersion: '3.0.0', severity: 'Critical', risk: 90 }),
      makeMatch({ id: 'CVE-3', packageName: 'high-impact', fixVersion: '3.0.0', severity: 'High', risk: 60 }),
    ]
    const actions = computeActions(matches)
    expect(actions[0].packageName).toBe('high-impact')
    expect(actions[1].packageName).toBe('low-impact')
  })
})
```

**Step 3: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/parser.test.ts`
Expected: FAIL — cannot find module `./parser`

**Step 4: Write the parser**

Create `gowno/src/parser.ts`:

```ts
import type { GrypeResults, GrypeMatch, Severity, RemediationAction, DashboardStats } from './types'

const SEVERITY_WEIGHT: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Negligible: 0,
  Unknown: 0,
}

const EMPTY_SEVERITY_COUNTS: Record<Severity, number> = {
  Critical: 0,
  High: 0,
  Medium: 0,
  Low: 0,
  Negligible: 0,
  Unknown: 0,
}

export function parseGrypeResults(jsonString: string): GrypeResults {
  const data = JSON.parse(jsonString)
  if (!data.matches || !Array.isArray(data.matches)) {
    throw new Error('Invalid Grype results: missing matches array')
  }
  return data as GrypeResults
}

export function computeStats(matches: GrypeMatch[]): DashboardStats {
  const severityCounts = { ...EMPTY_SEVERITY_COUNTS }
  let fixableCount = 0
  let unfixableCount = 0
  let topEpss: { cve: string; epss: number } | null = null

  for (const match of matches) {
    const sev = match.vulnerability.severity
    severityCounts[sev] = (severityCounts[sev] || 0) + 1

    if (match.vulnerability.fix.state === 'fixed') {
      fixableCount++
    } else {
      unfixableCount++
    }

    const epssEntry = match.vulnerability.epss[0]
    if (epssEntry && (!topEpss || epssEntry.epss > topEpss.epss)) {
      topEpss = { cve: match.vulnerability.id, epss: epssEntry.epss }
    }
  }

  return { totalMatches: matches.length, severityCounts, fixableCount, unfixableCount, topEpss }
}

export function computeActions(matches: GrypeMatch[]): RemediationAction[] {
  const groups = new Map<string, RemediationAction>()

  for (const match of matches) {
    const pkg = match.artifact.name
    const currentVersion = match.artifact.version
    const isFixed = match.vulnerability.fix.state === 'fixed'
    const suggestedVersion = match.matchDetails[0]?.fix?.suggestedVersion ?? null
    const fixVersion = isFixed ? (suggestedVersion ?? match.vulnerability.fix.versions[0] ?? null) : null

    const key = fixVersion ? `${pkg}@${currentVersion}->${fixVersion}` : `${pkg}@${currentVersion}->unfixed`

    if (!groups.has(key)) {
      groups.set(key, {
        packageName: pkg,
        currentVersion,
        fixVersion,
        artifactType: match.artifact.type,
        matches: [],
        severityCounts: { ...EMPTY_SEVERITY_COUNTS },
        totalRisk: 0,
        impactScore: 0,
      })
    }

    const action = groups.get(key)!
    action.matches.push(match)
    action.severityCounts[match.vulnerability.severity]++
    action.totalRisk += match.vulnerability.risk
  }

  // Compute impact scores
  for (const action of groups.values()) {
    action.impactScore = Object.entries(action.severityCounts).reduce(
      (sum, [sev, count]) => sum + SEVERITY_WEIGHT[sev as Severity] * count,
      0
    )
  }

  return Array.from(groups.values()).sort((a, b) => b.impactScore - a.impactScore)
}
```

**Step 5: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/parser.test.ts`
Expected: PASS — all tests

**Step 6: Commit**

```bash
git add gowno/src/parser.ts gowno/src/parser.test.ts gowno/src/test-fixtures.ts
git commit -m "feat(gowno): add parser with stats and remediation action grouping"
```

---

### Task 4: useGrypeData hook — file parsing + state management

**Files:**
- Create: `gowno/src/hooks/useGrypeData.ts`
- Test: `gowno/src/hooks/useGrypeData.test.ts`

This hook manages the app's core state: parsed results, computed actions, stats, and exceptions.

**Step 1: Write the test**

Create `gowno/src/hooks/useGrypeData.test.ts`:

```ts
import { describe, it, expect } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useGrypeData } from './useGrypeData'
import { makeMatch, makeResults } from '../test-fixtures'

describe('useGrypeData', () => {
  it('starts in empty state', () => {
    const { result } = renderHook(() => useGrypeData())
    expect(result.current.results).toBeNull()
    expect(result.current.stats).toBeNull()
    expect(result.current.actions).toEqual([])
    expect(result.current.exceptions).toEqual([])
  })

  it('loads data from JSON string', () => {
    const { result } = renderHook(() => useGrypeData())
    const json = JSON.stringify(makeResults([
      makeMatch({ id: 'CVE-1', severity: 'High' }),
      makeMatch({ id: 'CVE-2', severity: 'Critical' }),
    ]))

    act(() => result.current.loadData(json))

    expect(result.current.results).not.toBeNull()
    expect(result.current.results!.matches).toHaveLength(2)
    expect(result.current.stats!.totalMatches).toBe(2)
    expect(result.current.actions.length).toBeGreaterThan(0)
    expect(result.current.error).toBeNull()
  })

  it('sets error on invalid JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => result.current.loadData('not json'))
    expect(result.current.results).toBeNull()
    expect(result.current.error).toBeTruthy()
  })

  it('adds and removes exceptions', () => {
    const { result } = renderHook(() => useGrypeData())

    act(() => result.current.addException({ id: 'CVE-1', reason: 'Accepted' }))
    expect(result.current.exceptions).toHaveLength(1)
    expect(result.current.exceptions[0].id).toBe('CVE-1')

    act(() => result.current.removeException('CVE-1'))
    expect(result.current.exceptions).toHaveLength(0)
  })

  it('imports exceptions from JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    const json = JSON.stringify([
      { id: 'CVE-1', reason: 'OK' },
      { id: 'CVE-2', reason: 'Fine', expires: '2026-12-01' },
    ])

    act(() => result.current.importExceptions(json))
    expect(result.current.exceptions).toHaveLength(2)
  })

  it('exports exceptions as JSON string', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => {
      result.current.addException({ id: 'CVE-1', reason: 'Accepted' })
      result.current.addException({ id: 'CVE-2', reason: 'Deferred', expires: '2026-06-01' })
    })

    const exported = result.current.exportExceptions()
    const parsed = JSON.parse(exported)
    expect(parsed).toHaveLength(2)
    expect(parsed[0].id).toBe('CVE-1')
  })

  it('isExcepted returns true for excepted CVEs', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => result.current.addException({ id: 'CVE-1', reason: 'OK' }))
    expect(result.current.isExcepted('CVE-1')).toBe(true)
    expect(result.current.isExcepted('CVE-2')).toBe(false)
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useGrypeData.test.ts`
Expected: FAIL

**Step 3: Write the hook**

Create `gowno/src/hooks/useGrypeData.ts`:

```ts
import { useState, useCallback, useMemo } from 'react'
import type { GrypeResults, Exception, RemediationAction, DashboardStats } from '../types'
import { parseGrypeResults, computeActions, computeStats } from '../parser'

export function useGrypeData() {
  const [results, setResults] = useState<GrypeResults | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [exceptions, setExceptions] = useState<Exception[]>([])

  const loadData = useCallback((jsonString: string) => {
    try {
      const parsed = parseGrypeResults(jsonString)
      setResults(parsed)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse')
      setResults(null)
    }
  }, [])

  const stats: DashboardStats | null = useMemo(
    () => (results ? computeStats(results.matches) : null),
    [results]
  )

  const actions: RemediationAction[] = useMemo(
    () => (results ? computeActions(results.matches) : []),
    [results]
  )

  const addException = useCallback((exc: Exception) => {
    setExceptions(prev => {
      if (prev.some(e => e.id === exc.id)) return prev
      return [...prev, exc]
    })
  }, [])

  const removeException = useCallback((id: string) => {
    setExceptions(prev => prev.filter(e => e.id !== id))
  }, [])

  const importExceptions = useCallback((jsonString: string) => {
    const parsed = JSON.parse(jsonString) as Exception[]
    setExceptions(parsed)
  }, [])

  const exportExceptions = useCallback(() => {
    return JSON.stringify(exceptions, null, 2)
  }, [exceptions])

  const isExcepted = useCallback(
    (id: string) => exceptions.some(e => e.id === id),
    [exceptions]
  )

  return {
    results,
    error,
    stats,
    actions,
    exceptions,
    loadData,
    addException,
    removeException,
    importExceptions,
    exportExceptions,
    isExcepted,
  }
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/hooks/useGrypeData.test.ts`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/hooks/
git commit -m "feat(gowno): add useGrypeData hook for state management"
```

---

### Task 5: useFilters hook — filter, sort, and search

**Files:**
- Create: `gowno/src/hooks/useFilters.ts`
- Test: `gowno/src/hooks/useFilters.test.ts`

**Step 1: Write the test**

Create `gowno/src/hooks/useFilters.test.ts`:

```ts
import { describe, it, expect } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useFilters } from './useFilters'
import { makeMatch } from '../test-fixtures'

const testMatches = [
  makeMatch({ id: 'CVE-1', severity: 'Critical', packageName: 'crypto', packageType: 'python', fixState: 'fixed', risk: 90, epss: 0.9 }),
  makeMatch({ id: 'CVE-2', severity: 'High', packageName: 'requests', packageType: 'python', fixState: 'fixed', risk: 50, epss: 0.5 }),
  makeMatch({ id: 'CVE-3', severity: 'Medium', packageName: 'stdlib', packageType: 'go-module', fixState: '', risk: 20, epss: 0.1 }),
  makeMatch({ id: 'CVE-4', severity: 'Low', packageName: 'kernel', packageType: 'linux-kernel', fixState: '', risk: 5, epss: 0.01 }),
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
    expect(result.current.filtered.map(m => m.vulnerability.id)).toEqual(['CVE-1', 'CVE-2'])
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

  it('searches by CVE ID', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSearch('CVE-3'))
    expect(result.current.filtered).toHaveLength(1)
    expect(result.current.filtered[0].vulnerability.id).toBe('CVE-3')
  })

  it('searches by package name', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSearch('request'))
    expect(result.current.filtered).toHaveLength(1)
  })

  it('sorts by risk descending (default)', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    const risks = result.current.filtered.map(m => m.vulnerability.risk)
    expect(risks).toEqual([90, 50, 20, 5])
  })

  it('sorts by EPSS descending', () => {
    const { result } = renderHook(() => useFilters(testMatches, new Set()))
    act(() => result.current.setSort('epss'))
    const epssValues = result.current.filtered.map(m => m.vulnerability.epss[0]?.epss ?? 0)
    expect(epssValues).toEqual([0.9, 0.5, 0.1, 0.01])
  })

  it('hides excepted matches when hideExcepted is true', () => {
    const excepted = new Set(['CVE-1', 'CVE-3'])
    const { result } = renderHook(() => useFilters(testMatches, excepted))
    act(() => result.current.setHideExcepted(true))
    expect(result.current.filtered).toHaveLength(2)
    expect(result.current.filtered.map(m => m.vulnerability.id)).toEqual(['CVE-2', 'CVE-4'])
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
Expected: FAIL

**Step 3: Write the hook**

Create `gowno/src/hooks/useFilters.ts`:

```ts
import { useState, useMemo } from 'react'
import type { GrypeMatch, Severity } from '../types'

export type SortField = 'severity' | 'id' | 'package' | 'risk' | 'epss' | 'fix'
export type FixFilter = 'all' | 'fixed' | 'unfixed'

const SEVERITY_ORDER: Record<string, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Negligible: 4,
  Unknown: 5,
}

export function useFilters(matches: GrypeMatch[], exceptedIds: Set<string>) {
  const [severities, setSeverities] = useState<Set<Severity>>(new Set())
  const [fixFilter, setFixFilter] = useState<FixFilter>('all')
  const [packageTypes, setPackageTypes] = useState<Set<string>>(new Set())
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<SortField>('severity')
  const [sortAsc, setSortAsc] = useState(false)
  const [hideExcepted, setHideExcepted] = useState(false)

  const filtered = useMemo(() => {
    let result = [...matches]

    if (severities.size > 0) {
      result = result.filter(m => severities.has(m.vulnerability.severity))
    }

    if (fixFilter === 'fixed') {
      result = result.filter(m => m.vulnerability.fix.state === 'fixed')
    } else if (fixFilter === 'unfixed') {
      result = result.filter(m => m.vulnerability.fix.state !== 'fixed')
    }

    if (packageTypes.size > 0) {
      result = result.filter(m => packageTypes.has(m.artifact.type))
    }

    if (search) {
      const q = search.toLowerCase()
      result = result.filter(m =>
        m.vulnerability.id.toLowerCase().includes(q) ||
        m.artifact.name.toLowerCase().includes(q)
      )
    }

    if (hideExcepted) {
      result = result.filter(m => !exceptedIds.has(m.vulnerability.id))
    }

    result.sort((a, b) => {
      let cmp = 0
      switch (sort) {
        case 'severity':
          cmp = SEVERITY_ORDER[a.vulnerability.severity] - SEVERITY_ORDER[b.vulnerability.severity]
          if (cmp === 0) cmp = b.vulnerability.risk - a.vulnerability.risk
          break
        case 'id':
          cmp = a.vulnerability.id.localeCompare(b.vulnerability.id)
          break
        case 'package':
          cmp = a.artifact.name.localeCompare(b.artifact.name)
          break
        case 'risk':
          cmp = b.vulnerability.risk - a.vulnerability.risk
          break
        case 'epss':
          cmp = (b.vulnerability.epss[0]?.epss ?? 0) - (a.vulnerability.epss[0]?.epss ?? 0)
          break
        case 'fix':
          cmp = (a.vulnerability.fix.state === 'fixed' ? 0 : 1) - (b.vulnerability.fix.state === 'fixed' ? 0 : 1)
          break
      }
      return sortAsc ? -cmp : cmp
    })

    return result
  }, [matches, severities, fixFilter, packageTypes, search, sort, sortAsc, hideExcepted, exceptedIds])

  return {
    filtered,
    severities,
    setSeverities,
    fixFilter,
    setFixFilter,
    packageTypes,
    setPackageTypes,
    search,
    setSearch,
    sort,
    setSort,
    sortAsc,
    setSortAsc,
    hideExcepted,
    setHideExcepted,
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

### Task 6: FileDropZone component

**Files:**
- Create: `gowno/src/components/FileDropZone.tsx`
- Test: `gowno/src/components/FileDropZone.test.tsx`

The landing page component. Users either drag-and-drop a file or use a file picker.

**Step 1: Write the test**

Create `gowno/src/components/FileDropZone.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FileDropZone } from './FileDropZone'

describe('FileDropZone', () => {
  it('renders drop zone with instructions', () => {
    render(<FileDropZone onFileLoad={vi.fn()} />)
    expect(screen.getByText(/drop.*grype/i)).toBeInTheDocument()
  })

  it('calls onFileLoad with file contents on drop', async () => {
    const onFileLoad = vi.fn()
    render(<FileDropZone onFileLoad={onFileLoad} />)

    const dropZone = screen.getByTestId('drop-zone')
    const file = new File(['{"matches":[]}'], 'grype-results.json', { type: 'application/json' })

    // Mock FileReader
    const mockReadAsText = vi.fn()
    const mockFileReader = {
      readAsText: mockReadAsText,
      onload: null as ((e: ProgressEvent<FileReader>) => void) | null,
      result: '{"matches":[]}',
    }
    vi.spyOn(window, 'FileReader').mockImplementation(() => mockFileReader as unknown as FileReader)

    fireEvent.drop(dropZone, { dataTransfer: { files: [file] } })

    // Trigger the onload callback
    mockFileReader.onload!({ target: { result: '{"matches":[]}' } } as unknown as ProgressEvent<FileReader>)

    expect(onFileLoad).toHaveBeenCalledWith('{"matches":[]}')
  })

  it('shows error message when provided', () => {
    render(<FileDropZone onFileLoad={vi.fn()} error="Bad JSON" />)
    expect(screen.getByText('Bad JSON')).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FileDropZone.test.tsx`
Expected: FAIL

**Step 3: Write the component**

Create `gowno/src/components/FileDropZone.tsx`:

```tsx
import { useCallback, useRef, useState } from 'react'

interface FileDropZoneProps {
  onFileLoad: (content: string) => void
  error?: string | null
}

export function FileDropZone({ onFileLoad, error }: FileDropZoneProps) {
  const [isDragOver, setIsDragOver] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleFile = useCallback((file: File) => {
    const reader = new FileReader()
    reader.onload = (e) => {
      const text = e.target?.result
      if (typeof text === 'string') {
        onFileLoad(text)
      }
    }
    reader.readAsText(file)
  }, [onFileLoad])

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragOver(false)
    const file = e.dataTransfer.files[0]
    if (file) handleFile(file)
  }, [handleFile])

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragOver(true)
  }, [])

  const handleDragLeave = useCallback(() => {
    setIsDragOver(false)
  }, [])

  const handleInputChange = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) handleFile(file)
  }, [handleFile])

  return (
    <div className="flex min-h-screen items-center justify-center p-8">
      <div
        data-testid="drop-zone"
        onDrop={handleDrop}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onClick={() => fileInputRef.current?.click()}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-16 transition-colors ${
          isDragOver
            ? 'border-blue-400 bg-blue-950/30'
            : 'border-gray-600 hover:border-gray-400'
        }`}
      >
        <svg className="mb-4 h-12 w-12 text-gray-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
        </svg>
        <p className="text-lg text-gray-300">Drop a Grype results JSON file here</p>
        <p className="mt-1 text-sm text-gray-500">or click to browse</p>
        {error && <p className="mt-4 text-sm text-red-400">{error}</p>}
        <input
          ref={fileInputRef}
          type="file"
          accept=".json"
          onChange={handleInputChange}
          className="hidden"
        />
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
git commit -m "feat(gowno): add FileDropZone component"
```

---

### Task 7: DashboardHeader component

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
  fixableCount: 275,
  unfixableCount: 158,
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
    expect(screen.getByText('6')).toBeInTheDocument() // Critical
    expect(screen.getByText('126')).toBeInTheDocument() // High
    expect(screen.getByText('281')).toBeInTheDocument() // Medium
    expect(screen.getByText('20')).toBeInTheDocument() // Low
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
Expected: FAIL

**Step 3: Write the component**

Create `gowno/src/components/DashboardHeader.tsx`:

```tsx
import type { DashboardStats, GrypeResults } from '../types'

interface DashboardHeaderProps {
  stats: DashboardStats
  results: GrypeResults
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'bg-red-600',
  High: 'bg-orange-500',
  Medium: 'bg-yellow-500',
  Low: 'bg-blue-500',
}

export function DashboardHeader({ stats, results }: DashboardHeaderProps) {
  const fixPercent = stats.totalMatches > 0
    ? Math.round((stats.fixableCount / stats.totalMatches) * 100)
    : 0

  return (
    <div className="border-b border-gray-800 bg-gray-900 px-6 py-4">
      <div className="flex flex-wrap items-center gap-6">
        {/* Severity badges */}
        <div className="flex items-center gap-2">
          {(['Critical', 'High', 'Medium', 'Low'] as const).map(sev => (
            <span
              key={sev}
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium text-white ${SEVERITY_COLORS[sev]}`}
            >
              {sev}
              <span className="rounded-full bg-black/20 px-1.5 py-0.5 text-xs">
                {stats.severityCounts[sev]}
              </span>
            </span>
          ))}
        </div>

        {/* Fix coverage */}
        <div className="flex items-center gap-2">
          <span className="text-sm text-gray-400">Fixable:</span>
          <span className="text-sm font-medium text-gray-200">
            {stats.fixableCount} of {stats.totalMatches} ({fixPercent}%)
          </span>
          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-gray-700">
            <div
              className="h-full rounded-full bg-green-500"
              style={{ width: `${fixPercent}%` }}
            />
          </div>
        </div>

        {/* Top EPSS */}
        {stats.topEpss && (
          <div className="flex items-center gap-2">
            <span className="text-sm text-gray-400">Top EPSS:</span>
            <span className="text-sm font-medium text-gray-200">
              {stats.topEpss.cve} ({(stats.topEpss.epss * 100).toFixed(1)}%)
            </span>
          </div>
        )}

        {/* Source info */}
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

### Task 8: ViewToggle component

**Files:**
- Create: `gowno/src/components/ViewToggle.tsx`
- Test: `gowno/src/components/ViewToggle.test.tsx`

Simple tab switch between Findings and Actions views.

**Step 1: Write the test**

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
    const findingsBtn = screen.getByText('Findings')
    expect(findingsBtn.className).toContain('bg-gray-700')
  })

  it('calls onViewChange when clicking inactive tab', () => {
    const onViewChange = vi.fn()
    render(<ViewToggle activeView="findings" onViewChange={onViewChange} />)
    fireEvent.click(screen.getByText('Actions'))
    expect(onViewChange).toHaveBeenCalledWith('actions')
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ViewToggle.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/ViewToggle.tsx`:

```tsx
export type View = 'findings' | 'actions'

interface ViewToggleProps {
  activeView: View
  onViewChange: (view: View) => void
}

export function ViewToggle({ activeView, onViewChange }: ViewToggleProps) {
  return (
    <div className="flex gap-1 rounded-lg bg-gray-800 p-1">
      {(['findings', 'actions'] as const).map(view => (
        <button
          key={view}
          onClick={() => onViewChange(view)}
          className={`rounded-md px-4 py-1.5 text-sm font-medium transition-colors ${
            activeView === view
              ? 'bg-gray-700 text-white'
              : 'text-gray-400 hover:text-gray-200'
          }`}
        >
          {view === 'findings' ? 'Findings' : 'Actions'}
        </button>
      ))}
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ViewToggle.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/ViewToggle.tsx gowno/src/components/ViewToggle.test.tsx
git commit -m "feat(gowno): add ViewToggle component"
```

---

### Task 9: FindingsTable component

**Files:**
- Create: `gowno/src/components/FindingsTable.tsx`
- Test: `gowno/src/components/FindingsTable.test.tsx`

The main table view. Renders filtered/sorted matches with clickable rows for expansion.

**Step 1: Write the test**

Create `gowno/src/components/FindingsTable.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingsTable } from './FindingsTable'
import { makeMatch } from '../test-fixtures'
import type { SortField } from '../hooks/useFilters'

const matches = [
  makeMatch({ id: 'CVE-2023-0001', severity: 'Critical', packageName: 'cryptography', packageVersion: '36.0.1', fixVersion: '39.0.1', risk: 66.37, epss: 0.89 }),
  makeMatch({ id: 'CVE-2023-0002', severity: 'Medium', packageName: 'requests', packageVersion: '2.25.1', fixState: '', risk: 10.5, epss: 0.05 }),
]

describe('FindingsTable', () => {
  it('renders column headers', () => {
    render(
      <FindingsTable
        matches={matches}
        sort="severity"
        sortAsc={false}
        onSortChange={vi.fn()}
        exceptedIds={new Set()}
        onAcceptRisk={vi.fn()}
      />
    )
    expect(screen.getByText('Severity')).toBeInTheDocument()
    expect(screen.getByText('CVE ID')).toBeInTheDocument()
    expect(screen.getByText('Package')).toBeInTheDocument()
    expect(screen.getByText('Fix')).toBeInTheDocument()
    expect(screen.getByText('Risk')).toBeInTheDocument()
    expect(screen.getByText('EPSS')).toBeInTheDocument()
  })

  it('renders match rows', () => {
    render(
      <FindingsTable
        matches={matches}
        sort="severity"
        sortAsc={false}
        onSortChange={vi.fn()}
        exceptedIds={new Set()}
        onAcceptRisk={vi.fn()}
      />
    )
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getByText('cryptography')).toBeInTheDocument()
    expect(screen.getByText('CVE-2023-0002')).toBeInTheDocument()
  })

  it('expands row detail on click', () => {
    render(
      <FindingsTable
        matches={matches}
        sort="severity"
        sortAsc={false}
        onSortChange={vi.fn()}
        exceptedIds={new Set()}
        onAcceptRisk={vi.fn()}
      />
    )
    fireEvent.click(screen.getByText('CVE-2023-0001'))
    // Detail panel should show description
    expect(screen.getByText(/Test vulnerability/)).toBeInTheDocument()
  })

  it('shows "Risk Accepted" badge for excepted CVEs', () => {
    render(
      <FindingsTable
        matches={matches}
        sort="severity"
        sortAsc={false}
        onSortChange={vi.fn()}
        exceptedIds={new Set(['CVE-2023-0001'])}
        onAcceptRisk={vi.fn()}
      />
    )
    expect(screen.getByText('Risk Accepted')).toBeInTheDocument()
  })

  it('calls onSortChange when clicking sortable header', () => {
    const onSortChange = vi.fn()
    render(
      <FindingsTable
        matches={matches}
        sort="severity"
        sortAsc={false}
        onSortChange={onSortChange}
        exceptedIds={new Set()}
        onAcceptRisk={vi.fn()}
      />
    )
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
import type { GrypeMatch } from '../types'
import type { SortField } from '../hooks/useFilters'
import { FindingDetail } from './FindingDetail'

interface FindingsTableProps {
  matches: GrypeMatch[]
  sort: SortField
  sortAsc: boolean
  onSortChange: (field: SortField) => void
  exceptedIds: Set<string>
  onAcceptRisk: (id: string) => void
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-yellow-400',
  Low: 'text-blue-400',
  Negligible: 'text-gray-400',
  Unknown: 'text-gray-500',
}

const SORTABLE_COLUMNS: { label: string; field: SortField }[] = [
  { label: 'Severity', field: 'severity' },
  { label: 'CVE ID', field: 'id' },
  { label: 'Package', field: 'package' },
]

const NON_SORTABLE = ['Version', 'Type']

const SORTABLE_RIGHT: { label: string; field: SortField }[] = [
  { label: 'Fix', field: 'fix' },
  { label: 'Risk', field: 'risk' },
  { label: 'EPSS', field: 'epss' },
]

export function FindingsTable({ matches, sort, sortAsc, onSortChange, exceptedIds, onAcceptRisk }: FindingsTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const toggleExpand = (id: string) => {
    setExpandedId(prev => (prev === id ? null : id))
  }

  const sortIndicator = (field: SortField) => {
    if (sort !== field) return null
    return sortAsc ? ' \u2191' : ' \u2193'
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-gray-700 text-xs uppercase text-gray-400">
          <tr>
            {SORTABLE_COLUMNS.map(col => (
              <th
                key={col.field}
                className="cursor-pointer px-4 py-3 hover:text-gray-200"
                onClick={() => onSortChange(col.field)}
              >
                {col.label}{sortIndicator(col.field)}
              </th>
            ))}
            {NON_SORTABLE.map(label => (
              <th key={label} className="px-4 py-3">{label}</th>
            ))}
            {SORTABLE_RIGHT.map(col => (
              <th
                key={col.field}
                className="cursor-pointer px-4 py-3 text-right hover:text-gray-200"
                onClick={() => onSortChange(col.field)}
              >
                {col.label}{sortIndicator(col.field)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-800">
          {matches.map(match => {
            const isExcepted = exceptedIds.has(match.vulnerability.id)
            const isExpanded = expandedId === match.vulnerability.id
            return (
              <FindingRow
                key={`${match.vulnerability.id}-${match.artifact.name}`}
                match={match}
                isExcepted={isExcepted}
                isExpanded={isExpanded}
                onToggle={() => toggleExpand(match.vulnerability.id)}
                onAcceptRisk={onAcceptRisk}
              />
            )
          })}
        </tbody>
      </table>
      {matches.length === 0 && (
        <div className="py-12 text-center text-gray-500">No matches found</div>
      )}
    </div>
  )
}

function FindingRow({
  match,
  isExcepted,
  isExpanded,
  onToggle,
  onAcceptRisk,
}: {
  match: GrypeMatch
  isExcepted: boolean
  isExpanded: boolean
  onToggle: () => void
  onAcceptRisk: (id: string) => void
}) {
  const v = match.vulnerability
  const a = match.artifact
  const fixDisplay = v.fix.state === 'fixed'
    ? v.fix.versions[0] ?? 'Yes'
    : 'No fix'

  return (
    <>
      <tr
        className={`cursor-pointer transition-colors hover:bg-gray-800/50 ${isExcepted ? 'opacity-50' : ''}`}
        onClick={onToggle}
      >
        <td className={`px-4 py-3 font-medium ${SEVERITY_COLORS[v.severity]}`}>
          {v.severity}
        </td>
        <td className="px-4 py-3 font-mono text-xs">
          {v.id}
          {isExcepted && (
            <span className="ml-2 rounded bg-gray-700 px-1.5 py-0.5 text-xs text-gray-400">
              Risk Accepted
            </span>
          )}
        </td>
        <td className="px-4 py-3">{a.name}</td>
        <td className="px-4 py-3 text-gray-400">{a.version}</td>
        <td className="px-4 py-3 text-gray-400">{a.type}</td>
        <td className={`px-4 py-3 text-right ${v.fix.state === 'fixed' ? 'text-green-400' : 'text-gray-500'}`}>
          {fixDisplay}
        </td>
        <td className="px-4 py-3 text-right font-mono text-xs">
          {v.risk.toFixed(1)}
        </td>
        <td className="px-4 py-3 text-right font-mono text-xs">
          {v.epss[0] ? (v.epss[0].epss * 100).toFixed(1) + '%' : '-'}
        </td>
      </tr>
      {isExpanded && (
        <tr>
          <td colSpan={8} className="bg-gray-900 px-4 py-0">
            <FindingDetail match={match} isExcepted={isExcepted} onAcceptRisk={onAcceptRisk} />
          </td>
        </tr>
      )}
    </>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingsTable.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/FindingsTable.tsx gowno/src/components/FindingsTable.test.tsx
git commit -m "feat(gowno): add FindingsTable component with sortable columns"
```

---

### Task 10: FindingDetail component

**Files:**
- Create: `gowno/src/components/FindingDetail.tsx`
- Test: `gowno/src/components/FindingDetail.test.tsx`

Expanded detail panel shown when a table row is clicked.

**Step 1: Write the test**

Create `gowno/src/components/FindingDetail.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingDetail } from './FindingDetail'
import { makeMatch } from '../test-fixtures'

describe('FindingDetail', () => {
  it('renders vulnerability description', () => {
    const match = makeMatch({ description: 'A serious buffer overflow vulnerability' })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('A serious buffer overflow vulnerability')).toBeInTheDocument()
  })

  it('renders CVSS breakdown', () => {
    const match = makeMatch()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/Base Score/i)).toBeInTheDocument()
    expect(screen.getByText('9.8')).toBeInTheDocument()
  })

  it('renders Accept Risk button when not excepted', () => {
    const match = makeMatch({ id: 'CVE-2024-1234' })
    const onAcceptRisk = vi.fn()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={onAcceptRisk} />)
    fireEvent.click(screen.getByText('Accept Risk'))
    expect(onAcceptRisk).toHaveBeenCalledWith('CVE-2024-1234')
  })

  it('does not render Accept Risk button when already excepted', () => {
    const match = makeMatch()
    render(<FindingDetail match={match} isExcepted={true} onAcceptRisk={vi.fn()} />)
    expect(screen.queryByText('Accept Risk')).not.toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FindingDetail.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/FindingDetail.tsx`:

```tsx
import type { GrypeMatch } from '../types'

interface FindingDetailProps {
  match: GrypeMatch
  isExcepted: boolean
  onAcceptRisk: (id: string) => void
}

export function FindingDetail({ match, isExcepted, onAcceptRisk }: FindingDetailProps) {
  const v = match.vulnerability
  const cvss = v.cvss[0]
  const relatedVulns = match.relatedVulnerabilities

  return (
    <div className="space-y-4 py-4">
      {/* Description */}
      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Description</h4>
        <p className="text-sm text-gray-300">{v.description}</p>
      </div>

      {/* CVSS */}
      {cvss && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">CVSS {cvss.version}</h4>
          <div className="flex gap-6 text-sm">
            <div>
              <span className="text-gray-500">Base Score: </span>
              <span className="font-medium text-gray-200">{cvss.metrics.baseScore}</span>
            </div>
            <div>
              <span className="text-gray-500">Exploitability: </span>
              <span className="text-gray-200">{cvss.metrics.exploitabilityScore}</span>
            </div>
            <div>
              <span className="text-gray-500">Impact: </span>
              <span className="text-gray-200">{cvss.metrics.impactScore}</span>
            </div>
          </div>
          <p className="mt-1 font-mono text-xs text-gray-500">{cvss.vector}</p>
        </div>
      )}

      {/* Related Vulnerabilities */}
      {relatedVulns.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Related Vulnerabilities</h4>
          <div className="flex flex-wrap gap-2">
            {relatedVulns.map(rv => (
              <span key={rv.id} className="rounded bg-gray-800 px-2 py-1 font-mono text-xs text-gray-300">
                {rv.id}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Advisory URLs */}
      {v.urls.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">References</h4>
          <ul className="space-y-0.5">
            {v.urls.slice(0, 5).map(url => (
              <li key={url}>
                <a href={url} target="_blank" rel="noopener noreferrer" className="text-xs text-blue-400 hover:underline">
                  {url}
                </a>
              </li>
            ))}
            {v.urls.length > 5 && (
              <li className="text-xs text-gray-500">+{v.urls.length - 5} more</li>
            )}
          </ul>
        </div>
      )}

      {/* Accept Risk */}
      {!isExcepted && (
        <button
          onClick={(e) => { e.stopPropagation(); onAcceptRisk(v.id) }}
          className="rounded bg-gray-700 px-3 py-1.5 text-xs font-medium text-gray-300 hover:bg-gray-600"
        >
          Accept Risk
        </button>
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
git commit -m "feat(gowno): add FindingDetail expanded row component"
```

---

### Task 11: ActionsView component

**Files:**
- Create: `gowno/src/components/ActionsView.tsx`
- Test: `gowno/src/components/ActionsView.test.tsx`

Groups findings by remediation action. Shows fixable actions sorted by impact, then unfixable.

**Step 1: Write the test**

Create `gowno/src/components/ActionsView.test.tsx`:

```tsx
import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ActionsView } from './ActionsView'
import type { RemediationAction, Severity } from '../types'
import { makeMatch } from '../test-fixtures'

const emptyCounts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 }

const actions: RemediationAction[] = [
  {
    packageName: 'cryptography',
    currentVersion: '36.0.1',
    fixVersion: '39.0.1',
    artifactType: 'python',
    matches: [
      makeMatch({ id: 'CVE-1', severity: 'Critical', packageName: 'cryptography' }),
      makeMatch({ id: 'CVE-2', severity: 'High', packageName: 'cryptography' }),
    ],
    severityCounts: { ...emptyCounts, Critical: 1, High: 1 },
    totalRisk: 146,
    impactScore: 7,
  },
  {
    packageName: 'linux-kernel',
    currentVersion: '6.12.68',
    fixVersion: null,
    artifactType: 'linux-kernel',
    matches: [makeMatch({ id: 'CVE-3', severity: 'Medium', packageName: 'linux-kernel', fixState: '' })],
    severityCounts: { ...emptyCounts, Medium: 1 },
    totalRisk: 20,
    impactScore: 2,
  },
]

describe('ActionsView', () => {
  it('renders fixable action cards', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/cryptography/)).toBeInTheDocument()
    expect(screen.getByText(/36\.0\.1/)).toBeInTheDocument()
    expect(screen.getByText(/39\.0\.1/)).toBeInTheDocument()
  })

  it('renders severity counts on action cards', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/1 Critical/)).toBeInTheDocument()
    expect(screen.getByText(/1 High/)).toBeInTheDocument()
  })

  it('separates unfixable actions', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/No Fix Available/i)).toBeInTheDocument()
    expect(screen.getByText(/linux-kernel/)).toBeInTheDocument()
  })

  it('expands action card to show CVE list', () => {
    render(<ActionsView actions={actions} />)
    fireEvent.click(screen.getByText(/cryptography/))
    expect(screen.getByText('CVE-1')).toBeInTheDocument()
    expect(screen.getByText('CVE-2')).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ActionsView.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/ActionsView.tsx`:

```tsx
import { useState } from 'react'
import type { RemediationAction, Severity } from '../types'

interface ActionsViewProps {
  actions: RemediationAction[]
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-yellow-400',
  Low: 'text-blue-400',
}

export function ActionsView({ actions }: ActionsViewProps) {
  const fixable = actions.filter(a => a.fixVersion !== null)
  const unfixable = actions.filter(a => a.fixVersion === null)

  return (
    <div className="space-y-6 p-6">
      {/* Fixable actions */}
      {fixable.length > 0 && (
        <div className="space-y-3">
          {fixable.map(action => (
            <ActionCard key={`${action.packageName}-${action.fixVersion}`} action={action} />
          ))}
        </div>
      )}

      {/* Unfixable actions */}
      {unfixable.length > 0 && (
        <div>
          <h3 className="mb-3 text-sm font-semibold uppercase text-gray-500">No Fix Available</h3>
          <div className="space-y-3">
            {unfixable.map(action => (
              <ActionCard key={action.packageName} action={action} />
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

function ActionCard({ action }: { action: RemediationAction }) {
  const [expanded, setExpanded] = useState(false)

  const severityDisplay = (['Critical', 'High', 'Medium', 'Low'] as Severity[])
    .filter(sev => action.severityCounts[sev] > 0)
    .map(sev => `${action.severityCounts[sev]} ${sev}`)

  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900">
      <button
        className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-gray-800/50"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-center gap-3">
          <div>
            <span className="font-medium text-gray-200">{action.packageName}</span>
            <span className="mx-2 text-gray-500">
              {action.currentVersion}
              {action.fixVersion && (
                <> → <span className="text-green-400">{action.fixVersion}</span></>
              )}
            </span>
          </div>
          <span className="rounded bg-gray-800 px-2 py-0.5 text-xs text-gray-400">
            {action.artifactType}
          </span>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex gap-2 text-xs">
            {severityDisplay.map(s => {
              const sev = s.split(' ')[1]
              return (
                <span key={s} className={SEVERITY_COLORS[sev]}>
                  {s}
                </span>
              )
            })}
          </div>
          <span className="text-xs text-gray-500">
            Risk: {action.totalRisk.toFixed(1)}
          </span>
          <span className="text-gray-500">{expanded ? '\u25B2' : '\u25BC'}</span>
        </div>
      </button>
      {expanded && (
        <div className="border-t border-gray-800 px-4 py-3">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-gray-500">
                <th className="pb-1 text-left">CVE</th>
                <th className="pb-1 text-left">Severity</th>
                <th className="pb-1 text-right">Risk</th>
                <th className="pb-1 text-right">EPSS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/50">
              {action.matches.map(match => (
                <tr key={match.vulnerability.id}>
                  <td className="py-1 font-mono">{match.vulnerability.id}</td>
                  <td className={`py-1 ${SEVERITY_COLORS[match.vulnerability.severity]}`}>
                    {match.vulnerability.severity}
                  </td>
                  <td className="py-1 text-right">{match.vulnerability.risk.toFixed(1)}</td>
                  <td className="py-1 text-right">
                    {match.vulnerability.epss[0]
                      ? (match.vulnerability.epss[0].epss * 100).toFixed(1) + '%'
                      : '-'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/ActionsView.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/ActionsView.tsx gowno/src/components/ActionsView.test.tsx
git commit -m "feat(gowno): add ActionsView component with remediation grouping"
```

---

### Task 12: ExceptionsPanel component

**Files:**
- Create: `gowno/src/components/ExceptionsPanel.tsx`
- Test: `gowno/src/components/ExceptionsPanel.test.tsx`

Slide-out panel for managing risk acceptances with import/export.

**Step 1: Write the test**

Create `gowno/src/components/ExceptionsPanel.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ExceptionsPanel } from './ExceptionsPanel'
import type { Exception } from '../types'

const exceptions: Exception[] = [
  { id: 'CVE-2023-0001', reason: 'Not reachable' },
  { id: 'CVE-2023-0002', reason: 'Accepted risk', expires: '2026-06-01' },
]

describe('ExceptionsPanel', () => {
  it('renders exception list', () => {
    render(
      <ExceptionsPanel
        isOpen={true}
        exceptions={exceptions}
        onClose={vi.fn()}
        onRemove={vi.fn()}
        onImport={vi.fn()}
        onExport={vi.fn()}
      />
    )
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getByText('Not reachable')).toBeInTheDocument()
    expect(screen.getByText('CVE-2023-0002')).toBeInTheDocument()
  })

  it('calls onRemove when clicking remove button', () => {
    const onRemove = vi.fn()
    render(
      <ExceptionsPanel
        isOpen={true}
        exceptions={exceptions}
        onClose={vi.fn()}
        onRemove={onRemove}
        onImport={vi.fn()}
        onExport={vi.fn()}
      />
    )
    const removeButtons = screen.getAllByText('Remove')
    fireEvent.click(removeButtons[0])
    expect(onRemove).toHaveBeenCalledWith('CVE-2023-0001')
  })

  it('does not render when closed', () => {
    render(
      <ExceptionsPanel
        isOpen={false}
        exceptions={exceptions}
        onClose={vi.fn()}
        onRemove={vi.fn()}
        onImport={vi.fn()}
        onExport={vi.fn()}
      />
    )
    expect(screen.queryByText('CVE-2023-0001')).not.toBeInTheDocument()
  })

  it('calls onExport when clicking export button', () => {
    const onExport = vi.fn()
    render(
      <ExceptionsPanel
        isOpen={true}
        exceptions={exceptions}
        onClose={vi.fn()}
        onRemove={vi.fn()}
        onImport={vi.fn()}
        onExport={onExport}
      />
    )
    fireEvent.click(screen.getByText(/Export/))
    expect(onExport).toHaveBeenCalled()
  })

  it('shows empty state when no exceptions', () => {
    render(
      <ExceptionsPanel
        isOpen={true}
        exceptions={[]}
        onClose={vi.fn()}
        onRemove={vi.fn()}
        onImport={vi.fn()}
        onExport={vi.fn()}
      />
    )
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
  isOpen: boolean
  exceptions: Exception[]
  onClose: () => void
  onRemove: (id: string) => void
  onImport: (json: string) => void
  onExport: () => void
}

export function ExceptionsPanel({ isOpen, exceptions, onClose, onRemove, onImport, onExport }: ExceptionsPanelProps) {
  const fileInputRef = useRef<HTMLInputElement>(null)

  if (!isOpen) return null

  const handleImportFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (ev) => {
      const text = ev.target?.result
      if (typeof text === 'string') onImport(text)
    }
    reader.readAsText(file)
  }

  return (
    <div className="fixed inset-y-0 right-0 z-50 flex w-96 flex-col border-l border-gray-800 bg-gray-900 shadow-xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-gray-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-gray-200">Exceptions ({exceptions.length})</h2>
        <button onClick={onClose} className="text-gray-500 hover:text-gray-300">&times;</button>
      </div>

      {/* Actions */}
      <div className="flex gap-2 border-b border-gray-800 px-4 py-2">
        <button
          onClick={() => fileInputRef.current?.click()}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700"
        >
          Import
        </button>
        <button
          onClick={onExport}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700"
        >
          Export
        </button>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json"
          onChange={handleImportFile}
          className="hidden"
        />
      </div>

      {/* Exception list */}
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
                    {exc.expires && (
                      <p className="mt-0.5 text-xs text-gray-500">Expires: {exc.expires}</p>
                    )}
                  </div>
                  <button
                    onClick={() => onRemove(exc.id)}
                    className="text-xs text-red-400 hover:text-red-300"
                  >
                    Remove
                  </button>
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

### Task 13: Filter sidebar component

**Files:**
- Create: `gowno/src/components/FilterBar.tsx`
- Test: `gowno/src/components/FilterBar.test.tsx`

Top filter bar for the Findings Table view with severity checkboxes, fix state toggle, package type filter, and search.

**Step 1: Write the test**

Create `gowno/src/components/FilterBar.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FilterBar } from './FilterBar'
import type { FixFilter } from '../hooks/useFilters'

describe('FilterBar', () => {
  const defaultProps = {
    severities: new Set<string>(),
    onSeveritiesChange: vi.fn(),
    fixFilter: 'all' as FixFilter,
    onFixFilterChange: vi.fn(),
    packageTypes: new Set<string>(),
    availablePackageTypes: ['python', 'go-module', 'linux-kernel'],
    onPackageTypesChange: vi.fn(),
    search: '',
    onSearchChange: vi.fn(),
    hideExcepted: false,
    onHideExceptedChange: vi.fn(),
    exceptionsCount: 0,
  }

  it('renders search input', () => {
    render(<FilterBar {...defaultProps} />)
    expect(screen.getByPlaceholderText(/search/i)).toBeInTheDocument()
  })

  it('calls onSearchChange on input', () => {
    render(<FilterBar {...defaultProps} />)
    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: 'CVE-2023' } })
    expect(defaultProps.onSearchChange).toHaveBeenCalledWith('CVE-2023')
  })

  it('renders severity checkboxes', () => {
    render(<FilterBar {...defaultProps} />)
    expect(screen.getByLabelText('Critical')).toBeInTheDocument()
    expect(screen.getByLabelText('High')).toBeInTheDocument()
    expect(screen.getByLabelText('Medium')).toBeInTheDocument()
    expect(screen.getByLabelText('Low')).toBeInTheDocument()
  })

  it('renders fix state filter', () => {
    render(<FilterBar {...defaultProps} />)
    expect(screen.getByText('All')).toBeInTheDocument()
    expect(screen.getByText('Has Fix')).toBeInTheDocument()
    expect(screen.getByText('No Fix')).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FilterBar.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/FilterBar.tsx`:

```tsx
import type { Severity } from '../types'
import type { FixFilter } from '../hooks/useFilters'

interface FilterBarProps {
  severities: Set<string>
  onSeveritiesChange: (severities: Set<Severity>) => void
  fixFilter: FixFilter
  onFixFilterChange: (filter: FixFilter) => void
  packageTypes: Set<string>
  availablePackageTypes: string[]
  onPackageTypesChange: (types: Set<string>) => void
  search: string
  onSearchChange: (search: string) => void
  hideExcepted: boolean
  onHideExceptedChange: (hide: boolean) => void
  exceptionsCount: number
}

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low']

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'accent-red-500',
  High: 'accent-orange-500',
  Medium: 'accent-yellow-500',
  Low: 'accent-blue-500',
}

export function FilterBar({
  severities,
  onSeveritiesChange,
  fixFilter,
  onFixFilterChange,
  packageTypes,
  availablePackageTypes,
  onPackageTypesChange,
  search,
  onSearchChange,
  hideExcepted,
  onHideExceptedChange,
  exceptionsCount,
}: FilterBarProps) {
  const toggleSeverity = (sev: Severity) => {
    const next = new Set(severities) as Set<Severity>
    if (next.has(sev)) next.delete(sev)
    else next.add(sev)
    onSeveritiesChange(next)
  }

  const togglePackageType = (type: string) => {
    const next = new Set(packageTypes)
    if (next.has(type)) next.delete(type)
    else next.add(type)
    onPackageTypesChange(next)
  }

  return (
    <div className="flex flex-wrap items-center gap-4 border-b border-gray-800 bg-gray-900/50 px-6 py-3">
      {/* Search */}
      <input
        type="text"
        placeholder="Search CVE or package..."
        value={search}
        onChange={e => onSearchChange(e.target.value)}
        className="rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none"
      />

      {/* Severity */}
      <div className="flex items-center gap-2">
        {SEVERITIES.map(sev => (
          <label key={sev} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input
              type="checkbox"
              checked={severities.has(sev)}
              onChange={() => toggleSeverity(sev)}
              className={`rounded ${SEVERITY_COLORS[sev]}`}
            />
            {sev}
          </label>
        ))}
      </div>

      {/* Fix state */}
      <div className="flex rounded-md bg-gray-800">
        {([['all', 'All'], ['fixed', 'Has Fix'], ['unfixed', 'No Fix']] as [FixFilter, string][]).map(([value, label]) => (
          <button
            key={value}
            onClick={() => onFixFilterChange(value)}
            className={`px-2.5 py-1 text-xs ${
              fixFilter === value ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-gray-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Package types */}
      <div className="flex items-center gap-2">
        {availablePackageTypes.map(type => (
          <label key={type} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input
              type="checkbox"
              checked={packageTypes.has(type)}
              onChange={() => togglePackageType(type)}
              className="rounded accent-gray-500"
            />
            {type}
          </label>
        ))}
      </div>

      {/* Hide excepted */}
      {exceptionsCount > 0 && (
        <label className="ml-auto flex cursor-pointer items-center gap-1 text-xs text-gray-400">
          <input
            type="checkbox"
            checked={hideExcepted}
            onChange={e => onHideExceptedChange(e.target.checked)}
            className="rounded accent-gray-500"
          />
          Hide excepted ({exceptionsCount})
        </label>
      )}
    </div>
  )
}
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/FilterBar.test.tsx`
Expected: PASS

**Step 5: Commit**

```bash
git add gowno/src/components/FilterBar.tsx gowno/src/components/FilterBar.test.tsx
git commit -m "feat(gowno): add FilterBar component"
```

---

### Task 14: Wire up App.tsx — integrate all components

**Files:**
- Modify: `gowno/src/App.tsx`
- Test: `gowno/src/App.test.tsx` (update existing)

The root component wires together: FileDropZone → (DashboardHeader + ViewToggle + FilterBar + FindingsTable | ActionsView + ExceptionsPanel).

**Step 1: Update the App test**

Replace `gowno/src/App.test.tsx`:

```tsx
import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import App from './App'

describe('App', () => {
  it('shows file drop zone initially', () => {
    render(<App />)
    expect(screen.getByText(/drop.*grype/i)).toBeInTheDocument()
  })

  it('shows dashboard after loading data', () => {
    render(<App />)
    const dropZone = screen.getByTestId('drop-zone')

    // Simulate file load via the hook
    const file = new File(['{"matches":[],"source":{"type":"file","target":"/"},"distro":{"name":"test","version":"1"},"descriptor":{"name":"grype","version":"1.0"}}'], 'results.json', { type: 'application/json' })

    const mockFileReader = {
      readAsText: vi.fn(),
      onload: null as ((e: ProgressEvent<FileReader>) => void) | null,
      result: '',
    }
    vi.spyOn(window, 'FileReader').mockImplementation(() => mockFileReader as unknown as FileReader)

    fireEvent.drop(dropZone, { dataTransfer: { files: [file] } })

    const jsonContent = '{"matches":[],"source":{"type":"file","target":"/"},"distro":{"name":"test","version":"1"},"descriptor":{"name":"grype","version":"1.0"}}'
    mockFileReader.onload!({ target: { result: jsonContent } } as unknown as ProgressEvent<FileReader>)

    // After loading, drop zone should be gone and dashboard shown
    expect(screen.queryByText(/drop.*grype/i)).not.toBeInTheDocument()
    expect(screen.getByText('Findings')).toBeInTheDocument()
    expect(screen.getByText('Actions')).toBeInTheDocument()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/App.test.tsx`

**Step 3: Write the App component**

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
import { useGrypeData } from './hooks/useGrypeData'
import { useFilters } from './hooks/useFilters'

function App() {
  const grypeData = useGrypeData()
  const [activeView, setActiveView] = useState<View>('findings')
  const [exceptionsOpen, setExceptionsOpen] = useState(false)

  const exceptedIds = useMemo(
    () => new Set(grypeData.exceptions.map(e => e.id)),
    [grypeData.exceptions]
  )

  const filters = useFilters(grypeData.results?.matches ?? [], exceptedIds)

  const availablePackageTypes = useMemo(() => {
    if (!grypeData.results) return []
    const types = new Set(grypeData.results.matches.map(m => m.artifact.type))
    return Array.from(types).sort()
  }, [grypeData.results])

  const handleAcceptRisk = useCallback((id: string) => {
    const reason = window.prompt(`Reason for accepting risk on ${id}:`)
    if (reason) {
      grypeData.addException({ id, reason })
    }
  }, [grypeData])

  const handleExport = useCallback(() => {
    const json = grypeData.exportExceptions()
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'exceptions.json'
    a.click()
    URL.revokeObjectURL(url)
  }, [grypeData])

  // Landing state
  if (!grypeData.results) {
    return (
      <div className="min-h-screen bg-gray-950 text-gray-100">
        <FileDropZone onFileLoad={grypeData.loadData} error={grypeData.error} />
      </div>
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-gray-950 text-gray-100">
      {/* Dashboard header */}
      <DashboardHeader stats={grypeData.stats!} results={grypeData.results} />

      {/* Toolbar */}
      <div className="flex items-center justify-between border-b border-gray-800 px-6 py-2">
        <ViewToggle activeView={activeView} onViewChange={setActiveView} />
        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-500">{filters.filtered.length} findings</span>
          <button
            onClick={() => setExceptionsOpen(true)}
            className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700"
          >
            Exceptions ({grypeData.exceptions.length})
          </button>
        </div>
      </div>

      {/* Filter bar (findings view only) */}
      {activeView === 'findings' && (
        <FilterBar
          severities={filters.severities}
          onSeveritiesChange={filters.setSeverities}
          fixFilter={filters.fixFilter}
          onFixFilterChange={filters.setFixFilter}
          packageTypes={filters.packageTypes}
          availablePackageTypes={availablePackageTypes}
          onPackageTypesChange={filters.setPackageTypes}
          search={filters.search}
          onSearchChange={filters.setSearch}
          hideExcepted={filters.hideExcepted}
          onHideExceptedChange={filters.setHideExcepted}
          exceptionsCount={grypeData.exceptions.length}
        />
      )}

      {/* Main content */}
      <div className="flex-1">
        {activeView === 'findings' ? (
          <FindingsTable
            matches={filters.filtered}
            sort={filters.sort}
            sortAsc={filters.sortAsc}
            onSortChange={(field) => {
              if (filters.sort === field) {
                filters.setSortAsc(!filters.sortAsc)
              } else {
                filters.setSort(field)
                filters.setSortAsc(false)
              }
            }}
            exceptedIds={exceptedIds}
            onAcceptRisk={handleAcceptRisk}
          />
        ) : (
          <ActionsView actions={grypeData.actions} />
        )}
      </div>

      {/* Exceptions panel */}
      <ExceptionsPanel
        isOpen={exceptionsOpen}
        exceptions={grypeData.exceptions}
        onClose={() => setExceptionsOpen(false)}
        onRemove={grypeData.removeException}
        onImport={grypeData.importExceptions}
        onExport={handleExport}
      />
    </div>
  )
}

export default App
```

**Step 4: Run test to verify it passes**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/App.test.tsx`
Expected: PASS

**Step 5: Run all tests**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: All tests pass

**Step 6: Commit**

```bash
git add gowno/src/App.tsx gowno/src/App.test.tsx
git commit -m "feat(gowno): wire up App with all components"
```

---

### Task 15: Manual smoke test with real data

**Files:** None new — this is a verification task.

**Step 1: Start dev server**

Run: `cd /Users/alan/code/strata/gowno && npm run dev`

**Step 2: Open in browser**

Open `http://localhost:5173` and:
1. Verify the file drop zone appears
2. Drop `grype-results.json` from the project root
3. Verify the dashboard header shows: 6 Critical, 126 High, 281 Medium, 20 Low
4. Verify fix coverage shows: 275 of 433 (63%)
5. Switch between Findings and Actions views
6. Click a table row to expand details
7. Test filtering by severity, fix state, search
8. Click "Accept Risk" on a finding, verify it appears dimmed
9. Open Exceptions panel, verify it lists the excepted CVE
10. Test import/export of exceptions

**Step 3: Fix any issues found**

Address any rendering, styling, or functionality bugs.

**Step 4: Commit fixes (if any)**

```bash
git add -A gowno/
git commit -m "fix(gowno): address smoke test findings"
```

---

### Task 16: Add AcceptRiskDialog for proper reason input

**Files:**
- Create: `gowno/src/components/AcceptRiskDialog.tsx`
- Test: `gowno/src/components/AcceptRiskDialog.test.tsx`
- Modify: `gowno/src/App.tsx` (replace `window.prompt` with dialog)

The `window.prompt` used in Task 14 is a placeholder. Replace it with a proper modal dialog.

**Step 1: Write the test**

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

  it('calls onConfirm with reason and optional expiry', () => {
    const onConfirm = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-2023-0001" onConfirm={onConfirm} onCancel={vi.fn()} />)
    fireEvent.change(screen.getByPlaceholderText(/reason/i), { target: { value: 'Not reachable' } })
    fireEvent.click(screen.getByText(/confirm/i))
    expect(onConfirm).toHaveBeenCalledWith('Not reachable', '')
  })

  it('calls onCancel when clicking cancel', () => {
    const onCancel = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-2023-0001" onConfirm={vi.fn()} onCancel={onCancel} />)
    fireEvent.click(screen.getByText(/cancel/i))
    expect(onCancel).toHaveBeenCalled()
  })

  it('disables confirm when reason is empty', () => {
    render(<AcceptRiskDialog cveId="CVE-2023-0001" onConfirm={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByText(/confirm/i)).toBeDisabled()
  })
})
```

**Step 2: Run test to verify it fails**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run src/components/AcceptRiskDialog.test.tsx`

**Step 3: Write the component**

Create `gowno/src/components/AcceptRiskDialog.tsx`:

```tsx
import { useState } from 'react'

interface AcceptRiskDialogProps {
  cveId: string
  onConfirm: (reason: string, expires: string) => void
  onCancel: () => void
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
        <textarea
          placeholder="Reason for accepting risk..."
          value={reason}
          onChange={e => setReason(e.target.value)}
          className="mb-3 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none"
          rows={2}
        />

        <label className="mb-1 block text-xs text-gray-500">Expiry date (optional)</label>
        <input
          type="date"
          value={expires}
          onChange={e => setExpires(e.target.value)}
          className="mb-4 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 focus:border-blue-500 focus:outline-none"
        />

        <div className="flex justify-end gap-2">
          <button
            onClick={onCancel}
            className="rounded px-3 py-1.5 text-xs text-gray-400 hover:text-gray-200"
          >
            Cancel
          </button>
          <button
            onClick={() => onConfirm(reason, expires)}
            disabled={!reason.trim()}
            className="rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Confirm
          </button>
        </div>
      </div>
    </div>
  )
}
```

**Step 4: Update App.tsx to use dialog instead of window.prompt**

In `gowno/src/App.tsx`, add state for the dialog:

```tsx
// Add to imports
import { AcceptRiskDialog } from './components/AcceptRiskDialog'

// Add state
const [acceptRiskCve, setAcceptRiskCve] = useState<string | null>(null)

// Replace handleAcceptRisk
const handleAcceptRisk = useCallback((id: string) => {
  setAcceptRiskCve(id)
}, [])

const handleConfirmAcceptRisk = useCallback((reason: string, expires: string) => {
  if (acceptRiskCve) {
    grypeData.addException({
      id: acceptRiskCve,
      reason,
      ...(expires ? { expires } : {}),
    })
    setAcceptRiskCve(null)
  }
}, [acceptRiskCve, grypeData])

// Add dialog to JSX (before closing </div>)
{acceptRiskCve && (
  <AcceptRiskDialog
    cveId={acceptRiskCve}
    onConfirm={handleConfirmAcceptRisk}
    onCancel={() => setAcceptRiskCve(null)}
  />
)}
```

**Step 5: Run all tests**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: All pass

**Step 6: Commit**

```bash
git add gowno/src/components/AcceptRiskDialog.tsx gowno/src/components/AcceptRiskDialog.test.tsx gowno/src/App.tsx
git commit -m "feat(gowno): add AcceptRiskDialog replacing window.prompt"
```

---

### Task 17: Final test run and cleanup

**Step 1: Run all tests**

Run: `cd /Users/alan/code/strata/gowno && npx vitest run`
Expected: All tests pass

**Step 2: Run type check**

Run: `cd /Users/alan/code/strata/gowno && npx tsc --noEmit`
Expected: No errors

**Step 3: Run build**

Run: `cd /Users/alan/code/strata/gowno && npm run build`
Expected: Successful build in `gowno/dist/`

**Step 4: Commit any cleanup**

```bash
git add gowno/
git commit -m "chore(gowno): final cleanup and type check"
```
