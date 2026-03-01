import type { GrypeMatch, GrypeResults, Severity, EnrichedMatch, PackageContext, SystemPackageAction, SystemPackageType, VulnerableModule } from './types'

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
      mainModule: null, binaryPaths: [],
      ...context,
    },
  }
}

const EMPTY_SEV: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 }

export function makeSystemAction(overrides: Partial<SystemPackageAction> = {}): SystemPackageAction {
  return {
    systemPackageName: 'test-package',
    systemPackageVersion: '1.0.0',
    systemPackagePurl: 'pkg:rpm/amzn/test-package@1.0.0',
    type: 'rpm',
    updateHint: 'dnf update test-package',
    vulnerableModules: [],
    severityCounts: { ...EMPTY_SEV },
    totalRisk: 0,
    impactScore: 0,
    binaryPaths: [],
    hasFixableVulns: true,
    hasUnfixableVulns: false,
    ...overrides,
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
