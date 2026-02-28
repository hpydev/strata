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
