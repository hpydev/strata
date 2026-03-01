import { describe, it, expect } from 'vitest'
import { parseGrypeResults, computeStats, computeActions, computeSystemActions } from './parser'
import { makeMatch, makeEnrichedMatch, makeResults } from './test-fixtures'
import type { RpmInfo } from './sbom'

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
      makeEnrichedMatch({ id: 'CVE-4', severity: 'Medium', fixState: 'not-fixed' }),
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
      makeEnrichedMatch({ id: 'CVE-1', packageName: 'linux-kernel', fixState: 'not-fixed', severity: 'High' }),
      makeEnrichedMatch({ id: 'CVE-2', packageName: 'linux-kernel', fixState: 'not-fixed', severity: 'Medium' }),
    ]
    const actions = computeActions(matches, new Map())
    expect(actions).toHaveLength(1)
    expect(actions[0].fixVersion).toBeNull()
  })
})

describe('computeSystemActions', () => {
  const emptyRpmIndex = new Map<string, RpmInfo>()

  it('groups linux-kernel matches into kernel type', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-K1', packageName: 'linux-kernel', packageType: 'linux-kernel', fixState: 'not-fixed', severity: 'High', risk: 50 }),
      makeEnrichedMatch({ id: 'CVE-K2', packageName: 'linux-kernel', packageType: 'linux-kernel', fixState: 'not-fixed', severity: 'Medium', risk: 20 }),
    ]
    const actions = computeSystemActions(matches, emptyRpmIndex)
    expect(actions).toHaveLength(1)
    expect(actions[0].type).toBe('kernel')
    expect(actions[0].systemPackageName).toBe('linux-kernel')
    expect(actions[0].updateHint).toBe('dnf update kernel')
    expect(actions[0].vulnerableModules).toHaveLength(1)
    expect(actions[0].vulnerableModules[0].matches).toHaveLength(2)
  })

  it('groups python matches by package name as pip type', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-C1', packageName: 'cryptography', packageVersion: '36.0.1', severity: 'High', risk: 60 }),
      makeEnrichedMatch({ id: 'CVE-C2', packageName: 'cryptography', packageVersion: '36.0.1', severity: 'Critical', risk: 80 }),
      makeEnrichedMatch({ id: 'CVE-S1', packageName: 'setuptools', packageVersion: '59.6.0', severity: 'Medium', risk: 20 }),
    ]
    const actions = computeSystemActions(matches, emptyRpmIndex)
    expect(actions).toHaveLength(2)
    const crypto = actions.find(a => a.systemPackageName === 'cryptography')!
    expect(crypto.type).toBe('pip')
    expect(crypto.updateHint).toBe('pip install --upgrade cryptography')
    expect(crypto.vulnerableModules[0].matches).toHaveLength(2)
  })

  it('groups Go modules into RPM when binary maps to an RPM', () => {
    const rpmIndex = new Map<string, RpmInfo>([
      ['usr/bin/ssm-agent-worker', { name: 'amazon-ssm-agent', version: '3.3.3598.0', purl: 'pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0' }],
    ])
    const matches = [
      makeEnrichedMatch(
        { id: 'CVE-G1', packageName: 'stdlib', packageVersion: 'go1.24.11', packageType: 'go-module', severity: 'High', risk: 40, purl: 'pkg:golang/stdlib@go1.24.11' },
        { mainModule: 'github.com/aws/amazon-ssm-agent', binaryPaths: ['usr/bin/ssm-agent-worker'] },
      ),
      makeEnrichedMatch(
        { id: 'CVE-G2', packageName: 'github.com/cloudflare/circl', packageVersion: 'v1.3.7', packageType: 'go-module', severity: 'Medium', risk: 20, purl: 'pkg:golang/github.com/cloudflare/circl@v1.3.7' },
        { mainModule: 'github.com/aws/amazon-ssm-agent', binaryPaths: ['usr/bin/ssm-agent-worker'] },
      ),
    ]
    const actions = computeSystemActions(matches, rpmIndex)
    expect(actions).toHaveLength(1)
    expect(actions[0].type).toBe('rpm')
    expect(actions[0].systemPackageName).toBe('amazon-ssm-agent')
    expect(actions[0].updateHint).toBe('dnf update amazon-ssm-agent')
    expect(actions[0].vulnerableModules).toHaveLength(2)
  })

  it('treats Go modules in /usr/local/bin as standalone-binary', () => {
    const matches = [
      makeEnrichedMatch(
        { id: 'CVE-S1', packageName: 'stdlib', packageVersion: 'go1.24.11', packageType: 'go-module', severity: 'High', risk: 40, purl: 'pkg:golang/stdlib@go1.24.11' },
        { mainModule: 'github.com/anchore/syft', binaryPaths: ['usr/local/bin/syft'] },
      ),
    ]
    const actions = computeSystemActions(matches, emptyRpmIndex)
    expect(actions).toHaveLength(1)
    expect(actions[0].type).toBe('standalone-binary')
    expect(actions[0].systemPackageName).toBe('syft')
  })

  it('uses mainModule version for standalone binary, not vulnerable module version', () => {
    const mainModuleVersions = new Map([
      ['github.com/anchore/syft', 'v1.42.1'],
    ])
    const matches = [
      makeEnrichedMatch(
        { id: 'CVE-OTEL', packageName: 'go.opentelemetry.io/otel/sdk', packageVersion: 'v1.39.0', packageType: 'go-module', severity: 'High', risk: 40, purl: 'pkg:golang/go.opentelemetry.io/otel/sdk@v1.39.0' },
        { mainModule: 'github.com/anchore/syft', binaryPaths: ['usr/local/bin/syft'] },
      ),
    ]
    const actions = computeSystemActions(matches, emptyRpmIndex, mainModuleVersions)
    expect(actions).toHaveLength(1)
    expect(actions[0].systemPackageName).toBe('syft')
    expect(actions[0].systemPackageVersion).toBe('v1.42.1')
  })

  it('sorts by impact score descending', () => {
    const matches = [
      makeEnrichedMatch({ id: 'CVE-L1', packageName: 'low-pkg', severity: 'Low', risk: 1 }),
      makeEnrichedMatch({ id: 'CVE-H1', packageName: 'high-pkg', severity: 'Critical', risk: 90 }),
    ]
    const actions = computeSystemActions(matches, emptyRpmIndex)
    expect(actions[0].systemPackageName).toBe('high-pkg')
    expect(actions[1].systemPackageName).toBe('low-pkg')
  })

  it('aggregates severity counts across modules in a group', () => {
    const rpmIndex = new Map<string, RpmInfo>([
      ['usr/bin/agent', { name: 'my-agent', version: '1.0.0', purl: 'pkg:rpm/amzn/my-agent@1.0.0' }],
    ])
    const matches = [
      makeEnrichedMatch(
        { id: 'CVE-1', packageName: 'stdlib', packageType: 'go-module', severity: 'Critical', risk: 90, purl: 'pkg:golang/stdlib@1.0' },
        { binaryPaths: ['usr/bin/agent'] },
      ),
      makeEnrichedMatch(
        { id: 'CVE-2', packageName: 'otherlib', packageType: 'go-module', severity: 'High', risk: 50, purl: 'pkg:golang/otherlib@2.0' },
        { binaryPaths: ['usr/bin/agent'] },
      ),
    ]
    const actions = computeSystemActions(matches, rpmIndex)
    expect(actions).toHaveLength(1)
    expect(actions[0].severityCounts.Critical).toBe(1)
    expect(actions[0].severityCounts.High).toBe(1)
    expect(actions[0].totalRisk).toBeCloseTo(140)
  })
})
