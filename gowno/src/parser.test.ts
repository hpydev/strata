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
