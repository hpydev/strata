import { describe, it, expect } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useFilters } from './useFilters'
import { makeEnrichedMatch } from '../test-fixtures'

const testMatches = [
  makeEnrichedMatch({ id: 'CVE-1', severity: 'Critical', packageName: 'crypto', packageType: 'python', fixState: 'fixed', risk: 90, epss: 0.9 }),
  makeEnrichedMatch({ id: 'CVE-2', severity: 'High', packageName: 'requests', packageType: 'python', fixState: 'fixed', risk: 50, epss: 0.5 }),
  makeEnrichedMatch({ id: 'CVE-3', severity: 'Medium', packageName: 'stdlib', packageType: 'go-module', fixState: 'not-fixed', risk: 20, epss: 0.1 }),
  makeEnrichedMatch({ id: 'CVE-4', severity: 'Low', packageName: 'kernel', packageType: 'linux-kernel', fixState: 'not-fixed', risk: 5, epss: 0.01 }),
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
