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
    expect(result.current.systemActions).toEqual([])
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

  it('computes systemActions from enriched matches', () => {
    const { result } = renderHook(() => useGrypeData())
    const grypeJson = JSON.stringify(makeResults([makeMatch()]))
    const sbomJson = JSON.stringify(minimalSbom)

    act(() => result.current.loadData(grypeJson, sbomJson))

    expect(result.current.systemActions.length).toBeGreaterThan(0)
    expect(result.current.systemActions[0].type).toBe('pip')
    expect(result.current.systemActions[0].systemPackageName).toBe('test-pkg')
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

  it('importExceptions ignores invalid JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => result.current.addException({ id: 'CVE-1', reason: 'existing' }))
    act(() => result.current.importExceptions('not json'))
    expect(result.current.exceptions).toHaveLength(1)
    expect(result.current.exceptions[0].id).toBe('CVE-1')
  })

  it('importExceptions ignores non-array JSON', () => {
    const { result } = renderHook(() => useGrypeData())
    act(() => result.current.importExceptions(JSON.stringify({ id: 'CVE-1', reason: 'obj' })))
    expect(result.current.exceptions).toHaveLength(0)
  })

  it('importExceptions filters out malformed entries', () => {
    const { result } = renderHook(() => useGrypeData())
    const mixed = [
      { id: 'CVE-1', reason: 'valid' },
      { id: 123, reason: 'bad id' },
      { id: 'CVE-2' },
      { reason: 'no id' },
      { id: 'CVE-3', reason: 'also valid', expires: '2026-12-31' },
    ]
    act(() => result.current.importExceptions(JSON.stringify(mixed)))
    expect(result.current.exceptions).toHaveLength(2)
    expect(result.current.exceptions[0].id).toBe('CVE-1')
    expect(result.current.exceptions[1].id).toBe('CVE-3')
  })
})
