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
