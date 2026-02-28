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
