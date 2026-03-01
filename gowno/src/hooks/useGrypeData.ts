import { useState, useCallback, useMemo } from 'react'
import type {
  GrypeResults, SbomDocument, Exception, EnrichedMatch, RemediationAction, DashboardStats,
  SystemPackageAction, SystemPackageType, Severity, VulnerableModule, GateReport,
  PackageActionReport, PackageExceptionEntry,
} from '../types'
import { parseGrypeResults, deduplicateMatches, computeActions, computeStats, computeSystemActions } from '../parser'
import { parseSbom, buildDepGraph, enrichMatch, findRootPackage, buildBinaryToRpmIndex, buildMainModuleVersions, type DepGraph } from '../sbom'

const SEVERITY_WEIGHT: Record<string, number> = {
  Critical: 4, High: 3, Medium: 2, Low: 1, Negligible: 0, Unknown: 0,
}

const EMPTY_SEVERITY_COUNTS: Record<Severity, number> = {
  Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0,
}

/** Capitalize first letter: "CRITICAL" -> "Critical", "high" -> "High" */
function normalizeSeverity(s: string): Severity {
  if (!s) return 'Unknown'
  const lower = s.toLowerCase()
  const map: Record<string, Severity> = {
    critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low',
    negligible: 'Negligible', unknown: 'Unknown',
  }
  return map[lower] ?? 'Unknown'
}

/** Map gate report package_type to SystemPackageType */
function mapPackageType(t: string): SystemPackageType {
  const map: Record<string, SystemPackageType> = {
    rpm: 'rpm', pip: 'pip', kernel: 'kernel',
    binary: 'standalone-binary', 'standalone-binary': 'standalone-binary',
  }
  return map[t] ?? 'standalone-binary'
}

/** Convert PackageActionReport[] from gate report to SystemPackageAction[] for ActionsView */
export function mapReportActionsToSystemActions(reportActions: PackageActionReport[]): SystemPackageAction[] {
  return reportActions.map(ra => {
    // Convert severity_counts from gate report (uppercase keys) to Record<Severity, number>
    const sevCounts: Record<Severity, number> = { ...EMPTY_SEVERITY_COUNTS }
    for (const [key, count] of Object.entries(ra.severity_counts)) {
      const sev = normalizeSeverity(key)
      sevCounts[sev] += count
    }

    // Map modules: VulnerableModuleReport[] -> VulnerableModule[]
    const vulnerableModules: VulnerableModule[] = ra.modules.map(mod => ({
      name: mod.name,
      version: mod.version,
      purl: mod.purl,
      matches: mod.cves.map(cve => ({
        vulnerability: {
          id: cve.id,
          dataSource: '',
          namespace: '',
          severity: normalizeSeverity(cve.severity),
          urls: [],
          description: cve.description ?? '',
          cvss: cve.cvss != null ? [{
            version: '3.1', vector: '',
            metrics: { baseScore: cve.cvss, exploitabilityScore: 0, impactScore: 0 },
          }] : [],
          epss: cve.epss != null ? [{
            cve: cve.id, epss: cve.epss, percentile: 0, date: '',
          }] : [],
          cwes: [],
          fix: {
            versions: cve.fixed_version ? [cve.fixed_version] : [],
            state: cve.has_fix ? 'fixed' : cve.state,
          },
          advisories: [],
          risk: (cve.cvss ?? 0) * (cve.epss ?? 0) * 100,
        },
        relatedVulnerabilities: [],
        matchDetails: [],
        artifact: {
          id: `${mod.name}-${mod.version}`,
          name: mod.name,
          version: mod.version,
          type: ra.package_type,
          locations: [],
          language: '',
          licenses: [],
          cpes: [],
          purl: mod.purl,
          upstreams: [],
        },
        packageContext: {
          installMethod: ra.package_type,
          locations: [],
          dependedOnBy: [],
          dependsOn: [],
          mainModule: null,
          binaryPaths: ra.binary_paths ?? [],
        },
      } as EnrichedMatch)),
    }))

    // Compute totalRisk and impactScore from severity counts
    const totalRisk = vulnerableModules.reduce(
      (sum, mod) => sum + mod.matches.reduce((s, m) => s + m.vulnerability.risk, 0), 0,
    )
    const impactScore = Object.entries(sevCounts).reduce(
      (sum, [sev, count]) => sum + (SEVERITY_WEIGHT[sev] ?? 0) * count, 0,
    )

    return {
      systemPackageName: ra.package_name,
      systemPackageVersion: ra.package_version,
      systemPackagePurl: null,
      type: mapPackageType(ra.package_type),
      updateHint: ra.update_hint,
      vulnerableModules,
      severityCounts: sevCounts,
      totalRisk,
      impactScore,
      binaryPaths: ra.binary_paths ?? [],
      hasFixableVulns: ra.has_fixable,
      hasUnfixableVulns: ra.has_unfixable,
    } as SystemPackageAction
  }).sort((a, b) => b.impactScore - a.impactScore)
}

export function useGrypeData() {
  const [results, setResults] = useState<GrypeResults | null>(null)
  const [sbom, setSbom] = useState<SbomDocument | null>(null)
  const [depGraph, setDepGraph] = useState<DepGraph | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [exceptions, setExceptions] = useState<Exception[]>([])
  const [gateReport, setGateReport] = useState<GateReport | null>(null)

  const loadData = useCallback((grypeJson: string, sbomJson: string) => {
    try {
      const parsedGrype = parseGrypeResults(grypeJson)
      parsedGrype.matches = deduplicateMatches(parsedGrype.matches)
      const parsedSbom = parseSbom(sbomJson)
      const graph = buildDepGraph(parsedSbom)
      setResults(parsedGrype)
      setSbom(parsedSbom)
      setDepGraph(graph)
      setError(null)
      setGateReport(null) // clear gate report when loading standalone data
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse files')
      setResults(null)
      setSbom(null)
      setDepGraph(null)
    }
  }, [])

  const loadGateReport = useCallback((jsonString: string) => {
    try {
      const data = JSON.parse(jsonString) as GateReport
      if (!data.build_id || !Array.isArray(data.actions)) {
        throw new Error('Invalid gate report: missing build_id or actions array')
      }
      setGateReport(data)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to parse gate report')
      setGateReport(null)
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

  // When a gate report is loaded, derive systemActions from the report; otherwise compute from enriched matches
  const computedSystemActions: SystemPackageAction[] = useMemo(() => {
    if (!sbom || !depGraph || enrichedMatches.length === 0) return []
    const binaryToRpm = buildBinaryToRpmIndex(sbom, depGraph.purlMetadata)
    const mainModuleVersions = buildMainModuleVersions(sbom)
    return computeSystemActions(enrichedMatches, binaryToRpm, mainModuleVersions)
  }, [sbom, depGraph, enrichedMatches])

  const gateReportSystemActions: SystemPackageAction[] = useMemo(() => {
    if (!gateReport) return []
    return mapReportActionsToSystemActions(gateReport.actions)
  }, [gateReport])

  const systemActions = gateReport ? gateReportSystemActions : computedSystemActions

  const addException = useCallback((exc: Exception) => {
    setExceptions(prev => prev.some(e => e.id === exc.id) ? prev : [...prev, exc])
  }, [])

  const removeException = useCallback((id: string) => {
    setExceptions(prev => prev.filter(e => e.id !== id))
  }, [])

  const importExceptions = useCallback((jsonString: string) => {
    try {
      const data = JSON.parse(jsonString)
      if (!Array.isArray(data)) return
      const valid = data.filter(
        (e): e is Exception => typeof e?.id === 'string' && typeof e?.reason === 'string'
      )
      setExceptions(valid)
    } catch {
      // ignore malformed JSON
    }
  }, [])

  const exportExceptions = useCallback(() => JSON.stringify(exceptions, null, 2), [exceptions])

  /** Export exceptions in the PackageExceptionEntry[] format used by the gate */
  const exportPackageExceptions = useCallback((): string => {
    if (!gateReport) return JSON.stringify([], null, 2)
    // Build package exception entries from the gate report actions that are excepted
    const entries: PackageExceptionEntry[] = gateReport.actions
      .filter(a => a.excepted)
      .map(a => ({
        package_type: a.package_type,
        package_name: a.package_name,
        reason: gateReport.applied_exceptions.find(e => e.id === a.exception_id)?.reason ?? '',
        expires: gateReport.applied_exceptions.find(e => e.id === a.exception_id)?.expires ?? '',
        cves_covered: a.modules.flatMap(mod => mod.cves.map(cve => ({
          cve_id: cve.id,
          severity: cve.severity,
          package_version: a.package_version,
          fixed_version: cve.fixed_version,
          has_fix: cve.has_fix,
        }))),
      }))
    return JSON.stringify(entries, null, 2)
  }, [gateReport])

  const isExcepted = useCallback((id: string) => exceptions.some(e => e.id === id), [exceptions])

  return {
    results, sbom, error, stats, actions, systemActions, enrichedMatches, exceptions,
    gateReport, loadData, loadGateReport, addException, removeException,
    importExceptions, exportExceptions, exportPackageExceptions, isExcepted,
  }
}
