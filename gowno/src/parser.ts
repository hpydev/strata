import type { GrypeResults, GrypeMatch, EnrichedMatch, Severity, RemediationAction, DashboardStats, SystemPackageAction, SystemPackageType, VulnerableModule } from './types'
import type { RpmInfo } from './sbom'

const SEVERITY_WEIGHT: Record<Severity, number> = {
  Critical: 4, High: 3, Medium: 2, Low: 1, Negligible: 0, Unknown: 0,
}

const EMPTY_SEVERITY_COUNTS: Record<Severity, number> = {
  Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0,
}

export function parseGrypeResults(jsonString: string): GrypeResults {
  const data = JSON.parse(jsonString)
  if (!data.matches || !Array.isArray(data.matches)) {
    throw new Error('Invalid Grype results: missing matches array')
  }
  return data as GrypeResults
}

/** Deduplicate matches with same CVE+purl (differ only by binary location). Merges locations. */
export function deduplicateMatches(matches: GrypeMatch[]): GrypeMatch[] {
  const seen = new Map<string, GrypeMatch>()
  for (const match of matches) {
    const key = `${match.vulnerability.id}|${match.artifact.purl}`
    const existing = seen.get(key)
    if (!existing) {
      // Clone so we don't mutate the original
      seen.set(key, {
        ...match,
        artifact: { ...match.artifact, locations: [...match.artifact.locations] },
        matchDetails: [...match.matchDetails],
      })
    } else {
      // Merge locations and matchDetails from the duplicate
      for (const loc of match.artifact.locations) {
        if (!existing.artifact.locations.some(l => l.path === loc.path)) {
          existing.artifact.locations.push(loc)
        }
      }
      for (const md of match.matchDetails) {
        existing.matchDetails.push(md)
      }
    }
  }
  return Array.from(seen.values())
}

export function computeStats(matches: EnrichedMatch[]): DashboardStats {
  const severityCounts = { ...EMPTY_SEVERITY_COUNTS }
  let fixableCount = 0
  let unfixableCount = 0
  let topEpss: { cve: string; epss: number } | null = null

  for (const match of matches) {
    severityCounts[match.vulnerability.severity] = (severityCounts[match.vulnerability.severity] || 0) + 1
    if (match.vulnerability.fix.state === 'fixed') fixableCount++
    else unfixableCount++
    const epssEntry = match.vulnerability.epss?.[0]
    if (epssEntry && (!topEpss || epssEntry.epss > topEpss.epss)) {
      topEpss = { cve: match.vulnerability.id, epss: epssEntry.epss }
    }
  }

  return { totalMatches: matches.length, severityCounts, fixableCount, unfixableCount, topEpss }
}

export function computeActions(
  matches: EnrichedMatch[],
  rootMap: Map<string, string>, // purl -> root purl
): RemediationAction[] {
  const groups = new Map<string, RemediationAction>()

  for (const match of matches) {
    const purl = match.artifact.purl
    const isFixed = match.vulnerability.fix.state === 'fixed'
    const suggestedVersion = match.matchDetails[0]?.fix?.suggestedVersion ?? null
    const fixVersion = isFixed ? (suggestedVersion ?? match.vulnerability.fix.versions[0] ?? null) : null

    // Find the root package this should roll up into
    const rootPurl = rootMap.get(purl) ?? purl
    const isTransitive = rootPurl !== purl

    // For the group key, use the root package info
    let rootName: string
    let rootVersion: string
    let rootFixVersion: string | null

    if (isTransitive) {
      // Find the root match to get its info
      const rootMatch = matches.find(m => m.artifact.purl === rootPurl)
      if (rootMatch) {
        rootName = rootMatch.artifact.name
        rootVersion = rootMatch.artifact.version
        rootFixVersion = rootMatch.vulnerability.fix.state === 'fixed'
          ? (rootMatch.matchDetails[0]?.fix?.suggestedVersion ?? rootMatch.vulnerability.fix.versions[0] ?? null)
          : null
      } else {
        // Root not in matches — treat as own action
        rootName = match.artifact.name
        rootVersion = match.artifact.version
        rootFixVersion = fixVersion
      }
    } else {
      rootName = match.artifact.name
      rootVersion = match.artifact.version
      rootFixVersion = fixVersion
    }

    const key = rootFixVersion
      ? `${rootName}@${rootVersion}->${rootFixVersion}`
      : `${rootName}@${rootVersion}->unfixed`

    if (!groups.has(key)) {
      groups.set(key, {
        packageName: rootName,
        currentVersion: rootVersion,
        fixVersion: rootFixVersion,
        artifactType: match.artifact.type,
        installMethod: match.packageContext.installMethod,
        matches: [],
        transitiveMatches: [],
        transitivePackages: [],
        severityCounts: { ...EMPTY_SEVERITY_COUNTS },
        totalRisk: 0,
        impactScore: 0,
      })
    }

    const action = groups.get(key)!
    if (isTransitive) {
      action.transitiveMatches.push(match)
      if (!action.transitivePackages.includes(match.artifact.name)) {
        action.transitivePackages.push(match.artifact.name)
      }
    } else {
      action.matches.push(match)
    }
    action.severityCounts[match.vulnerability.severity]++
    action.totalRisk += match.vulnerability.risk
  }

  for (const action of groups.values()) {
    action.impactScore = Object.entries(action.severityCounts).reduce(
      (sum, [sev, count]) => sum + SEVERITY_WEIGHT[sev as Severity] * count, 0
    )
  }

  return Array.from(groups.values()).sort((a, b) => b.impactScore - a.impactScore)
}

interface ResolvedSystemPackage {
  key: string
  name: string
  version: string
  purl: string | null
  type: SystemPackageType
  updateHint: string
  binaryPaths: string[]
}

function resolveSystemPackage(
  match: EnrichedMatch, binaryToRpm: Map<string, RpmInfo>,
  mainModuleVersions: Map<string, string>,
): ResolvedSystemPackage {
  const art = match.artifact

  if (art.type === 'linux-kernel') {
    return {
      key: 'kernel',
      name: 'linux-kernel',
      version: art.version,
      purl: art.purl,
      type: 'kernel',
      updateHint: 'dnf update kernel',
      binaryPaths: [],
    }
  }

  if (art.type === 'python') {
    return {
      key: `pip:${art.name}`,
      name: art.name,
      version: art.version,
      purl: art.purl,
      type: 'pip',
      updateHint: `pip install --upgrade ${art.name}`,
      binaryPaths: [],
    }
  }

  // Go modules — look up binary paths in RPM index
  if (art.type === 'go-module') {
    const binPaths = match.packageContext.binaryPaths
    // Check if any binary path maps to an RPM
    for (const bp of binPaths) {
      const rpm = binaryToRpm.get(bp)
      if (rpm) {
        return {
          key: `rpm:${rpm.name}`,
          name: rpm.name,
          version: rpm.version,
          purl: rpm.purl,
          type: 'rpm',
          updateHint: `dnf update ${rpm.name}`,
          binaryPaths: binPaths,
        }
      }
    }
    // No RPM — standalone binary
    const mainModule = match.packageContext.mainModule
    const binName = binPaths[0]?.split('/').pop() ?? mainModule?.split('/').pop() ?? art.name
    const binVersion = (mainModule && mainModuleVersions.get(mainModule)) ?? art.version
    return {
      key: `binary:${binName}`,
      name: binName,
      version: binVersion,
      purl: null,
      type: 'standalone-binary',
      updateHint: `Update ${binName} binary manually`,
      binaryPaths: binPaths,
    }
  }

  // Fallback — treat as standalone
  return {
    key: `other:${art.name}`,
    name: art.name,
    version: art.version,
    purl: art.purl,
    type: 'standalone-binary',
    updateHint: `Update ${art.name}`,
    binaryPaths: [],
  }
}

export function computeSystemActions(
  matches: EnrichedMatch[], binaryToRpm: Map<string, RpmInfo>,
  mainModuleVersions: Map<string, string> = new Map(),
): SystemPackageAction[] {
  const groups = new Map<string, {
    resolved: ResolvedSystemPackage
    modules: Map<string, VulnerableModule> // keyed by purl
  }>()

  for (const match of matches) {
    const resolved = resolveSystemPackage(match, binaryToRpm, mainModuleVersions)

    if (!groups.has(resolved.key)) {
      groups.set(resolved.key, { resolved, modules: new Map() })
    }

    const group = groups.get(resolved.key)!
    const modulePurl = match.artifact.purl
    if (!group.modules.has(modulePurl)) {
      group.modules.set(modulePurl, {
        name: match.artifact.name,
        version: match.artifact.version,
        purl: modulePurl,
        matches: [],
      })
    }
    group.modules.get(modulePurl)!.matches.push(match)
  }

  const actions: SystemPackageAction[] = []
  for (const { resolved, modules } of groups.values()) {
    const sevCounts = { ...EMPTY_SEVERITY_COUNTS }
    let totalRisk = 0
    let hasFixable = false
    let hasUnfixable = false

    for (const mod of modules.values()) {
      for (const m of mod.matches) {
        sevCounts[m.vulnerability.severity]++
        totalRisk += m.vulnerability.risk
        if (m.vulnerability.fix.state === 'fixed') hasFixable = true
        else hasUnfixable = true
      }
    }

    const impactScore = Object.entries(sevCounts).reduce(
      (sum, [sev, count]) => sum + SEVERITY_WEIGHT[sev as Severity] * count, 0,
    )

    actions.push({
      systemPackageName: resolved.name,
      systemPackageVersion: resolved.version,
      systemPackagePurl: resolved.purl,
      type: resolved.type,
      updateHint: resolved.updateHint,
      vulnerableModules: Array.from(modules.values()),
      severityCounts: sevCounts,
      totalRisk,
      impactScore,
      binaryPaths: resolved.binaryPaths,
      hasFixableVulns: hasFixable,
      hasUnfixableVulns: hasUnfixable,
    })
  }

  return actions.sort((a, b) => b.impactScore - a.impactScore)
}
