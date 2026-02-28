import type { GrypeResults, EnrichedMatch, Severity, RemediationAction, DashboardStats } from './types'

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

export function computeStats(matches: EnrichedMatch[]): DashboardStats {
  const severityCounts = { ...EMPTY_SEVERITY_COUNTS }
  let fixableCount = 0
  let unfixableCount = 0
  let topEpss: { cve: string; epss: number } | null = null

  for (const match of matches) {
    severityCounts[match.vulnerability.severity] = (severityCounts[match.vulnerability.severity] || 0) + 1
    if (match.vulnerability.fix.state === 'fixed') fixableCount++
    else unfixableCount++
    const epssEntry = match.vulnerability.epss[0]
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
