import type { SbomDocument, SbomComponent, GrypeMatch, EnrichedMatch, PackageContext } from './types'

const INSTALL_METHOD_MAP: Record<string, string> = {
  'python-installed-package-cataloger': 'pip/system',
  'go-module-binary-cataloger': 'Go binary',
  'linux-kernel-cataloger': 'kernel',
}

export function mapInstallMethod(foundBy: string): string {
  return INSTALL_METHOD_MAP[foundBy] ?? foundBy
}

export function parseSbom(jsonString: string): SbomDocument {
  const data = JSON.parse(jsonString)
  if (!data.bomFormat) {
    throw new Error('Invalid SBOM: missing bomFormat field')
  }
  if (!Array.isArray(data.components)) {
    throw new Error('Invalid SBOM: missing components array')
  }
  if (!Array.isArray(data.dependencies)) {
    throw new Error('Invalid SBOM: missing dependencies array')
  }
  return data as SbomDocument
}

export interface DepGraph {
  purlToComponent: Map<string, SbomComponent>
  refToPurl: Map<string, string>
  dependsOn: Map<string, string[]>     // purl -> purls it depends on
  dependedOnBy: Map<string, string[]>  // purl -> purls that depend on it
}

export function buildDepGraph(sbom: SbomDocument): DepGraph {
  const purlToComponent = new Map<string, SbomComponent>()
  const refToPurl = new Map<string, string>()

  // Index library components by purl (skip file entries)
  for (const comp of sbom.components) {
    if (comp.purl) {
      purlToComponent.set(comp.purl, comp)
      refToPurl.set(comp['bom-ref'], comp.purl)
    }
  }

  // Build dependency maps keyed by purl
  const dependsOn = new Map<string, string[]>()
  const dependedOnBy = new Map<string, string[]>()

  for (const dep of sbom.dependencies) {
    const parentPurl = refToPurl.get(dep.ref)
    if (!parentPurl) continue

    const childPurls: string[] = []
    for (const childRef of dep.dependsOn) {
      const childPurl = refToPurl.get(childRef)
      if (!childPurl) continue
      childPurls.push(childPurl)

      if (!dependedOnBy.has(childPurl)) dependedOnBy.set(childPurl, [])
      dependedOnBy.get(childPurl)!.push(parentPurl)
    }
    dependsOn.set(parentPurl, childPurls)
  }

  return { purlToComponent, refToPurl, dependsOn, dependedOnBy }
}

function getProperty(comp: SbomComponent, name: string): string | undefined {
  return comp.properties?.find(p => p.name === name)?.value
}

function getLocations(comp: SbomComponent): string[] {
  return (comp.properties ?? [])
    .filter(p => p.name.match(/^syft:location:\d+:path$/))
    .map(p => p.value)
}

function purlToName(purl: string): string {
  // pkg:pypi/requests@2.25.1 -> requests
  // pkg:golang/github.com/go-git/go-git/v5@v5.15.0 -> github.com/go-git/go-git/v5
  const withoutScheme = purl.replace(/^pkg:[^/]+\//, '')
  return withoutScheme.split('@')[0]
}

export function enrichMatch(match: GrypeMatch, graph: DepGraph): EnrichedMatch {
  const purl = match.artifact.purl
  const comp = graph.purlToComponent.get(purl)

  const context: PackageContext = {
    installMethod: comp ? mapInstallMethod(getProperty(comp, 'syft:package:foundBy') ?? 'unknown') : 'unknown',
    locations: comp ? getLocations(comp) : [],
    dependedOnBy: (graph.dependedOnBy.get(purl) ?? []).map(purlToName),
    dependsOn: (graph.dependsOn.get(purl) ?? []).map(purlToName),
  }

  return { ...match, packageContext: context }
}

export function findRootPackage(
  purl: string, graph: DepGraph, vulnerablePurls: Set<string>,
  visited: Set<string> = new Set(),
): string {
  visited.add(purl)
  const parents = graph.dependedOnBy.get(purl) ?? []
  // Find a parent that is itself vulnerable — that's the root we roll up into
  for (const parent of parents) {
    if (vulnerablePurls.has(parent) && !visited.has(parent)) {
      // Recurse: the parent might also have a vulnerable parent
      return findRootPackage(parent, graph, vulnerablePurls, visited)
    }
  }
  // No vulnerable parent found — this package is its own root
  return purl
}
