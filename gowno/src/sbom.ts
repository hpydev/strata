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

export interface PurlMetadata {
  mainModules: Set<string>
  binaryPaths: Set<string>
}

export interface DepGraph {
  purlToComponent: Map<string, SbomComponent>
  refToPurl: Map<string, string>
  dependsOn: Map<string, string[]>     // purl -> purls it depends on
  dependedOnBy: Map<string, string[]>  // purl -> purls that depend on it
  purlMetadata: Map<string, PurlMetadata>  // aggregated across all components sharing a purl
}

export function buildDepGraph(sbom: SbomDocument): DepGraph {
  const purlToComponent = new Map<string, SbomComponent>()
  const refToPurl = new Map<string, string>()
  const purlMetadata = new Map<string, PurlMetadata>()

  // Index library components by purl (skip file entries)
  // Aggregate metadata across all components sharing the same purl
  for (const comp of sbom.components) {
    if (comp.purl) {
      purlToComponent.set(comp.purl, comp)
      refToPurl.set(comp['bom-ref'], comp.purl)

      if (!purlMetadata.has(comp.purl)) {
        purlMetadata.set(comp.purl, { mainModules: new Set(), binaryPaths: new Set() })
      }
      const meta = purlMetadata.get(comp.purl)!
      const mainModule = getProperty(comp, 'syft:metadata:mainModule')
      if (mainModule) meta.mainModules.add(mainModule)
      for (const loc of getLocations(comp)) {
        meta.binaryPaths.add(loc)
      }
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

  return { purlToComponent, refToPurl, dependsOn, dependedOnBy, purlMetadata }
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
  const meta = graph.purlMetadata.get(purl)

  const context: PackageContext = {
    installMethod: comp ? mapInstallMethod(getProperty(comp, 'syft:package:foundBy') ?? 'unknown') : 'unknown',
    locations: comp ? getLocations(comp) : [],
    dependedOnBy: (graph.dependedOnBy.get(purl) ?? []).map(purlToName),
    dependsOn: (graph.dependsOn.get(purl) ?? []).map(purlToName),
    mainModule: meta ? Array.from(meta.mainModules)[0] ?? null : null,
    binaryPaths: meta ? Array.from(meta.binaryPaths) : [],
  }

  return { ...match, packageContext: context }
}

export interface RpmInfo {
  name: string
  version: string
  purl: string
}

/** Map binary paths to their owning RPM package. Strategy:
 *  - Index all RPM components by name
 *  - For each Go binary in /usr/bin/, match basename to RPM name or mainModule last segment
 *  - Binaries in /usr/local/bin/ are treated as standalone (no RPM)
 */
export function buildBinaryToRpmIndex(
  sbom: SbomDocument, purlMetadata: Map<string, PurlMetadata>,
): Map<string, RpmInfo> {
  // Collect RPM packages by name
  const rpmByName = new Map<string, RpmInfo>()
  for (const comp of sbom.components) {
    const pkgType = getProperty(comp, 'syft:package:type')
    if (pkgType === 'rpm' && comp.purl) {
      rpmByName.set(comp.name, { name: comp.name, version: comp.version, purl: comp.purl })
    }
  }

  // Collect all unique Go binary paths and their mainModules
  const binaryMainModules = new Map<string, Set<string>>() // path -> mainModules
  for (const [, meta] of purlMetadata) {
    for (const binPath of meta.binaryPaths) {
      if (!binaryMainModules.has(binPath)) binaryMainModules.set(binPath, new Set())
      for (const mm of meta.mainModules) {
        binaryMainModules.get(binPath)!.add(mm)
      }
    }
  }

  const binaryToRpm = new Map<string, RpmInfo>()
  for (const [binPath, mainModules] of binaryMainModules) {
    // Skip standalone binaries (not shipped by RPM)
    if (binPath.startsWith('usr/local/') || binPath.startsWith('/usr/local/')) continue

    const basename = binPath.split('/').pop() ?? ''

    // Try exact match by binary basename
    if (rpmByName.has(basename)) {
      binaryToRpm.set(binPath, rpmByName.get(basename)!)
      continue
    }

    // Try matching mainModule last segment to RPM name
    for (const mm of mainModules) {
      const mmLastSegment = mm.split('/').pop() ?? ''
      if (rpmByName.has(mmLastSegment)) {
        binaryToRpm.set(binPath, rpmByName.get(mmLastSegment)!)
        break
      }
    }
  }

  return binaryToRpm
}

/** Build a map from Go mainModule path to its version.
 *  Finds components where name === mainModule (self-referencing), meaning
 *  the component IS the main binary entry and its version is the binary's version.
 */
export function buildMainModuleVersions(sbom: SbomDocument): Map<string, string> {
  const versions = new Map<string, string>()
  for (const comp of sbom.components) {
    if (!comp.version || !comp.purl) continue
    const mainModule = getProperty(comp, 'syft:metadata:mainModule')
    if (mainModule && comp.name === mainModule && comp.version !== 'UNKNOWN') {
      versions.set(mainModule, comp.version)
    }
  }
  return versions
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
