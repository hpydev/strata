import { describe, it, expect } from 'vitest'
import { parseSbom, buildDepGraph, enrichMatch, findRootPackage, mapInstallMethod, buildBinaryToRpmIndex, buildMainModuleVersions } from './sbom'
import type { SbomDocument, GrypeMatch } from './types'

function makeSbom(overrides?: Partial<SbomDocument>): SbomDocument {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {},
    components: [
      { 'bom-ref': 'pkg:pypi/requests@2.25.1?id=1', type: 'library', name: 'requests', version: '2.25.1',
        purl: 'pkg:pypi/requests@2.25.1',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
          { name: 'syft:location:0:path', value: 'usr/lib/python3.9/site-packages/requests-2.25.1.egg-info/PKG-INFO' },
        ] },
      { 'bom-ref': 'pkg:pypi/urllib3@1.25.10?id=2', type: 'library', name: 'urllib3', version: '1.25.10',
        purl: 'pkg:pypi/urllib3@1.25.10',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
          { name: 'syft:location:0:path', value: 'usr/lib/python3.9/site-packages/urllib3-1.25.10.egg-info/PKG-INFO' },
        ] },
      { 'bom-ref': 'pkg:pypi/idna@2.10?id=3', type: 'library', name: 'idna', version: '2.10',
        purl: 'pkg:pypi/idna@2.10',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
        ] },
      { 'bom-ref': 'pkg:pypi/cryptography@36.0.1?id=4', type: 'library', name: 'cryptography', version: '36.0.1',
        purl: 'pkg:pypi/cryptography@36.0.1',
        properties: [
          { name: 'syft:package:foundBy', value: 'python-installed-package-cataloger' },
        ] },
      { 'bom-ref': 'pkg:golang/stdlib@1.24.11?id=5', type: 'library', name: 'stdlib', version: '1.24.11',
        purl: 'pkg:golang/stdlib@1.24.11',
        properties: [
          { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
        ] },
      { 'bom-ref': 'file-entry', type: 'file', name: '/etc/passwd', version: '' },
    ],
    dependencies: [
      { ref: 'pkg:pypi/requests@2.25.1?id=1', dependsOn: ['pkg:pypi/urllib3@1.25.10?id=2', 'pkg:pypi/idna@2.10?id=3'] },
      { ref: 'pkg:pypi/urllib3@1.25.10?id=2', dependsOn: [] },
      { ref: 'pkg:pypi/idna@2.10?id=3', dependsOn: [] },
    ],
    ...overrides,
  }
}

function makeGrypeMatch(purl: string, name: string, version: string): GrypeMatch {
  return {
    vulnerability: { id: `CVE-${name}`, dataSource: '', namespace: '', severity: 'High',
      urls: [], description: 'test', cvss: [], epss: [], cwes: [],
      fix: { versions: ['9.9.9'], state: 'fixed' }, advisories: [], risk: 50 },
    relatedVulnerabilities: [],
    matchDetails: [{ type: 'exact', matcher: 'test', searchedBy: { namespace: 'test' },
      found: { vulnerabilityID: `CVE-${name}`, versionConstraint: '' },
      fix: { suggestedVersion: '9.9.9' } }],
    artifact: { id: '1', name, version, type: 'python', locations: [],
      language: 'python', licenses: [], cpes: [], purl, upstreams: [] },
  }
}

describe('parseSbom', () => {
  it('parses valid SBOM JSON string', () => {
    const sbom = makeSbom()
    const parsed = parseSbom(JSON.stringify(sbom))
    expect(parsed.components.length).toBeGreaterThan(0)
    expect(parsed.bomFormat).toBe('CycloneDX')
  })

  it('throws on missing bomFormat', () => {
    expect(() => parseSbom(JSON.stringify({ components: [], dependencies: [] }))).toThrow('bomFormat')
  })

  it('throws on missing components array', () => {
    expect(() => parseSbom(JSON.stringify({ bomFormat: 'CycloneDX', dependencies: [] }))).toThrow('components')
  })

  it('throws on missing dependencies array', () => {
    expect(() => parseSbom(JSON.stringify({ bomFormat: 'CycloneDX', components: [] }))).toThrow('dependencies')
  })
})

describe('buildDepGraph', () => {
  it('builds forward and reverse dependency maps keyed by purl', () => {
    const sbom = makeSbom()
    const graph = buildDepGraph(sbom)

    expect(graph.purlToComponent.has('pkg:pypi/requests@2.25.1')).toBe(true)
    expect(graph.purlToComponent.has('pkg:pypi/urllib3@1.25.10')).toBe(true)
    // file components should be excluded
    expect(graph.purlToComponent.size).toBe(5)
  })

  it('maps forward deps (dependsOn) by purl', () => {
    const graph = buildDepGraph(makeSbom())
    expect(graph.dependsOn.get('pkg:pypi/requests@2.25.1')).toEqual(
      expect.arrayContaining(['pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    )
  })

  it('maps reverse deps (dependedOnBy) by purl', () => {
    const graph = buildDepGraph(makeSbom())
    expect(graph.dependedOnBy.get('pkg:pypi/urllib3@1.25.10')).toEqual(['pkg:pypi/requests@2.25.1'])
    expect(graph.dependedOnBy.get('pkg:pypi/idna@2.10')).toEqual(['pkg:pypi/requests@2.25.1'])
  })

  it('aggregates purlMetadata across multiple components sharing a purl', () => {
    const sbom = makeSbom({
      components: [
        { 'bom-ref': 'ref-a', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/aws/amazon-ssm-agent' },
            { name: 'syft:location:0:path', value: 'usr/bin/ssm-agent-worker' },
          ] },
        { 'bom-ref': 'ref-b', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/aws/amazon-ssm-agent' },
            { name: 'syft:location:0:path', value: 'usr/bin/ssm-document-worker' },
          ] },
        { 'bom-ref': 'ref-c', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/anchore/syft' },
            { name: 'syft:location:0:path', value: 'usr/local/bin/syft' },
          ] },
      ],
      dependencies: [],
    })
    const graph = buildDepGraph(sbom)
    const meta = graph.purlMetadata.get('pkg:golang/stdlib@1.24.11')!
    expect(meta.mainModules).toEqual(new Set(['github.com/aws/amazon-ssm-agent', 'github.com/anchore/syft']))
    expect(meta.binaryPaths).toEqual(new Set(['usr/bin/ssm-agent-worker', 'usr/bin/ssm-document-worker', 'usr/local/bin/syft']))
  })
})

describe('mapInstallMethod', () => {
  it('maps python-installed-package-cataloger to pip/system', () => {
    expect(mapInstallMethod('python-installed-package-cataloger')).toBe('pip/system')
  })
  it('maps go-module-binary-cataloger to Go binary', () => {
    expect(mapInstallMethod('go-module-binary-cataloger')).toBe('Go binary')
  })
  it('maps linux-kernel-cataloger to kernel', () => {
    expect(mapInstallMethod('linux-kernel-cataloger')).toBe('kernel')
  })
  it('returns raw value for unknown catalogers', () => {
    expect(mapInstallMethod('rpm-db-cataloger')).toBe('rpm-db-cataloger')
  })
})

describe('enrichMatch', () => {
  it('adds install method and locations from SBOM', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/requests@2.25.1', 'requests', '2.25.1')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.installMethod).toBe('pip/system')
    expect(enriched.packageContext.locations).toContain('usr/lib/python3.9/site-packages/requests-2.25.1.egg-info/PKG-INFO')
  })

  it('adds reverse dependency info', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/urllib3@1.25.10', 'urllib3', '1.25.10')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.dependedOnBy).toContain('requests')
  })

  it('handles packages not in SBOM gracefully', () => {
    const graph = buildDepGraph(makeSbom())
    const match = makeGrypeMatch('pkg:pypi/unknown@1.0.0', 'unknown', '1.0.0')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.installMethod).toBe('unknown')
    expect(enriched.packageContext.locations).toEqual([])
    expect(enriched.packageContext.mainModule).toBeNull()
    expect(enriched.packageContext.binaryPaths).toEqual([])
  })

  it('populates mainModule and binaryPaths from purlMetadata', () => {
    const sbom = makeSbom({
      components: [
        { 'bom-ref': 'ref-go', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/aws/amazon-ssm-agent' },
            { name: 'syft:location:0:path', value: 'usr/bin/ssm-agent-worker' },
          ] },
      ],
      dependencies: [],
    })
    const graph = buildDepGraph(sbom)
    const match = makeGrypeMatch('pkg:golang/stdlib@1.24.11', 'stdlib', '1.24.11')
    const enriched = enrichMatch(match, graph)
    expect(enriched.packageContext.mainModule).toBe('github.com/aws/amazon-ssm-agent')
    expect(enriched.packageContext.binaryPaths).toContain('usr/bin/ssm-agent-worker')
  })
})

describe('buildBinaryToRpmIndex', () => {
  function makeRpmSbom(): SbomDocument {
    return {
      bomFormat: 'CycloneDX', specVersion: '1.6', metadata: {},
      components: [
        // RPM package
        { 'bom-ref': 'rpm-ssm', type: 'library', name: 'amazon-ssm-agent', version: '3.3.3598.0',
          purl: 'pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0',
          properties: [{ name: 'syft:package:type', value: 'rpm' }] },
        // Go binary component in /usr/bin
        { 'bom-ref': 'go-stdlib-ssm', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/aws/amazon-ssm-agent' },
            { name: 'syft:location:0:path', value: 'usr/bin/ssm-agent-worker' },
          ] },
        // Go binary in /usr/local/bin (standalone)
        { 'bom-ref': 'go-stdlib-syft', type: 'library', name: 'stdlib', version: '1.24.11',
          purl: 'pkg:golang/stdlib@1.24.11',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:metadata:mainModule', value: 'github.com/anchore/syft' },
            { name: 'syft:location:0:path', value: 'usr/local/bin/syft' },
          ] },
      ],
      dependencies: [],
    }
  }

  it('maps /usr/bin binaries to RPM by mainModule last segment', () => {
    const sbom = makeRpmSbom()
    const graph = buildDepGraph(sbom)
    const index = buildBinaryToRpmIndex(sbom, graph.purlMetadata)
    const rpm = index.get('usr/bin/ssm-agent-worker')
    expect(rpm).toBeDefined()
    expect(rpm!.name).toBe('amazon-ssm-agent')
    expect(rpm!.version).toBe('3.3.3598.0')
  })

  it('treats /usr/local/bin binaries as standalone (no RPM)', () => {
    const sbom = makeRpmSbom()
    const graph = buildDepGraph(sbom)
    const index = buildBinaryToRpmIndex(sbom, graph.purlMetadata)
    expect(index.has('usr/local/bin/syft')).toBe(false)
  })

  it('matches binary basename to RPM name', () => {
    const sbom: SbomDocument = {
      bomFormat: 'CycloneDX', specVersion: '1.6', metadata: {},
      components: [
        { 'bom-ref': 'rpm-mytool', type: 'library', name: 'mytool', version: '2.0.0',
          purl: 'pkg:rpm/amzn/mytool@2.0.0',
          properties: [{ name: 'syft:package:type', value: 'rpm' }] },
        { 'bom-ref': 'go-lib', type: 'library', name: 'somelib', version: '1.0.0',
          purl: 'pkg:golang/somelib@1.0.0',
          properties: [
            { name: 'syft:package:foundBy', value: 'go-module-binary-cataloger' },
            { name: 'syft:location:0:path', value: 'usr/bin/mytool' },
          ] },
      ],
      dependencies: [],
    }
    const graph = buildDepGraph(sbom)
    const index = buildBinaryToRpmIndex(sbom, graph.purlMetadata)
    expect(index.get('usr/bin/mytool')?.name).toBe('mytool')
  })
})

describe('buildMainModuleVersions', () => {
  it('extracts version from self-referencing mainModule components', () => {
    const sbom: SbomDocument = {
      bomFormat: 'CycloneDX', specVersion: '1.6', metadata: {},
      components: [
        // Self-referencing: name === mainModule → this IS the binary
        { 'bom-ref': 'ref-syft', type: 'library', name: 'github.com/anchore/syft', version: 'v1.42.1',
          purl: 'pkg:golang/github.com/anchore/syft@v1.42.1',
          properties: [
            { name: 'syft:metadata:mainModule', value: 'github.com/anchore/syft' },
            { name: 'syft:location:0:path', value: 'usr/local/bin/syft' },
          ] },
        // Non-self-referencing: a dependency of syft
        { 'bom-ref': 'ref-otel', type: 'library', name: 'go.opentelemetry.io/otel/sdk', version: 'v1.39.0',
          purl: 'pkg:golang/go.opentelemetry.io/otel/sdk@v1.39.0',
          properties: [
            { name: 'syft:metadata:mainModule', value: 'github.com/anchore/syft' },
            { name: 'syft:location:0:path', value: 'usr/local/bin/syft' },
          ] },
        // Self-referencing but UNKNOWN version — should be excluded
        { 'bom-ref': 'ref-ssm', type: 'library', name: 'github.com/aws/amazon-ssm-agent', version: 'UNKNOWN',
          purl: 'pkg:golang/github.com/aws/amazon-ssm-agent@UNKNOWN',
          properties: [
            { name: 'syft:metadata:mainModule', value: 'github.com/aws/amazon-ssm-agent' },
          ] },
      ],
      dependencies: [],
    }
    const versions = buildMainModuleVersions(sbom)
    expect(versions.get('github.com/anchore/syft')).toBe('v1.42.1')
    expect(versions.has('github.com/aws/amazon-ssm-agent')).toBe(false)
  })
})

describe('findRootPackage', () => {
  it('returns self for packages nothing depends on', () => {
    const graph = buildDepGraph(makeSbom())
    const vulnerablePurls = new Set(['pkg:pypi/requests@2.25.1', 'pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    expect(findRootPackage('pkg:pypi/requests@2.25.1', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
    expect(findRootPackage('pkg:pypi/cryptography@36.0.1', graph, vulnerablePurls)).toBe('pkg:pypi/cryptography@36.0.1')
  })

  it('returns vulnerable parent for transitive deps', () => {
    const graph = buildDepGraph(makeSbom())
    const vulnerablePurls = new Set(['pkg:pypi/requests@2.25.1', 'pkg:pypi/urllib3@1.25.10', 'pkg:pypi/idna@2.10'])
    expect(findRootPackage('pkg:pypi/urllib3@1.25.10', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
    expect(findRootPackage('pkg:pypi/idna@2.10', graph, vulnerablePurls)).toBe('pkg:pypi/requests@2.25.1')
  })

  it('returns self when parent is not vulnerable', () => {
    const graph = buildDepGraph(makeSbom())
    // Only urllib3 is vulnerable, not requests
    const vulnerablePurls = new Set(['pkg:pypi/urllib3@1.25.10'])
    expect(findRootPackage('pkg:pypi/urllib3@1.25.10', graph, vulnerablePurls)).toBe('pkg:pypi/urllib3@1.25.10')
  })

  it('handles circular dependencies without infinite recursion', () => {
    const sbom = makeSbom({
      dependencies: [
        { ref: 'pkg:pypi/requests@2.25.1?id=1', dependsOn: ['pkg:pypi/urllib3@1.25.10?id=2'] },
        { ref: 'pkg:pypi/urllib3@1.25.10?id=2', dependsOn: ['pkg:pypi/requests@2.25.1?id=1'] },
      ],
    })
    const graph = buildDepGraph(sbom)
    const vulnerablePurls = new Set(['pkg:pypi/requests@2.25.1', 'pkg:pypi/urllib3@1.25.10'])
    // Should terminate without stack overflow, returning one of the cycle members
    const root = findRootPackage('pkg:pypi/urllib3@1.25.10', graph, vulnerablePurls)
    expect(vulnerablePurls.has(root)).toBe(true)
  })
})
