// === Grype JSON input types ===

export interface GrypeResults {
  matches: GrypeMatch[]
  source: { type: string; target: string }
  distro: { name: string; version: string; idLike?: string[] }
  descriptor: { name: string; version: string }
}

export interface GrypeMatch {
  vulnerability: Vulnerability
  relatedVulnerabilities: RelatedVulnerability[]
  matchDetails: MatchDetail[]
  artifact: Artifact
}

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Negligible' | 'Unknown'

export interface Vulnerability {
  id: string
  dataSource: string
  namespace: string
  severity: Severity
  urls: string[]
  description: string
  cvss: CVSS[]
  epss?: EPSS[]
  cwes?: CWE[]
  fix: Fix
  advisories: string[]
  risk: number
}

export interface Fix {
  versions: string[]
  state: string
  available?: { version: string; date: string; kind: string }[]
}

export interface CVSS {
  type?: string; source?: string; version: string; vector: string
  metrics: { baseScore: number; exploitabilityScore: number; impactScore: number }
  vendorMetadata?: Record<string, unknown>
}

export interface EPSS { cve: string; epss: number; percentile: number; date: string }
export interface CWE { cve: string; cwe: string; source: string; type: string }

export interface MatchDetail {
  type: string; matcher: string
  searchedBy: { language?: string; namespace: string; package?: { name: string; version: string }; cpes?: string[] }
  found: { vulnerabilityID: string; versionConstraint: string; cpes?: string[] }
  fix?: { suggestedVersion: string }
}

export interface RelatedVulnerability {
  id: string; dataSource: string; namespace: string; severity: Severity
  urls: string[]; description: string; cvss: CVSS[]; epss: EPSS[]; cwes?: CWE[]
}

export interface Artifact {
  id: string; name: string; version: string; type: string
  locations: { path: string }[]; language: string; licenses: string[]
  cpes: string[]; purl: string; upstreams: { name: string }[]
}

// === CycloneDX SBOM types ===

export interface SbomDocument {
  bomFormat: string
  specVersion: string
  components: SbomComponent[]
  dependencies: SbomDependency[]
  metadata: { timestamp?: string; tools?: unknown; component?: unknown }
}

export interface SbomComponent {
  'bom-ref': string
  type: string
  name: string
  version: string
  purl?: string
  cpe?: string
  licenses?: { license: { name: string } }[]
  properties?: { name: string; value: string }[]
}

export interface SbomDependency {
  ref: string
  dependsOn: string[]
}

// === Derived / enriched types ===

export interface PackageContext {
  installMethod: string   // human label: "pip/system", "Go binary", "kernel"
  locations: string[]     // disk paths from syft:location:N:path
  dependedOnBy: string[]  // package names that depend on this one
  dependsOn: string[]     // package names this one depends on
  mainModule: string | null  // Go mainModule from syft:metadata:mainModule
  binaryPaths: string[]      // all binary locations for this purl
}

export interface EnrichedMatch extends GrypeMatch {
  packageContext: PackageContext
}

export interface Exception {
  id: string
  reason: string
  expires?: string
}

export interface RemediationAction {
  packageName: string
  currentVersion: string
  fixVersion: string | null
  artifactType: string
  installMethod: string
  matches: EnrichedMatch[]           // direct CVEs for this package
  transitiveMatches: EnrichedMatch[] // CVEs from transitive deps rolled up
  transitivePackages: string[]       // names of transitive deps included
  severityCounts: Record<Severity, number>
  totalRisk: number
  impactScore: number
}

export type SystemPackageType = 'rpm' | 'standalone-binary' | 'pip' | 'kernel'

export interface VulnerableModule {
  name: string
  version: string
  purl: string
  matches: EnrichedMatch[]
}

export interface SystemPackageAction {
  systemPackageName: string
  systemPackageVersion: string
  systemPackagePurl: string | null
  type: SystemPackageType
  updateHint: string
  vulnerableModules: VulnerableModule[]
  severityCounts: Record<Severity, number>
  totalRisk: number
  impactScore: number
  binaryPaths: string[]
  hasFixableVulns: boolean
  hasUnfixableVulns: boolean
}

export interface DashboardStats {
  totalMatches: number
  severityCounts: Record<Severity, number>
  fixableCount: number
  unfixableCount: number
  topEpss: { cve: string; epss: number } | null
}

// Gate Report types (produced by Go gate, consumed by gowno)
export interface GateReport {
  build_id: string
  ami_id: string
  timestamp: string
  passed: boolean
  actions: PackageActionReport[]
  counts: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number; UNKNOWN: number }
  findings: FindingReport[]
  applied_exceptions: AppliedPackageExceptionReport[]
}

export interface PackageActionReport {
  package_type: string
  package_name: string
  package_version: string
  update_hint: string
  binary_paths?: string[]
  modules: VulnerableModuleReport[]
  severity_counts: Record<string, number>
  has_fixable: boolean
  has_unfixable: boolean
  blocking: boolean
  excepted: boolean
  exception_id?: string
}

export interface VulnerableModuleReport {
  name: string
  version: string
  purl: string
  cves: CVEInfoReport[]
}

export interface CVEInfoReport {
  id: string
  severity: string
  fixed_version?: string
  has_fix: boolean
  description?: string
  cvss?: number
  epss?: number
  state: string
}

export interface FindingReport {
  cve_id: string
  severity: string
  package_name: string
  package_version: string
  fixed_version?: string
  has_fix: boolean
  state: string
}

export interface AppliedPackageExceptionReport {
  id: string
  package_type: string
  package_name: string
  reason: string
  expires: string
  reviewer: string
  cves_covered: number
}

export interface PackageExceptionEntry {
  package_type: string
  package_name: string
  reason: string
  expires: string
  cves_covered: {
    cve_id: string
    severity: string
    package_version: string
    fixed_version?: string
    has_fix: boolean
  }[]
}
