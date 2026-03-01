import { useState } from 'react'
import type { SystemPackageAction, SystemPackageType, VulnerableModule, Severity, GateReport, AppliedPackageExceptionReport } from '../types'

interface ActionsViewProps {
  actions: SystemPackageAction[]
  gateReport?: GateReport | null
  onExportPackageExceptions?: () => void
}

const SEV_COLORS: Record<string, string> = {
  Critical: 'text-red-400', High: 'text-orange-400', Medium: 'text-yellow-400', Low: 'text-blue-400',
}

const TYPE_BADGE: Record<SystemPackageType, { label: string; color: string }> = {
  rpm: { label: 'RPM', color: 'bg-blue-900 text-blue-300' },
  pip: { label: 'pip', color: 'bg-green-900 text-green-300' },
  kernel: { label: 'Kernel', color: 'bg-red-900 text-red-300' },
  'standalone-binary': { label: 'Binary', color: 'bg-purple-900 text-purple-300' },
}

/** Format small numbers with enough precision to avoid showing "0.0" */
function fmtRisk(n: number): string {
  if (n === 0) return '0'
  if (n >= 1) return n.toFixed(1)
  if (n >= 0.01) return n.toFixed(2)
  return n.toFixed(3)
}

function fmtEpss(n: number): string {
  const pct = n * 100
  if (pct >= 1) return pct.toFixed(1) + '%'
  if (pct >= 0.01) return pct.toFixed(2) + '%'
  return '<0.01%'
}

function GateReportBanner({ report, onExportExceptions }: { report: GateReport; onExportExceptions?: () => void }) {
  return (
    <div className={`rounded-lg border px-4 py-3 ${report.passed ? 'border-green-800 bg-green-950/50' : 'border-red-800 bg-red-950/50'}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <span className={`rounded-full px-3 py-1 text-xs font-bold ${report.passed ? 'bg-green-800 text-green-200' : 'bg-red-800 text-red-200'}`}>
            {report.passed ? 'PASSED' : 'FAILED'}
          </span>
          <div className="text-sm">
            <span className="text-gray-400">Build: </span>
            <span className="font-mono text-gray-200">{report.build_id}</span>
          </div>
          <div className="text-sm">
            <span className="text-gray-400">AMI: </span>
            <span className="font-mono text-gray-200">{report.ami_id}</span>
          </div>
          <div className="text-sm text-gray-500">{report.timestamp}</div>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex gap-2 text-xs">
            {report.counts.CRITICAL > 0 && <span className="text-red-400">{report.counts.CRITICAL} Critical</span>}
            {report.counts.HIGH > 0 && <span className="text-orange-400">{report.counts.HIGH} High</span>}
            {report.counts.MEDIUM > 0 && <span className="text-yellow-400">{report.counts.MEDIUM} Medium</span>}
            {report.counts.LOW > 0 && <span className="text-blue-400">{report.counts.LOW} Low</span>}
          </div>
          {onExportExceptions && (
            <button onClick={onExportExceptions}
              className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">
              Export Exceptions
            </button>
          )}
        </div>
      </div>
    </div>
  )
}

function AppliedExceptionsTable({ exceptions }: { exceptions: AppliedPackageExceptionReport[] }) {
  if (exceptions.length === 0) return null
  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900 p-4">
      <h3 className="mb-2 text-sm font-semibold text-gray-400">Applied Exceptions</h3>
      <table className="w-full text-xs">
        <thead>
          <tr className="text-gray-500">
            <th className="pb-1 text-left">ID</th>
            <th className="pb-1 text-left">Package</th>
            <th className="pb-1 text-left">Reason</th>
            <th className="pb-1 text-left">Expires</th>
            <th className="pb-1 text-left">Reviewer</th>
            <th className="pb-1 text-right">CVEs</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-800/50">
          {exceptions.map(exc => (
            <tr key={exc.id}>
              <td className="py-1 font-mono text-gray-300">{exc.id}</td>
              <td className="py-1 text-gray-400">{exc.package_type}/{exc.package_name}</td>
              <td className="py-1 text-gray-400">{exc.reason}</td>
              <td className="py-1 text-gray-500">{exc.expires}</td>
              <td className="py-1 text-gray-500">{exc.reviewer}</td>
              <td className="py-1 text-right text-gray-400">{exc.cves_covered}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function ActionsView({ actions, gateReport, onExportPackageExceptions }: ActionsViewProps) {
  const fixable = actions.filter(a => a.hasFixableVulns)
  const unfixable = actions.filter(a => !a.hasFixableVulns)

  return (
    <div className="space-y-6 p-6">
      {gateReport && (
        <>
          <GateReportBanner report={gateReport} onExportExceptions={onExportPackageExceptions} />
          <AppliedExceptionsTable exceptions={gateReport.applied_exceptions ?? []} />
        </>
      )}
      {fixable.length > 0 && (
        <div className="space-y-3">
          {fixable.map(a => <ActionCard key={a.systemPackageName} action={a} />)}
        </div>
      )}
      {unfixable.length > 0 && (
        <div>
          <h3 className="mb-3 text-sm font-semibold uppercase text-gray-500">No Fix Available</h3>
          <div className="space-y-3">
            {unfixable.map(a => <ActionCard key={a.systemPackageName} action={a} />)}
          </div>
        </div>
      )}
    </div>
  )
}

function ActionCard({ action }: { action: SystemPackageAction }) {
  const [expanded, setExpanded] = useState(false)
  const badge = TYPE_BADGE[action.type]
  const sevDisplay = (['Critical', 'High', 'Medium', 'Low'] as Severity[])
    .filter(s => action.severityCounts[s] > 0)
    .map(s => `${action.severityCounts[s]} ${s}`)
  const moduleNames = action.vulnerableModules.map(m => m.name).join(', ')
  const totalCves = action.vulnerableModules.reduce((sum, m) => sum + m.matches.length, 0)

  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900">
      <button className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-gray-800/50"
        onClick={() => setExpanded(!expanded)}>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-3">
            <span className={`rounded px-2 py-0.5 text-xs font-medium ${badge.color}`}>{badge.label}</span>
            <span className="font-medium text-gray-200">{action.systemPackageName}</span>
            <span className="text-gray-500">{action.systemPackageVersion}</span>
          </div>
          <div className="mt-1.5 font-mono text-xs text-gray-400">{action.updateHint}</div>
          <p className="mt-1 text-xs text-gray-500">
            {totalCves} CVE{totalCves !== 1 ? 's' : ''} across {moduleNames}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-4">
          <div className="flex gap-2 text-xs">
            {sevDisplay.map(s => {
              const sev = s.split(' ')[1]
              return <span key={s} className={SEV_COLORS[sev]}>{s}</span>
            })}
          </div>
          <span className="text-xs text-gray-500">Risk: {fmtRisk(action.totalRisk)}</span>
          <span className="text-gray-500">{expanded ? '\u25B2' : '\u25BC'}</span>
        </div>
      </button>
      {expanded && (
        <div className="border-t border-gray-800 px-4 py-3">
          {action.binaryPaths.length > 0 && (
            <div className="mb-3">
              <span className="text-xs font-medium text-gray-500">Binary paths: </span>
              <span className="font-mono text-xs text-gray-400">{action.binaryPaths.join(', ')}</span>
            </div>
          )}
          {action.vulnerableModules.map(mod => (
            <ModuleCveTable key={mod.purl} module={mod} />
          ))}
        </div>
      )}
    </div>
  )
}

function ModuleCveTable({ module }: { module: VulnerableModule }) {
  return (
    <div className="mb-3 last:mb-0">
      <h4 className="mb-1 text-xs font-medium text-gray-400">{module.name} {module.version}</h4>
      <table className="w-full text-xs">
        <thead>
          <tr className="text-gray-500">
            <th className="pb-1 text-left">CVE</th>
            <th className="pb-1 text-left">Severity</th>
            <th className="pb-1 text-left">Fix</th>
            <th className="pb-1 text-right">Risk</th>
            <th className="pb-1 text-right">EPSS</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-800/50">
          {module.matches.map(m => (
            <tr key={m.vulnerability.id}>
              <td className="py-1 font-mono">{m.vulnerability.id}</td>
              <td className={`py-1 ${SEV_COLORS[m.vulnerability.severity]}`}>{m.vulnerability.severity}</td>
              <td className="py-1 text-gray-400">
                {m.vulnerability.fix.state === 'fixed'
                  ? m.vulnerability.fix.versions[0] ?? 'yes'
                  : <span className="text-gray-600">none</span>}
              </td>
              <td className="py-1 text-right">{fmtRisk(m.vulnerability.risk)}</td>
              <td className="py-1 text-right">
                {m.vulnerability.epss?.[0] ? fmtEpss(m.vulnerability.epss[0].epss) : '-'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
