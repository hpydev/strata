import { useState } from 'react'
import type { RemediationAction, EnrichedMatch, Severity } from '../types'

interface ActionsViewProps { actions: RemediationAction[] }

const SEV_COLORS: Record<string, string> = {
  Critical: 'text-red-400', High: 'text-orange-400', Medium: 'text-yellow-400', Low: 'text-blue-400',
}

export function ActionsView({ actions }: ActionsViewProps) {
  const fixable = actions.filter(a => a.fixVersion !== null)
  const unfixable = actions.filter(a => a.fixVersion === null)

  return (
    <div className="space-y-6 p-6">
      {fixable.length > 0 && (
        <div className="space-y-3">
          {fixable.map(a => <ActionCard key={`${a.packageName}-${a.fixVersion}`} action={a} />)}
        </div>
      )}
      {unfixable.length > 0 && (
        <div>
          <h3 className="mb-3 text-sm font-semibold uppercase text-gray-500">No Fix Available</h3>
          <div className="space-y-3">
            {unfixable.map(a => <ActionCard key={a.packageName} action={a} />)}
          </div>
        </div>
      )}
    </div>
  )
}

function ActionCard({ action }: { action: RemediationAction }) {
  const [expanded, setExpanded] = useState(false)
  const sevDisplay = (['Critical', 'High', 'Medium', 'Low'] as Severity[])
    .filter(s => action.severityCounts[s] > 0)
    .map(s => `${action.severityCounts[s]} ${s}`)
  const allMatches = [...action.matches, ...action.transitiveMatches]

  return (
    <div className="rounded-lg border border-gray-800 bg-gray-900">
      <button className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-gray-800/50"
        onClick={() => setExpanded(!expanded)}>
        <div>
          <div className="flex items-center gap-3">
            <span className="font-medium text-gray-200">{action.packageName}</span>
            <span className="text-gray-500">
              {action.currentVersion}
              {action.fixVersion && <> → <span className="text-green-400">{action.fixVersion}</span></>}
            </span>
            <span className="rounded bg-gray-800 px-2 py-0.5 text-xs text-gray-400">{action.installMethod}</span>
          </div>
          {action.transitivePackages.length > 0 && (
            <p className="mt-1 text-xs text-gray-500">Also fixes: {action.transitivePackages.join(', ')}</p>
          )}
        </div>
        <div className="flex items-center gap-4">
          <div className="flex gap-2 text-xs">
            {sevDisplay.map(s => {
              const sev = s.split(' ')[1]
              return <span key={s} className={SEV_COLORS[sev]}>{s}</span>
            })}
          </div>
          <span className="text-xs text-gray-500">Risk: {action.totalRisk.toFixed(1)}</span>
          <span className="text-gray-500">{expanded ? '\u25B2' : '\u25BC'}</span>
        </div>
      </button>
      {expanded && (
        <div className="border-t border-gray-800 px-4 py-3">
          <CveTable matches={allMatches} />
        </div>
      )}
    </div>
  )
}

function CveTable({ matches }: { matches: EnrichedMatch[] }) {
  const groups = new Map<string, EnrichedMatch[]>()
  for (const m of matches) {
    const name = m.artifact.name
    if (!groups.has(name)) groups.set(name, [])
    groups.get(name)!.push(m)
  }

  return (
    <table className="w-full text-xs">
      <thead>
        <tr className="text-gray-500">
          <th className="pb-1 text-left">CVE</th>
          <th className="pb-1 text-left">Package</th>
          <th className="pb-1 text-left">Severity</th>
          <th className="pb-1 text-right">Risk</th>
          <th className="pb-1 text-right">EPSS</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-gray-800/50">
        {Array.from(groups.entries()).map(([pkgName, pkgMatches]) =>
          pkgMatches.map(m => (
            <tr key={m.vulnerability.id}>
              <td className="py-1 font-mono">{m.vulnerability.id}</td>
              <td className="py-1 text-gray-400">{pkgName}</td>
              <td className={`py-1 ${SEV_COLORS[m.vulnerability.severity]}`}>{m.vulnerability.severity}</td>
              <td className="py-1 text-right">{m.vulnerability.risk.toFixed(1)}</td>
              <td className="py-1 text-right">
                {m.vulnerability.epss[0] ? (m.vulnerability.epss[0].epss * 100).toFixed(1) + '%' : '-'}
              </td>
            </tr>
          ))
        )}
      </tbody>
    </table>
  )
}
