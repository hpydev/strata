import { useState, Fragment } from 'react'
import type { EnrichedMatch } from '../types'
import type { SortField } from '../hooks/useFilters'
import { FindingDetail } from './FindingDetail'

interface FindingsTableProps {
  matches: EnrichedMatch[]
  sort: SortField; sortAsc: boolean
  onSortChange: (field: SortField) => void
  exceptedIds: Set<string>
  onAcceptRisk: (id: string) => void
}

const SEV_COLORS: Record<string, string> = {
  Critical: 'text-red-400', High: 'text-orange-400', Medium: 'text-yellow-400',
  Low: 'text-blue-400', Negligible: 'text-gray-400', Unknown: 'text-gray-500',
}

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

export function FindingsTable({ matches, sort, sortAsc, onSortChange, exceptedIds, onAcceptRisk }: FindingsTableProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const toggle = (id: string) => setExpandedId(prev => prev === id ? null : id)
  const indicator = (field: SortField) => sort === field ? (sortAsc ? ' \u2191' : ' \u2193') : ''

  const sortableHeader = (label: string, field: SortField, align = 'text-left') => (
    <th key={field} className={`cursor-pointer px-4 py-3 hover:text-gray-200 ${align}`}
      onClick={() => onSortChange(field)}>{label}{indicator(field)}</th>
  )

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="border-b border-gray-700 text-xs uppercase text-gray-400">
          <tr>
            {sortableHeader('Severity', 'severity')}
            {sortableHeader('CVE ID', 'id')}
            {sortableHeader('Package', 'package')}
            <th className="px-4 py-3">Version</th>
            <th className="px-4 py-3">Type</th>
            <th className="px-4 py-3">Installed via</th>
            {sortableHeader('Fix', 'fix', 'text-right')}
            {sortableHeader('Risk', 'risk', 'text-right')}
            {sortableHeader('EPSS', 'epss', 'text-right')}
          </tr>
        </thead>
        <tbody className="divide-y divide-gray-800">
          {matches.map((match, i) => {
            const v = match.vulnerability
            const a = match.artifact
            const rowKey = `${v.id}-${a.name}-${a.version}-${i}`
            const isExcepted = exceptedIds.has(v.id)
            const isExpanded = expandedId === rowKey
            const fixDisplay = v.fix.state === 'fixed' ? (v.fix.versions[0] ?? 'Yes') : 'No fix'
            return (
              <Fragment key={rowKey}>
                <tr className={`cursor-pointer transition-colors hover:bg-gray-800/50 ${isExcepted ? 'opacity-50' : ''}`}
                  onClick={() => toggle(rowKey)}>
                  <td className={`px-4 py-3 font-medium ${SEV_COLORS[v.severity]}`}>{v.severity}</td>
                  <td className="px-4 py-3 font-mono text-xs">
                    {v.id}
                    {isExcepted && <span className="ml-2 rounded bg-gray-700 px-1.5 py-0.5 text-xs text-gray-400">Risk Accepted</span>}
                  </td>
                  <td className="px-4 py-3">{a.name}</td>
                  <td className="px-4 py-3 text-gray-400">{a.version}</td>
                  <td className="px-4 py-3 text-gray-400">{a.type}</td>
                  <td className="px-4 py-3 text-gray-400">{match.packageContext.installMethod}</td>
                  <td className={`px-4 py-3 text-right ${v.fix.state === 'fixed' ? 'text-green-400' : 'text-gray-500'}`}>{fixDisplay}</td>
                  <td className="px-4 py-3 text-right font-mono text-xs">{fmtRisk(v.risk)}</td>
                  <td className="px-4 py-3 text-right font-mono text-xs">
                    {v.epss?.[0] ? fmtEpss(v.epss[0].epss) : '-'}
                  </td>
                </tr>
                {isExpanded && (
                  <tr><td colSpan={9} className="bg-gray-900 px-4 py-0">
                    <FindingDetail match={match} isExcepted={isExcepted} onAcceptRisk={onAcceptRisk} />
                  </td></tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      {matches.length === 0 && <div className="py-12 text-center text-gray-500">No matches found</div>}
    </div>
  )
}
