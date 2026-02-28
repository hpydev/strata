import type { DashboardStats, GrypeResults } from '../types'

interface DashboardHeaderProps {
  stats: DashboardStats
  results: GrypeResults
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: 'bg-red-600', High: 'bg-orange-500', Medium: 'bg-yellow-500', Low: 'bg-blue-500',
}

export function DashboardHeader({ stats, results }: DashboardHeaderProps) {
  const fixPercent = stats.totalMatches > 0 ? Math.round((stats.fixableCount / stats.totalMatches) * 100) : 0

  return (
    <div className="border-b border-gray-800 bg-gray-900 px-6 py-4">
      <div className="flex flex-wrap items-center gap-6">
        <div className="flex items-center gap-2">
          {(['Critical', 'High', 'Medium', 'Low'] as const).map(sev => (
            <span key={sev} className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium text-white ${SEVERITY_COLORS[sev]}`}>
              {sev}
              <span className="rounded-full bg-black/20 px-1.5 py-0.5 text-xs">{stats.severityCounts[sev]}</span>
            </span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-sm text-gray-400">Fixable:</span>
          <span className="text-sm font-medium text-gray-200">{stats.fixableCount} of {stats.totalMatches} ({fixPercent}%)</span>
          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-gray-700">
            <div className="h-full rounded-full bg-green-500" style={{ width: `${fixPercent}%` }} />
          </div>
        </div>
        {stats.topEpss && (
          <div className="flex items-center gap-2">
            <span className="text-sm text-gray-400">Top EPSS:</span>
            <span className="text-sm font-medium text-gray-200">{stats.topEpss.cve} ({(stats.topEpss.epss * 100).toFixed(1)}%)</span>
          </div>
        )}
        <div className="ml-auto flex items-center gap-3 text-xs text-gray-500">
          <span>{results.distro.name} {results.distro.version}</span>
          <span>grype {results.descriptor.version}</span>
        </div>
      </div>
    </div>
  )
}
