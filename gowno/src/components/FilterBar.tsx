import type { Severity } from '../types'
import type { FixFilter } from '../hooks/useFilters'

interface FilterBarProps {
  severities: Set<string>; onSeveritiesChange: (s: Set<Severity>) => void
  fixFilter: FixFilter; onFixFilterChange: (f: FixFilter) => void
  packageTypes: Set<string>; availablePackageTypes: string[]; onPackageTypesChange: (t: Set<string>) => void
  search: string; onSearchChange: (s: string) => void
  hideExcepted: boolean; onHideExceptedChange: (h: boolean) => void; exceptionsCount: number
}

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low']
const SEV_COLORS: Record<string, string> = { Critical: 'accent-red-500', High: 'accent-orange-500', Medium: 'accent-yellow-500', Low: 'accent-blue-500' }

export function FilterBar({
  severities, onSeveritiesChange, fixFilter, onFixFilterChange,
  packageTypes, availablePackageTypes, onPackageTypesChange,
  search, onSearchChange, hideExcepted, onHideExceptedChange, exceptionsCount,
}: FilterBarProps) {
  const toggleSev = (sev: Severity) => {
    const next = new Set(severities) as Set<Severity>
    if (next.has(sev)) next.delete(sev); else next.add(sev)
    onSeveritiesChange(next)
  }
  const toggleType = (type: string) => {
    const next = new Set(packageTypes)
    if (next.has(type)) next.delete(type); else next.add(type)
    onPackageTypesChange(next)
  }

  return (
    <div className="flex flex-wrap items-center gap-4 border-b border-gray-800 bg-gray-900/50 px-6 py-3">
      <input type="text" placeholder="Search CVE or package..." value={search}
        onChange={e => onSearchChange(e.target.value)}
        className="rounded-md border border-gray-700 bg-gray-800 px-3 py-1.5 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none" />
      <div className="flex items-center gap-2">
        {SEVERITIES.map(sev => (
          <label key={sev} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input type="checkbox" checked={severities.has(sev)} onChange={() => toggleSev(sev)} className={`rounded ${SEV_COLORS[sev]}`} />
            {sev}
          </label>
        ))}
      </div>
      <div className="flex rounded-md bg-gray-800">
        {([['all', 'All'], ['fixed', 'Has Fix'], ['unfixed', 'No Fix']] as [FixFilter, string][]).map(([v, l]) => (
          <button key={v} onClick={() => onFixFilterChange(v)}
            className={`px-2.5 py-1 text-xs ${fixFilter === v ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-gray-200'}`}>{l}</button>
        ))}
      </div>
      <div className="flex items-center gap-2">
        {availablePackageTypes.map(type => (
          <label key={type} className="flex cursor-pointer items-center gap-1 text-xs text-gray-300">
            <input type="checkbox" checked={packageTypes.has(type)} onChange={() => toggleType(type)} className="rounded accent-gray-500" />
            {type}
          </label>
        ))}
      </div>
      {exceptionsCount > 0 && (
        <label className="ml-auto flex cursor-pointer items-center gap-1 text-xs text-gray-400">
          <input type="checkbox" checked={hideExcepted} onChange={e => onHideExceptedChange(e.target.checked)} className="rounded accent-gray-500" />
          Hide excepted ({exceptionsCount})
        </label>
      )}
    </div>
  )
}
