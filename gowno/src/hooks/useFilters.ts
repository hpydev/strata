import { useState, useMemo } from 'react'
import type { EnrichedMatch, Severity } from '../types'

export type SortField = 'severity' | 'id' | 'package' | 'risk' | 'epss' | 'fix'
export type FixFilter = 'all' | 'fixed' | 'unfixed'

const SEVERITY_ORDER: Record<string, number> = {
  Critical: 0, High: 1, Medium: 2, Low: 3, Negligible: 4, Unknown: 5,
}

export function useFilters(matches: EnrichedMatch[], exceptedIds: Set<string>) {
  const [severities, setSeverities] = useState<Set<Severity>>(new Set())
  const [fixFilter, setFixFilter] = useState<FixFilter>('all')
  const [packageTypes, setPackageTypes] = useState<Set<string>>(new Set())
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<SortField>('severity')
  const [sortAsc, setSortAsc] = useState(false)
  const [hideExcepted, setHideExcepted] = useState(false)

  const filtered = useMemo(() => {
    let result = [...matches]

    if (severities.size > 0)
      result = result.filter(m => severities.has(m.vulnerability.severity))
    if (fixFilter === 'fixed')
      result = result.filter(m => m.vulnerability.fix.state === 'fixed')
    else if (fixFilter === 'unfixed')
      result = result.filter(m => m.vulnerability.fix.state !== 'fixed')
    if (packageTypes.size > 0)
      result = result.filter(m => packageTypes.has(m.artifact.type))
    if (search) {
      const q = search.toLowerCase()
      result = result.filter(m =>
        m.vulnerability.id.toLowerCase().includes(q) || m.artifact.name.toLowerCase().includes(q))
    }
    if (hideExcepted)
      result = result.filter(m => !exceptedIds.has(m.vulnerability.id))

    result.sort((a, b) => {
      let cmp = 0
      switch (sort) {
        case 'severity':
          cmp = SEVERITY_ORDER[a.vulnerability.severity] - SEVERITY_ORDER[b.vulnerability.severity]
          if (cmp === 0) cmp = b.vulnerability.risk - a.vulnerability.risk
          break
        case 'id': cmp = a.vulnerability.id.localeCompare(b.vulnerability.id); break
        case 'package': cmp = a.artifact.name.localeCompare(b.artifact.name); break
        case 'risk': cmp = b.vulnerability.risk - a.vulnerability.risk; break
        case 'epss': cmp = (b.vulnerability.epss?.[0]?.epss ?? 0) - (a.vulnerability.epss?.[0]?.epss ?? 0); break
        case 'fix': cmp = (a.vulnerability.fix.state === 'fixed' ? 0 : 1) - (b.vulnerability.fix.state === 'fixed' ? 0 : 1); break
      }
      return sortAsc ? -cmp : cmp
    })
    return result
  }, [matches, severities, fixFilter, packageTypes, search, sort, sortAsc, hideExcepted, exceptedIds])

  return {
    filtered, severities, setSeverities, fixFilter, setFixFilter,
    packageTypes, setPackageTypes, search, setSearch,
    sort, setSort, sortAsc, setSortAsc, hideExcepted, setHideExcepted,
  }
}
