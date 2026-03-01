import type { EnrichedMatch } from '../types'

interface FindingDetailProps {
  match: EnrichedMatch
  isExcepted: boolean
  onAcceptRisk: (id: string) => void
}

export function FindingDetail({ match, isExcepted, onAcceptRisk }: FindingDetailProps) {
  const v = match.vulnerability
  const ctx = match.packageContext
  const cvss = v.cvss[0]

  return (
    <div className="space-y-4 py-4">
      <div>
        <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Description</h4>
        <p className="text-sm text-gray-300">{v.description}</p>
      </div>

      {cvss && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">CVSS {cvss.version}</h4>
          <div className="flex gap-6 text-sm">
            <div><span className="text-gray-500">Base Score: </span><span className="font-medium text-gray-200">{cvss.metrics.baseScore}</span></div>
            <div><span className="text-gray-500">Exploitability: </span><span className="text-gray-200">{cvss.metrics.exploitabilityScore}</span></div>
            <div><span className="text-gray-500">Impact: </span><span className="text-gray-200">{cvss.metrics.impactScore}</span></div>
          </div>
          <p className="mt-1 font-mono text-xs text-gray-500">{cvss.vector}</p>
        </div>
      )}

      {ctx.dependedOnBy.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Required by</h4>
          <div className="flex flex-wrap gap-2">
            {[...new Set(ctx.dependedOnBy)].map(name => (
              <span key={name} className="rounded bg-gray-800 px-2 py-1 font-mono text-xs text-gray-300">{name}</span>
            ))}
          </div>
        </div>
      )}

      {ctx.locations.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Disk Location</h4>
          {ctx.locations.map(loc => (
            <p key={loc} className="font-mono text-xs text-gray-400">{loc}</p>
          ))}
        </div>
      )}

      {match.relatedVulnerabilities.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">Related Vulnerabilities</h4>
          <div className="flex flex-wrap gap-2">
            {match.relatedVulnerabilities.map(rv => (
              <span key={rv.id} className="rounded bg-gray-800 px-2 py-1 font-mono text-xs text-gray-300">{rv.id}</span>
            ))}
          </div>
        </div>
      )}

      {v.urls.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase text-gray-500">References</h4>
          <ul className="space-y-0.5">
            {v.urls.slice(0, 5).map(url => (
              <li key={url}><a href={url} target="_blank" rel="noopener noreferrer" className="text-xs text-blue-400 hover:underline">{url}</a></li>
            ))}
            {v.urls.length > 5 && <li className="text-xs text-gray-500">+{v.urls.length - 5} more</li>}
          </ul>
        </div>
      )}

      {!isExcepted && (
        <button onClick={(e) => { e.stopPropagation(); onAcceptRisk(v.id) }}
          className="rounded bg-gray-700 px-3 py-1.5 text-xs font-medium text-gray-300 hover:bg-gray-600">Accept Risk</button>
      )}
    </div>
  )
}
