import { useState, useMemo, useCallback } from 'react'
import { FileDropZone } from './components/FileDropZone'
import { DashboardHeader } from './components/DashboardHeader'
import { ViewToggle, type View } from './components/ViewToggle'
import { FilterBar } from './components/FilterBar'
import { FindingsTable } from './components/FindingsTable'
import { ActionsView } from './components/ActionsView'
import { ExceptionsPanel } from './components/ExceptionsPanel'
import { AcceptRiskDialog } from './components/AcceptRiskDialog'
import { useGrypeData } from './hooks/useGrypeData'
import { useFilters } from './hooks/useFilters'

function App() {
  const data = useGrypeData()
  const [activeView, setActiveView] = useState<View>('findings')
  const [exceptionsOpen, setExceptionsOpen] = useState(false)
  const [acceptRiskCve, setAcceptRiskCve] = useState<string | null>(null)

  const exceptedIds = useMemo(() => new Set(data.exceptions.map(e => e.id)), [data.exceptions])
  const filters = useFilters(data.enrichedMatches, exceptedIds)

  const availablePackageTypes = useMemo(() => {
    const types = new Set(data.enrichedMatches.map(m => m.artifact.type))
    return Array.from(types).sort()
  }, [data.enrichedMatches])

  const handleConfirmAcceptRisk = useCallback((reason: string, expires: string) => {
    if (acceptRiskCve) {
      data.addException({ id: acceptRiskCve, reason, ...(expires ? { expires } : {}) })
      setAcceptRiskCve(null)
    }
  }, [acceptRiskCve, data])

  const handleExport = useCallback(() => {
    const json = data.exportExceptions()
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = 'exceptions.json'; a.click()
    URL.revokeObjectURL(url)
  }, [data])

  const handleExportPackageExceptions = useCallback(() => {
    const json = data.exportPackageExceptions()
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = 'package-exceptions.json'; a.click()
    URL.revokeObjectURL(url)
  }, [data])

  const handleGateReportLoad = useCallback((jsonString: string) => {
    data.loadGateReport(jsonString)
    setActiveView('actions')
  }, [data])

  // Gate report mode: show actions view directly (no Grype/SBOM needed)
  const isGateReportMode = data.gateReport !== null
  const hasStandaloneData = data.results !== null

  if (!hasStandaloneData && !isGateReportMode) {
    return (
      <div className="min-h-screen bg-gray-950 text-gray-100">
        <FileDropZone onFilesLoad={data.loadData} onGateReportLoad={handleGateReportLoad} error={data.error} />
      </div>
    )
  }

  return (
    <div className="flex min-h-screen flex-col bg-gray-950 text-gray-100">
      {hasStandaloneData && !isGateReportMode && (
        <DashboardHeader stats={data.stats!} results={data.results!} />
      )}

      <div className="flex items-center justify-between border-b border-gray-800 px-6 py-2">
        {isGateReportMode ? (
          <div className="flex items-center gap-3">
            <span className="text-sm font-medium text-gray-300">Gate Report</span>
            <button onClick={() => { window.location.reload() }}
              className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-400 hover:bg-gray-700 hover:text-gray-200">
              Load New
            </button>
          </div>
        ) : (
          <ViewToggle activeView={activeView} onViewChange={setActiveView} />
        )}
        <div className="flex items-center gap-2">
          {!isGateReportMode && (
            <>
              <span className="text-xs text-gray-500">{filters.filtered.length} findings</span>
              <button onClick={() => setExceptionsOpen(true)}
                className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">
                Exceptions ({data.exceptions.length})
              </button>
            </>
          )}
        </div>
      </div>

      {!isGateReportMode && activeView === 'findings' && (
        <FilterBar severities={filters.severities} onSeveritiesChange={filters.setSeverities}
          fixFilter={filters.fixFilter} onFixFilterChange={filters.setFixFilter}
          packageTypes={filters.packageTypes} availablePackageTypes={availablePackageTypes}
          onPackageTypesChange={filters.setPackageTypes} search={filters.search}
          onSearchChange={filters.setSearch} hideExcepted={filters.hideExcepted}
          onHideExceptedChange={filters.setHideExcepted} exceptionsCount={data.exceptions.length} />
      )}

      <div className="flex-1">
        {isGateReportMode ? (
          <ActionsView actions={data.systemActions} gateReport={data.gateReport}
            onExportPackageExceptions={handleExportPackageExceptions} />
        ) : activeView === 'findings' ? (
          <FindingsTable matches={filters.filtered} sort={filters.sort} sortAsc={filters.sortAsc}
            onSortChange={(field) => {
              if (filters.sort === field) filters.setSortAsc(!filters.sortAsc)
              else { filters.setSort(field); filters.setSortAsc(false) }
            }}
            exceptedIds={exceptedIds} onAcceptRisk={setAcceptRiskCve} />
        ) : (
          <ActionsView actions={data.systemActions} />
        )}
      </div>

      {!isGateReportMode && (
        <ExceptionsPanel isOpen={exceptionsOpen} exceptions={data.exceptions}
          onClose={() => setExceptionsOpen(false)} onRemove={data.removeException}
          onImport={data.importExceptions} onExport={handleExport} />
      )}

      {acceptRiskCve && (
        <AcceptRiskDialog cveId={acceptRiskCve}
          onConfirm={handleConfirmAcceptRisk} onCancel={() => setAcceptRiskCve(null)} />
      )}
    </div>
  )
}

export default App
