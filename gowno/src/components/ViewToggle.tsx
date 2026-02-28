export type View = 'findings' | 'actions'

interface ViewToggleProps { activeView: View; onViewChange: (view: View) => void }

export function ViewToggle({ activeView, onViewChange }: ViewToggleProps) {
  return (
    <div className="flex gap-1 rounded-lg bg-gray-800 p-1">
      {(['findings', 'actions'] as const).map(view => (
        <button key={view} onClick={() => onViewChange(view)}
          className={`rounded-md px-4 py-1.5 text-sm font-medium transition-colors ${
            activeView === view ? 'bg-gray-700 text-white' : 'text-gray-400 hover:text-gray-200'}`}>
          {view === 'findings' ? 'Findings' : 'Actions'}
        </button>
      ))}
    </div>
  )
}
