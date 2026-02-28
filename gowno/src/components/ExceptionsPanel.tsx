import { useRef } from 'react'
import type { Exception } from '../types'

interface ExceptionsPanelProps {
  isOpen: boolean; exceptions: Exception[]
  onClose: () => void; onRemove: (id: string) => void
  onImport: (json: string) => void; onExport: () => void
}

export function ExceptionsPanel({ isOpen, exceptions, onClose, onRemove, onImport, onExport }: ExceptionsPanelProps) {
  const fileInputRef = useRef<HTMLInputElement>(null)

  if (!isOpen) return null

  const handleImport = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (ev) => { if (typeof ev.target?.result === 'string') onImport(ev.target.result) }
    reader.readAsText(file)
  }

  return (
    <div className="fixed inset-y-0 right-0 z-50 flex w-96 flex-col border-l border-gray-800 bg-gray-900 shadow-xl">
      <div className="flex items-center justify-between border-b border-gray-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-gray-200">Exceptions ({exceptions.length})</h2>
        <button onClick={onClose} className="text-gray-500 hover:text-gray-300">&times;</button>
      </div>
      <div className="flex gap-2 border-b border-gray-800 px-4 py-2">
        <button onClick={() => fileInputRef.current?.click()}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">Import</button>
        <button onClick={onExport}
          className="rounded bg-gray-800 px-3 py-1 text-xs text-gray-300 hover:bg-gray-700">Export</button>
        <input ref={fileInputRef} type="file" accept=".json" onChange={handleImport} className="hidden" />
      </div>
      <div className="flex-1 overflow-y-auto">
        {exceptions.length === 0 ? (
          <div className="py-8 text-center text-sm text-gray-500">No exceptions added</div>
        ) : (
          <div className="divide-y divide-gray-800">
            {exceptions.map(exc => (
              <div key={exc.id} className="px-4 py-3">
                <div className="flex items-start justify-between">
                  <div>
                    <span className="font-mono text-xs text-gray-200">{exc.id}</span>
                    <p className="mt-0.5 text-xs text-gray-400">{exc.reason}</p>
                    {exc.expires && <p className="mt-0.5 text-xs text-gray-500">Expires: {exc.expires}</p>}
                  </div>
                  <button onClick={() => onRemove(exc.id)} className="text-xs text-red-400 hover:text-red-300">Remove</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
