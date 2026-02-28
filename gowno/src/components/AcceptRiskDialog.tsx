import { useState } from 'react'

interface AcceptRiskDialogProps {
  cveId: string; onConfirm: (reason: string, expires: string) => void; onCancel: () => void
}

export function AcceptRiskDialog({ cveId, onConfirm, onCancel }: AcceptRiskDialogProps) {
  const [reason, setReason] = useState('')
  const [expires, setExpires] = useState('')

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div className="w-full max-w-md rounded-lg border border-gray-700 bg-gray-900 p-6">
        <h3 className="mb-1 text-sm font-semibold text-gray-200">Accept Risk</h3>
        <p className="mb-4 font-mono text-xs text-gray-400">{cveId}</p>
        <label className="mb-1 block text-xs text-gray-500">Reason (required)</label>
        <textarea placeholder="Reason for accepting risk..." value={reason} onChange={e => setReason(e.target.value)}
          className="mb-3 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 placeholder-gray-500 focus:border-blue-500 focus:outline-none" rows={2} />
        <label className="mb-1 block text-xs text-gray-500">Expiry date (optional)</label>
        <input type="date" value={expires} onChange={e => setExpires(e.target.value)}
          className="mb-4 w-full rounded border border-gray-700 bg-gray-800 px-3 py-2 text-sm text-gray-200 focus:border-blue-500 focus:outline-none" />
        <div className="flex justify-end gap-2">
          <button onClick={onCancel} className="rounded px-3 py-1.5 text-xs text-gray-400 hover:text-gray-200">Cancel</button>
          <button onClick={() => onConfirm(reason, expires)} disabled={!reason.trim()}
            className="rounded bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50">Confirm</button>
        </div>
      </div>
    </div>
  )
}
