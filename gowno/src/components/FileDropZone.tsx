import { useCallback, useRef, useState } from 'react'

interface FileDropZoneProps {
  onFilesLoad: (grypeJson: string, sbomJson: string) => void
  onGateReportLoad: (jsonString: string) => void
  error?: string | null
}

function detectFileType(content: string): 'grype' | 'sbom' | 'gate-report' | 'unknown' {
  try {
    const data = JSON.parse(content)
    if (data.build_id && Array.isArray(data.actions)) return 'gate-report'
    if (data.bomFormat === 'CycloneDX') return 'sbom'
    if (Array.isArray(data.matches)) return 'grype'
  } catch { /* ignore */ }
  return 'unknown'
}

export function FileDropZone({ onFilesLoad, onGateReportLoad, error }: FileDropZoneProps) {
  const [isDragOver, setIsDragOver] = useState(false)
  const [grypeContent, setGrypeContent] = useState<string | null>(null)
  const [sbomContent, setSbomContent] = useState<string | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const gateInputRef = useRef<HTMLInputElement>(null)

  const processFile = useCallback((content: string, grype: string | null, sbom: string | null) => {
    const type = detectFileType(content)
    let nextGrype = grype
    let nextSbom = sbom

    if (type === 'gate-report') {
      onGateReportLoad(content)
      return { grype: nextGrype, sbom: nextSbom }
    } else if (type === 'grype') nextGrype = content
    else if (type === 'sbom') nextSbom = content
    else {
      setFileError('Could not detect file type. Expected Grype results, CycloneDX SBOM, or Gate Report.')
      return { grype: nextGrype, sbom: nextSbom }
    }
    setFileError(null)

    if (nextGrype && nextSbom) {
      onFilesLoad(nextGrype, nextSbom)
    }
    return { grype: nextGrype, sbom: nextSbom }
  }, [onFilesLoad, onGateReportLoad])

  const handleFiles = useCallback((files: FileList) => {
    let currentGrype = grypeContent
    let currentSbom = sbomContent

    Array.from(files).forEach(file => {
      const reader = new FileReader()
      reader.onload = (e) => {
        const text = e.target?.result
        if (typeof text === 'string') {
          const result = processFile(text, currentGrype, currentSbom)
          currentGrype = result.grype
          currentSbom = result.sbom
          setGrypeContent(result.grype)
          setSbomContent(result.sbom)
        }
      }
      reader.readAsText(file)
    })
  }, [grypeContent, sbomContent, processFile])

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragOver(false)
    handleFiles(e.dataTransfer.files)
  }, [handleFiles])

  const handleInputChange = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) handleFiles(e.target.files)
  }, [handleFiles])

  const handleGateReportClick = useCallback((e: React.MouseEvent) => {
    e.stopPropagation()
    gateInputRef.current?.click()
  }, [])

  const handleGateReportInput = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = (ev) => {
      const text = ev.target?.result
      if (typeof text === 'string') onGateReportLoad(text)
    }
    reader.readAsText(file)
  }, [onGateReportLoad])

  return (
    <div className="flex min-h-screen items-center justify-center p-8">
      <div className="flex flex-col items-center gap-6">
        <div
          data-testid="drop-zone"
          onDrop={handleDrop}
          onDragOver={(e) => { e.preventDefault(); setIsDragOver(true) }}
          onDragLeave={() => setIsDragOver(false)}
          onClick={() => fileInputRef.current?.click()}
          className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-16 transition-colors ${
            isDragOver ? 'border-blue-400 bg-blue-950/30' : 'border-gray-600 hover:border-gray-400'
          }`}
        >
          <svg className="mb-4 h-12 w-12 text-gray-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
          </svg>
          <p className="text-lg text-gray-300">Drop Grype results + SBOM files here</p>
          <p className="mt-1 text-sm text-gray-500">or click to browse (select both files)</p>

          <div className="mt-6 flex gap-6">
            <div className={`flex items-center gap-2 text-sm ${grypeContent ? 'text-green-400' : 'text-gray-500'}`}>
              <span>{grypeContent ? '\u2713' : '\u25CB'}</span> Grype results
            </div>
            <div className={`flex items-center gap-2 text-sm ${sbomContent ? 'text-green-400' : 'text-gray-500'}`}>
              <span>{sbomContent ? '\u2713' : '\u25CB'}</span> CycloneDX SBOM
            </div>
          </div>

          {(error || fileError) && <p className="mt-4 text-sm text-red-400">{error || fileError}</p>}
          <input ref={fileInputRef} type="file" accept=".json" multiple onChange={handleInputChange} className="hidden" />
        </div>

        <div className="flex items-center gap-3">
          <div className="h-px w-16 bg-gray-700" />
          <span className="text-sm text-gray-500">or</span>
          <div className="h-px w-16 bg-gray-700" />
        </div>

        <button
          onClick={handleGateReportClick}
          className="rounded-lg border border-gray-600 bg-gray-800 px-6 py-3 text-sm font-medium text-gray-300 transition-colors hover:border-gray-400 hover:bg-gray-700"
        >
          Load Gate Report
        </button>
        <input ref={gateInputRef} type="file" accept=".json" onChange={handleGateReportInput} className="hidden" />
      </div>
    </div>
  )
}
