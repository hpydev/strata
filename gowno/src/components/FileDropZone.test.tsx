import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { FileDropZone } from './FileDropZone'

describe('FileDropZone', () => {
  it('renders drop zone with instructions for two files', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} onGateReportLoad={vi.fn()} />)
    expect(screen.getByText(/drop.*grype.*sbom/i)).toBeInTheDocument()
  })

  it('shows error message when provided', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} onGateReportLoad={vi.fn()} error="Bad JSON" />)
    expect(screen.getByText('Bad JSON')).toBeInTheDocument()
  })

  it('shows file status indicators', () => {
    render(<FileDropZone onFilesLoad={vi.fn()} onGateReportLoad={vi.fn()} />)
    expect(screen.getAllByText(/grype results/i).length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/cyclonedx sbom/i)).toBeInTheDocument()
  })
})
