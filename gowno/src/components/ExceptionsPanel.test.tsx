import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ExceptionsPanel } from './ExceptionsPanel'

const exceptions = [
  { id: 'CVE-2023-0001', reason: 'Not reachable' },
  { id: 'CVE-2023-0002', reason: 'Accepted risk', expires: '2026-06-01' },
]

describe('ExceptionsPanel', () => {
  it('renders exception list when open', () => {
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getByText('Not reachable')).toBeInTheDocument()
  })

  it('does not render when closed', () => {
    render(<ExceptionsPanel isOpen={false} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.queryByText('CVE-2023-0001')).not.toBeInTheDocument()
  })

  it('calls onRemove', () => {
    const onRemove = vi.fn()
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={onRemove} onImport={vi.fn()} onExport={vi.fn()} />)
    fireEvent.click(screen.getAllByText('Remove')[0])
    expect(onRemove).toHaveBeenCalledWith('CVE-2023-0001')
  })

  it('calls onExport', () => {
    const onExport = vi.fn()
    render(<ExceptionsPanel isOpen={true} exceptions={exceptions}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={onExport} />)
    fireEvent.click(screen.getByText(/Export/))
    expect(onExport).toHaveBeenCalled()
  })

  it('shows empty state', () => {
    render(<ExceptionsPanel isOpen={true} exceptions={[]}
      onClose={vi.fn()} onRemove={vi.fn()} onImport={vi.fn()} onExport={vi.fn()} />)
    expect(screen.getByText(/no exceptions/i)).toBeInTheDocument()
  })
})
