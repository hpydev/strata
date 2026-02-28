import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { AcceptRiskDialog } from './AcceptRiskDialog'

describe('AcceptRiskDialog', () => {
  it('renders with CVE ID', () => {
    render(<AcceptRiskDialog cveId="CVE-2023-0001" onConfirm={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByText(/CVE-2023-0001/)).toBeInTheDocument()
  })

  it('disables confirm when reason is empty', () => {
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByText(/confirm/i)).toBeDisabled()
  })

  it('calls onConfirm with reason', () => {
    const onConfirm = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={onConfirm} onCancel={vi.fn()} />)
    fireEvent.change(screen.getByPlaceholderText(/reason/i), { target: { value: 'Not reachable' } })
    fireEvent.click(screen.getByText(/confirm/i))
    expect(onConfirm).toHaveBeenCalledWith('Not reachable', '')
  })

  it('calls onCancel', () => {
    const onCancel = vi.fn()
    render(<AcceptRiskDialog cveId="CVE-1" onConfirm={vi.fn()} onCancel={onCancel} />)
    fireEvent.click(screen.getByText(/cancel/i))
    expect(onCancel).toHaveBeenCalled()
  })
})
