import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ViewToggle } from './ViewToggle'

describe('ViewToggle', () => {
  it('renders both view options', () => {
    render(<ViewToggle activeView="findings" onViewChange={vi.fn()} />)
    expect(screen.getByText('Findings')).toBeInTheDocument()
    expect(screen.getByText('Actions')).toBeInTheDocument()
  })

  it('highlights active view', () => {
    render(<ViewToggle activeView="findings" onViewChange={vi.fn()} />)
    expect(screen.getByText('Findings').className).toContain('bg-gray-700')
  })

  it('calls onViewChange when clicking inactive tab', () => {
    const onViewChange = vi.fn()
    render(<ViewToggle activeView="findings" onViewChange={onViewChange} />)
    fireEvent.click(screen.getByText('Actions'))
    expect(onViewChange).toHaveBeenCalledWith('actions')
  })
})
