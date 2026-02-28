import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FilterBar } from './FilterBar'
import type { FixFilter } from '../hooks/useFilters'

describe('FilterBar', () => {
  const props = {
    severities: new Set<string>(), onSeveritiesChange: vi.fn(),
    fixFilter: 'all' as FixFilter, onFixFilterChange: vi.fn(),
    packageTypes: new Set<string>(), availablePackageTypes: ['python', 'go-module', 'linux-kernel'],
    onPackageTypesChange: vi.fn(), search: '', onSearchChange: vi.fn(),
    hideExcepted: false, onHideExceptedChange: vi.fn(), exceptionsCount: 0,
  }

  it('renders search input', () => {
    render(<FilterBar {...props} />)
    expect(screen.getByPlaceholderText(/search/i)).toBeInTheDocument()
  })

  it('renders severity checkboxes', () => {
    render(<FilterBar {...props} />)
    expect(screen.getByLabelText('Critical')).toBeInTheDocument()
    expect(screen.getByLabelText('High')).toBeInTheDocument()
  })

  it('calls onSearchChange on input', () => {
    render(<FilterBar {...props} />)
    fireEvent.change(screen.getByPlaceholderText(/search/i), { target: { value: 'CVE-2023' } })
    expect(props.onSearchChange).toHaveBeenCalledWith('CVE-2023')
  })
})
