import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingsTable } from './FindingsTable'
import { makeEnrichedMatch } from '../test-fixtures'

const matches = [
  makeEnrichedMatch({ id: 'CVE-2023-0001', severity: 'Critical', packageName: 'cryptography',
    packageVersion: '36.0.1', fixVersion: '39.0.1', risk: 66.37, epss: 0.89 },
    { installMethod: 'pip/system' }),
  makeEnrichedMatch({ id: 'CVE-2023-0002', severity: 'Medium', packageName: 'requests',
    packageVersion: '2.25.1', fixState: 'not-fixed', risk: 10.5, epss: 0.05 },
    { installMethod: 'pip/system' }),
]

describe('FindingsTable', () => {
  it('renders column headers including Installed via', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/^Severity/)).toBeInTheDocument()
    expect(screen.getByText('Installed via')).toBeInTheDocument()
    expect(screen.getByText(/^EPSS/)).toBeInTheDocument()
  })

  it('renders match rows with install method', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('CVE-2023-0001')).toBeInTheDocument()
    expect(screen.getAllByText('pip/system')).toHaveLength(2)
  })

  it('expands row detail on click', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    fireEvent.click(screen.getByText('CVE-2023-0001'))
    expect(screen.getByText(/Test vulnerability/)).toBeInTheDocument()
  })

  it('shows Risk Accepted badge for excepted CVEs', () => {
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={vi.fn()} exceptedIds={new Set(['CVE-2023-0001'])} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('Risk Accepted')).toBeInTheDocument()
  })

  it('calls onSortChange on header click', () => {
    const onSortChange = vi.fn()
    render(<FindingsTable matches={matches} sort="severity" sortAsc={false}
      onSortChange={onSortChange} exceptedIds={new Set()} onAcceptRisk={vi.fn()} />)
    fireEvent.click(screen.getByText('Risk'))
    expect(onSortChange).toHaveBeenCalledWith('risk')
  })
})
