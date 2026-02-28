import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ActionsView } from './ActionsView'
import type { RemediationAction, Severity } from '../types'
import { makeEnrichedMatch } from '../test-fixtures'

const empty: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 }

const actions: RemediationAction[] = [
  {
    packageName: 'requests', currentVersion: '2.25.1', fixVersion: '2.32.0',
    artifactType: 'python', installMethod: 'pip/system',
    matches: [makeEnrichedMatch({ id: 'CVE-R1', severity: 'Medium', packageName: 'requests' })],
    transitiveMatches: [
      makeEnrichedMatch({ id: 'CVE-U1', severity: 'High', packageName: 'urllib3' }),
      makeEnrichedMatch({ id: 'CVE-I1', severity: 'Medium', packageName: 'idna' }),
    ],
    transitivePackages: ['urllib3', 'idna'],
    severityCounts: { ...empty, High: 1, Medium: 2 },
    totalRisk: 90, impactScore: 7,
  },
  {
    packageName: 'linux-kernel', currentVersion: '6.12.68', fixVersion: null,
    artifactType: 'linux-kernel', installMethod: 'kernel',
    matches: [makeEnrichedMatch({ id: 'CVE-K1', severity: 'High', packageName: 'linux-kernel', fixState: 'not-fixed' })],
    transitiveMatches: [], transitivePackages: [],
    severityCounts: { ...empty, High: 1 },
    totalRisk: 20, impactScore: 3,
  },
]

describe('ActionsView', () => {
  it('renders fixable action cards', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/requests/)).toBeInTheDocument()
    expect(screen.getByText(/2\.25\.1/)).toBeInTheDocument()
    expect(screen.getByText(/2\.32\.0/)).toBeInTheDocument()
  })

  it('shows "Also fixes" for transitive deps', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/Also fixes.*urllib3.*idna/)).toBeInTheDocument()
  })

  it('shows install method badge', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText('pip/system')).toBeInTheDocument()
    expect(screen.getByText('kernel')).toBeInTheDocument()
  })

  it('separates unfixable actions', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/No Fix Available/i)).toBeInTheDocument()
    expect(screen.getByText(/linux-kernel/)).toBeInTheDocument()
  })

  it('expands to show CVE list grouped by package', () => {
    render(<ActionsView actions={actions} />)
    fireEvent.click(screen.getByText(/requests/))
    expect(screen.getByText('CVE-R1')).toBeInTheDocument()
    expect(screen.getByText('CVE-U1')).toBeInTheDocument()
    expect(screen.getByText('CVE-I1')).toBeInTheDocument()
  })
})
