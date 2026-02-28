import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { DashboardHeader } from './DashboardHeader'
import type { DashboardStats, GrypeResults } from '../types'

const stats: DashboardStats = {
  totalMatches: 433,
  severityCounts: { Critical: 6, High: 126, Medium: 281, Low: 20, Negligible: 0, Unknown: 0 },
  fixableCount: 275, unfixableCount: 158,
  topEpss: { cve: 'CVE-2023-0286', epss: 0.891 },
}

const results: GrypeResults = {
  matches: [],
  source: { type: 'file', target: '/' },
  distro: { name: 'amazonlinux', version: '2023' },
  descriptor: { name: 'grype', version: '0.109.0' },
}

describe('DashboardHeader', () => {
  it('renders severity badges with counts', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText('6')).toBeInTheDocument()
    expect(screen.getByText('126')).toBeInTheDocument()
    expect(screen.getByText('281')).toBeInTheDocument()
    expect(screen.getByText('20')).toBeInTheDocument()
  })

  it('renders fix coverage', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/275.*433/)).toBeInTheDocument()
  })

  it('renders top EPSS', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/CVE-2023-0286/)).toBeInTheDocument()
  })

  it('renders source info', () => {
    render(<DashboardHeader stats={stats} results={results} />)
    expect(screen.getByText(/amazonlinux/)).toBeInTheDocument()
    expect(screen.getByText(/grype.*0\.109/)).toBeInTheDocument()
  })
})
