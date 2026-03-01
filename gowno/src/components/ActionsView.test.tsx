import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { ActionsView } from './ActionsView'
import { makeEnrichedMatch, makeSystemAction } from '../test-fixtures'

const actions = [
  makeSystemAction({
    systemPackageName: 'amazon-ssm-agent',
    systemPackageVersion: '3.3.3598.0',
    systemPackagePurl: 'pkg:rpm/amzn/amazon-ssm-agent@3.3.3598.0',
    type: 'rpm',
    updateHint: 'dnf update amazon-ssm-agent',
    vulnerableModules: [
      { name: 'stdlib', version: 'go1.24.11', purl: 'pkg:golang/stdlib@go1.24.11',
        matches: [makeEnrichedMatch({ id: 'CVE-G1', severity: 'High', packageName: 'stdlib' })] },
      { name: 'circl', version: 'v1.3.7', purl: 'pkg:golang/circl@v1.3.7',
        matches: [makeEnrichedMatch({ id: 'CVE-G2', severity: 'Medium', packageName: 'circl' })] },
    ],
    severityCounts: { Critical: 0, High: 1, Medium: 1, Low: 0, Negligible: 0, Unknown: 0 },
    totalRisk: 90, impactScore: 5,
    binaryPaths: ['usr/bin/ssm-agent-worker', 'usr/bin/ssm-document-worker'],
    hasFixableVulns: true, hasUnfixableVulns: false,
  }),
  makeSystemAction({
    systemPackageName: 'linux-kernel',
    systemPackageVersion: '6.12.68',
    systemPackagePurl: null,
    type: 'kernel',
    updateHint: 'dnf update kernel',
    vulnerableModules: [
      { name: 'linux-kernel', version: '6.12.68', purl: 'pkg:generic/linux-kernel@6.12.68',
        matches: [makeEnrichedMatch({ id: 'CVE-K1', severity: 'High', packageName: 'linux-kernel', fixState: 'not-fixed' })] },
    ],
    severityCounts: { Critical: 0, High: 1, Medium: 0, Low: 0, Negligible: 0, Unknown: 0 },
    totalRisk: 20, impactScore: 3,
    binaryPaths: [],
    hasFixableVulns: false, hasUnfixableVulns: true,
  }),
]

describe('ActionsView', () => {
  it('renders type badges', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText('RPM')).toBeInTheDocument()
    expect(screen.getByText('Kernel')).toBeInTheDocument()
  })

  it('renders system package name and version', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText('amazon-ssm-agent')).toBeInTheDocument()
    expect(screen.getByText('3.3.3598.0')).toBeInTheDocument()
  })

  it('shows update hint', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText('dnf update amazon-ssm-agent')).toBeInTheDocument()
    expect(screen.getByText('dnf update kernel')).toBeInTheDocument()
  })

  it('shows module names in summary', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/stdlib, circl/)).toBeInTheDocument()
  })

  it('separates unfixable actions', () => {
    render(<ActionsView actions={actions} />)
    expect(screen.getByText(/No Fix Available/i)).toBeInTheDocument()
  })

  it('expands to show CVE table grouped by module', () => {
    render(<ActionsView actions={actions} />)
    fireEvent.click(screen.getByText('amazon-ssm-agent'))
    expect(screen.getByText('CVE-G1')).toBeInTheDocument()
    expect(screen.getByText('CVE-G2')).toBeInTheDocument()
    // Module headers
    expect(screen.getByText(/stdlib go1\.24\.11/)).toBeInTheDocument()
    expect(screen.getByText(/circl v1\.3\.7/)).toBeInTheDocument()
  })

  it('shows binary paths when expanded', () => {
    render(<ActionsView actions={actions} />)
    fireEvent.click(screen.getByText('amazon-ssm-agent'))
    expect(screen.getByText(/usr\/bin\/ssm-agent-worker/)).toBeInTheDocument()
  })
})
