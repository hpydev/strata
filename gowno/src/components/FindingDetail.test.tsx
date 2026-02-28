import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { FindingDetail } from './FindingDetail'
import { makeEnrichedMatch } from '../test-fixtures'

describe('FindingDetail', () => {
  it('renders description', () => {
    const match = makeEnrichedMatch({ description: 'A buffer overflow vulnerability' })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText('A buffer overflow vulnerability')).toBeInTheDocument()
  })

  it('renders CVSS breakdown', () => {
    const match = makeEnrichedMatch()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/Base Score/i)).toBeInTheDocument()
    expect(screen.getByText('9.8')).toBeInTheDocument()
  })

  it('renders "Required by" from SBOM context', () => {
    const match = makeEnrichedMatch({}, { dependedOnBy: ['requests', 'awscli'] })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/Required by/i)).toBeInTheDocument()
    expect(screen.getByText(/requests/)).toBeInTheDocument()
    expect(screen.getByText(/awscli/)).toBeInTheDocument()
  })

  it('renders disk location from SBOM context', () => {
    const match = makeEnrichedMatch({}, { locations: ['usr/lib64/python3.9/site-packages/crypto'] })
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={vi.fn()} />)
    expect(screen.getByText(/usr\/lib64\/python3\.9/)).toBeInTheDocument()
  })

  it('renders Accept Risk button when not excepted', () => {
    const match = makeEnrichedMatch({ id: 'CVE-1234' })
    const onAcceptRisk = vi.fn()
    render(<FindingDetail match={match} isExcepted={false} onAcceptRisk={onAcceptRisk} />)
    fireEvent.click(screen.getByText('Accept Risk'))
    expect(onAcceptRisk).toHaveBeenCalledWith('CVE-1234')
  })

  it('hides Accept Risk button when excepted', () => {
    render(<FindingDetail match={makeEnrichedMatch()} isExcepted={true} onAcceptRisk={vi.fn()} />)
    expect(screen.queryByText('Accept Risk')).not.toBeInTheDocument()
  })
})
