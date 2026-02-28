import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import App from './App'

describe('App', () => {
  it('shows file drop zone initially', () => {
    render(<App />)
    expect(screen.getByText(/drop.*grype.*sbom/i)).toBeInTheDocument()
  })

  it('shows both file status indicators', () => {
    render(<App />)
    expect(screen.getAllByText(/grype results/i).length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/cyclonedx sbom/i)).toBeInTheDocument()
  })
})
