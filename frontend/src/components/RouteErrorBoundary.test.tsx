// @vitest-environment jsdom
/**
 * WP-01 (SW-004): a route-level rendering exception must be contained inside the
 * application shell, reported, and recoverable without reloading the page.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'

vi.mock('@components/layout/Header', () => ({ Header: () => <header>Shell header</header> }))
vi.mock('@components/layout/Sidebar', () => ({ Sidebar: () => <nav>Shell nav</nav> }))
vi.mock('@components/LiveUpdatesBridge', () => ({ LiveUpdatesBridge: () => null }))

import { Layout } from '@components/layout/Layout'

let shouldThrow = true

beforeEach(() => {
  const values = new Map<string, string>()
  Object.defineProperty(window, 'localStorage', {
    configurable: true,
    value: {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, String(value)),
      removeItem: (key: string) => values.delete(key),
      clear: () => values.clear(),
    },
  })
})

function Boom() {
  if (shouldThrow) throw new Error('boom from route')
  return <div>Route recovered</div>
}

function renderShell() {
  return render(
    <MemoryRouter initialEntries={['/agents']}>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/agents" element={<Boom />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )
}

afterEach(() => {
  cleanup()
  shouldThrow = true
  vi.restoreAllMocks()
})

describe('RouteErrorBoundary inside Layout', () => {
  it('contains the exception and keeps the application shell mounted', () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)

    renderShell()

    const fallback = screen.getByRole('alert')
    expect(fallback.textContent).toContain('This page could not be displayed')
    expect(fallback.textContent).toContain('boom from route')
    expect(screen.getByText('Shell header')).toBeTruthy()
    expect(screen.getByText('Shell nav')).toBeTruthy()
    expect(screen.getByRole('link', { name: /back to dashboard/i })).toBeTruthy()
    // The error must be reported, never swallowed.
    expect(consoleError).toHaveBeenCalled()
  })

  it('offers a working Back to dashboard action that navigates without a reload', () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)

    render(
      <MemoryRouter initialEntries={['/agents']}>
        <Routes>
          <Route element={<Layout />}>
            <Route path="/agents" element={<Boom />} />
            <Route path="/" element={<div>Dashboard route</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    fireEvent.click(screen.getByRole('link', { name: /back to dashboard/i }))

    expect(screen.getByText('Dashboard route')).toBeTruthy()
    // The boundary is keyed by pathname, so the fallback must be gone after navigation.
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByText('Shell nav')).toBeTruthy()
  })

  it('recovers a fixed route without a reload', () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined)

    renderShell()
    expect(screen.getByRole('alert')).toBeTruthy()

    shouldThrow = false
    fireEvent.click(screen.getByRole('button', { name: /try again/i }))

    expect(screen.getByText('Route recovered')).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByText('Shell nav')).toBeTruthy()
  })
})
