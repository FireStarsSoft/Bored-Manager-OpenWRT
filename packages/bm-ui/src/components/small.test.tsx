import { fireEvent, render, screen, within } from '@testing-library/react'
import { Gauge, Network } from 'lucide-react'
import { describe, expect, it, vi } from 'vitest'

import { useAppearance } from '../app/theme'
import { AppShell, isActive } from './AppShell'
import { Countdown } from './Countdown'
import { Findings, findingTone } from './Findings'
import { Notice } from './Notice'
import { Stat } from './Stat'
import { Empty, ErrorState, Loading } from './states'
import { StatusDot, toneOf } from './Status'
import { ThemeToggle } from './toggles'
import { When } from './When'

describe('Stat', () => {
  it('leads with the figure and says it was not read rather than drawing a zero', () => {
    const { rerender } = render(<Stat label="Sessions up" value="512" sentence="Of 600 configured." />)
    expect(screen.getByRole('group', { name: 'Sessions up' })).toHaveTextContent('512Sessions upOf 600 configured.')
    rerender(<Stat label="Sessions up" value="0" notRead />)
    const group = screen.getByRole('group', { name: 'Sessions up' })
    expect(group).not.toHaveTextContent('0')
    expect(group).toHaveTextContent('Not read - the current state is unavailable.')
  })
})

describe('Findings', () => {
  it('lists every finding with its level as a word, in the daemon\'s order', () => {
    render(
      <Findings
        findings={[
          { level: 'error', label: 'Table 1001 is taken', detail: 'By instance lan2.' },
          { level: 'warning', label: 'Shared MAC' },
          { level: 'pass', label: 'LAN exists' },
          { level: 'info', label: '' }
        ]}
      />
    )
    const items = screen.getAllByRole('listitem')
    expect(items.map((item) => item.getAttribute('data-level'))).toEqual(['error', 'warning', 'pass'])
    expect(items[0]).toHaveTextContent('errorTable 1001 is takenBy instance lan2.')
    expect([findingTone('error'), findingTone('warning'), findingTone('pass'), findingTone('info'), findingTone('odd')]).toEqual(['bad', 'busy', 'ok', 'idle', 'idle'])
  })
})

describe('Status, Notice and the three collection states', () => {
  it('never shows a status by colour alone', () => {
    render(<StatusDot tone="bad">error</StatusDot>)
    expect(screen.getByText('error')).toBeVisible()
    expect(toneOf('warn')).toBe('busy')
    expect(toneOf('surprise')).toBe('idle')
  })

  it('announces a notice politely, next to what it is about', () => {
    render(<Notice tone="warn">Not read yet.</Notice>)
    expect(screen.getByRole('status')).toHaveAttribute('aria-live', 'polite')
  })

  it('says what is empty, what is being asked, and what failed with a way to ask again', () => {
    const retry = vi.fn()
    render(
      <>
        <Empty title="No sessions yet" sentence="Create a pool to see its sessions here." />
        <Loading label="Asking for the sessions" />
        <ErrorState sentence="The router did not answer." onRetry={retry} />
      </>
    )
    expect(screen.getByText('No sessions yet')).toBeInTheDocument()
    expect(screen.getByText('Asking for the sessions')).toHaveClass('sr-only')
    fireEvent.click(within(screen.getByRole('alert')).getByRole('button', { name: 'Try again' }))
    expect(retry).toHaveBeenCalledTimes(1)
  })
})

describe('Countdown and When', () => {
  it('shows a clock face, never negative', () => {
    const { rerender } = render(<Countdown seconds={272} />)
    expect(screen.getByRole('timer')).toHaveTextContent('04:32')
    rerender(<Countdown seconds={-5} />)
    expect(screen.getByRole('timer')).toHaveTextContent('00:00')
  })

  it('shows how long ago against the router\'s clock, with the absolute time on hover', () => {
    render(<When at={1726740000 - 120} now={1726740000} />)
    const time = document.querySelector('time')
    expect(time).toHaveTextContent(/2 minutes ago/)
    expect(time?.getAttribute('title')).toMatch(/2024/)
  })
})

describe('ThemeToggle', () => {
  it('switches the class on <html>, remembers it, and names what it will do', () => {
    useAppearance.setState({ theme: 'light', density: 'medium' })
    render(<ThemeToggle />)
    fireEvent.click(screen.getByRole('button', { name: 'Switch to the dark theme' }))
    expect(document.documentElement).toHaveClass('dark')
    expect(window.localStorage.getItem('bm-ui.theme')).toBe('dark')
    expect(screen.getByRole('button', { name: 'Switch to the light theme' })).toBeInTheDocument()
  })
})

describe('AppShell', () => {
  const nav = [
    { route: '/', label: 'Overview', icon: Gauge },
    { route: '/pppoe', label: 'PPPoE', icon: Network }
  ]

  it('has a skip link, a banner, the navigation and the main landmark, and marks the current page', () => {
    render(
      <AppShell nav={nav} route="/pppoe/pool-a" router={{ hostname: 'router.lan', release: '2.7.0' }} onSignOut={() => undefined}>
        <p>page</p>
      </AppShell>
    )
    expect(screen.getByRole('link', { name: 'Skip to content' })).toHaveAttribute('href', '#main')
    expect(screen.getByRole('banner')).toHaveTextContent('router.lan · 2.7.0')
    expect(screen.getByRole('main')).toHaveTextContent('page')
    const current = screen.getAllByRole('link', { name: 'PPPoE' })
    for (const link of current) expect(link).toHaveAttribute('aria-current', 'page')
    for (const link of screen.getAllByRole('link', { name: 'Overview' })) expect(link).not.toHaveAttribute('aria-current')
    expect(isActive('/', '/')).toBe(true)
    expect(isActive('/', '/pppoe')).toBe(false)
    expect(isActive('/pppoe', '/pppoe-x')).toBe(false)
  })
})
