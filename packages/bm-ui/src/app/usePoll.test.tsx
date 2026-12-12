import { act, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { usePageVisible, useSession } from '../api/session'
import { usePoll } from './usePoll'

function Probe({ read }: { read: () => Promise<number> }) {
  const value = usePoll(read, 5000)
  return <p>{value === null ? 'nothing yet' : `answer ${value}`}</p>
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
  usePageVisible.setState({ visible: true })
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
})

describe('usePoll()', () => {
  it('asks at once and again every interval while the page is on screen', async () => {
    let n = 0
    const read = vi.fn(async () => ++n)
    usePageVisible.setState({ visible: true })
    render(<Probe read={read} />)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(screen.getByText('answer 1')).toBeInTheDocument()
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000)
    })
    expect(screen.getByText('answer 2')).toBeInTheDocument()
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('asks nothing in a tab opened hidden until the page is on screen again', async () => {
    let n = 0
    const read = vi.fn(async () => ++n)
    usePageVisible.setState({ visible: false })
    render(<Probe read={read} />)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000)
    })
    expect(screen.getByText('nothing yet')).toBeInTheDocument()
    expect(read).toHaveBeenCalledTimes(0)
    await act(async () => {
      usePageVisible.setState({ visible: true })
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(read).toHaveBeenCalledTimes(1)
    expect(screen.getByText('answer 1')).toBeInTheDocument()
  })

  it('stops asking while the page is hidden, so an unattended session can end', async () => {
    const read = vi.fn(async () => 1)
    usePageVisible.setState({ visible: true })
    render(<Probe read={read} />)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0)
    })
    await act(async () => {
      usePageVisible.setState({ visible: false })
      await vi.advanceTimersByTimeAsync(60_000)
    })
    expect(read).toHaveBeenCalledTimes(1)
  })

  it('holds its last answer while the sign-in dialog is open over an ended session, and asks again once signed back in', async () => {
    let n = 0
    const read = vi.fn(async () => ++n)
    usePageVisible.setState({ visible: true })
    render(<Probe read={read} />)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0)
    })
    act(() => useSession.setState({ sid: null, username: 'root', signedInAt: 0, ended: 'The session ended.' }))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(20_000)
    })
    expect(read).toHaveBeenCalledTimes(1)
    expect(screen.getByText('answer 1')).toBeInTheDocument()
    act(() => useSession.setState({ sid: 'a'.repeat(32), username: 'root', signedInAt: Date.now(), ended: null }))
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0)
    })
    expect(read).toHaveBeenCalledTimes(2)
  })
})
