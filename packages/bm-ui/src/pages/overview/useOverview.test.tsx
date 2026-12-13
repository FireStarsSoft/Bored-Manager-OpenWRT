import { act, renderHook } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'

import { signIn, usePageVisible, useSession } from '../../api/session'
import { installRouter } from '../../test/router'
import { useDashboard } from './useOverview'

afterEach(() => {
  vi.useRealTimers()
  usePageVisible.setState({ visible: true })
  useSession.setState({ sid: null, username: null, signedInAt: 0, ended: null })
})

it('captures the dashboard receipt clock once per response, not once per render', async () => {
  const first = Date.now()
  // Router session time does not jump when the browser clock is adjusted.
  installRouter({ now: () => first })
  await signIn('root', 'mock')
  vi.useFakeTimers()
  vi.setSystemTime(first)
  const { result, rerender } = renderHook(() => useDashboard(true))
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
  expect(result.current?.ok).toBe(true)
  expect(result.current?.receivedAt).toBe(first)

  vi.setSystemTime(first + 86_400_000)
  rerender()
  expect(result.current?.receivedAt).toBe(first)

  await act(async () => { await vi.advanceTimersByTimeAsync(5000) })
  expect(result.current?.receivedAt).toBe(first + 86_405_000)
})
