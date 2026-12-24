import { renderHook } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { useUnsavedGuard } from './useUnsavedGuard'

function unload(): boolean {
  const event = new Event('beforeunload', { cancelable: true })
  window.dispatchEvent(event)
  return event.defaultPrevented
}

describe('useUnsavedGuard', () => {
  it('asks the browser to warn before the page is unloaded while a form holds edits, and not once they are written (T78)', () => {
    const { rerender, unmount } = renderHook(({ dirty }) => useUnsavedGuard(dirty), { initialProps: { dirty: false } })
    expect(unload()).toBe(false)
    rerender({ dirty: true })
    expect(unload()).toBe(true)
    rerender({ dirty: false })
    expect(unload()).toBe(false)
    rerender({ dirty: true })
    unmount()
    expect(unload()).toBe(false)
  })
})
