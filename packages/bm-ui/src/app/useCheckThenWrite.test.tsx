import { act, renderHook } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { useCheckThenWrite } from './useCheckThenWrite'

type Spec = { name: string }

describe('useCheckThenWrite', () => {
  it('writes nothing when the check finds an error, and keeps its findings for the form', async () => {
    const check = vi.fn(async (_: Spec) => ({ ok: true, findings: [{ level: 'error', label: 'Table 1001 is taken' }] }))
    const write = vi.fn(async (_: Spec) => ({ ok: true }))
    const { result } = renderHook(() => useCheckThenWrite(check, write))
    let saved = true
    await act(async () => {
      saved = await result.current.submit({ name: 'b1' })
    })
    expect(saved).toBe(false)
    expect(write).not.toHaveBeenCalled()
    expect(result.current.phase).toBe('findings')
    expect(result.current.findings).toHaveLength(1)
  })

  it('writes after a clean check, with the warnings still there to read', async () => {
    const check = vi.fn(async (_: Spec) => ({ ok: true, findings: [{ level: 'warning', label: 'Shared MAC' }] }))
    const write = vi.fn(async (_: Spec) => ({ ok: true }))
    const { result } = renderHook(() => useCheckThenWrite(check, write))
    await act(async () => {
      await result.current.submit({ name: 'b1' })
    })
    expect(write).toHaveBeenCalledWith({ name: 'b1' })
    expect(result.current.phase).toBe('saved')
    expect(result.current.findings).toEqual([{ level: 'warning', label: 'Shared MAC' }])
  })

  it('shows the router\'s own sentence when the write is refused', async () => {
    const check = vi.fn(async (_: Spec) => ({ ok: true, findings: [] }))
    const write = vi.fn(async (_: Spec) => ({ ok: false, reason: 'Another binding already has 192.168.1.20.' }))
    const { result } = renderHook(() => useCheckThenWrite(check, write))
    await act(async () => {
      await result.current.submit({ name: 'b1' })
    })
    expect(result.current.phase).toBe('refused')
    expect(result.current.refusal?.sentence).toBe('Another binding already has 192.168.1.20.')
  })

  it('tells a check that never answered from a refusal: the form stays editable, with the sentence', async () => {
    const check = vi.fn(async (_: Spec): Promise<{ ok: boolean }> => {
      throw new Error('socket closed')
    })
    const write = vi.fn(async (_: Spec) => ({ ok: true }))
    const { result } = renderHook(() => useCheckThenWrite(check, write))
    await act(async () => {
      await result.current.submit({ name: 'b1' })
    })
    expect(result.current.phase).toBe('editing')
    expect(result.current.error).toBe('socket closed')
    expect(write).not.toHaveBeenCalled()
  })

  it('holds a passing check the page has to show first, writes it only on proceed, and hands the written reply over (T79)', async () => {
    const check = vi.fn(async (_: Spec) => ({ ok: true, findings: [], moves: [{ field: 'carrier', from: 'eth1', to: 'eth2' }] }))
    const write = vi.fn(async (_: Spec) => ({ ok: true, instance: { id: 'b1' } }))
    const onWritten = vi.fn()
    const { result } = renderHook(() => useCheckThenWrite(check, write, {}, { hold: (reply) => reply.moves.length > 0, onWritten }))
    let saved = true
    await act(async () => {
      saved = await result.current.submit({ name: 'b1' })
    })
    expect(saved).toBe(false)
    expect(result.current.phase).toBe('confirm')
    expect(result.current.checked?.moves).toHaveLength(1)
    expect(write).not.toHaveBeenCalled()
    await act(async () => {
      saved = await result.current.proceed()
    })
    expect(saved).toBe(true)
    expect(write).toHaveBeenCalledWith({ name: 'b1' })
    expect(onWritten).toHaveBeenCalledWith({ ok: true, instance: { id: 'b1' } }, { name: 'b1' })
    expect(result.current.phase).toBe('saved')
  })

  it('drops a held check the moment the form is edited again (T79)', async () => {
    const check = vi.fn(async (_: Spec) => ({ ok: true, findings: [], moves: [{ field: 'lan', from: 'lan', to: 'guest' }] }))
    const write = vi.fn(async (_: Spec) => ({ ok: true }))
    const { result } = renderHook(() => useCheckThenWrite(check, write, {}, { hold: () => true }))
    await act(async () => {
      await result.current.submit({ name: 'b1' })
    })
    act(() => result.current.touch())
    expect(result.current.phase).toBe('editing')
    let saved = true
    await act(async () => {
      saved = await result.current.proceed()
    })
    expect(saved).toBe(false)
    expect(write).not.toHaveBeenCalled()
  })
})
