import { describe, expect, it, vi } from 'vitest'
import { keepRollbackPoint } from '../../openwrt/main/agent/stage'
import type { AgentDomainDeps } from '../../openwrt/main/agent/types'

const dir = '/tmp/bm-stage.AbC123'
function deps(stdout: string, code = 0) {
  const exec = vi.fn(async () => ({ code, stdout, stderr: '' }))
  return { exec, value: { ctx: { exec } } as unknown as AgentDomainDeps }
}

describe('the installed package set and the previous rollback set', () => {
  it('warns after a successful first stash that has no previous package set', async () => {
    const fixture = deps('{"ok":true,"kept":5,"rotated":false,"previous":false}')
    const result = await keepRollbackPoint(fixture.value, dir)
    expect(result).toEqual({ warning: expect.stringContaining('no previous package set') })
    expect(result).toEqual({ warning: expect.stringContaining('install its verified bundle') })
    expect(fixture.exec).toHaveBeenCalledWith("bmctl stash '/tmp/bm-stage.AbC123' --json", { timeoutMs: 60000 })
  })

  it('accepts an explicitly confirmed previous set even without a rotation this time', async () => {
    expect(await keepRollbackPoint(deps('{"ok":true,"kept":5,"rotated":false,"previous":true}').value, dir)).toBeUndefined()
  })

  it.each(['', 'kept 5 archive(s) for rollback', 'null', '[]', '{"ok":true}', '{"ok":false,"previous":true}'])
    ('does not infer rollback availability from exit zero and an incomplete reply %s', async stdout => {
      expect(await keepRollbackPoint(deps(stdout).value, dir)).toEqual({ warning: expect.stringContaining('did not confirm a previous package set') })
    })

  it('preserves an explicit stash failure even if its stdout claims a previous set', async () => {
    expect(await keepRollbackPoint(deps('{"ok":true,"previous":true}', 1).value, dir))
      .toEqual({ warning: expect.stringContaining('kept no rollback point') })
  })
})
