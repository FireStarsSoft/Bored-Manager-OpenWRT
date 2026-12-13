import { describe, expect, it } from 'vitest'
import activate from '../../openwrt/main/index'
import { activatedUninstall } from '../../rig/ordinary_uninstall_module'
import type { ModuleContext, ModuleExecResult } from '@shared/modules'
import { fakeAgent } from '../helpers/agent'
import { AGENT_INFO, BINDING_AGENT_INFO, POOL_AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { fakeWanbind } from '../helpers/wanbind'
import { fakePppoe } from '../helpers/pppoe'

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ stdout, stderr, code })

describe('fixed ordinary uninstall module host', () => {
  it('carries the current feature inventory and bounded parallel blocker reads before removing all owned packages', async () => {
    const daemon=fakeAgent(), binding=fakeWanbind(), pool=fakePppoe(), commands:string[]=[]
    const info={...AGENT_INFO,provides:['binding','direct','pppoe','luci','ui'],
      features:[...(BINDING_AGENT_INFO.features as object[]),...(POOL_AGENT_INFO.features as object[])]}
    let removed=false,active=0,peak=0
    const result=await activatedUninstall(activate,async command=>{
      commands.push(command);active++;peak=Math.max(peak,active)
      try {
        await new Promise(resolve=>setTimeout(resolve,5))
        if(isBootstrapCommand(command))return ok(routerBootstrapOutput({agent:removed?null:info}))
        if(command.startsWith('apk info '))return ok()
        if(command.startsWith('apk del ')){removed=true;return ok('explicit fake removal')}
        const answer=daemon.answer(command)??binding.answer(command)??pool.answer(command)
        if(answer)return answer
        throw Error('Unexpected product command: '+command)
      } finally {active--}
    },Date.now()+5000)
    expect(result.complete).toBe(true);expect(peak).toBeGreaterThanOrEqual(3);expect(peak).toBeLessThanOrEqual(4)
    expect(commands.filter(command=>command.startsWith('apk del '))).toEqual([
      "apk del 'bm-wanbind' 'bm-pppoe-pool' 'luci-i18n-bm-vi' 'luci-app-bm' 'bm-ui' 'bm-native' 'bm-agent'"])
  })
  it('activates the genuine module, carries check/apply and waits for the genuine ordered job', async () => {
    const daemon = fakeAgent(), commands: string[] = []
    let removed = false, context: ModuleContext | undefined
    const result = await activatedUninstall(ctx => { context = ctx; return activate(ctx) }, async command => {
      commands.push(command)
      if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: removed ? null : AGENT_INFO }))
      if (command.startsWith('apk info ')) return ok('', '', 1)
      if (command === "apk del 'bm-agent'") { removed = true; return ok('removed') }
      const answer = daemon.answer(command)
      if (answer) return answer
      throw Error('Unexpected product command: ' + command)
    }, Date.now() + 5000)
    expect(result.complete).toBe(true)
    expect(result.job).toMatchObject({ kind: 'openwrt-agent-uninstall', state: 'done',
      items: [{ name: 'Take a snapshot first', status: 'ok' },
        { name: 'Remove 1 package(s)', status: 'ok' }, { name: 'Read the router back', status: 'ok' }] })
    const snapshot = commands.findIndex(command => command.includes('config_snapshot'))
    const removal = commands.indexOf("apk del 'bm-agent'")
    expect(snapshot).toBeGreaterThan(0)
    expect(removal).toBeGreaterThan(snapshot)
    expect(commands.slice(removal + 1).some(isBootstrapCommand)).toBe(true)
    expect(result.afterDisposeCalls).toEqual([])
    await expect(context!.exec('must not reach transport')).rejects.toThrow('disposed')
    expect(commands).not.toContain('must not reach transport')
  })

  it('keeps transport errors as a failed job and closes its owned context', async () => {
    const daemon = fakeAgent(), commands: string[] = []
    await expect(activatedUninstall(activate, async command => {
      commands.push(command)
      if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: AGENT_INFO }))
      if (command.startsWith('apk info ')) return ok('', '', 1)
      if (command.startsWith('apk del ')) throw Error('owner execution acknowledgement unknown')
      return daemon.answer(command) ?? ok()
    }, Date.now() + 5000)).rejects.toThrow('did not finish')
    expect(commands.filter(command => command.startsWith('apk del '))).toHaveLength(1)
  })

  it('never reaches removal after an unread installed-native inventory', async () => {
    const daemon = fakeAgent(), commands: string[] = []
    await expect(activatedUninstall(activate, async command => {
      commands.push(command)
      if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: AGENT_INFO }))
      if (command.startsWith('apk info ')) return ok('', 'database unavailable', 1)
      return daemon.answer(command) ?? ok()
    }, Date.now() + 5000)).rejects.toThrow('check refused')
    expect(commands.some(command => command.startsWith('apk del '))).toBe(false)
  })
})
