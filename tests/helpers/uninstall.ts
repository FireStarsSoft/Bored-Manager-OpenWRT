/** Local uninstall protocol from the existing contract-aware fake daemons. */
import { readFileSync } from 'node:fs'
import { BOOTSTRAP_COMMAND } from '../../openwrt/main/probe/bootstrap'
import { fakeAgent, type AgentFeatureRow } from './agent'
import { fakePppoe } from './pppoe'
import { fakeWanbind } from './wanbind'
import { AGENT_INFO, routerBootstrapOutput } from './router'

export function uninstallLocalReplies() {
  const retained = fakeAgent()
  const features = [
    'bm-pppoe-pool/files/usr/share/bm/features/bm-pppoe-pool.json',
    'bm-wanbind/files/usr/share/bm/features/bm-wanbind.json',
    'bm-ui/files/usr/share/bm/features/bm-ui.json',
    'luci-app-bm/root/usr/share/bm/features/luci-app-bm.json'
  ].map((name): AgentFeatureRow => {
    const row = JSON.parse(readFileSync(new URL('../../packages/' + name, import.meta.url), 'utf8'))
    return { name: row.name, version: row.version, apiVersion: row.apiVersion, provides: row.provides }
  })
  const agent = fakeAgent({ features, provides: [...new Set(features.flatMap(row => row.provides))] })
  const pppoe = fakePppoe({ guard: agent.guardBus() })
  const wanbind = fakeWanbind({ guard: agent.guardBus() })
  const answer = (daemon: Pick<typeof agent, 'answer'>, command: string) => {
    const result = daemon.answer(command)
    if (!result || result.code !== 0) throw Error('Local uninstall fixture refused: ' + command)
    return result
  }
  const readiness = "ubus -S call bm.agent readiness '{}'"
  const snapshot = "ubus -S call bm.agent config_snapshot '{\"reason\":\"before-uninstall\"}'"
  const nativeQuery = "apk info --no-network --exists 'bm-native' >/dev/null"
  const translationQuery = "apk info --no-network --exists 'luci-i18n-bm-vi' >/dev/null"
  const pppoeInfo = "ubus -S call bm.pppoe info '{}'"
  const wanbindInfo = "ubus -S call bm.wanbind info '{}'"
  const bootstrapAbsent = routerBootstrapOutput({ agent: null })
  const native = { code: 0, stdout: '', stderr: '' }
  return {
    bootstrap: routerBootstrapOutput({ agent: AGENT_INFO }), bootstrapAbsent,
    readiness: answer(retained, readiness), snapshot: answer(retained, snapshot),
    fullFeatureProtocol: {
      bootstrap: routerBootstrapOutput({ agent: JSON.parse(answer(agent, "ubus -S call bm.agent info '{}'").stdout) }),
      bootstrapAbsent, readiness: answer(agent, readiness), snapshot: answer(agent, snapshot), native,
      removalNames: ['bm-wanbind', 'bm-pppoe-pool', 'luci-i18n-bm-vi', 'luci-app-bm', 'bm-ui', 'bm-native', 'bm-agent'],
      readCommands: {
        [readiness]: answer(agent, readiness), [nativeQuery]: native, [translationQuery]: native,
        [pppoeInfo]: answer(pppoe, pppoeInfo), [wanbindInfo]: answer(wanbind, wanbindInfo)
      },
      readMethods: {
        assignments: answer(wanbind, 'ubus -S call bm.wanbind assignments \'{"instance":"","offset":0,"limit":500}\''),
        bindings: answer(wanbind, 'ubus -S call bm.wanbind bindings \'{"offset":0,"limit":500}\'')
      },
      expectedReadCommands: [BOOTSTRAP_COMMAND, readiness, nativeQuery, translationQuery, pppoeInfo, wanbindInfo],
      expectedReadMethods: ['assignments', 'bindings'],
      replyScope: 'Entirely synthetic local protocol from public contract-aware agent/PPPoE/wanbind fakes; no captured VM data or VM acceptance.'
    }
  }
}
