// mock-answers.mjs - what the mock router says, one function per `ui:true`
// method, `(args, {scenario, now, store}) => reply`. Every reply is checked against
// the method's contract `reply` map before it leaves (`fake-rpc.mjs`
// `checkReplyAgainstContract`), so an answer here cannot drift from what the
// daemon sends. A page task that turns a method `ui:true` adds its answer
// here in the same diff (T77's are in mock-agent.mjs, mock-maintenance.mjs and
// mock-daemons.mjs, the guard's in mock-guard.mjs, T78's in mock-pppoe.mjs, T79's in
// mock-wanbind.mjs); a
// `ui:true` method with no answer is ubus status 3 in the mock, which reads on
// the page as "the bm-agent on this router does not have that call yet".
//
// The router these answers describe is one made up for the pages to be looked
// at against: a 2.6.0 x86_64 box that booted an hour before the page did, with
// every package installed. What its writes change is kept in the router's own
// `store`, so the pages can be used against it, not only looked at.

import { loadContract } from './fake-rpc.mjs'
import { agentAnswers } from './mock-agent.mjs'
import { daemonAnswers } from './mock-daemons.mjs'
import { armGuard, guardCancel, guardConfirm, guardStatus } from './mock-guard.mjs'
import { maintenanceAnswers } from './mock-maintenance.mjs'
import { pppoeAnswers } from './mock-pppoe.mjs'
import { wanbindAnswers } from './mock-wanbind.mjs'
import { monitorAnswers } from './mock-wanbind-monitor.mjs'

export { armGuard }

const BOOT = Date.now() - 3_600_000

/** A 2.6.0 agent publishes every method its contract names (`info.methods[]`). */
const AGENT_METHODS = Object.keys(loadContract('bm.agent')?.methods ?? {})
const CONTRACT_REV = loadContract('bm.agent')?.contractRev ?? 0

/** `bm.agent info` - its reply map is `packages/contract/bm.agent.json` `methods.info.reply`. */
function agentInfo(_args, { now }) {
  const uptime = Math.floor((now() - BOOT) / 1000)
  return {
    name: 'bm-agent',
    release: '2.6.0',
    apiVersion: 3,
    schema: 3,
    dataSchema: 3,
    started: Math.floor(BOOT / 1000),
    uptime,
    enabled: true,
    updateUrl: '',
    features: [
      { name: 'bm-agent', version: '2.6.0', ubus: 'bm.agent', apiVersion: 3, provides: ['agent'] },
      { name: 'bm-wanbind', version: '2.6.0', ubus: 'bm.wanbind', apiVersion: 4, provides: ['binding', 'direct'] },
      { name: 'bm-pppoe-pool', version: '2.6.0', ubus: 'bm.pppoe', apiVersion: 6, provides: ['pppoe'] },
      { name: 'bm-ui', version: '2.6.0', ubus: 'bm.status', apiVersion: 1, provides: ['ui'] },
      { name: 'luci-app-bm', version: '2.6.0', ubus: '', apiVersion: 2, provides: ['luci'] }
    ],
    provides: ['agent', 'binding', 'direct', 'pppoe', 'ui', 'luci'],
    guard: { armed: false },
    interfaces: {},
    contractRev: CONTRACT_REV,
    methods: AGENT_METHODS,
    native: { available: false, abi: 0, features: [], reason: 'No bmfast module in this fixture' },
    limits: {},
    backend: 'ucode',
    arch: 'x86_64',
    guardPolicy: 'off',
    featuresRead: true
  }
}

export const answers = {
  'bm.agent info': agentInfo,
  'bm.agent guard_status': guardStatus,
  'bm.agent guard_confirm': guardConfirm,
  'bm.agent guard_cancel': guardCancel,
  ...agentAnswers,
  ...maintenanceAnswers,
  ...daemonAnswers,
  ...pppoeAnswers,
  ...wanbindAnswers,
  ...monitorAnswers
}
