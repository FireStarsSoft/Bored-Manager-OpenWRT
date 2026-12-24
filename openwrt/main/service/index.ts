/**
 * Reading the router: one cheap tick on the fast poller, one heavier tick on
 * the slow one.
 *
 * `sweep.ts` is the object the module holds, `runtime.ts` is the state it
 * carries, `poll.ts` is the fast tick's ubus road and `model.ts` is the model
 * half it walks on the ticks somebody is watching, and `reading.ts` is the
 * slow tick. Around them sit the pieces each tick needs: the overview
 * payload, the health record every surface shows next to the numbers, and the
 * archive behind the charts. Import this barrel, never a file inside it.
 */
export { sampleHistory } from './history'
export { usePollRoad } from './poll'
export type { FastSweepHooks } from './runtime'
export { FastSweep } from './sweep'
