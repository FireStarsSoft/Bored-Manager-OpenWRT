import type { RawCapacity } from '../agent'

export function supportView(raw?: RawCapacity['support']) {
  const figure = (value: unknown, read: unknown): number | null =>
    read === true && typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
  const state = raw?.state === 'within' || raw?.state === 'exceeded' ? raw.state : 'unknown'
  return {
    state,
    attention: state !== 'within',
    reason: raw?.reason || 'This agent has not supplied complete support counts. Update the router packages or refresh after the audit.',
    wanConfigured: figure(raw?.wan?.configured, raw?.wan?.configuredRead),
    wanActive: figure(raw?.wan?.active, raw?.wan?.activeRead),
    lanConfigured: figure(raw?.lan?.configured, raw?.lan?.configuredRead),
    lanActive: figure(raw?.lan?.active, raw?.lan?.activeRead)
  }
}
