import type { BindingState, EventKind, WaitingWhy, WanState } from '@contract/bm-wanbind.records.gen'

import type { Tone } from '../../components/Status'
import { t } from '../../i18n/t'
import { label } from '../../i18n/vocab.gen'
import { formatNumber } from '../../lib/format'

/**
 * The tone each binding state is drawn in - the retired page's `STATES`
 * classes (ok, busy, bad, idle), kept: a binding on its own WAN is fine, one
 * held, falling back or stranded is working around something, a refused
 * section is a mistake, and the rest are states nothing is wrong in.
 */
const STATE_TONE: Readonly<Record<BindingState, Tone>> = {
  bound: 'ok',
  held: 'busy',
  fallback: 'busy',
  stranded: 'busy',
  shadowed: 'idle',
  waiting: 'idle',
  disabled: 'idle',
  refused: 'bad'
}

export function stateTone(state: string): Tone {
  return (STATE_TONE as Readonly<Record<string, Tone>>)[state] ?? 'idle'
}

/** The state in words; an empty one is a binding no pass has looked at yet. */
export function stateText(state: string): string {
  return state ? label('bindingState', state) : t('no pass yet')
}

const WHY_TONE: Readonly<Record<WaitingWhy, Tone>> = { queued: 'idle', exhausted: 'bad', held: 'busy', reserved: 'idle' }

export function whyTone(why: string): Tone {
  return (WHY_TONE as Readonly<Record<string, Tone>>)[why] ?? 'idle'
}

export function whyText(why: string): string {
  return label('waitingWhy', why || 'queued')
}

const WAN_TONE: Readonly<Record<WanState, Tone>> = { dialing: 'busy', error: 'bad', warning: 'busy', available: 'ok', bound: 'ok' }

export function wanTone(state: string): Tone {
  return (WAN_TONE as Readonly<Record<string, Tone>>)[state] ?? 'idle'
}

const EVENT_TONE: Readonly<Record<EventKind, Tone>> = { bound: 'ok', moved: 'busy', released: 'idle', held: 'busy' }

export function eventTone(kind: string): Tone {
  return (EVENT_TONE as Readonly<Record<string, Tone>>)[kind] ?? 'idle'
}

/** Whole LAN, or the range the instance was given. */
export function scopeText(from: string, to: string): string {
  return from && to ? `${from} – ${to}` : t('Whole LAN')
}

/** 1, N, or no limit at all - 0 is the daemon's word for no limit. */
export function perWanText(limit: number): string {
  return limit === 0 ? t('no limit') : formatNumber(limit)
}

/** Seats taken of the seats there are; a negative count of seats is no limit. */
export function seatsText(bound: number, seats: number): string {
  return seats < 0 ? t('%s of no limit', formatNumber(bound)) : t('%s of %s', formatNumber(bound), formatNumber(seats))
}
