/**
 * The card shapes every readiness verdict groups its rows into.
 *
 * Before T83 this file also held the checklist itself - `observedChecks`, one
 * function per row, walking the long shell probe's raw answers - because that
 * was where the module worked out what a router could do. Since the router
 * answers that question for itself (`bm.agent readiness`) or, failing that,
 * `bootstrapReadiness` in `readiness.ts` builds the small row set a bare
 * opening round trip can support, nothing here derives a row any more. What
 * survives is `CARDS`: both of those verdicts still have to group their rows
 * under the same six headings the router's own `bm/agent/model/readiness.uc`
 * uses, so the shapes stay in one place rather than being retyped at each call
 * site.
 */

export type CardKey = 'core' | 'firewall' | 'pppoe' | 'extras' | 'install' | 'agent'

export interface CardShape {
  key: CardKey
  title: string
  /** Shown when every check in the card passed. */
  okNote: string
}

export const CARDS: readonly CardShape[] = [
  { key: 'core', title: 'Core', okNote: 'This is an OpenWRT router and every required tool answered.' },
  {
    key: 'firewall',
    title: 'Firewall & routing',
    okNote: 'nftables masquerading and policy routing are both available.'
  },
  { key: 'pppoe', title: 'PPPoE dialing', okNote: 'The router can dial PPPoE sessions.' },
  { key: 'extras', title: 'Extras', okNote: 'Device discovery and router logs are available.' },
  {
    key: 'install',
    title: 'Install readiness',
    okNote: 'Missing packages can be installed from this page.'
  },
  {
    key: 'agent',
    title: 'Router packages',
    okNote: 'The agent is installed and this module is driving the router through it.'
  }
]
