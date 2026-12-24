import type { Rule } from '@contract/bm-wanbind.records.gen'
import type { InfoReply as WanbindInfo } from '@contract/bm-wanbind.replies.gen'
import { useEffect, useMemo, useRef, useState } from 'react'

import { usePagedSource } from '../../app/usePagedSource'
import { usePoll } from '../../app/usePoll'
import { BarList } from '../../components/charts/BarList'
import { Notice } from '../../components/Notice'
import { PagedTable, type Column } from '../../components/PagedTable'
import { Stat } from '../../components/Stat'
import { StatusDot } from '../../components/Status'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { BandUseList } from './BandUse'
import { RoutingTables } from './RoutingTables'
import { RuleDrawer } from './RuleDrawer'
import { OURS, matchText, ownerColour, ownerCount, ownerText, ownerTone, ruleTableText, ruleWhose } from './ruleWords'
import { ruleKey, rulesSource, type RulesAround } from './rulesSource'

/** The rules are asked for again every ten seconds while the page is on screen (the retired page's rules poll). */
export const RULES_POLL_MS = 10_000

/** This package's owners first, then the router's own, then strangers - the order a reader scans them in. */
const OWNER_ORDER = ['manual', 'client', 'catch-all', 'local', 'hold', 'netifd', 'kernel', 'foreign'] as const

/**
 * Everything the monitor reads off `rules`: the figures and the two charts
 * (counted by the router over its whole table), one page of rules with the
 * drawer that explains a row, and the routing tables. The poll asks for the
 * page on screen again every ten seconds - never every page, which is what
 * the retired page did.
 */
export function RulesView({ paged, version, around, onAround, info }: {
  paged: boolean
  version: number
  around: RulesAround | null
  onAround: (around: RulesAround) => void
  info: WanbindInfo
}) {
  const [opened, setOpened] = useState<Rule | null>(null)
  // `useMemo`, not `useCallback` around a call: `rulesSource` is a FACTORY,
  // and the routing-table panel it holds between pages lives in the closure it
  // returns. Wrapping the call built a new factory - and so a new, empty
  // panel - on every fetch, which made the cache a no-op and emptied the panel
  // the moment somebody turned to page two (T85).
  const fetchPage = useMemo(() => rulesSource(paged, onAround), [paged, onAround])
  const source = usePagedSource(fetchPage, { pageSize: 50, url: true })
  const { refresh } = source
  useEffect(() => {
    if (version) refresh()
  }, [version, refresh])
  const first = useRef(true)
  usePoll(async () => {
    if (first.current) first.current = false
    else refresh()
    return Date.now()
  }, RULES_POLL_MS)

  const read = around?.read !== false
  const counted = around?.owners ?? null
  const ours = counted ? ownerCount(counted, OURS) : null
  const foreignInBands = around?.bands && typeof around.bands.foreign === 'number' ? around.bands.foreign : null
  const outranking = around?.bands?.outranking ?? null
  const unverified = info.netlink ? info.netlink.unverified : null
  const notYet = !read || !around

  const columns: ReadonlyArray<Column<Rule>> = [
    {
      id: 'pref',
      header: t('Priority'),
      sortKey: 'pref',
      numeric: true,
      titleOf: (row) => (row.prefs && row.prefs.length > 1 ? row.prefs.join(', ') : String(row.pref)),
      // netifd's three rules for one interface are one row: the first priority, and how many more (all of them in the title).
      cell: (row) =>
        row.prefs && row.prefs.length > 1 ? (
          <>
            {row.pref}
            <span className="text-muted-foreground"> +{row.prefs.length - 1}</span>
          </>
        ) : (
          row.pref
        )
    },
    { id: 'match', header: t('Matches'), titleOf: matchText, cell: (row) => <span translate="no">{matchText(row)}</span> },
    { id: 'table', header: t('Table'), sortKey: 'table', numeric: true, priority: 2, cell: (row) => ruleTableText(row) },
    { id: 'owner', header: t('Owner'), sortKey: 'owner', cell: (row) => <StatusDot tone={ownerTone(row.owner)}>{ownerText(row.owner)}</StatusDot> },
    { id: 'whose', header: t('Binding'), sortKey: 'id', priority: 2, titleOf: ruleWhose, cell: (row) => <span translate="no">{ruleWhose(row) || '-'}</span> }
  ]

  const filter = source.query.filter
  const empty = filter
    ? { title: t('No rule matches “%s”', filter), sentence: t('The filter looks at the priority, the owner, the addresses, the table and the binding.') }
    : {
        title: t('Not one ip rule on the router'),
        sentence: t('The router answered, and there is not one ip rule on it - not even the three the kernel writes for itself, which is worth a look at a console.')
      }

  return (
    <>
      {!read && (
        <Notice tone="bad" title={t('The router could not read its ip rules')}>
          <p>{t('This is not a router with no rules on it: what the kernel holds is unknown from this page until the read works, and nothing should be concluded from the empty space.')}</p>
          <p>{t('The netlink dump failed inside the daemon. “ip -4 rule show” at a console reads the same table without going through it, and “logread -e bm-wanbind” says why this one did not.')}</p>
        </Notice>
      )}
      {read && foreignInBands !== null && foreignInBands > 0 && (
        <Notice
          tone="warn"
          title={foreignInBands === 1 ? t('1 rule in this package’s priorities was not written by it') : t('%s rules in this package’s priorities were not written by it', formatNumber(foreignInBands))}
        >
          {t('Something else on this router is numbering in the same bands. A Bored Manager module older than 3.4.0 does exactly that, every two seconds, while the app is connected. Filter the table by “foreign” to see them.')}
        </Notice>
      )}
      {read && outranking && outranking.count > 0 && (
        <Notice
          tone="warn"
          title={
            outranking.count === 1
              ? t('1 rule is read before this package’s and can take a bound client’s traffic')
              : t('%s rules are read before this package’s and can take a bound client’s traffic', formatNumber(outranking.count))
          }
        >
          <p>{t('The kernel reads them first - below priority %s - and they cover addresses this package has placed:', String(outranking.below))}</p>
          <ul className="mt-1 list-disc pl-5" translate="no">
            {outranking.rules.map((one) => (
              <li key={`${one.pref}:${one.text}`} className="font-mono text-xs">
                {one.pref}: {one.text}
              </li>
            ))}
          </ul>
        </Notice>
      )}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat
          label={t('Rules on the router')}
          notRead={notYet}
          value={around ? formatNumber(around.raw) : undefined}
          sentence={around ? t('%s rows once netifd’s three per interface are one', formatNumber(around.count)) : undefined}
        />
        <Stat
          label={t('This package’s')}
          notRead={notYet}
          value={ours !== null ? formatNumber(ours) : '-'}
          sentence={ours !== null ? t('by hand, clients, catch-alls and LAN-local escapes') : t('This bm-wanbind does not count them; 2.7.0 does.')}
        />
        <Stat label={t('Strangers in its bands')} notRead={notYet} value={foreignInBands !== null ? formatNumber(foreignInBands) : '-'} sentence={t('rules nobody here wrote, numbered where this package numbers')} />
        <Stat label={t('Read before its rules')} notRead={notYet} value={outranking ? formatNumber(outranking.count) : '-'} sentence={t('rules that can take a bound client’s traffic first')} />
        <Stat
          label={t('Unverified writes')}
          notRead={unverified === null}
          value={unverified !== null ? formatNumber(unverified) : undefined}
          sentence={t('rules the router wrote that the kernel did not confirm')}
          className="col-span-2 lg:col-span-1"
        />
      </div>

      {read && (
        <>
          <div className="grid gap-3 lg:grid-cols-2">
            <BarList
              title={t('Rules by owner')}
              sentence={t('Every rule the kernel holds, counted over the whole table.')}
              read={Boolean(around)}
              rows={counted ? OWNER_ORDER.map((owner) => ({ key: owner, label: ownerText(owner), value: ownerCount(counted, [owner]), colour: ownerColour(owner) })) : []}
              format={formatNumber}
              empty={t('This bm-wanbind does not count its rules by owner; 2.7.0 does.')}
            />
            <BandUseList occupancy={around?.occupancy ?? null} localOff={info.settings?.lan_local === false} read={Boolean(around)} />
          </div>
          {around?.capped && (
            <Notice tone="info">{t('This bm-wanbind answers the first 2,000 rows only; the rest are on the router, and “bmwan rules --limit 5000” lists them at a console.')}</Notice>
          )}
          <PagedTable
            source={source}
            columns={columns}
            rowKey={(row) => `${ruleKey(row)}|${row.owner}|${row.id}`}
            rowLabel={(row) => `${row.pref} ${matchText(row)}`}
            caption={t('Rules on this router')}
            filterLabel={t('Filter the rules')}
            filterPlaceholder={t('Priority, owner, address, table or binding…')}
            empty={empty}
            rowActions={(row) => [{ label: t('Why is it there?'), onSelect: () => setOpened(row) }]}
            onOpen={setOpened}
          />
          <RoutingTables tables={around?.tables ?? []} main={around?.main ?? null} answered={Boolean(around)} />
        </>
      )}
      {/* Mounted only while a rule is open, so it reads the row or menu that opened it (useReturnFocus). */}
      {opened && <RuleDrawer rule={opened} onOpenChange={(open) => !open && setOpened(null)} />}
    </>
  )
}
