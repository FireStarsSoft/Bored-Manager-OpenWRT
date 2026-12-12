import type { Rule } from '@contract/bm-wanbind.records.gen'
import { LoaderCircle } from 'lucide-react'
import { useEffect, useState } from 'react'

import { wanbind } from '../../api/client.gen'
import { ask } from '../../api/run'
import { useReturnFocus } from '../../app/useReturnFocus'
import { StatusDot } from '../../components/Status'
import { Button } from '../../components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from '../../components/ui/sheet'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { matchText, ownerText, ownerTone, ruleTableText, ruleWhose } from './ruleWords'
import { ruleKey } from './rulesSource'

/**
 * The sentences the router has already written, kept for the page's life:
 * the rules poll replaces every row every ten seconds, and an answer somebody
 * waited for must not be asked for again - or lost - because the table under
 * it moved (the retired page's `state.reasons`, kept). Only sentences are
 * kept: "no longer on the router" is about one moment, and a pass can put
 * the rule back.
 */
const said = new Map<string, string>()

/** For a test: forget every sentence, as a new visit would. */
export function forgetExplanations(): void {
  said.clear()
}

type Asked = { key: string; phase: 'asking' } | { key: string; phase: 'said'; sentence: string } | { key: string; phase: 'gone' } | { key: string; phase: 'failed'; error: string }

/** Where the binding behind a rule is listed: a hand-placed one by its name, an instance's client by its MAC. */
function bindingLink(row: Rule): string | null {
  if (row.owner === 'manual' && row.id) return `#/wanbind/bindings?source=manual&filter=${encodeURIComponent(row.id)}`
  if (row.owner === 'client' && row.id && row.instance) return `#/wanbind/bindings?source=${encodeURIComponent(row.instance)}&filter=${encodeURIComponent(row.id)}`
  return null
}

/**
 * One rule, and why it is there (design T80: `rule_explain` in a row
 * drawer). The table lists rules without their sentences - at fifteen hundred
 * rules the prose is most of what a ubus reply can carry - so the sentence is
 * asked for when a row is opened, once, and kept.
 */
export function RuleDrawer({ rule, onOpenChange }: { rule: Rule | null; onOpenChange: (open: boolean) => void }) {
  const returnFocus = useReturnFocus()
  const [asked, setAsked] = useState<Asked | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    if (!rule) return
    const key = ruleKey(rule)
    const known = said.get(key)
    if (known !== undefined) {
      setAsked({ key, phase: 'said', sentence: known })
      return
    }
    let live = true
    setAsked({ key, phase: 'asking' })
    void ask(wanbind.ruleExplain, { pref: rule.pref, cidr: rule.cidr, dst: rule.dst, table: rule.table }).then((answer) => {
      if (!live) return
      if (!answer.ok) return setAsked({ key, phase: 'failed', error: answer.error })
      const data = answer.data
      if (data.read === false) {
        return setAsked({ key, phase: 'failed', error: t('The router could not read its ip rules just now, so it could not say why this one is there. Ask again in a moment.') })
      }
      if (data.found === false || !data.rule) return setAsked({ key, phase: 'gone' })
      const sentence = String(data.rule.reason ?? '')
      said.set(key, sentence)
      setAsked({ key, phase: 'said', sentence })
    })
    return () => {
      live = false
    }
  }, [rule, attempt])

  const current = rule && asked?.key === ruleKey(rule) ? asked : null
  const link = rule ? bindingLink(rule) : null
  const many = rule?.count !== undefined && rule.count > 1

  return (
    <Sheet open={rule !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" onCloseAutoFocus={returnFocus} className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        {rule && (
          <>
            <SheetHeader>
              <SheetTitle>{many ? t('%s rules for %s', formatNumber(rule.count ?? 0), rule.id) : t('Rule at priority %s', String(rule.pref))}</SheetTitle>
              <SheetDescription>{ownerText(rule.owner)}</SheetDescription>
            </SheetHeader>
            <div className="flex flex-col gap-4 px-4 pb-4">
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
                <dt className="text-muted-foreground">{many ? t('Priorities') : t('Priority')}</dt>
                <dd className="tabular-nums" translate="no">
                  {many && rule.prefs ? rule.prefs.join(', ') : rule.pref}
                </dd>
                <dt className="text-muted-foreground">{t('Matches')}</dt>
                <dd className="break-words" translate="no">
                  {matchText(rule)}
                </dd>
                <dt className="text-muted-foreground">{t('Table')}</dt>
                <dd className="tabular-nums">{ruleTableText(rule)}</dd>
                <dt className="text-muted-foreground">{t('Owner')}</dt>
                <dd>
                  <StatusDot tone={ownerTone(rule.owner)}>{ownerText(rule.owner)}</StatusDot>
                </dd>
                {ruleWhose(rule) && (
                  <>
                    <dt className="text-muted-foreground">{t('Binding')}</dt>
                    <dd className="break-words" translate="no">
                      {ruleWhose(rule)}
                    </dd>
                  </>
                )}
              </dl>
              {link && (
                <a href={link} className="inline-flex w-fit items-center rounded-sm pointer-coarse:min-h-[44px] text-sm font-medium text-primary underline-offset-4 outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring/50 pointer-coarse:min-h-[44px]">
                  {t('Show its binding')}
                </a>
              )}
              <section aria-labelledby="rule-why" className="flex flex-col gap-2">
                <h3 id="rule-why" className="text-sm font-semibold">
                  {t('Why it is there')}
                </h3>
                <div aria-live="polite" className="text-sm">
                  {(!current || current.phase === 'asking') && (
                    <p className="flex items-center gap-2 text-muted-foreground">
                      <LoaderCircle aria-hidden="true" className="size-4 motion-safe:animate-spin" />
                      {t('Asking the router…')}
                    </p>
                  )}
                  {current?.phase === 'said' && <p className="max-w-prose">{current.sentence || t('The router found the rule and had nothing to say about it.')}</p>}
                  {current?.phase === 'gone' && <p className="text-muted-foreground">{t('The router no longer has this rule. Something has removed it since this table was read.')}</p>}
                  {current?.phase === 'failed' && (
                    <div className="flex flex-col items-start gap-2">
                      <p className="text-bad-text">{current.error}</p>
                      <Button type="button" variant="outline" size="sm" onClick={() => setAttempt((n) => n + 1)}>
                        {t('Ask again')}
                      </Button>
                    </div>
                  )}
                </div>
              </section>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}
