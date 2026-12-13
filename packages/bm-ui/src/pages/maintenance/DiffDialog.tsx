import { useEffect, useState } from 'react'

import { agent } from '../../api/client.gen'
import { ask, type Asked } from '../../api/run'
import { maskSecret, type Snapshot } from '../../app/snapshots'
import { Notice } from '../../components/Notice'
import { Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../../components/ui/dialog'
import { t } from '../../i18n/t'
import { formatWhen } from '../../lib/format'
import type { ConfigDiffReply } from '@contract/bm-agent.replies.gen'

type Diff = ConfigDiffReply
type PackageDiff = { package?: unknown; restores?: unknown; discards?: unknown; stored?: unknown; current?: unknown }

const lines = (value: unknown): string[] => (Array.isArray(value) ? value.filter((one): one is string => typeof one === 'string') : [])

function PackageLines({ one }: { one: PackageDiff }) {
  const restores = lines(one.restores)
  const discards = lines(one.discards)
  const name = typeof one.package === 'string' ? one.package : '?'
  return (
    <section aria-label={name} className="flex flex-col gap-1.5">
      <h3 className="font-mono text-sm font-semibold" translate="no">
        {name}
      </h3>
      {one.stored === false && <Notice tone="warn">{t("The snapshot's own copy of this package could not be read, so restoring leaves it as it is.")}</Notice>}
      {one.current === false && <p className="text-sm text-muted-foreground">{t('This router has no such package now; restoring creates it.')}</p>}
      {restores.length + discards.length > 0 && (
        <pre className="max-h-56 overflow-auto rounded-md bg-muted p-2 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words" translate="no">
          {restores.map((line, i) => (
            <span key={`r${i}`} className="block text-ok-text">
              {'+ '}
              {maskSecret(line)}
            </span>
          ))}
          {discards.map((line, i) => (
            <span key={`d${i}`} className="block text-bad-text">
              {'- '}
              {maskSecret(line)}
            </span>
          ))}
        </pre>
      )}
    </section>
  )
}

/**
 * What restoring a snapshot would change, line by line (`bm.agent
 * config_diff`, the retired page's Compare). A `+` line comes back with the
 * snapshot, a `-` line goes away; the sign is the cue and the colour only
 * repeats it. Credential values are hidden (`maskSecret`) - the snapshot is
 * the router's own `uci export` - and Download keeps the whole file.
 */
export function DiffDialog({
  entry,
  open,
  onOpenChange,
  returnFocus
}: {
  entry: Snapshot
  open: boolean
  onOpenChange: (open: boolean) => void
  returnFocus?: React.RefObject<HTMLElement | null>
}) {
  const [answer, setAnswer] = useState<Asked<Diff> | null>(null)

  useEffect(() => {
    if (!open) return
    let live = true
    setAnswer(null)
    void ask(agent.configDiff, { id: entry.id }).then((got) => {
      if (live) setAnswer(got)
    })
    return () => {
      live = false
    }
  }, [open, entry.id])

  let body: React.ReactNode
  if (answer === null) body = <Loading label={t('Reading the snapshot…')} rows={3} />
  else if (!answer.ok) body = <Notice tone="bad">{answer.error}</Notice>
  else if (answer.data.ok === false) body = <Notice tone="bad">{String(answer.data.reason || t('The router would not compare that snapshot, and did not say why.'))}</Notice>
  else {
    const packages = (Array.isArray(answer.data.packages) ? answer.data.packages : []) as PackageDiff[]
    const changed = packages.filter((one) => lines(one.restores).length + lines(one.discards).length > 0 || one.stored === false)
    const count = typeof answer.data.changes === 'number' ? answer.data.changes : 0
    body = changed.length ? (
      <div className="flex flex-col gap-3">
        <p className="text-sm">
          {t('%d line(s) differ. A line marked + comes back when this is restored; a line marked - goes away.', count)}
        </p>
        {changed.map((one, i) => (
          <PackageLines key={typeof one.package === 'string' ? one.package : i} one={one} />
        ))}
        <p className="text-xs text-muted-foreground">{t('Passwords, keys and account names are hidden here; Download saves the whole snapshot.')}</p>
      </div>
    ) : (
      <p className="text-sm">{t('Nothing has changed since this snapshot was taken.')}</p>
    )
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-2xl"
        showCloseButton={false}
        onCloseAutoFocus={
          returnFocus
            ? (event) => {
                event.preventDefault()
                returnFocus.current?.focus()
              }
            : undefined
        }
      >
        <DialogHeader>
          <DialogTitle>{t('Changes since %s', formatWhen(entry.at))}</DialogTitle>
          <DialogDescription>{t('What restoring this snapshot would change on the router, package by package.')}</DialogDescription>
        </DialogHeader>
        <DialogBody className="max-h-[60dvh]">{body}</DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t('Close')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
