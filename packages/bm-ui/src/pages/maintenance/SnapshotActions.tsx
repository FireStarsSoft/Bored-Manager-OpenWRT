import { MoreHorizontal } from 'lucide-react'
import { useRef, useState } from 'react'
import { toast } from 'sonner'

import { agent } from '../../api/client.gen'
import { ask, run } from '../../api/run'
import { isGuard, type Snapshot } from '../../app/snapshots'
import { Confirm } from '../../components/Confirm'
import { Notice } from '../../components/Notice'
import { Button } from '../../components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '../../components/ui/dropdown-menu'
import { t } from '../../i18n/t'
import { formatWhen } from '../../lib/format'
import { DiffDialog } from './DiffDialog'
import { RestoreDialog } from './RestoreDialog'

/**
 * Hand the browser a file to save: a blob and an object URL rather than a
 * link to something on the router, because there is nothing on the router to
 * link to - the text came back over the same session as everything else, and
 * a path would be a way to ask for paths. Revoked after the click has been
 * handled, not in the same tick: some browsers read the blob after the event
 * returns, and an early revoke gives them an empty file with the right name.
 */
function download(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.style.display = 'none'
  document.body.append(link)
  link.click()
  setTimeout(() => {
    link.remove()
    URL.revokeObjectURL(url)
  }, 2000)
}

type Open = 'compare' | 'restore' | 'delete' | null

/**
 * One snapshot's actions, in a menu (the UI contract: row actions never as a
 * row of icons), and the three dialogs they open. Each dialog hands focus
 * back to this row's menu button when it closes - the menu item that opened
 * it is gone by then, and focus left on the page body would put a keyboard
 * user back at the top.
 */
export function SnapshotActions({ entry, onChanged }: { entry: Snapshot; onChanged: () => void }) {
  const [open, setOpen] = useState<Open>(null)
  const [error, setError] = useState<string | null>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const when = formatWhen(entry.at)
  const close = (next: boolean) => {
    if (!next) setOpen(null)
  }

  async function save() {
    const answer = await ask(agent.configExport, { id: entry.id })
    if (!answer.ok) toast.error(answer.error)
    else if (answer.data.ok === false || typeof answer.data.text !== 'string' || !answer.data.text) {
      toast.error(String(answer.data.reason || t('The router had nothing to send for that snapshot.')))
    } else download(`bm-snapshot-${entry.id}.uci`, answer.data.text)
  }

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button ref={trigger} type="button" variant="ghost" size="icon-sm" aria-label={t('Actions for the snapshot of %s', when)}>
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem onSelect={() => setOpen('compare')}>{t('Compare with now')}</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setOpen('restore')}>{t('Restore…')}</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void save()}>{t('Download')}</DropdownMenuItem>
          {!entry.baseline && (
            <DropdownMenuItem
              variant="destructive"
              onSelect={() => {
                setError(null)
                setOpen('delete')
              }}
            >
              {t('Delete…')}
            </DropdownMenuItem>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      <DiffDialog entry={entry} open={open === 'compare'} onOpenChange={close} returnFocus={trigger} />
      <RestoreDialog
        entry={entry}
        open={open === 'restore'}
        onOpenChange={close}
        returnFocus={trigger}
        onRestored={() => {
          setOpen(null)
          onChanged()
        }}
      />
      {!entry.baseline && (
        <Confirm
          open={open === 'delete'}
          onOpenChange={close}
          returnFocus={trigger}
          title={t('Delete this snapshot?')}
          consequence={
            isGuard(entry)
              ? t('Deletes the snapshot the countdown took at %s. There is no way back to it afterwards.', when)
              : t('Deletes the snapshot taken at %s. There is no way back to it afterwards.', when)
          }
          verb={t('Delete')}
          onConfirm={async () => {
            const ran = await run(agent.configDelete, { id: entry.id })
            if (ran.status === 'done') {
              toast.success(t('Snapshot deleted.'))
              onChanged()
              return true
            }
            setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
            return false
          }}
        >
          {error && (
            <div role="alert">
              <Notice tone="bad" live={false}>
                {error}
              </Notice>
            </div>
          )}
        </Confirm>
      )}
    </>
  )
}
