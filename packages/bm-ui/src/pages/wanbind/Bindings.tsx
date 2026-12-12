import type { Binding } from '@contract/bm-wanbind.records.gen'
import { Plus } from 'lucide-react'
import { useState } from 'react'

import { provides, useAgent } from '../../app/agent'
import { useHashParam } from '../../app/useHashParam'
import { canEdit, figuresOf, instancesOf, refreshWanbind, useWanbind, useWanbindPoll } from '../../app/wanbind'
import { Notice } from '../../components/Notice'
import { PageTitle } from '../../components/PageTitle'
import { Empty, Loading } from '../../components/states'
import { Button } from '../../components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../../components/ui/tabs'
import { t } from '../../i18n/t'
import { BindingConfirm, type BindingChange } from './BindingConfirm'
import { BindingEditor } from './BindingEditor'
import { BindingFigures } from './BindingFigures'
import { BindingTabs } from './BindingTabs'
import { BindingsTable } from './BindingsTable'
import { EventsTable } from './EventsTable'
import { InstanceFallback } from './InstanceFallback'
import { PinDialog } from './PinDialog'
import { SourcePicker, sourceLabel } from './SourcePicker'
import { WaitingTable } from './WaitingTable'
import { WanbindNotices } from './WanbindNotices'

type Tab = 'bindings' | 'waiting' | 'held' | 'events'
const TABS: readonly Tab[] = ['bindings', 'waiting', 'held', 'events']

/** A list's own keys in the address: dropped when the list on screen changes, so the next one starts at its defaults. */
const LIST_KEYS = ['filter', 'offset', 'limit', 'sort']

/**
 * `#/wanbind/bindings` (design T79): every binding, whichever way it got
 * there, the clients waiting for a WAN or held out of the pool, and what
 * happened to an instance's clients - four tabs under one instance filter,
 * both kept in the address (`?source=home&tab=waiting`), so a pasted link
 * opens the same view. The retired page's controls survive by name [B5]: Add
 * a binding; Edit, Enable/Disable and Delete on a hand-placed one; Move, Pin
 * and Hold on an instance's client; Let back in on a held one.
 */
export default function Bindings() {
  const agentInfo = useAgent((state) => state.info)
  const info = useWanbind((state) => state.info)
  const error = useWanbind((state) => state.error)
  const [source, setSource] = useHashParam('source')
  const [tabParam, setTab] = useHashParam('tab', 'bindings')
  const [editor, setEditor] = useState<{ row: Binding | null } | null>(null)
  const [change, setChange] = useState<BindingChange | null>(null)
  const [pin, setPin] = useState<{ row: Binding; from: HTMLElement | null } | null>(null)
  const [version, setVersion] = useState(0)
  useWanbindPoll()
  const tab: Tab = (TABS as readonly string[]).includes(tabParam) ? (tabParam as Tab) : 'bindings'
  const instances = instancesOf(info)
  const instance = source && source !== 'manual' ? source : ''
  const editable = canEdit(info)

  const changed = () => {
    setVersion((n) => n + 1)
    void refreshWanbind()
  }

  const header = (
    <>
      <PageTitle
        sentence={t('A binding is one address, or one device, and the WAN it leaves by. The ones placed by hand outlive the daemon, the app and a reboot; the ones an instance grew live as long as the lease behind them.')}
        actions={
          editable ? (
            <Button type="button" onClick={() => setEditor({ row: null })}>
              <Plus aria-hidden="true" />
              {t('Add a binding')}
            </Button>
          ) : undefined
        }
      >
        {t('WAN Binding')}
      </PageTitle>
      <BindingTabs at="bindings" />
    </>
  )

  if (agentInfo && !provides(agentInfo, 'binding')) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Empty
          title={t('bm-wanbind is not installed')}
          sentence={t('Without it there is no WAN Binding on this router: nothing hands a client its own WAN, and nothing keeps a hand-placed binding in force. Install it from Router packages in the Bored Manager app, or with “apk add bm-wanbind” on this router.')}
        />
      </div>
    )
  }

  if (!info && error) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Notice tone="bad" title={t('The bm-wanbind service is not answering')}>
          {t('%s The bindings are the daemon’s to list; what the file configures for the instances is shown below. Start it with “/etc/init.d/bm-wanbind start” at a console.', error)}
        </Notice>
        <InstanceFallback />
      </div>
    )
  }

  if (!info) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <Loading label={t('Asking the router about its bindings…')} rows={4} />
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      {header}
      <WanbindNotices info={info} />
      <BindingFigures figures={figuresOf(info)} />
      <SourcePicker value={source} instances={instances} onChange={(next) => setSource(next, LIST_KEYS)} />
      <Tabs value={tab} onValueChange={(next) => setTab(next, LIST_KEYS)} className="flex min-w-0 flex-col gap-3">
        <TabsList aria-label={t('What to list')} className="max-w-full overflow-x-auto overflow-y-hidden pointer-coarse:h-auto!">
          <TabsTrigger value="bindings">{t('Bindings')}</TabsTrigger>
          <TabsTrigger value="waiting">{t('Waiting')}</TabsTrigger>
          <TabsTrigger value="held">{t('Held')}</TabsTrigger>
          <TabsTrigger value="events">{t('Events')}</TabsTrigger>
        </TabsList>
        <TabsContent value="bindings">
          <BindingsTable
            key={source}
            version={version}
            source={source}
            sourceLabel={sourceLabel(source)}
            onEdit={(row) => setEditor({ row })}
            onChange={setChange}
            onPin={(row, from) => setPin({ row, from })}
          />
        </TabsContent>
        <TabsContent value="waiting">
          <WaitingTable key={instance} version={version} instance={instance} held={false} />
        </TabsContent>
        <TabsContent value="held">
          <WaitingTable key={instance} version={version} instance={instance} held />
        </TabsContent>
        <TabsContent value="events">
          <EventsTable key={instance} instance={instance} />
        </TabsContent>
      </Tabs>
      {editor && (
        <BindingEditor
          key={editor.row?.id ?? 'new'}
          binding={editor.row}
          open
          onOpenChange={(open) => !open && setEditor(null)}
          onSaved={() => {
            setEditor(null)
            changed()
          }}
        />
      )}
      {change && (
        <BindingConfirm
          change={change}
          onClose={() => setChange(null)}
          onDone={() => {
            setChange(null)
            changed()
          }}
        />
      )}
      {pin && (
        <PinDialog
          row={pin.row}
          from={pin.from}
          onClose={() => setPin(null)}
          onDone={() => {
            setPin(null)
            changed()
          }}
        />
      )}
    </div>
  )
}
