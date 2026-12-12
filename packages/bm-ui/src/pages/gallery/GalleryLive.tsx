/** The gallery's stateful half: the guard bar, jobs, the dialog, the paged table and combobox, forms and charts. */
import { useMemo, useState } from 'react'

import type { GuardView } from '../../app/guard'
import type { Job } from '../../app/jobs'
import { usePagedSource } from '../../app/usePagedSource'
import { Bars, StackedBars, TimeSeries } from '../../components/charts/Chart'
import { Confirm } from '../../components/Confirm'
import { FieldsFromArgs, type FieldValue } from '../../components/FieldsFromArgs'
import { GuardBarView } from '../../components/GuardBar'
import { JobPanel } from '../../components/JobPanel'
import { PagedCombobox } from '../../components/PagedCombobox'
import { PagedTable, type Column } from '../../components/PagedTable'
import { StatusDot } from '../../components/Status'
import { Button } from '../../components/ui/button'
import { label } from '../../i18n/vocab.gen'
import { formatDuration, formatNumber, formatRate } from '../../lib/format'
import { Sample, Section } from './parts'
import { sessionRows, sessionSource, wanOptions, type SessionRow, type SourceShape } from './sources'

const GUARDS: ReadonlyArray<[string, GuardView]> = [
  ['unknown (first poll in flight)', { status: 'unknown', remaining: 0, snapshot: null, reason: null, stale: null }],
  ['idle', { status: 'idle', remaining: 0, snapshot: null, reason: null, stale: null }],
  ['silent (never answered)', { status: 'silent', remaining: 0, snapshot: null, reason: null, stale: 'The router did not answer. The connection may have gone.' }],
  ['armed', { status: 'armed', remaining: 272, snapshot: 'guard-1726740000', reason: 'Asked for by hand', stale: null }],
  ['expiring', { status: 'expiring', remaining: 21, snapshot: 'guard-1726740000', reason: null, stale: null }],
  ['armed, last poll failed', { status: 'armed', remaining: 140, snapshot: 'guard-1726740000', reason: null, stale: 'The router took too long to answer.' }],
  ['expired', { status: 'expired', remaining: 0, snapshot: 'guard-1726740000', reason: null, stale: null }]
]

const started = Date.now() - 95_000
const JOBS: ReadonlyArray<Job> = [
  { id: 'q', title: 'Install bm-wanbind', snapshot: { state: 'queued' }, error: null, startedAt: started, checkedAt: 0 },
  { id: 'r', title: 'Update to 2.7.0', snapshot: { state: 'running', step: 'Downloading bm-agent 2.7.0', freeKb: 11264 }, error: null, startedAt: started, checkedAt: 0 },
  { id: 'd', title: 'Install bm-pppoe-pool', snapshot: { state: 'done', step: 'Installed and started' }, error: null, startedAt: started, checkedAt: 0 },
  {
    id: 'f',
    title: 'Update to 2.7.0',
    snapshot: { state: 'failed', reason: 'apk could not verify the package signature.', exit: 99, output: 'ERROR: bm-agent-2.7.0.apk: UNTRUSTED signature\n1 error; 0 packages installed' },
    error: null,
    startedAt: started,
    checkedAt: 0
  },
  { id: 'c', title: 'Install bm-wanbind', snapshot: { state: 'cancelled', reason: 'Cancelled before it started.' }, error: null, startedAt: started, checkedAt: 0 },
  { id: 'e', title: 'Update to 2.7.0', snapshot: { state: 'running', step: 'Restarting the daemons' }, error: 'The router did not answer. The connection may have gone.', startedAt: started, checkedAt: 0 }
]

const ROWS = sessionRows(1200)
const NONE: readonly SessionRow[] = []
const SLOW: SourceShape = { delayMs: 4000 }
const NOT_READ: SourceShape = { outcome: 'not-read' }
const AUDITING: SourceShape = { auditing: true }
const CAPPED: SourceShape = { capped: true }
const FAILS: SourceShape = { outcome: 'fails' }

const COLUMNS: ReadonlyArray<Column<SessionRow>> = [
  { id: 'section', header: 'Section', sortKey: 'section', cell: (row) => <span className="font-mono">{row.section}</span>, titleOf: (row) => row.section },
  { id: 'status', header: 'Status', sortKey: 'status', cell: (row) => <StatusDot tone={row.status === 'up' ? 'ok' : row.status === 'error' ? 'bad' : row.status === 'dialing' ? 'busy' : 'idle'}>{label('sessionStatus', row.status)}</StatusDot> },
  { id: 'ip', header: 'Address', sortKey: 'ip', cell: (row) => <span className="font-mono">{row.ip || '-'}</span>, priority: 2 },
  { id: 'vlan', header: 'VLAN', sortKey: 'vlan', numeric: true, cell: (row) => row.vlan, priority: 3 },
  { id: 'uptime', header: 'Up for', sortKey: 'uptime', numeric: true, cell: (row) => (row.uptime ? formatDuration(row.uptime) : '-'), priority: 2 }
]

function TableSample({ title, shape, rows = ROWS }: { title: string; shape?: SourceShape; rows?: readonly SessionRow[] }) {
  const fetchPage = useMemo(() => sessionSource(rows, shape), [rows, shape])
  const source = usePagedSource(fetchPage, { pageSize: 50 })
  return (
    <Sample label={title}>
      <PagedTable
        source={source}
        columns={COLUMNS}
        rowKey={(row) => row.section}
        rowLabel={(row) => row.section}
        caption={title}
        filterLabel="Filter sessions"
        empty={{ title: 'No sessions yet', sentence: 'Create a pool to see its sessions here.' }}
        rowActions={() => [{ label: 'Redial' }, { label: 'Stop', destructive: true }].map((one) => ({ ...one, onSelect: () => undefined }))}
        onOpen={() => undefined}
      />
    </Sample>
  )
}

const BIND_ARGS = {
  args: { id: 'string', name: 'string', ip: 'string', mac: 'string', wan: 'string', lan: 'string', when_down: 'string', pref: 'int', table: 'int', enabled: 'bool', guard: 'string' },
  required: ['name'],
  requiredOneOf: [['ip', 'mac']]
} as const

const t0 = Math.floor(Date.now() / 1000) - 300
const THROUGHPUT = Array.from({ length: 60 }, (_, i) => ({ t: t0 + i * 5, rx: 40e6 + Math.sin(i / 6) * 18e6 + (i % 7) * 1e6, tx: 9e6 + Math.cos(i / 5) * 4e6 }))
const BY_STATE = ['pool-a', 'pool-b', 'pool-c'].map((pool, i) => ({ pool, up: 180 - i * 30, dialing: 6 + i, error: i, stopped: 10 * i }))
const BANDS = ['direct', 'client', 'catch-all', 'hold', 'foreign'].map((band, i) => ({ band, rules: [412, 96, 12, 4, 1][i] }))

export function GalleryLive() {
  const [values, setValues] = useState<Record<string, FieldValue>>({ id: 'b1', name: 'printer', ip: '192.168.1.20', when_down: 'hold', pref: 20000, enabled: true })
  const [wan, setWan] = useState<string | null>('wan42')
  const loadWans = useMemo(() => wanOptions(500), [])
  return (
    <>
      <Section title="Guard bar">
        <div className="flex flex-col gap-3">
          {GUARDS.map(([name, view]) => (
            <Sample key={name} label={name}>
              <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-background p-2">
                <GuardBarView view={view} onKeep={() => undefined} onUndo={() => undefined} />
              </div>
            </Sample>
          ))}
          <Sample label="armed, Keep refused">
            <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-background p-2">
              <GuardBarView view={GUARDS[3][1]} onKeep={() => undefined} onUndo={() => undefined} error="No change is waiting to be confirmed." />
            </div>
          </Sample>
        </div>
      </Section>

      <Section title="Jobs">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {JOBS.map((job) => (
            <JobPanel key={job.id} job={job} className="shadow-none" />
          ))}
        </div>
      </Section>

      <Section title="Confirm">
        <Confirm
          trigger={<Button type="button" variant="destructive">Stop all</Button>}
          title="Stop every session in pool-a?"
          consequence="Stops all 512 sessions of pool-a. Anybody using them loses their connection until they are started again."
          verb="Stop all"
          onConfirm={() => new Promise((resolve) => setTimeout(resolve, 800))}
        />
      </Section>

      <Section title="Paged table: rows">
        <TableSample title="1,200 sessions, 50 a page" />
      </Section>
      <Section title="Paged table: loading">
        <TableSample title="Slow router (loading state)" shape={SLOW} />
      </Section>
      <Section title="Paged table: not read">
        <TableSample title="Not read" shape={NOT_READ} />
      </Section>
      <Section title="Paged table: auditing">
        <TableSample title="Still auditing" shape={AUDITING} />
      </Section>
      <Section title="Paged table: capped">
        <TableSample title="Capped, no total" shape={CAPPED} />
      </Section>
      <Section title="Paged table: failed">
        <TableSample title="Failed" shape={FAILS} />
      </Section>
      <Section title="Paged table: empty">
        <TableSample title="Empty" rows={NONE} />
      </Section>

      <Section title="Paged combobox">
        <div className="max-w-sm">
          <PagedCombobox
            label="WAN"
            value={wan}
            valueLabel={wan ?? undefined}
            onChange={(value) => setWan(value)}
            load={loadWans}
            placeholder="Choose a WAN"
            searchLabel="Search the WANs"
            emptyText={(query) => `No WAN matches "${query}"`}
          />
        </div>
      </Section>

      <Section title="Fields from the contract (bm.wanbind bind)">
        <div className="grid gap-6 lg:grid-cols-2">
          <Sample label="editing">
            <FieldsFromArgs
              spec={BIND_ARGS}
              mode="edit"
              values={values}
              onChange={(name, value) => setValues((before) => ({ ...before, [name]: value }))}
              fields={{
                id: { label: 'Binding id' },
                name: { label: 'Name', help: 'What this binding is called on every page.' },
                ip: { label: 'Address' },
                mac: { label: 'Device (MAC)' },
                wan: { label: 'WAN' },
                lan: { label: 'LAN' },
                when_down: {
                  label: 'When the WAN is down',
                  kind: 'choice',
                  options: [
                    { value: 'hold', label: label('whenDown', 'hold') },
                    { value: 'fallback', label: label('whenDown', 'fallback') }
                  ]
                },
                pref: { label: 'Rule priority' },
                table: { label: 'Table' },
                enabled: { label: 'Enabled' }
              }}
            />
          </Sample>
          <Sample label="findings beside their fields">
            <FieldsFromArgs
              spec={BIND_ARGS}
              mode="create"
              values={{ name: 'printer', ip: '192.168.1.20' }}
              onChange={() => undefined}
              fields={{}}
              findings={{
                ip: [{ level: 'error', label: 'Another binding already has 192.168.1.20', detail: 'Binding b7 in instance lan1.' }],
                pref: [{ level: 'warning', label: 'Priority 20000 is outside this instance\'s range' }]
              }}
            />
          </Sample>
        </div>
      </Section>

      <Section title="Charts">
        <div className="grid gap-3 lg:grid-cols-2">
          <TimeSeries
            title="Throughput, last 5 min"
            sentence="Every PPPoE interface, summed."
            data={THROUGHPUT}
            x="t"
            xLabel="Time"
            series={[
              { key: 'rx', label: 'Received', colour: 'download' },
              { key: 'tx', label: 'Sent', colour: 'upload' }
            ]}
            formatX={(value) => new Date(Number(value) * 1000).toLocaleTimeString()}
            formatY={(value) => formatRate(value)}
          />
          <StackedBars
            title="Sessions by state"
            data={BY_STATE}
            x="pool"
            xLabel="Pool"
            series={[
              { key: 'up', label: 'up', colour: 'download' },
              { key: 'dialing', label: 'dialing', colour: 'disk' },
              { key: 'error', label: 'error', colour: 'net' },
              { key: 'stopped', label: 'stopped', colour: 'mem' }
            ]}
            formatX={(value) => String(value)}
            formatY={(value) => formatNumber(value)}
          />
          <Bars
            title="Rules per band"
            data={BANDS}
            x="band"
            xLabel="Band"
            series={[{ key: 'rules', label: 'Rules', colour: 'disk' }]}
            formatX={(value) => String(value)}
            formatY={(value) => formatNumber(value)}
          />
          <TimeSeries title="Throughput (daemon silent)" read={false} data={[]} x="t" xLabel="Time" series={[{ key: 'rx', label: 'Received', colour: 'download' }]} formatX={String} formatY={String} />
        </div>
      </Section>
    </>
  )
}
