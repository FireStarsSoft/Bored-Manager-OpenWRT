/**
 * `/#/_gallery` - every component in every state it has (the UI contract), on
 * one page, for looking at: the review this design system asks for at 360,
 * 768 and 1280 px in both themes happens here. Development only - `App.tsx`
 * reaches it through `import.meta.env.DEV`, so no build a router receives
 * carries a byte of it - and it needs no router: every component is drawn
 * from made-up data (`sources.ts`), the stateful ones through their views.
 * Its own headings are plain English on purpose: a developer's tool, not a
 * sentence the catalogue should carry to a router.
 */
import { Moon, Sun } from 'lucide-react'

import { setTheme, useAppearance } from '../../app/theme'
import { Countdown } from '../../components/Countdown'
import { Findings } from '../../components/Findings'
import { Notice } from '../../components/Notice'
import { Stat } from '../../components/Stat'
import { Empty, ErrorState, Loading } from '../../components/states'
import { StatusDot, TONES } from '../../components/Status'
import { DensityToggle, LanguageToggle, ThemeToggle } from '../../components/toggles'
import { Badge } from '../../components/ui/badge'
import { Button } from '../../components/ui/button'
import { Input } from '../../components/ui/input'
import { When } from '../../components/When'
import { GalleryLive } from './GalleryLive'
import { Only, Sample, Section } from './parts'

const SURFACES = ['background', 'card', 'popover', 'muted', 'secondary', 'accent', 'field', 'sidebar', 'sidebar-accent'] as const
const FILLS = ['primary', 'destructive', 'success', 'warning', 'ring', 'border', 'input', 'overlay'] as const
const SERIES = ['metric-download', 'metric-upload', 'metric-net', 'metric-cpu', 'metric-mem', 'metric-disk', 'metric-gpu'] as const

function Swatch({ token }: { token: string }) {
  return (
    <div className="flex items-center gap-2 text-xs">
      <span className="size-6 shrink-0 rounded-md border" style={{ background: `var(--${token})` }} />
      <code className="font-mono">--{token}</code>
    </div>
  )
}

export default function Gallery({ only = null }: { only?: string | null }) {
  const theme = useAppearance((state) => state.theme)
  const now = Math.floor(Date.now() / 1000)
  return (
    <Only.Provider value={only}>
    <main className="mx-auto flex max-w-6xl flex-col gap-10 px-4 py-6 md:px-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">bm-ui gallery</h1>
          <p className="text-sm text-muted-foreground">Every component in every state, against packages/bm-ui/design-tokens.json. Development builds only.</p>
        </div>
        <div className="flex items-center gap-1">
          <Button type="button" variant="outline" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
            {theme === 'dark' ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
            {theme === 'dark' ? 'Light' : 'Dark'}
          </Button>
          <ThemeToggle />
          <DensityToggle />
          <LanguageToggle />
        </div>
      </header>

      <Section title="Tokens">
        <div className="grid gap-4 sm:grid-cols-3">
          <Sample label="Surfaces">{SURFACES.map((one) => <Swatch key={one} token={one} />)}</Sample>
          <Sample label="Fills">{FILLS.map((one) => <Swatch key={one} token={one} />)}</Sample>
          <Sample label="Series">{SERIES.map((one) => <Swatch key={one} token={one} />)}</Sample>
        </div>
        <div className="flex flex-wrap gap-4 text-sm">
          <span className="text-ok-text">ok-text: session up</span>
          <span className="text-warn-text">warn-text: dialing</span>
          <span className="text-bad-text">bad-text: refused</span>
          <span className="text-muted-foreground">muted-foreground: a caption</span>
        </div>
      </Section>

      <Section title="Type">
        <div className="flex flex-col gap-1">
          <p className="text-3xl font-semibold tabular-nums">04:32 - 3xl, the armed countdown</p>
          <p className="text-2xl font-semibold tabular-nums">1,204 - 2xl, a Stat's figure</p>
          <p className="text-xl font-semibold">Overview - xl, a page title</p>
          <p className="text-lg font-semibold">Throughput, last 5 min - lg, a panel title</p>
          <p className="text-base">Body - base. The router answers every five seconds while this page is on screen.</p>
          <p className="text-sm">Table cell - sm. pool-a_0001 · 100.64.0.1</p>
          <p className="text-xs text-muted-foreground">Caption - xs, never body text.</p>
          <p className="font-mono text-sm">Mono - 0a:1b:2c:3d:4e:5f · table 1001 · pref 20000</p>
        </div>
      </Section>

      <Section title="Buttons, fields, badges">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button">Take a snapshot</Button>
          <Button type="button" variant="outline">Refresh from netifd</Button>
          <Button type="button" variant="secondary">Check</Button>
          <Button type="button" variant="ghost">Cancel</Button>
          <Button type="button" variant="destructive">Remove 34 rules</Button>
          <Button type="button" disabled>
            Disabled
          </Button>
        </div>
        <div className="grid max-w-md gap-2">
          <label htmlFor="g-in" className="text-sm font-medium">
            A field
          </label>
          <Input id="g-in" placeholder="pool-a" />
          <label htmlFor="g-bad" className="text-sm font-medium">
            A field the router refused
          </label>
          <Input id="g-bad" aria-invalid defaultValue="pool a" />
        </div>
        <div className="flex flex-wrap gap-2">
          <Badge>default</Badge>
          <Badge variant="secondary">secondary</Badge>
          <Badge variant="outline">outline</Badge>
          <Badge variant="success">success</Badge>
          <Badge variant="warning">warning</Badge>
          <Badge variant="destructive">destructive</Badge>
        </div>
      </Section>

      <Section title="Status, notices, states">
        <div className="flex flex-wrap gap-4 text-sm">
          {TONES.map((tone) => (
            <StatusDot key={tone} tone={tone}>
              {tone}
            </StatusDot>
          ))}
        </div>
        <div className="grid gap-2 md:grid-cols-3">
          <Notice tone="info">The router is still checking this list against the kernel (312 of 1,200 done).</Notice>
          <Notice tone="warn">Not read yet - the daemon has not read this list.</Notice>
          <Notice tone="bad" title="The router refused the change">
            A binding for 192.168.1.20 already exists in instance lan1.
          </Notice>
        </div>
        <div className="grid gap-3 md:grid-cols-3">
          <div className="rounded-lg border bg-card">
            <Empty title="No sessions yet" sentence="Create a pool to see its sessions here." action={<Button type="button">Create a pool</Button>} />
          </div>
          <div className="rounded-lg border bg-card p-3">
            <Loading label="Asking the router for the sessions…" />
          </div>
          <div className="rounded-lg border bg-card">
            <ErrorState sentence="The router did not answer. The connection may have gone." onRetry={() => undefined} />
          </div>
        </div>
      </Section>

      <Section title="Stat">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Sessions up" value="512" sentence="Of 600 configured across 3 pools." />
          <Stat label="Errors" value="3" sentence="Each one names its reason on the PPPoE page." delta={{ text: '+2 since the last read', direction: 'up' }} />
          <Stat label="Clients bound" value="1,204" delta={{ text: 'no change', direction: 'flat' }} />
          <Stat label="Waiting" notRead />
        </div>
      </Section>

      <Section title="Countdown, times">
        <div className="flex flex-wrap items-baseline gap-6">
          <Countdown seconds={272} className="text-3xl" />
          <Countdown seconds={29} className="text-3xl text-bad-text" />
          <Countdown seconds={3872} className="text-3xl" />
        </div>
        <p className="flex flex-wrap gap-4 text-sm">
          <When at={now - 42} now={now} />
          <When at={now - 3600 * 5} now={now} />
          <When at={now - 86400 * 3} now={now} />
          <When at={0} now={now} />
        </p>
      </Section>

      <Section title="Findings">
        <Findings
          findings={[
            { level: 'pass', label: 'The LAN interface exists', detail: '' },
            { level: 'info', label: 'Table 1001 is free', detail: 'It will be written on save.' },
            { level: 'warning', label: 'Every VLAN presents the carrier MAC', detail: 'If the ISP separates sessions by MAC, switch mac_mode to auto.' },
            { level: 'error', label: 'Direct mode with one macvlan per slot does not scale past 64 members', detail: 'Use VLAN carrier mode.' },
            { level: 'surprise', label: 'A level this page has no word for still shows', detail: '' }
          ]}
        />
      </Section>

      <GalleryLive />
    </main>
    </Only.Provider>
  )
}
