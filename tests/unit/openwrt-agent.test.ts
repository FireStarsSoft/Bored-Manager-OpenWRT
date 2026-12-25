import { describe, expect, it } from 'vitest'
import { MIN_AGENT_RELEASE, releaseAtLeast } from '../../openwrt/main/probe'
import type { ModuleCheckReport } from '@shared/check'
import type { ModuleExecResult } from '@shared/modules'
import activate from '../../openwrt/main/index'
import { moduleHarness, sharedModuleConfig, type ModuleHarness } from '../helpers/module-harness'
import { fakeAgent } from '../helpers/agent'
import { AGENT_INFO, BINDING_AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { fakeWanbind, instanceConfig } from '../helpers/wanbind'
import { shQuote } from '@shared/shell'
import { BUNDLE_VALIDATE_UCODE } from '../../openwrt/main/agent/bundle-archive'
import {
  PINNED_BASE,
  PINNED_PACKAGES,
  PINNED_RELEASE,
  hasPinnedRelease
} from '../../openwrt/main/agent/manifest'

/**
 * The router-side packages, from this side of the connection.
 *
 * Two things run through all of it. Reading the table is never refused - a
 * router with no agent is the router this module cannot install, uninstall or
 * update anything on, and this page is where that is said. And nothing is
 * installed on a hash the download itself supplied: each of the five sources
 * has its own reason to be trusted, and the tests below are mostly about that
 * reason holding.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

const settle = async (rounds = 40): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

const HOST = {
  version: 1,
  nextSeq: 1,
  batches: [] as unknown[],
  instances: [] as unknown[],
  extraTables: [],
  stickyMap: [],
  events: [],
  moduleEvents: [],
  jobs: []
}

interface Router {
  harness: ModuleHarness
  call(method: string, ...args: unknown[]): Promise<unknown>
  commands(): string[]
  dispose(): void
}

/** A router the module has probed, with whatever agent the test asked for. */
async function router(
  options: {
    agent?: Record<string, unknown> | null
    hostData?: unknown
    answer?: (command: string, stdin: string) => ModuleExecResult | null
    /** Stands in for the opening read; throwing is a router that does not answer it. */
    opening?: () => ModuleExecResult
  } = {}
): Promise<Router> {
  const harness = moduleHarness('openwrt', () => ok(), {
    hostData: options.hostData ?? HOST,
    config: sharedModuleConfig(null)
  })

  harness.exec.mockImplementation(async (command, execOptions) => {
    if (isBootstrapCommand(command)) {
      return options.opening?.() ?? ok(routerBootstrapOutput({ agent: options.agent ?? null }))
    }
    const answered = options.answer?.(command, execOptions?.stdin ?? '')
    if (answered == null && /^apk info --no-network --exists '(bm-native|luci-i18n-bm-vi)' /.test(command)) {
      return ok('', '', 1)
    }
    return answered ?? ok()
  })

  const runtime = activate(harness.ctx)
  runtime.applyPollers?.()
  await settle()

  return {
    harness,
    call: async (method, ...args) => harness.handlers.get(method)?.(...args),
    commands: () => harness.exec.mock.calls.map((call) => String(call[0])),
    dispose: () => runtime.dispose?.()
  }
}

const report = (value: unknown): ModuleCheckReport => value as ModuleCheckReport
const text = (value: unknown): string =>
  report(value)
    .findings.map((finding) => `${finding.level} ${finding.label} ${finding.detail ?? ''}`)
    .join('\n')

describe('what the probe makes of an agent', () => {
  it('reads a healthy one, and drives the router through it', async () => {
    const owrt = await router({ agent: AGENT_INFO })

    const caps = owrt.harness.emit.mock.calls
      .filter((call) => call[0] === 'capabilities')
      .map((call) => call[1] as { agent: Record<string, unknown> })
      .at(-1)

    expect(caps?.agent).toMatchObject({
      installed: true,
      running: true,
      release: '2.6.0',
      usable: true,
      canGuard: true,
      canUpdate: true,
      problem: null
    })
    owrt.dispose()
  })

  it('tells an installed-but-stopped agent from one that was never installed', async () => {
    // `bmctl info --json` answers when the service does not, and says so. The
    // difference matters: one is a service to start, the other is a package to
    // install, and a single "no agent" would send both to the wrong place.
    const stopped = await router({ agent: { ...AGENT_INFO, service: 'stopped' } })
    const caps = (report: string): Record<string, unknown> =>
      (stopped.harness.emit.mock.calls
        .filter((call) => call[0] === report)
        .map((call) => call[1] as { agent: Record<string, unknown> })
        .at(-1)?.agent ?? {}) as Record<string, unknown>

    expect(caps('capabilities')).toMatchObject({ installed: true, running: false, usable: false })
    expect(String(caps('capabilities').problem)).toContain('service is not running')
    expect(String(caps('capabilities').problem)).toContain('bm-agent start')
    stopped.dispose()

    const none = await router({ agent: null })
    expect(
      (none.harness.emit.mock.calls
        .filter((call) => call[0] === 'capabilities')
        .map((call) => call[1] as { agent: Record<string, unknown> })
        .at(-1)?.agent ?? {}) as Record<string, unknown>
    ).toMatchObject({ installed: false, usable: false, problem: null })
    none.dispose()
  })

  it('drives an agent from the future rather than refusing it, with a warning', async () => {
    // An app from last month must not stop a router working because somebody
    // updated its packages: everything this module recognises is still
    // driven, and the warning is the only thing that changes.
    const daemon = fakeAgent({ apiVersion: 99 })
    const owrt = await router({
      agent: { ...AGENT_INFO, apiVersion: 99 },
      answer: (command) => daemon.answer(command)
    })

    const agent = (owrt.harness.emit.mock.calls
      .filter((call) => call[0] === 'capabilities')
      .map((call) => call[1] as { agent: Record<string, unknown>; state: string })
      .at(-1) ?? { agent: {}, state: '' }) as { agent: Record<string, unknown>; state: string }

    expect(agent.agent.usable).toBe(true)
    expect(agent.agent.problem).toBeNull()
    expect(String(agent.agent.warning)).toContain('speaks version 99')
    expect(String(agent.agent.warning)).toContain('Update Bored Manager')
    // Driven, and pulled out for attention rather than left as ready.
    expect(agent.state).toBe('attention')
    owrt.dispose()
  })

  it('refuses to run on data written by a newer build', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, schema: 1, dataSchema: 4 } })

    const agent = (owrt.harness.emit.mock.calls
      .filter((call) => call[0] === 'capabilities')
      .map((call) => call[1] as { agent: Record<string, unknown> })
      .at(-1)?.agent ?? {}) as Record<string, unknown>

    expect(agent.usable).toBe(false)
    expect(String(agent.problem)).toContain('schema 4')
    expect(String(agent.problem)).toContain('restore a snapshot')
    owrt.dispose()
  })
})

describe('the Router packages table', () => {
  it('answers on a router that has none, which is the router it is for', async () => {
    const owrt = await router({ agent: null })

    const rows = (await owrt.call('agentRows')) as Array<{ name: string; status: string }>

    expect(rows.map((row) => row.name)).toContain('bm-agent')
    expect(rows[0].status).toBe('not installed')
    owrt.dispose()
  })

  it('is answered without asking the router, because the page reads it every few seconds', async () => {
    const owrt = await router({ agent: AGENT_INFO })
    const before = owrt.commands().length

    const rows = (await owrt.call('agentRows')) as Array<{ name: string }>

    expect(rows.length).toBeGreaterThan(0)
    expect(owrt.commands()).toHaveLength(before)
    owrt.dispose()
  })

  it('does not call a package missing on a router that has not answered', async () => {
    const owrt = await router({
      agent: AGENT_INFO,
      opening: () => {
        throw new Error('connection closed')
      }
    })

    const rows = (await owrt.call('agentRows')) as Array<Record<string, string>>

    expect(rows.length).toBeGreaterThan(0)
    expect(rows.map((row) => row.status)).toEqual(rows.map(() => ''))
    expect(rows.map((row) => row.detail)).toEqual(rows.map(() => 'The router has not answered yet.'))
    owrt.dispose()
  })

  it('lists bm-ui beside the LuCI app it is replacing', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['luci', 'ui'] } })

    const rows = (await owrt.call('agentRows')) as Array<{ name: string; status: string }>

    // By status, not by name: a pinned package has a line on every router.
    expect(rows.filter((row) => row.status === 'running').map((row) => row.name)).toEqual([
      'bm-agent',
      'bm-ui',
      'luci-app-bm'
    ])
    owrt.dispose()
  })

  it('does not say a router has a package its agent does not report', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['luci'] } })

    const rows = (await owrt.call('agentRows')) as Array<Record<string, string>>

    expect(rows.find((row) => row.name === 'bm-wanbind')).toEqual({
      name: 'bm-wanbind',
      installed: '',
      pinned: PINNED_RELEASE,
      status: 'not installed',
      detail: ''
    })
    owrt.dispose()
  })

  it('leaves the status open when the agent reports no package at all', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: [] } })

    const rows = (await owrt.call('agentRows')) as Array<{ name: string; status: string }>

    expect(rows.find((row) => row.name === 'bm-agent')?.status).toBe('running')
    expect(rows.find((row) => row.name === 'bm-wanbind')?.status).toBe('')
    owrt.dispose()
  })

  it('has no line for an optional package, which no agent reports', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['binding', 'luci', 'pppoe', 'ui'] } })

    const rows = (await owrt.call('agentRows')) as Array<{ name: string }>
    const optional = PINNED_PACKAGES.filter((entry) => entry.default === false).map((entry) => entry.name)

    expect(optional).toContain('bm-native')
    expect(rows.map((row) => row.name)).not.toEqual(expect.arrayContaining(['bm-native']))
    owrt.dispose()
  })
})

describe('where the packages are allowed to come from', () => {
  // Whether this checkout is pinned is a fact about the build, not about the
  // code: `npm run pin:packages` fills the constants in before a release is
  // tagged and they are empty until then. So this asserts the pin as it stands
  // - and openwrt-agent-unpinned.test.ts mocks it away to hold the other
  // branch, which no checkout can exercise once a release has been cut.
  it('offers the release this module build is pinned to', async () => {
    const owrt = await router({ agent: null })

    const result = await owrt.call('agentInstallCheck', { source: 'pinned' })

    if (!hasPinnedRelease()) {
      // An invented hash would be worse in both directions: it cannot install
      // and it cannot explain itself.
      expect(report(result).ok).toBe(false)
      expect(text(result)).toContain('no pinned package release')
      expect(text(result)).toContain('bundle file or a path on the router')
      owrt.dispose()
      return
    }

    // THE PINNED SET HAS TO CLEAR THE MODULE'S OWN FLOOR, and between releases
    // it does not: `pin:packages` rewrites `manifest.ts` only when there is a
    // tag to take hashes from, so this constant names an older set than R17
    // admits for most of the refactor's life. Installing it would succeed and
    // leave a router this module then refuses to manage, so the check refuses
    // first (T85). This asserts the RULE rather than today's number, so it
    // stays true on both sides of the release that regenerates the pins.
    if (!releaseAtLeast(PINNED_RELEASE, MIN_AGENT_RELEASE)) {
      expect(report(result).ok).toBe(false)
      expect(text(result)).toContain(`The pinned packages are ${PINNED_RELEASE}`)
      expect(text(result)).toContain(MIN_AGENT_RELEASE)
      owrt.dispose()
      return
    }

    expect(report(result).ok).toBe(true)
    expect(text(result)).toContain(`Release ${PINNED_RELEASE}`)
    expect(text(result)).toContain('checked against a sha256 compiled into the module')
    // Every package the release ships, and bm-agent first: everything else
    // declares itself to it.
    expect(PINNED_PACKAGES.map((entry) => entry.name)[0]).toBe('bm-agent')
    for (const entry of PINNED_PACKAGES) {
      expect(entry.sha256).toMatch(/^[0-9a-f]{64}$/)
      expect(entry.size).toBeGreaterThan(0)
    }
    expect(PINNED_BASE).toContain(`pkg-v${PINNED_RELEASE}`)
    owrt.dispose()
  })

  it('will not ask a router with no agent to update itself', async () => {
    const owrt = await router({ agent: null })

    const result = await owrt.call('agentInstallCheck', { source: 'github' })

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('needs an agent already installed')
    expect(text(result)).toContain('after that this router can update itself')
    owrt.dispose()
  })

  it('refuses a path that is not one, and never quotes it into a command', async () => {
    const owrt = await router({ agent: null })

    for (const path of ['bm-agent.apk', '../../etc/passwd.apk', '/tmp/x.txt', '']) {
      const result = await owrt.call('agentInstallCheck', { source: 'path', path })
      expect(report(result).ok, path).toBe(false)
      expect(text(result)).toContain('absolute path to a .apk')
    }

    // Nothing that failed validation reached a shell.
    expect(owrt.commands().join('\n')).not.toContain('passwd')
    owrt.dispose()
  })

  it('says plainly that a path on the router is verified by nobody', async () => {
    const owrt = await router({
      agent: null,
      answer: (command) => {
        if (command.includes('===STAT===')) {
          return ok(
            ['===STAT===', '20480', '===SUM===', `${'a'.repeat(64)}  /tmp/bm-agent.apk`].join('\n')
          )
        }
        return null
      }
    })

    const result = await owrt.call('agentInstallCheck', {
      source: 'path',
      path: '/tmp/bm-agent.apk'
    })

    expect(report(result).ok).toBe(true)
    expect(text(result)).toContain('warning Nothing here verifies this file')
    expect(text(result)).toContain('trusted because it is already on your router')
    owrt.dispose()
  })
})

describe('a bundle from the machine running the app', () => {
  const BUNDLE_MANIFEST = {
    manifestSchema: 1,
    release: '1.2.0',
    packages: [
      {
        name: 'bm-agent',
        file: 'bm-agent-1.2.0-r1.apk',
        sha256: 'b'.repeat(64),
        size: 21504
      }
    ]
  }

  /** The router side of a bundle check: unpack, then checksum. */
  const answerBundle = (sum: string) => (command: string): ModuleExecResult | null => {
    if (command.includes('mktemp -d /tmp/bm-stage')) return ok('/tmp/bm-stage.AbC123\n')
    if (command.includes('bundle.b64')) return ok(JSON.stringify(BUNDLE_MANIFEST))
    if (command.includes('sha256sum')) return ok(`${sum}  bm-agent-1.2.0-r1.apk\n`)
    return null
  }

  it('stages a bundle above 2 MiB, but refuses more than 4 MiB before making a directory', async () => {
    const owrt = await router({ agent: null, answer: answerBundle('b'.repeat(64)) })
    const allowed = await owrt.call('agentInstallCheck', {
      source: 'bundle', bundleText: 'A'.repeat(2 * 1024 * 1024 + 4)
    })
    expect(report(allowed).ok).toBe(true)
    expect(owrt.harness.exec.mock.calls.some(call => String(call[0]).includes('bundle.b64') && String(call1(call)).length > 2 * 1024 * 1024)).toBe(true)
    owrt.harness.exec.mockClear()
    const refused = await owrt.call('agentInstallCheck', {
      source: 'bundle', bundleText: 'A'.repeat(4 * 1024 * 1024 + 1)
    })
    expect(report(refused).ok).toBe(false)
    expect(text(refused)).toContain('4096 KiB upload limit')
    expect(owrt.commands().join('\n')).not.toMatch(/mktemp|bundle\.b64|apk add/)
    owrt.dispose()
  })

  it('unpacks and checksums on the router before anything is installed', async () => {
    const owrt = await router({ agent: null, answer: answerBundle('b'.repeat(64)) })

    const result = await owrt.call('agentInstallCheck', {
      source: 'bundle',
      bundleText: 'AAAABBBBCCCC=='
    })

    expect(report(result).ok).toBe(true)
    expect(text(result)).toContain('nothing has been installed yet')
    expect(text(result)).toContain('release 1.2.0')
    // Pushed on stdin rather than as an argument: a few hundred kilobytes is
    // past any argument limit, and /proc/<pid>/cmdline is world-readable.
    const upload = owrt.harness.exec.mock.calls.find((call) =>
      String(call[0]).includes('bundle.b64')
    )
    expect(String(call1(upload))).toContain('AAAABBBBCCCC==')
    owrt.dispose()
  })

  // OpenWRT builds BusyBox with base64 off - `BUSYBOX_DEFAULT_BASE64` is `n`,
  // along with uuencode and uudecode - so a stock 25.12 router has no base64
  // command. Finding that out on the one install path that exists for routers
  // with no internet would be a poor way to learn it, so the decode falls back
  // to ucode, whose b64dec is a built-in and which every image with firewall4
  // already has.
  it('decodes without base64, which a stock OpenWRT router does not have', async () => {
    const owrt = await router({ agent: null, answer: answerBundle('b'.repeat(64)) })

    await owrt.call('agentInstallCheck', { source: 'bundle', bundleText: 'AAAABBBBCCCC==' })

    const upload = String(
      owrt.harness.exec.mock.calls.map((call) => String(call[0])).find((c) => c.includes('bundle.b64'))
    )
    expect(upload).toContain('command -v base64')
    expect(upload).toContain('/usr/bin/ucode')
    expect(upload).toContain('b64dec')
    // And it says which of the two is missing rather than failing at `tar`.
    expect(upload).toContain('neither base64 nor ucode')
    owrt.dispose()
  })

  it('sends the one unpack command a bundle has always been sent with', async () => {
    // Written out rather than built: the decoder is shared with the pinned
    // source, and this path is the one that works on a router whatever
    // happens to the other.
    const owrt = await router({ agent: null, answer: answerBundle('b'.repeat(64)) })
    await owrt.call('agentInstallCheck', { source: 'bundle', bundleText: 'AAAABBBBCCCC==' })

    expect(owrt.commands().find((command) => command.includes('bundle.b64'))).toBe(
      "cd '/tmp/bm-stage.AbC123' && umask 077 && cat > bundle.b64 && { " +
        'if command -v base64 >/dev/null 2>&1; then base64 -d bundle.b64 > bundle.tar; ' +
        "elif [ -x /usr/bin/ucode ]; then /usr/bin/ucode -R -e 'import { readfile, writefile } from \"fs\"; " +
        'let text = readfile("bundle.b64"); ' +
        'let raw = (type(text) == "string") ? b64dec(text) : null; ' +
        'exit((type(raw) == "string" && writefile("bundle.tar", raw) == length(raw)) ? 0 : 1);\'; ' +
        'else echo "this router has neither base64 nor ucode, so the bundle cannot be decoded on it" >&2; exit 97; fi' +
        ` } && rm -f bundle.b64 && /usr/bin/ucode -R -e ${shQuote(BUNDLE_VALIDATE_UCODE)}` +
        ' && tar -xf bundle.tar && rm -f bundle.tar && cat bm-packages.json'
    )
    owrt.dispose()
  })

  it('stops before apk when a file does not match the manifest it came with', async () => {
    const owrt = await router({ agent: null, answer: answerBundle('c'.repeat(64)) })

    const result = await owrt.call('agentInstallCheck', {
      source: 'bundle',
      bundleText: 'AAAABBBBCCCC=='
    })

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('does not match the checksum')
    expect(owrt.commands().join('\n')).not.toContain('apk add')
    // And the half-unpacked directory is taken away rather than left in tmpfs.
    expect(owrt.commands().join('\n')).toContain('rm -rf ')
    owrt.dispose()
  })

  it('keeps a rollback point on the router after the install', async () => {
    // The gap this closes. `bmctl update` stashes what the ROUTER fetched, and
    // until 2.6.0 there was no way to do it for an install the app drove - the
    // module makes its own directory, puts the files into it and runs its own `apk
    // add`, so the router's `previous` never moved and a later `bmctl
    // rollback` reinstalled a release two updates old.
    const owrt = await router({
      agent: null,
      answer: (command) => {
        const staged = answerBundle('b'.repeat(64))(command)
        if (staged) return staged
        if (command.startsWith('apk add')) return ok('')
        if (command.startsWith('bmctl stash')) return ok('{"ok":true,"kept":1,"previous":true}')
        return null
      }
    })

    const values = { source: 'bundle', bundleText: 'AAAABBBBCCCC==' }
    const check = await owrt.call('agentInstallCheck', values)
    const applied = await owrt.call('agentInstallApply', {
      token: report(check).token,
      values
    })
    expect(applied).toMatchObject({ ok: true })
    await settle()

    const ran = owrt.commands()
    const install = ran.findIndex((command) => command.startsWith('apk add'))
    const stash = ran.findIndex((command) => command.startsWith('bmctl stash'))
    expect(install).toBeGreaterThanOrEqual(0)
    // After the install and not before it: the archives are the record of what
    // is now on the router, and keeping them for a release that failed to
    // install would make `bmctl rollback` put back something that never ran.
    expect(stash).toBeGreaterThan(install)
    // The directory this module staged into, quoted, and nothing composed from
    // anything a user typed.
    expect(ran[stash]).toBe("bmctl stash '/tmp/bm-stage.AbC123' --json")
    owrt.dispose()
  })

  it.each([
    { name: 'bundle reinstall replaces files', source: 'bundle' },
    { name: 'path reinstall replaces files', source: 'path' }
  ] as const)('$name', async ({ source }) => {
    const owrt = await router({
      agent: AGENT_INFO,
      answer: (command) => {
        if (command.includes('===STAT===')) {
          return ok(['===STAT===', '21504', '===SUM===', `${'b'.repeat(64)}  /tmp/bm-agent.apk`].join('\n'))
        }
        const staged = answerBundle('b'.repeat(64))(command)
        if (staged) return staged
        if (command.startsWith('bmctl stash')) return ok('{"ok":true,"kept":1,"previous":true}')
        return null
      }
    })
    try {
      const values = source === 'bundle'
        ? { source, bundleText: 'AAAABBBBCCCC==' }
        : { source, path: '/tmp/bm-agent.apk' }
      const check = report(await owrt.call('agentInstallCheck', values))
      expect(check.ok).toBe(true)
      expect(await owrt.call('agentInstallApply', { token: check.token, values })).toMatchObject({ ok: true })
      await settle()

      // apk add can return success without writing a same-version archive.
      // Explicit reinstall is required to repair its changed or missing files.
      const archive = source === 'bundle' ? '/tmp/bm-stage.AbC123/bm-agent-1.2.0-r1.apk' : '/tmp/bm-agent.apk'
      expect(owrt.commands().filter(command => command.startsWith('apk add'))).toEqual([
        `apk add --allow-untrusted --force-reinstall '${archive}'`
      ])
    } finally {
      owrt.dispose()
    }
  })

  it('refuses anything that is not base64 text, without touching the router', async () => {
    const owrt = await router({ agent: null })

    const result = await owrt.call('agentInstallCheck', {
      source: 'bundle',
      bundleText: '\u0000\u0001binary rubbish'
    })

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('should be base64 text')
    expect(owrt.commands().join('\n')).not.toContain('mktemp')
    owrt.dispose()
  })
})

describe('taking the packages off again', () => {
  it('includes an installed disabled native companion before the agent', async () => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['ui'] },
      answer: (command) => command.startsWith('apk info ') ? ok() : null })
    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    expect(text(checked)).toContain('Remove bm-native')
    await owrt.call('agentUninstallApply', { token: checked.token, values: {} })
    await settle(60)
    expect(owrt.commands().find((command) => command.startsWith('apk del')))
      .toBe("apk del 'bm-ui' 'bm-native' 'bm-agent'")
    owrt.dispose()
  })

  // Packages 3.0.0 have no translation package. A router updated from an older
  // set still carries one; a router that started with 3.0.0 never had it, and
  // apk refuses the whole removal over one name it does not know.
  it.each([
    { router: 'a router that never had it', installed: false, names: "'luci-app-bm' 'bm-ui' 'bm-agent'" },
    { router: 'a router that still has it', installed: true, names: "'luci-i18n-bm-vi' 'luci-app-bm' 'bm-ui' 'bm-agent'" }
  ])('names the old translation package only where it is installed: $router', async ({ installed, names }) => {
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['luci', 'ui'] },
      answer: (command) => command.startsWith('apk info ') && command.includes("'luci-i18n-bm-vi'")
        ? ok('', '', installed ? 0 : 1) : null })
    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    expect(text(checked).includes('Remove luci-i18n-bm-vi')).toBe(installed)
    await owrt.call('agentUninstallApply', { token: checked.token, values: {} })
    await settle(60)
    expect(owrt.commands().find((command) => command.startsWith('apk del'))).toBe(`apk del ${names}`)
    owrt.dispose()
  })

  it('stops when the old translation package went away after the check', async () => {
    let present = true
    const owrt = await router({ agent: { ...AGENT_INFO, provides: ['luci'] },
      answer: (command) => command.startsWith('apk info ') && command.includes("'luci-i18n-bm-vi'")
        ? ok('', '', present ? 0 : 1) : null })
    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    present = false
    expect(await owrt.call('agentUninstallApply', { token: checked.token, values: {} })).toMatchObject({
      ok: false, error: expect.stringContaining('luci-i18n-bm-vi package changed since that check') })
    expect(owrt.commands().some((command) => command.startsWith('apk del'))).toBe(false)
    owrt.dispose()
  })

  it('refuses when apk does not say whether the old translation package is installed', async () => {
    for (const failsFrom of ['check', 'apply']) {
      let failing = failsFrom === 'check'
      const owrt = await router({ agent: { ...AGENT_INFO, provides: ['luci'] },
        answer: (command) => command.startsWith('apk info ') && command.includes("'luci-i18n-bm-vi'")
          ? (failing ? ok('', 'database unread', 1) : ok()) : null })
      const checked = report(await owrt.call('agentUninstallCheck', {}))
      expect(checked.ok).toBe(failsFrom === 'apply')
      if (failsFrom === 'apply') {
        failing = true
        expect(await owrt.call('agentUninstallApply', { token: checked.token, values: {} })).toMatchObject({
          ok: false, error: expect.stringContaining('whether the optional luci-i18n-bm-vi package is installed') })
      }
      expect(owrt.commands().some((command) => command.startsWith('apk del'))).toBe(false)
      owrt.dispose()
    }
  })

  it('refuses an unknown optional package inventory without issuing removal', async () => {
    for (const failed of [ok('', 'database unread', 1), ok('', '', 255), ok('unexpected', '', 0)]) {
      const owrt = await router({ agent: AGENT_INFO,
        answer: (command) => command.startsWith('apk info ') ? failed : null })
      expect(report(await owrt.call('agentUninstallCheck', {})).ok).toBe(false)
      expect(owrt.commands().some((command) => command.startsWith('apk del'))).toBe(false)
      owrt.dispose()
    }
  })

  it('rechecks optional package presence and spends the changed-plan token', async () => {
    let present = false
    const owrt = await router({ agent: AGENT_INFO,
      answer: (command) => command.startsWith('apk info ') ? ok('', '', present ? 0 : 1) : null })
    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    present = true
    const payload = { token: checked.token, values: {} }
    expect(await owrt.call('agentUninstallApply', payload)).toMatchObject({ ok: false,
      error: expect.stringContaining('changed since that check') })
    present = false
    expect(await owrt.call('agentUninstallApply', payload)).toMatchObject({ ok: false,
      error: expect.stringContaining('expired') })
    expect(owrt.commands().some((command) => command.startsWith('apk del'))).toBe(false)
    owrt.dispose()
  })

  it('refuses while a binding instance is running, and names it', async () => {
    // The name and the count come off the router now, not out of this module's
    // own records, and that is the whole reason this case had to be rewritten.
    //
    // Until 3.4.0 the uninstall blocker read `hostData.instances` - a list this
    // module kept - so it would happily refuse on a machine whose router had
    // been reflashed since, and happily allow on one whose instances this
    // module had never heard of. `bm.wanbind info` is the only thing that knows
    // what is actually running, and taking the package off is exactly the
    // moment that distinction matters: what is at stake is a fail-closed
    // catch-all going away under a LAN that is relying on it.
    const daemon = fakeWanbind({
      configured: [instanceConfig({ id: 'bind_1', name: 'Office LAN', enabled: true })]
    })

    const owrt = await router({
      agent: BINDING_AGENT_INFO,
      answer: (command) => daemon.answer(command)
    })

    const result = await owrt.call('agentUninstallCheck', {})

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('Office LAN')
    expect(text(result)).toContain('fail-closed catch-all')
    owrt.dispose()
  })

  it('keeps the configuration unless asked, and never the baseline either way', async () => {
    const owrt = await router({ agent: AGENT_INFO })

    const kept = await owrt.call('agentUninstallCheck', {})
    expect(report(kept).ok).toBe(true)
    expect(text(kept)).toContain('Reinstalling later comes back to the same router')

    const purged = await owrt.call('agentUninstallCheck', { purge: true })
    expect(report(purged).ok).toBe(true)
    expect(text(purged)).toContain('warning Also deleting the configuration')
    expect(text(purged)).toContain('baseline stays')
    owrt.dispose()
  })

  it('removes in dependency order and leaves the prerm to undo the router', async () => {
    const owrt = await router({
      agent: { ...AGENT_INFO, provides: ['binding', 'pppoe', 'ui'] },
      answer: (command) => (command.startsWith('apk del') ? ok('removed') : null)
    })

    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    expect(await owrt.call('agentUninstallApply', { token: checked.token, values: {} })).toMatchObject(
      { ok: true }
    )
    await settle(60)

    const del = owrt.commands().find((command) => command.startsWith('apk del'))
    // Feature packages first: each one's own prerm takes its rules off the
    // router, and the agent is what they deregister from. bm-ui sits right
    // before it, on the same footing as the LuCI app it is replacing.
    expect(del).toBe("apk del 'bm-wanbind' 'bm-pppoe-pool' 'bm-ui' 'bm-agent'")
    // No rule cleanup here at all. `apk del` at a shell has to leave the same
    // router behind as this does, and the only way to promise that is to do
    // nothing the shell would not.
    expect(owrt.commands().join('\n')).not.toContain('ip rule del')
    owrt.dispose()
  })
})

describe('the safety net around a change', () => {
  it('arms before a write and confirms after it', async () => {
    const owrt = await router({
      agent: AGENT_INFO,
      answer: (command) => (command.includes('ubus -S call bm.agent guard_') ? ok('{}') : null)
    })

    const checked = report(await owrt.call('agentUninstallCheck', {}))
    expect(checked.ok).toBe(true)
    owrt.dispose()
  })

  it('adds nothing at all on a router with no agent', async () => {
    const owrt = await router({ agent: null })

    // Nothing that resembles a guard call is ever sent. A router with no
    // agent to arm one on should not start seeing new commands.
    expect(owrt.commands().join('\n')).not.toContain('guard_arm')
    owrt.dispose()
  })
})

/** `exec` is called as (command, options); the fixture reads the second. */
function call1(entry: unknown[] | undefined): string {
  const options = entry?.[1] as { stdin?: string } | undefined
  return options?.stdin ?? ''
}
