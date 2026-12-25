/**
 * The pinned install source: the app downloads, the router only receives.
 *
 * The router's own `uclient-fetch` hangs on the header GitHub's redirect for a
 * release file carries, so nothing on this path may ask it to fetch. What the
 * tests below hold is what replaced it: the bytes are bounded and hashed on
 * this side, sent on stdin, hashed again on the router, and every way that can
 * go wrong stops before `apk add` with nothing left in the router's /tmp.
 *
 * `fetch` is a stand-in throughout; nothing here uses the network. The manifest
 * is mocked because the real one names hashes of files a test does not have -
 * and `vi.mock` is hoisted for a whole file, which is why this is one.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ModuleCheckReport } from '@shared/check'
import type { ModuleExecResult } from '@shared/modules'

const pinned = vi.hoisted(() => ({
  base: 'https://releases.example/pkg-v9.9.9/',
  agentFile: 'bm-agent-9.9.9-r1.apk',
  uiFile: 'bm-ui-9.9.9-r1.apk',
  // Every byte value, several times over: base64 that is decoded as text, or a
  // download that went through a string, does not survive this.
  agentBytes: Uint8Array.from({ length: 5_000 }, (_, index) => (index * 7) % 256),
  uiBytes: Uint8Array.from({ length: 300 }, (_, index) => 255 - (index % 256))
}))

vi.mock('../../openwrt/main/agent/manifest', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../openwrt/main/agent/manifest')>()
  const { createHash: hash } = await import('node:crypto')
  const entry = (name: string, file: string, bytes: Uint8Array) => ({
    name,
    file,
    sha256: hash('sha256').update(bytes).digest('hex'),
    size: bytes.length
  })
  return {
    ...real,
    PINNED_RELEASE: '9.9.9',
    PINNED_BASE: pinned.base,
    PINNED_PACKAGES: [
      entry('bm-agent', pinned.agentFile, pinned.agentBytes),
      entry('bm-ui', pinned.uiFile, pinned.uiBytes)
    ],
    hasPinnedRelease: () => true
  }
})

const { default: activate } = await import('../../openwrt/main/index')
const { moduleHarness, sharedModuleConfig } = await import('../helpers/module-harness')
const { AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } = await import('../helpers/router')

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

const STAGE = '/tmp/bm-stage.AbC123'
/** Where a signed address would leak from, if a message ever quoted one. */
const SIGNED = 'https://objects.example/file?sig=SECRET'

interface JobSeen {
  id: string
  state: string
  items: Array<{ name: string; status: string; message?: string }>
}

interface Harnessed {
  /** What the router's /tmp holds: directories, and files by full path. */
  dirs: Set<string>
  files: Map<string, Buffer>
  /** Every command since Install was pressed, with what went in on stdin. */
  sent: Array<{ command: string; stdin: string }>
  check(values?: Record<string, unknown>): Promise<ModuleCheckReport>
  /** `between` runs after the check and before Install is pressed. */
  install(between?: () => Promise<void>): Promise<void>
  cancel(): unknown
  job(): JobSeen
  finished(): Promise<JobSeen>
  dispose(): void
}

let open: Harnessed | null = null

/** A router that keeps what it is sent, so a test can look at the bytes. */
async function router(
  options: {
    /** Change a file as it arrives, standing in for a damaged transfer. */
    onArrival?: (bytes: Buffer) => Buffer
    /** Answer the upload with this instead of keeping it. */
    upload?: ModuleExecResult
    /** Answer `sha256sum` with this instead of the real sum. */
    sum?: ModuleExecResult
    /** Asked before the router below; null leaves the command to it. */
    answer?: (command: string) => Promise<ModuleExecResult | null>
  } = {}
): Promise<Harnessed> {
  const harness = moduleHarness('openwrt', () => ok(), {
    hostData: HOST,
    config: sharedModuleConfig(null)
  })
  const dirs = new Set<string>()
  const files = new Map<string, Buffer>()
  const sent: Harnessed['sent'] = []

  harness.exec.mockImplementation(async (command, execOptions) => {
    if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: AGENT_INFO }))
    const stdin = execOptions?.stdin ?? ''
    sent.push({ command, stdin })
    const answered = options.answer ? await options.answer(command) : null
    if (answered) return answered

    if (command.includes('mktemp -d')) {
      dirs.add(STAGE)
      return ok(`${STAGE}\n`)
    }
    // What a stock 25.12 router answers, and the reason for this file.
    if (/uclient-fetch|wget/.test(command)) return ok('', '', 4)
    if (stdin && command.includes(STAGE)) {
      if (options.upload) return options.upload
      const name = command.match(/'?([^'\s/]+\.apk)'?\s*$/)?.[1] ?? ''
      const bytes = Buffer.from(stdin, 'base64')
      files.set(`${STAGE}/${name}`, options.onArrival?.(bytes) ?? bytes)
      return ok()
    }
    if (command.startsWith('sha256sum ')) {
      if (options.sum) return options.sum
      const path = command.match(/'([^']+)'/)?.[1] ?? ''
      const bytes = files.get(path)
      return bytes
        ? ok(`${createHash('sha256').update(bytes).digest('hex')}  ${path}\n`)
        : ok('', `sha256sum: can't open '${path}'`, 1)
    }
    if (command.startsWith('rm -rf ')) {
      const dir = command.match(/'([^']+)'/)?.[1] ?? ''
      dirs.delete(dir)
      for (const path of [...files.keys()]) if (path.startsWith(`${dir}/`)) files.delete(path)
      return ok()
    }
    if (command.startsWith('bmctl stash')) return ok('{"ok":true,"kept":2,"previous":true}')
    return ok()
  })

  const runtime = activate(harness.ctx)
  runtime.applyPollers?.()
  await settle()

  const call = async (method: string, ...args: unknown[]): Promise<unknown> =>
    harness.handlers.get(method)?.(...args)
  const job = (): JobSeen => {
    const last = harness.emit.mock.calls.filter((entry) => entry[0] === 'jobs').at(-1)?.[1] as
      | { jobs: JobSeen[] }
      | undefined
    if (!last?.jobs[0]) throw new Error('no job was reported')
    return last.jobs[0]
  }

  open = {
    dirs,
    files,
    sent,
    check: async (values = { source: 'pinned' }) =>
      (await call('agentInstallCheck', values)) as ModuleCheckReport,
    install: async (between) => {
      const values = { source: 'pinned' }
      const report = (await call('agentInstallCheck', values)) as ModuleCheckReport
      expect(report.ok).toBe(true)
      await between?.()
      sent.length = 0
      expect(await call('agentInstallApply', { token: report.token, values })).toMatchObject({ ok: true })
    },
    cancel: () => harness.handlers.get('jobCancel')?.(job().id),
    job,
    finished: async () => {
      await vi.waitFor(() => expect(job().state).not.toBe('running'), { timeout: 10_000, interval: 5 })
      // The completion hook, which is where the staging directory goes.
      await settle()
      return job()
    },
    dispose: () => runtime.dispose?.()
  }
  return open
}

interface Reply {
  chunks?: Uint8Array[]
  status?: number
  /** Where the redirects ended. */
  url?: string
  /** Stop answering: before the headers, or after the last chunk. */
  stall?: 'headers' | 'body'
}

/** `fetch`, as far as this path uses it - the abort signal included. */
function stubFetch(answer: (url: string) => Reply | Error): {
  asked: string[]
  pulled: () => number
  signals: AbortSignal[]
} {
  const asked: string[] = []
  const signals: AbortSignal[] = []
  let pulled = 0
  vi.stubGlobal('fetch', async (input: unknown, init: RequestInit = {}) => {
    const url = String(input)
    asked.push(url)
    const signal = init.signal as AbortSignal
    signals.push(signal)
    const reply = answer(url)
    if (reply instanceof Error) throw reply
    if (reply.stall === 'headers') {
      await new Promise((_, reject) =>
        signal.addEventListener('abort', () => reject(signal.reason as Error))
      )
    }
    const chunks = [...(reply.chunks ?? [])]
    const body = new ReadableStream<Uint8Array>(
      {
        start(controller) {
          signal.addEventListener('abort', () => controller.error(signal.reason))
        },
        pull(controller) {
          const next = chunks.shift()
          if (next) {
            pulled += 1
            controller.enqueue(next)
          } else if (reply.stall === 'body') {
            return new Promise<void>(() => {})
          } else {
            controller.close()
          }
          return undefined
        }
      },
      { highWaterMark: 0 }
    )
    const response = new Response(body, { status: reply.status ?? 200 })
    Object.defineProperty(response, 'url', { value: reply.url ?? SIGNED })
    return response
  })
  return { asked, signals, pulled: () => pulled }
}

const split = (bytes: Uint8Array, size: number): Uint8Array[] =>
  Array.from({ length: Math.ceil(bytes.length / size) }, (_, index) =>
    bytes.slice(index * size, (index + 1) * size)
  )

/** The two published files, in pieces that do not line up with anything. */
const published = (url: string): Reply => ({
  chunks: split(url.endsWith(pinned.agentFile) ? pinned.agentBytes : pinned.uiBytes, 777)
})

/** Nothing was installed, nothing was sent, and nothing was left behind. */
function expectStoppedClean(owrt: Harnessed, uploads = 0): void {
  const commands = owrt.sent.map((entry) => entry.command).join('\n')
  expect(commands).not.toContain('apk add')
  expect(commands).not.toContain('bmctl stash')
  expect(owrt.sent.filter((entry) => entry.stdin && entry.command.includes(STAGE))).toHaveLength(uploads)
  expect(owrt.dirs.size).toBe(0)
  expect(owrt.files.size).toBe(0)
}

/** What every message on this path may never carry. */
function expectPlainWords(message: string | undefined): void {
  expect(message).toBeTruthy()
  expect(message).not.toMatch(/exit \d|https?:|SECRET|\n|\bat .+:\d+/)
}

beforeEach(() => {
  open = null
})

afterEach(() => {
  vi.useRealTimers()
  open?.dispose()
})

describe('the pinned release, downloaded by the app', () => {
  it('never asks the router to fetch, and delivers the exact bytes', async () => {
    const web = stubFetch(published)
    const owrt = await router()
    let atInstall: Map<string, Buffer> | null = null
    const push = owrt.sent.push.bind(owrt.sent)
    owrt.sent.push = (...entries) => {
      if (entries.some((entry) => entry.command.startsWith('apk add'))) atInstall = new Map(owrt.files)
      return push(...entries)
    }
    await owrt.install()
    const job = await owrt.finished()

    expect(job.items.map((item) => [item.name, item.status, item.message])).toEqual([
      ['Make room on the router', 'ok', undefined],
      [`Download ${pinned.agentFile}`, 'ok', undefined],
      [`Download ${pinned.uiFile}`, 'ok', undefined],
      ['Install 2 package(s)', 'ok', undefined],
      ['Keep the installed package set', 'ok', undefined],
      ['Read the router back', 'ok', undefined]
    ])
    expect(web.asked).toEqual([pinned.base + pinned.agentFile, pinned.base + pinned.uiFile])

    const arrived = atInstall as Map<string, Buffer> | null
    expect([...(arrived?.keys() ?? [])]).toEqual([
      `${STAGE}/${pinned.agentFile}`,
      `${STAGE}/${pinned.uiFile}`
    ])
    expect(arrived?.get(`${STAGE}/${pinned.agentFile}`)?.equals(pinned.agentBytes)).toBe(true)
    expect(arrived?.get(`${STAGE}/${pinned.uiFile}`)?.equals(pinned.uiBytes)).toBe(true)

    for (const { command } of owrt.sent) {
      expect(command).not.toMatch(/uclient-fetch|wget|https?:/)
      // On stdin, never as an argument: /proc/<pid>/cmdline is world-readable.
      expect(command.length).toBeLessThan(2_000)
    }
    expect(owrt.dirs.size).toBe(0)
  })

  it('says in the check who downloads, and does not promise a router without internet', async () => {
    const owrt = await router()
    const said = (await owrt.check()).findings.map((finding) => finding.detail ?? '').join('\n')
    expect(said).toContain('downloaded by the machine Bored Manager runs on')
    expect(said).not.toContain('downloaded by the router')
    expect(said).toContain('package feed')
  })
})

describe('a pinned download that must not be installed', () => {
  const altered = Uint8Array.from(pinned.agentBytes, (byte, index) => (index === 99 ? byte ^ 1 : byte))

  it('refuses a file with the right size and the wrong hash before sending it', async () => {
    stubFetch(() => ({ chunks: split(altered, 777) }))
    const owrt = await router()
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('not the file that was published')
    expectPlainWords(message)
    expectStoppedClean(owrt)
  })

  it('does not claim that nothing was sent when an earlier file already was', async () => {
    const wrong = Uint8Array.from(pinned.uiBytes, (byte, index) => (index === 99 ? byte ^ 1 : byte))
    stubFetch((url) => (url.endsWith(pinned.uiFile) ? { chunks: [wrong] } : published(url)))
    const owrt = await router()
    await owrt.install()
    const job = await owrt.finished()
    const message = job.items[2]?.message
    expect(job.items[1]?.status).toBe('ok')
    expect(message).toContain(`${pinned.uiFile} is not the file that was published`)
    expect(message).toContain('It was not sent to the router, and nothing was installed.')
    expect(message).not.toContain('Nothing was sent')
    expectPlainWords(message)
    expectStoppedClean(owrt, 1)
  })

  it('stops reading as soon as the file is longer than the published one', async () => {
    const chunk = new Uint8Array(1_000)
    const web = stubFetch(() => ({ chunks: Array.from({ length: 50 }, () => chunk) }))
    const owrt = await router()
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('not the file that was published')
    expect(message).toContain('longer than')
    // 5,000 bytes are expected: the sixth thousand is the last one asked for.
    expect(web.pulled()).toBe(6)
    expect(web.signals[0]?.aborted).toBe(true)
    expectPlainWords(message)
    expectStoppedClean(owrt)
  })

  it('refuses a file shorter than the published one', async () => {
    stubFetch(() => ({ chunks: [pinned.agentBytes.slice(0, 4_999)] }))
    const owrt = await router()
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('not the file that was published')
    expect(message).toContain('shorter than')
    expectPlainWords(message)
    expectStoppedClean(owrt)
  })

  it.each([
    {
      name: 'a 404 is named as one',
      // The right bytes under the wrong status: the status alone must refuse.
      reply: (): Reply | Error => ({ status: 404, chunks: [pinned.agentBytes] }),
      reason: 'the server answered 404'
    },
    {
      name: 'a network error is named by its code and nothing else',
      reply: (): Reply | Error =>
        new TypeError('fetch failed', {
          cause: Object.assign(new Error(`getaddrinfo ENOTFOUND ${SIGNED}`), { code: 'ENOTFOUND' })
        }),
      reason: 'ENOTFOUND'
    },
    {
      name: 'a network error with no code still gives a reason',
      reply: (): Reply | Error => new TypeError(`terminated ${SIGNED}`),
      reason: 'the connection failed'
    },
    {
      name: 'an end address that is not https is refused',
      reply: (): Reply | Error => ({
        url: 'http://mirror.example/file?sig=SECRET',
        chunks: [pinned.agentBytes]
      }),
      reason: 'not https'
    }
  ])('$name', async ({ reply, reason }) => {
    stubFetch(reply)
    const owrt = await router()
    await owrt.install()
    const job = await owrt.finished()
    const message = job.items[1]?.message
    expect(message).toContain('The machine Bored Manager runs on could not download')
    expect(message).toContain(reason)
    expect(message).toContain('.apkbundle')
    expectPlainWords(message)
    expect(job.items[3]?.status).toBe('skipped')
    expectStoppedClean(owrt)
  })

  it.each(['headers', 'body'] as const)('gives up on a server that stops answering (%s)', async (stall) => {
    stubFetch(() => ({ stall, chunks: [pinned.agentBytes.slice(0, 100)] }))
    const owrt = await router()
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    await owrt.install()
    await vi.advanceTimersByTimeAsync(179_000)
    expect(owrt.job().state).toBe('running')
    await vi.advanceTimersByTimeAsync(2_000)
    vi.useRealTimers()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('The machine Bored Manager runs on could not download')
    expect(message).toContain('timed out')
    expect(message).toContain('.apkbundle')
    expectPlainWords(message)
    expectStoppedClean(owrt)
  })

  it('refuses a name that is not a plain archive before asking anybody for it', async () => {
    const web = stubFetch(published)
    const { downloadPinned } = await import('../../openwrt/main/agent/download')
    await expect(
      downloadPinned(
        pinned.base,
        { name: 'bm-agent', file: '../other/bm-agent.apk', sha256: 'a'.repeat(64), size: 10 },
        () => false
      )
    ).rejects.toThrow('not a plain archive name')
    expect(web.asked).toEqual([])
  })
})

describe('cancelling while a pinned file is downloading', () => {
  it.each(['headers', 'body'] as const)('lets go of a stalled connection (%s)', async (stall) => {
    const web = stubFetch(() => ({ stall, chunks: [pinned.agentBytes.slice(0, 100)] }))
    const owrt = await router()
    await owrt.install()
    await vi.waitFor(() => expect(web.asked).toHaveLength(1))
    await settle()
    const asked = Date.now()
    expect(owrt.cancel()).toMatchObject({ ok: true })
    const job = await owrt.finished()
    // Far below the 180 s a download may take; the rest is a loaded machine.
    expect(Date.now() - asked).toBeLessThan(5_000)
    expect(job.state).toBe('cancelled')
    expect(job.items[1]?.status).toBe('cancelled')
    expect(web.signals[0]?.aborted).toBe(true)
    expectStoppedClean(owrt)
  })

  it('stops at the next chunk of one that is still arriving', async () => {
    let arrive: (chunk: Uint8Array) => void = () => {}
    let signal: AbortSignal | null = null
    vi.stubGlobal('fetch', async (_url: unknown, init: RequestInit) => {
      signal = init.signal as AbortSignal
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          arrive = (chunk) => controller.enqueue(chunk)
        }
      })
      const response = new Response(body)
      Object.defineProperty(response, 'url', { value: SIGNED })
      return response
    })
    const owrt = await router()
    // No timer may run: what stops this one has to be the chunk itself.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
    const turns = async (): Promise<void> => {
      for (let index = 0; index < 20; index++) await new Promise((resolve) => setImmediate(resolve))
    }
    await owrt.install()
    await turns()
    arrive(pinned.agentBytes.slice(0, 100))
    await turns()
    expect(owrt.job().state).toBe('running')
    owrt.cancel()
    arrive(pinned.agentBytes.slice(100, 200))
    await turns()
    expect(owrt.job().state).toBe('cancelled')
    expect((signal as AbortSignal | null)?.aborted).toBe(true)
    expectStoppedClean(owrt)
  })
})

describe('a check that is still waiting when Install is pressed', () => {
  it('is refused when it ends, and the job stays in its own directory', async () => {
    const other = '/tmp/bm-stage.BBBBBB'
    const bundled = { name: 'bm-agent', file: pinned.agentFile, sha256: 'b'.repeat(64), size: 1 }
    let release: () => void = () => {}
    const held = new Promise<void>((resolve) => { release = resolve })
    let late: Promise<ModuleCheckReport> | null = null
    let made = false

    stubFetch(published)
    const owrt = await router({
      answer: async (command) => {
        // The first directory is the bundle check's; the job makes the second.
        if (command.includes('mktemp -d') && !made) {
          made = true
          owrt.dirs.add(other)
          return ok(`${other}\n`)
        }
        if (command.includes('bundle.b64')) {
          await held
          return ok(JSON.stringify({ release: '9.9.9', packages: [bundled] }))
        }
        if (command.startsWith(`cd '${other}' && sha256sum`)) return ok(`${bundled.sha256}  ${bundled.file}\n`)
        // The job's first file is on the router and the second is not begun:
        // here the bundle check gets its answer, and ends before the job goes on.
        if (command.startsWith('sha256sum ')) {
          release()
          await late
        }
        return null
      }
    })
    await owrt.install(async () => {
      late = owrt.check({ source: 'bundle', bundleText: 'AAAABBBBCCCC==' })
      await settle()
      expect(owrt.dirs.has(other)).toBe(true)
    })
    const job = await owrt.finished()

    const refused = (await late) as ModuleCheckReport | null
    expect(refused?.ok).toBe(false)
    expect(refused?.token).toBeUndefined()
    expect(refused?.findings[0]?.label).toBe('Another job is still running')

    expect(job.state).toBe('done')
    const installed = owrt.sent.find((entry) => entry.command.startsWith('apk add'))?.command
    expect(installed).toContain(`'${STAGE}/${pinned.agentFile}' '${STAGE}/${pinned.uiFile}'`)
    expect(owrt.sent.map((entry) => entry.command).filter((command) => command.includes(other))).toEqual([
      `cd '${other}' && sha256sum '${other}/${pinned.agentFile}' 2>&1`,
      `rm -rf '${other}'`
    ])
    expect(owrt.dirs.size).toBe(0)
  })
})

describe('a pinned file on its way to the router', () => {
  it('is hashed again there, and an altered one is never installed', async () => {
    stubFetch(published)
    const owrt = await router({
      onArrival: (bytes) => {
        const changed = Buffer.from(bytes)
        changed[7] = (changed[7] ?? 0) ^ 1
        return changed
      }
    })
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('The router did not take')
    expect(message).toContain('checksum')
    expectPlainWords(message)
    expectStoppedClean(owrt, 1)
  })

  it('is not called altered when its checksum could not be read', async () => {
    stubFetch(published)
    const owrt = await router({ sum: ok('', 'not connected', 255) })
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('checksum there could not be read')
    expect(message).not.toContain('does not match')
    expectPlainWords(message)
    expectStoppedClean(owrt, 1)
  })

  it.each([
    { name: 'its own words', answer: ok('', 'cat: write error: No space left on device', 1), said: 'No space left on device' },
    { name: 'a time limit', answer: ok('', '', 124), said: 'took too long' },
    { name: 'no words at all', answer: ok('', '', 1), said: 'gave no reason' }
  ])('names the router when it refuses the file, with $name', async ({ answer, said }) => {
    stubFetch(published)
    const owrt = await router({ upload: answer })
    await owrt.install()
    const message = (await owrt.finished()).items[1]?.message
    expect(message).toContain('The router did not take')
    expect(message).toContain(said)
    expectPlainWords(message)
    expectStoppedClean(owrt, 1)
  })
})

const hasShell = (() => {
  if (process.env.BM_NO_SHELL_TESTS === '1') return false
  const probe = spawnSync('sh', ['-c', 'command -v base64 >/dev/null && echo yes'], { encoding: 'utf8' })
  return probe.status === 0 && (probe.stdout ?? '').trim() === 'yes'
})()

describe.skipIf(!hasShell)('the command that puts a pinned file in place, in a real shell', () => {
  /** The upload as the router would run it, pointed at a directory of ours. */
  async function upload(cut: (stdin: string) => string): Promise<{
    status: number | null
    stderr: string
    left: string[]
    bytes: Buffer | null
  }> {
    stubFetch(published)
    const owrt = await router()
    await owrt.install()
    await owrt.finished()
    const sent = owrt.sent.find((entry) => entry.stdin && entry.command.includes(STAGE))
    if (!sent) throw new Error('nothing was sent')

    const root = mkdtempSync(join(tmpdir(), 'bm-pinned-'))
    try {
      const dir = join(root, 'stage')
      mkdirSync(dir)
      const command = sent.command.replaceAll(STAGE, dir.replaceAll('\\', '/'))
      const ran = spawnSync('sh', ['-c', command], { input: cut(sent.stdin), encoding: 'utf8' })
      const left = readdirSync(dir)
      return {
        status: ran.status,
        stderr: ran.stderr,
        left,
        bytes: left.includes(pinned.agentFile) ? readFileSync(join(dir, pinned.agentFile)) : null
      }
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }

  it('leaves the published bytes under the published name, and nothing else', async () => {
    const ran = await upload((stdin) => stdin)
    expect(ran.stderr).toBe('')
    expect(ran.status).toBe(0)
    expect(ran.left).toEqual([pinned.agentFile])
    expect(ran.bytes?.equals(pinned.agentBytes)).toBe(true)
  })

  it('never gives half a file the name of a finished one', async () => {
    // Cut on a base64 boundary, so the decoder itself has nothing to object to.
    const ran = await upload((stdin) => stdin.replaceAll('\n', '').slice(0, 400))
    expect(ran.status).not.toBe(0)
    expect(ran.stderr).toContain('only part of the file arrived')
    expect(ran.left.filter((name) => name.endsWith('.apk'))).toEqual([])
  })
})
