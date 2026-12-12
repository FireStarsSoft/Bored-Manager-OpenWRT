/**
 * `reload_service` out of the real bm-agent and bm-pppoe init scripts, run by
 * a real shell - the R6 half of T69 that `openwrt-init-wanbind.test.ts`
 * already covers for bm-wanbind but nothing covered for these two.
 *
 * Both scripts hold their reload the same one-line way: `ubus -t 10 call
 * bm.<object> reload '{}' || restart`. Nothing tested that call before -
 * `grep` for `bm.agent` or `bm.pppoe` inside `tests/` found no shell-driven
 * case - so a dropped `|| restart` (silence on a dead bus) or a renamed ubus
 * object (a reload nobody's daemon answers to) would have shipped unnoticed.
 * The functions are extracted from the files on disk rather than retyped
 * here, so a hand edit that breaks the fallback breaks this test against the
 * real source rather than against a copy of what it used to say.
 *
 * The other half of R6 - no `procd_set_param file` in any of the three init
 * scripts - only had an automated check for bm-wanbind, and that check reads
 * the WHOLE source including comments, which works there only because
 * bm-wanbind's own explanatory comment happens to say "tracked with
 * `procd_set_param`" rather than the literal phrase "procd_set_param file".
 * bm-agent's and bm-pppoe's comments say the literal phrase ("No
 * `procd_set_param file` here on purpose.") right inside `start_service`, so
 * a raw-source check on either of those two files would redden on the
 * explanatory comment itself, always, and never catch a real regression.
 * This file strips `#` comment lines before searching, for all three
 * scripts, so the comment stops being indistinguishable from the thing it is
 * explaining is absent.
 */
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const AGENT_INIT_PATH = '../../packages/bm-agent/files/etc/init.d/bm-agent'
const PPPOE_INIT_PATH = '../../packages/bm-pppoe-pool/files/etc/init.d/bm-pppoe'
const WANBIND_INIT_PATH = '../../packages/bm-wanbind/files/etc/init.d/bm-wanbind'

/** Whether this machine has a shell that can run the extracted functions at all. */
const optedOut = process.env.BM_NO_SHELL_TESTS === '1'

const hasShell = (() => {
  if (optedOut) return false
  const probe = spawnSync('sh', ['-c', 'echo yes'], { encoding: 'utf8' })
  return probe.status === 0 && (probe.stdout ?? '').trim() === 'yes'
})()

const agentSource = readFileSync(new URL(AGENT_INIT_PATH, import.meta.url), 'utf8')
const pppoeSource = readFileSync(new URL(PPPOE_INIT_PATH, import.meta.url), 'utf8')
const wanbindSource = readFileSync(new URL(WANBIND_INIT_PATH, import.meta.url), 'utf8')

/**
 * `name() {` up to the closing brace that ends the function - a line that is
 * exactly `}`, matching every init script's own convention of defining each
 * top-level function unindented. `reload_service`'s body has a `'{}'` ubus
 * argument sitting mid-line, which is why the search is for a NEWLINE
 * immediately followed by `}` rather than for any `}` at all.
 */
function extractFunction(source: string, name: string): string {
  const startMarker = `${name}() {`
  const start = source.indexOf(startMarker)
  if (start < 0) throw new Error(`${name}() not found`)

  const close = source.indexOf('\n}', start + startMarker.length)
  if (close < 0) throw new Error(`no closing brace found for ${name}()`)

  return source.slice(start, close + 2)
}

/**
 * Drops every line whose trimmed text starts with `#`, including the
 * shebang. What is left is the code a shell would actually run - the thing
 * "no `procd_set_param file`" is really a claim about - with none of the
 * prose that happens to quote the phrase it is denying.
 */
function stripComments(source: string): string {
  return source
    .split('\n')
    .filter((line) => !line.trim().startsWith('#'))
    .join('\n')
}

/**
 * A path as the shell names it, exactly as `openwrt-init-wanbind.test.ts`
 * builds one and for the same reason: folded into the script text itself
 * rather than handed through `spawnSync`'s `env`, because a `C:\...`
 * path with a drive-letter colon in it is two broken `PATH` entries on
 * Windows, while the `sh` that runs the script already holds a POSIX view.
 */
function shellPath(path: string): string {
  if (process.platform !== 'win32') return path
  const drive = path.match(/^([A-Za-z]):[\\/](.*)$/)
  return drive ? `/${drive[1].toLowerCase()}/${drive[2].replace(/\\/g, '/')}` : path.replace(/\\/g, '/')
}

/**
 * A directory holding one stub, `ubus`, plus the log file it writes to.
 *
 * `ubus` cannot signal what it was called with over its own stdout: the real
 * script runs it through `>/dev/null 2>&1` inside the `if` form (wanbind) or
 * relies only on its exit status inside the `||` form (agent, pppoe), so a
 * caller of `reload_service` never sees its output either. `$BM_TEST_LOG` is
 * the side channel that redirect does not touch. `restart` is defined as a
 * shell function in the script under test rather than a stub file - there is
 * nothing on `$PATH` to intercept, since `rc.common` supplies the real one
 * and this test never sources it - and it logs to the same file.
 */
function stubs(ubusOk: boolean): { dir: string; logFile: string } {
  const dir = mkdtempSync(join(tmpdir(), 'bm-init-agent-pppoe-'))
  const logFile = join(dir, 'calls.log')
  writeFileSync(logFile, '', 'utf8')

  const ubusPath = join(dir, 'ubus')
  writeFileSync(
    ubusPath,
    `#!/bin/sh\nprintf "ubus %s\\n" "$*" >> "$BM_TEST_LOG"\n${ubusOk ? 'exit 0' : 'exit 1'}\n`,
    'utf8'
  )
  chmodSync(ubusPath, 0o755)

  return { dir, logFile }
}

/**
 * Runs `reload_service`, extracted from `source`, under a real shell, with
 * the `ubus` stub on `$PATH` and `restart` defined as a shell function.
 * `calls` is `$BM_TEST_LOG`'s lines, in order - one `ubus ...` line always,
 * one `restart called` line only when the fallback fired.
 */
function runReload(source: string, ubusOk: boolean): { calls: string[] } {
  const { dir, logFile } = stubs(ubusOk)
  const script = [
    `PATH="${shellPath(dir)}:$PATH"`,
    `export BM_TEST_LOG="${shellPath(logFile)}"`,
    'restart() { printf "restart called\\n" >> "$BM_TEST_LOG"; }',
    extractFunction(source, 'reload_service'),
    'reload_service'
  ].join('\n')

  spawnSync('sh', ['-c', script], { encoding: 'utf8' })

  const calls = readFileSync(logFile, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)

  return { calls }
}

// A missing shell is loud, not silent - the same rule `openwrt-init-
// wanbind.test.ts` states: `describe.skipIf` alone would turn this file into
// a row of skipped tests that still exits 0, and CI has sh, so this only
// ever fires on a workstation missing one.
describe.skipIf(optedOut || hasShell)('the bm-agent and bm-pppoe init scripts need a shell', () => {
  it('has one on PATH', () => {
    throw new Error(
      'No POSIX sh on PATH, so reload_service was not tested. ' +
        'Run under Git Bash or WSL, or set BM_NO_SHELL_TESTS=1 to accept the gap.'
    )
  })
})

describe.skipIf(!hasShell)('bm-agent init script, run by a shell', () => {
  it('bm-agent reload_service calls ubus -t 10 call bm.agent reload and does not reach restart when ubus answers 0', () => {
    const { calls } = runReload(agentSource, true)

    expect(calls).toContain('ubus -t 10 call bm.agent reload {}')
    expect(calls.some((line) => line.startsWith('restart'))).toBe(false)
  })

  it('bm-agent reload_service reaches restart exactly once when ubus fails', () => {
    const { calls } = runReload(agentSource, false)

    expect(calls.filter((line) => line === 'restart called')).toHaveLength(1)
  })
})

describe.skipIf(!hasShell)('bm-pppoe init script, run by a shell', () => {
  it('bm-pppoe reload_service calls ubus -t 10 call bm.pppoe reload and does not reach restart when ubus answers 0', () => {
    const { calls } = runReload(pppoeSource, true)

    expect(calls).toContain('ubus -t 10 call bm.pppoe reload {}')
    expect(calls.some((line) => line.startsWith('restart'))).toBe(false)
  })

  it('bm-pppoe reload_service reaches restart exactly once when ubus fails', () => {
    const { calls } = runReload(pppoeSource, false)

    expect(calls.filter((line) => line === 'restart called')).toHaveLength(1)
  })
})

// The rest needs no shell - plain string checks against the files on disk.

it('bm-agent start_service has no procd_set_param file', () => {
  const body = extractFunction(stripComments(agentSource), 'start_service')
  expect(body).not.toContain('procd_set_param file')
})

it('bm-pppoe start_service has no procd_set_param file', () => {
  const body = extractFunction(stripComments(pppoeSource), 'start_service')
  expect(body).not.toContain('procd_set_param file')
})

it('bm-agent file has no procd_set_param file outside comments', () => {
  expect(stripComments(agentSource)).not.toContain('procd_set_param file')
})

it('bm-pppoe file has no procd_set_param file outside comments', () => {
  expect(stripComments(pppoeSource)).not.toContain('procd_set_param file')
})

it('bm-wanbind file has no procd_set_param file outside comments', () => {
  expect(stripComments(wanbindSource)).not.toContain('procd_set_param file')
})
