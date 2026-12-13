/**
 * `service_stopped`/`reload_service` out of the real bm-wanbind init script,
 * run by a real shell.
 *
 * T66 adds a PKG_UPGRADE guard to `service_stopped` so that the deferred
 * restart every postinst runs three seconds after an `apk add` - install or
 * upgrade alike - stops flushing every bound client's route on an upgrade
 * that changed nothing an administrator asked it to. Nothing tested that
 * before: `grep` for PKG_UPGRADE inside `tests/` found nothing, so a wrong
 * guard (backwards, or on the wrong branch) would have shipped unnoticed
 * exactly the way it did before this file existed. The two functions are
 * extracted from the file on disk rather than retyped here, so a hand edit
 * that breaks the guard breaks this test against the real source rather than
 * against a copy of what it used to say.
 */
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const INIT_SCRIPT_PATH = '../../packages/bm-wanbind/files/etc/init.d/bm-wanbind'

/** Whether this machine has a shell that can run the extracted functions at all. */
const optedOut = process.env.BM_NO_SHELL_TESTS === '1'

const hasShell = (() => {
  if (optedOut) return false
  const probe = spawnSync('sh', ['-c', 'echo yes'], { encoding: 'utf8' })
  return probe.status === 0 && (probe.stdout ?? '').trim() === 'yes'
})()

const source = readFileSync(new URL(INIT_SCRIPT_PATH, import.meta.url), 'utf8')

/**
 * `name() {` up to the closing brace that ends the function - a line that is
 * exactly `}`, matching this file's own convention of defining every
 * top-level function unindented. `reload_service`'s body has a `'{}'` ubus
 * argument sitting mid-line, which is why the search is for a NEWLINE
 * immediately followed by `}` rather than for any `}` at all - nothing inside
 * either function's body opens a line with one.
 */
function extractFunction(name: string): string {
  const startMarker = `${name}() {`
  const start = source.indexOf(startMarker)
  if (start < 0) throw new Error(`${name}() not found in ${INIT_SCRIPT_PATH}`)

  const close = source.indexOf('\n}', start + startMarker.length)
  if (close < 0) throw new Error(`no closing brace found for ${name}()`)

  return source.slice(start, close + 2)
}

/**
 * `/usr/sbin/bmwan` is called by its absolute path in the real script, and an
 * absolute path is never looked up on `$PATH` - so a stub sitting in a temp
 * directory could not otherwise be reached without writing into a real
 * `/usr/sbin`, which this test will not do. The substitution is scoped to the
 * copy under test, never to the file on disk, and is the only edit this file
 * makes to the extracted text.
 */
function forTest(functionSource: string): string {
  return functionSource.replace('/usr/sbin/bmwan', 'bmwan')
}

/**
 * A path as the shell names it. Used for both the stub directory and the log
 * file below, and folded into the shell script text itself rather than
 * handed through `spawnSync`'s `env` - the reason `openwrt-conflict-
 * shell.test.ts` gives: Node hands out `C:\...` and a value built with
 * `:` around a drive letter is two broken entries on Windows, while the `sh`
 * that runs the script already holds a POSIX `$PATH`/filesystem view of its
 * own.
 */
function shellPath(path: string): string {
  if (process.platform !== 'win32') return path
  const drive = path.match(/^([A-Za-z]):[\\/](.*)$/)
  return drive ? `/${drive[1].toLowerCase()}/${drive[2].replace(/\\/g, '/')}` : path.replace(/\\/g, '/')
}

/**
 * A directory of stubs on PATH, plus the log file both of them write to.
 *
 * `bmwan` and `logger` cannot signal what they were called with over their
 * own stdout: the real script runs both of them - `bmwan` always, `logger`
 * inside the guard - through `>/dev/null 2>&1`, so a caller of
 * `service_stopped` never sees their output either. `$BM_TEST_LOG` is the
 * side channel neither redirect touches. `ubus` needs no channel at all -
 * only its exit code is read, and it is not logged either since
 * `reload_service` redirects it the same way.
 */
function stubs(ubusOk: boolean): { dir: string; logFile: string } {
  const dir = mkdtempSync(join(tmpdir(), 'bm-init-wanbind-'))
  const logFile = join(dir, 'calls.log')
  writeFileSync(logFile, '', 'utf8')

  const write = (name: string, body: string): void => {
    const path = join(dir, name)
    writeFileSync(path, `#!/bin/sh\n${body}\n`, 'utf8')
    chmodSync(path, 0o755)
  }

  write('bmwan', 'printf "bmwan %s\\n" "$*" >> "$BM_TEST_LOG"')
  write('logger', 'printf "logger %s\\n" "$*" >> "$BM_TEST_LOG"')
  write('ubus', ubusOk ? 'exit 0' : 'exit 1')

  return { dir, logFile }
}

/**
 * Runs one of the two functions under a real shell, with the stub directory
 * on `$PATH`, `restart` defined as a shell function (rc.common supplies the
 * real one; nothing here needs it to do more than the one thing this task's
 * fallback owes, which is to reach `service_stopped`), and `PKG_UPGRADE` set
 * or explicitly unset - `sh -c` inherits the parent process's environment, so
 * a case with no upgrade in progress has to unset it rather than merely not
 * set it.
 *
 * `calls` is `$BM_TEST_LOG`'s lines, in order. `stdout` is the script's own
 * stdout, which only `restart`'s own `echo` ever reaches - the two real
 * functions redirect everything they run.
 */
function run(fn: 'service_stopped' | 'reload_service', pkgUpgrade: string | null, ubusOk = true): { calls: string[]; stdout: string[] } {
  const { dir, logFile } = stubs(ubusOk)
  const script = [
    `PATH="${shellPath(dir)}:$PATH"`,
    `export BM_TEST_LOG="${shellPath(logFile)}"`,
    pkgUpgrade === null ? 'unset PKG_UPGRADE' : `PKG_UPGRADE='${pkgUpgrade}'`,
    forTest(extractFunction('service_stopped')),
    forTest(extractFunction('reload_service')),
    'restart() { echo "restart called"; service_stopped; }',
    fn
  ].join('\n')

  const result = spawnSync('sh', ['-c', script], { encoding: 'utf8' })

  const lines = (text: string): string[] =>
    text
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0)

  return { calls: lines(readFileSync(logFile, 'utf8')), stdout: lines(result.stdout ?? '') }
}

// A missing shell is loud, not silent - the same rule `openwrt-conflict-
// shell.test.ts` states: `describe.skipIf` alone would turn this file into a
// row of skipped tests that still exits 0, and CI has sh, so this only ever
// fires on a workstation missing one.
describe.skipIf(optedOut || hasShell)('the bm-wanbind init script needs a shell', () => {
  it('has one on PATH', () => {
    throw new Error(
      'No POSIX sh on PATH, so service_stopped/reload_service were not tested. ' +
        'Run under Git Bash or WSL, or set BM_NO_SHELL_TESTS=1 to accept the gap.'
    )
  })
})

describe.skipIf(!hasShell)('bm-wanbind init script, run by a shell', () => {
  it('skips the flush on an upgrade and logs why, exactly once', () => {
    const { calls } = run('service_stopped', '1')

    expect(calls.some((line) => line.startsWith('bmwan'))).toBe(false)
    expect(calls).toEqual(['logger -t bm-wanbind skipping flush on upgrade'])
  })

  it('flushes when nothing is upgrading', () => {
    const { calls } = run('service_stopped', null)

    expect(calls).toContain('bmwan flush')
    expect(calls.some((line) => line.startsWith('logger'))).toBe(false)
  })

  it('reload_service reaches restart on a dead bus and still does not flush under PKG_UPGRADE', () => {
    const { calls, stdout } = run('reload_service', '1', false)

    expect(stdout).toContain('restart called')
    expect(calls.some((line) => line.startsWith('bmwan'))).toBe(false)
    expect(calls.filter((line) => line.startsWith('logger'))).toHaveLength(1)
  })

  it('reload_service never reaches restart when ubus answers', () => {
    const { calls, stdout } = run('reload_service', null, true)

    expect(stdout).not.toContain('restart called')
    expect(calls).toHaveLength(0)
  })
})

it('no longer tracks the conffile with procd_set_param file', () => {
  expect(source).not.toContain('procd_set_param file')
})
