#!/usr/bin/env node
/**
 * Read-only gate for the generated API scan table. The mutation runner invokes
 * gate scripts without arguments, so this wrapper supplies --check and never
 * rewrites a fixture with mutated generator output. Table/census drift fails;
 * unmatched static calls/references remain visible notes, not runtime verdicts.
 * `scripts/teeth.mjs:1120` invokes a gate without extra arguments.
 */
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const run = spawnSync(process.execPath, [join(here, 'gen-api-coverage.mjs'), '--check'], {
  stdio: 'inherit'
})

process.exit(run.status === null ? 1 : run.status)
