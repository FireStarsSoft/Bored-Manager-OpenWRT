#!/usr/bin/env node
/**
 * `scripts/gen-api-docs.mjs --check`, and nothing else.
 *
 * WHY THIS FILE EXISTS AND IS NOT A CONVENIENCE. `scripts/teeth.mjs` runs a
 * gate-kind case as `node <probe>` with no arguments (`teeth.mjs:1117`), and
 * the generator's no-argument mode WRITES `packages/docs/api.md`. So a frozen
 * case that plants a mutation into the generator and then runs it leaves the
 * document on disk as written BY THE MUTATED GENERATOR - the plant is taken
 * back out of the script, and the wrong document stays. That is exactly what
 * happened: a teeth run finished green and the next `npm run check` refused
 * with "the committed document is stale", pointing at a file nobody had
 * edited.
 *
 * A teeth run must leave the tree as it found it. `--check` reads the document
 * and compares; it writes nothing. Every refusal the generator can print still
 * reaches stdout under it - including the per-export `FAIL` lines a case names
 * in its `expect` - so pointing the frozen cases here costs no coverage.
 *
 * `npm run api:check` runs the generator directly with the same flag; this
 * wrapper is for the teeth runner, which cannot pass one.
 */

import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const run = spawnSync(process.execPath, [join(here, 'gen-api-docs.mjs'), '--check'], {
  stdio: 'inherit'
})

process.exit(run.status === null ? 1 : run.status)
