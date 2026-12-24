#!/usr/bin/env node
/** Validate the acceptance inventory without treating unrun hardware checks as passes. */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const data = JSON.parse(readFileSync(resolve(root, 'packages/ci/acceptance.json'), 'utf8'))
const errors = [], seen = new Set()
function checkFile(file, id) {
  if (typeof file !== 'string' || !file || isAbsolute(file)) {
    errors.push(`${id}: repository-relative evidence path required`)
    return
  }
  const target = resolve(root, file), fromRoot = relative(root, target)
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith('..' + sep) || isAbsolute(fromRoot)
    || !existsSync(target) || !statSync(target).isFile()) errors.push(`${id}: missing or invalid evidence ${file}`)
}
// Router requirements also cite tests and source files in prose. Keep those
// references checkable when a UI or probe moves, not only module-row arrays.
function checkReferences(value, id) {
  const text = JSON.stringify(value)
  const references = text.matchAll(/(?<![A-Za-z0-9_./-])(?:packages|tests|scripts|rig|openwrt)\/[A-Za-z0-9_./-]+\.(?:json|mjs|tsx|uc|ts|js|sh|md)(?![A-Za-z0-9_./-])/g)
  for (const file of new Set([...references].map(match => match[0]))) checkFile(file, id)
  if (/OpenWRT-Refactor-|\b(?:T\d{2,3}|O\d{2,3})\b/.test(text)) errors.push(`${id}: private refactor history is not an acceptance requirement`)
}
if (data.schema !== 1 || !Array.isArray(data.checks) || !data.checks.length) errors.push('Missing acceptance checks')
for (const row of data.checks ?? []) {
  if (typeof row.id !== 'string' || !row.id || seen.has(row.id)) errors.push(`Missing or duplicate id: ${row.id}`)
  seen.add(row.id)
  if (row.id?.startsWith('module-')) {
    if (!row.behaviour || !row.router || !row.automated?.length) errors.push(`${row.id}: behaviour, automated evidence and router check are required`)
  } else if (!row.group || !row.requirements || !Object.values(row.requirements).some(value => typeof value === 'string' && value.trim())) errors.push(`${row.id}: empty router requirement`)
  if (row.automated !== undefined && !Array.isArray(row.automated)) errors.push(`${row.id}: automated evidence must be an array`)
  else for (const file of row.automated ?? []) checkFile(file, row.id)
  checkReferences(row, row.id)
}
if (data.scope) checkReferences(data.scope, 'scope')
for (const version of ['3.6.0', '3.7.0']) {
  for (let item = 1; item <= 7; item++) if (!seen.has(`module-${version}-${item}`)) errors.push(`Missing module-${version}-${item}`)
}
// Release labels classify obligations; they never record hardware acceptance.
function checkReleaseScopes() {
  const record = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  const text = value => typeof value === 'string' && !!value.trim()
  const mixed = new Set(['router-7', 'router-35', 'router-37', 'router-45', 'router-56'])
  const next = new Set(['native-ab', 'support-recovery'])
  const required = new Map([
    ...[...mixed, 'support-counts', 'support-boundary', 'support-soak', 'support-resources', 'native-compatibility'].map(id => [id, 'current']),
    ...[...next].map(id => [id, 'next'])
  ])
  const rows = Array.isArray(data.checks) ? data.checks : []
  for (const row of rows) {
    if (row.releaseScope !== undefined && !['current', 'next'].includes(row.releaseScope)) errors.push(`${row.id}: invalid releaseScope`)
    if (row.releaseScope === 'next' && !next.has(row.id)) errors.push(`${row.id}: ordinary checks cannot be deferred as a whole`)
    if (row.acceptanceScopes !== undefined && !mixed.has(row.id)) errors.push(`${row.id}: unexpected mixed acceptanceScopes`)
    if (mixed.has(row.id)) {
      const scopes = row.acceptanceScopes
      if (!Array.isArray(scopes) || scopes.length !== 2
        || !scopes.every(scope => record(scope) && ['current', 'next'].includes(scope.releaseScope) && text(scope.requirement))
        || scopes.filter(scope => scope.releaseScope === 'current').length !== 1
        || scopes.filter(scope => scope.releaseScope === 'next').length !== 1) errors.push(`${row.id}: current and next subrequirements required`)
    }
  }
  for (const [id, scope] of required) {
    const row = rows.find(value => value.id === id)
    if (!row || row.releaseScope !== scope) errors.push(`${id}: releaseScope must be ${scope}`)
  }
  const soak = rows.find(row => row.id === 'support-soak')
  if (!soak || soak.operationMode !== 'normal-operation' || soak.intentionalFaults !== false || !text(soak.historicalRequirement)) errors.push('support-soak: explicit normal-operation scope and historical requirement required')
  const recovery = rows.find(row => row.id === 'support-recovery')
  if (!recovery || !text(recovery.scopeNote)) errors.push('support-recovery: deferred unfinished acceptance note required')
  const profile = data.supportProfile
  if (!record(profile)) { errors.push('supportProfile: scope record required'); return }
  if (profile.currentOperationMode !== 'normal-operation') errors.push('supportProfile: currentOperationMode must be normal-operation')
  const futureRecovery = profile.futureRecoveryQualification
  if (!record(futureRecovery) || futureRecovery.releaseScope !== 'next'
    || profile.recoveryCycles !== 3 || futureRecovery.recoveryCycles !== profile.recoveryCycles
    || !text(futureRecovery.note)) errors.push('supportProfile: three recoveryCycles must remain next unfinished acceptance')
  if (profile.defaultBackend !== 'ucode' || !Array.isArray(profile.requiredBackends)
    || profile.requiredBackends.length !== 1 || profile.requiredBackends[0] !== 'ucode'
    || profile.nativeRequired !== false || profile.nativeAutoQualification !== false
    || profile.independentABPairs !== 0) errors.push('supportProfile: current ucode-only qualification scope required')
  const futureNative = profile.futureNativeQualification
  if (!record(futureNative) || futureNative.releaseScope !== 'next'
    || futureNative.independentABPairs !== 3 || futureNative.distinctPassesPerRun !== 100
    || futureNative.soakHours !== 24) errors.push('supportProfile: retained native qualification must remain next')
}
checkReleaseScopes()
if (errors.length) { errors.forEach(line => console.error(`FAIL  ${line}`)); process.exitCode = 1 }
else console.log(`ok    ${seen.size} acceptance requirements; evidence paths resolve, hardware results are recorded separately`)
