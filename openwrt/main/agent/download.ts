/**
 * Fetching one pinned package, in this process and not on the router.
 *
 * The router used to do this itself and cannot any more: `uclient-fetch`, which
 * is also what `wget` is on OpenWrt, hangs until its timeout on a reply with a
 * header line longer than about 4,090 characters, and the redirect GitHub
 * answers with for a release file carries one. So the file is fetched here and
 * sent over the connection this module already has (`stage.ts`, `sendPackage`).
 *
 * The hash compiled into the module is compared here, before a byte is sent,
 * and once more on the router before `apk add` (`install.ts`). The second is
 * the one `manifest.ts` calls the trust root; the first is what lets a message
 * say which side of the connection a wrong file came from.
 *
 * NO ADDRESS EVER REACHES A MESSAGE. The redirect ends at a signed one, and a
 * platform error may quote it, so a reason is built here out of a status or an
 * error code and never copied out of an error's own text.
 */
import { CancelledError } from '../jobs'
import { isRecord } from '../util'
import { SAFE_ARCHIVE } from './stage'
import type { StagedPackage } from './types'

/** For one file, from the request to its last byte. */
const DOWNLOAD_TIMEOUT_MS = 180_000

/**
 * How often a job is asked whether it was cancelled while nothing arrives. A
 * job can only be asked, never listened to, and a connection that has stalled
 * delivers no chunk to ask after.
 */
const CANCEL_POLL_MS = 250

/** A refusal already worded for the person reading the job. */
class DownloadError extends Error {}

function notDownloaded(file: string, reason: string): DownloadError {
  return new DownloadError(
    `The machine Bored Manager runs on could not download ${file}: ${reason}. ` +
      'Check that it can reach GitHub and try again, or install from the .apkbundle file of a packages release instead.'
  )
}

function notPublished(file: string, how: string): DownloadError {
  return new DownloadError(
    `${file} is not the file that was published: what was downloaded ${how}. It was not sent to the router, and nothing was installed. ` +
      'Something between the machine Bored Manager runs on and GitHub may be replacing or cutting downloads - try again, or install from the .apkbundle file of a packages release instead.'
  )
}

/** `ENOTFOUND` and its like, which can be searched for, or nothing specific. */
function networkReason(error: unknown): string {
  const cause = error instanceof Error ? error.cause : null
  const code = isRecord(cause) && typeof cause.code === 'string' ? cause.code : ''
  return /^[A-Z][A-Z0-9_]{2,60}$/.test(code) ? `the connection failed (${code})` : 'the connection failed'
}

function isHttps(address: string): boolean {
  try {
    return new URL(address).protocol === 'https:'
  } catch {
    return false
  }
}

/** The bytes of one pinned file, already proven to be the published ones. */
export async function downloadPinned(
  base: string,
  entry: StagedPackage,
  cancelled: () => boolean
): Promise<Uint8Array> {
  if (!SAFE_ARCHIVE.test(entry.file)) {
    throw new Error(`${entry.file} is not a plain archive name; nothing was downloaded`)
  }
  if (cancelled()) throw new CancelledError()

  const controller = new AbortController()
  let timedOut = false
  const deadline = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, DOWNLOAD_TIMEOUT_MS)
  const watch = setInterval(() => {
    if (cancelled()) controller.abort()
  }, CANCEL_POLL_MS)

  // The published size and not one byte more, whatever the server sends.
  const bytes = new Uint8Array(entry.size)
  let length = 0

  try {
    const response = await fetch(`${base}${entry.file}`, {
      redirect: 'follow',
      signal: controller.signal
    })
    if (!isHttps(response.url)) {
      throw notDownloaded(entry.file, 'it was sent on to an address that is not https')
    }
    if (response.status !== 200) {
      throw notDownloaded(entry.file, `the server answered ${response.status}`)
    }

    const reader = response.body?.getReader()
    while (reader) {
      const { done, value } = await reader.read()
      if (cancelled()) throw new CancelledError()
      if (done) break
      if (length + value.byteLength > entry.size) {
        throw notPublished(entry.file, `is longer than the published ${entry.size} bytes`)
      }
      bytes.set(value, length)
      length += value.byteLength
    }
  } catch (error) {
    if (error instanceof DownloadError) throw error
    if (cancelled()) throw new CancelledError()
    throw notDownloaded(
      entry.file,
      timedOut ? `it timed out after ${DOWNLOAD_TIMEOUT_MS / 1000} seconds` : networkReason(error)
    )
  } finally {
    clearTimeout(deadline)
    clearInterval(watch)
    // Lets go of the connection on every way out; after the last byte there is
    // nothing left for it to stop.
    controller.abort()
  }

  if (length < entry.size) {
    throw notPublished(entry.file, `is shorter than the published ${entry.size} bytes`)
  }
  const digest = Buffer.from(await crypto.subtle.digest('SHA-256', bytes)).toString('hex')
  if (digest !== entry.sha256) {
    throw notPublished(entry.file, 'does not match the checksum this module was built with')
  }
  if (cancelled()) throw new CancelledError()
  return bytes
}
