import type { InfoReply as WanbindInfo } from '@contract/bm-wanbind.replies.gen'

import { auditOf, factsRead, pagesItsLists } from '../../app/wanbind'
import { Notice } from '../../components/Notice'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'

/**
 * What the binder says about itself that changes how everything under it
 * reads, each said once, above the page it qualifies (the UI contract): a binder
 * too old to edit from here, WAN facts not read whole yet (the `auditing`
 * notice - no seat moves until they are), netifd not answering, the instances
 * switched off, the hand-placed bindings not kept in force.
 */
export function WanbindNotices({ info }: { info: WanbindInfo }) {
  const audit = auditOf(info)
  const netifd = info.netifd as { ok?: unknown; reason?: unknown } | undefined
  return (
    <>
      {!pagesItsLists(info) && (
        <Notice tone="warn" title={t('The bm-wanbind on this router is older than 2.6.0')}>
          {t('It reports version %s, ubus API %s. What is running is shown below and keeps working; instances and bindings are edited from here against 2.6.0 or newer. Update the router packages from the Bored Manager app, or with “apk add bm-wanbind” on this router.', info.release ?? '?', String(info.apiVersion ?? '?'))}
        </Notice>
      )}
      {!factsRead(info) && (
        <Notice tone="warn" title={t('The router has not read its interfaces whole yet')}>
          {audit
            ? t('Its audit is at %s of %s interfaces. Until it has read every one, no client is moved and no binding is written: what is shown is the last pass that could decide.', formatNumber(audit.done), formatNumber(audit.total))
            : t('netifd has not answered for every interface. Until it has, no client is moved and no binding is written: what is shown is the last pass that could decide.')}
        </Notice>
      )}
      {netifd?.ok === false && (
        <Notice tone="bad" title={t('netifd is not answering the binder')}>
          {typeof netifd.reason === 'string' && netifd.reason ? netifd.reason : t('Every number here is from the last pass that could read the router.')}
        </Notice>
      )}
      {info.enabled === false && (
        <Notice tone="info" title={t('The instances are switched off')}>
          {t('Nothing hands a client a WAN until they are switched back on under Settings. Hand-placed bindings are not affected by this switch.')}
        </Notice>
      )}
      {info.bindingsMaintained === false && (
        <Notice tone="warn" title={t('Nothing is keeping the hand-placed bindings in force')}>
          {t('The rows below are intentions, not the state of the router.')}
        </Notice>
      )}
    </>
  )
}
