import type { AgentRecords } from '../agent/contract'

/** Preserve unknown compatibility on older agents; availability alone is not
 * evidence of which backend the daemon actually selected. */
export function nativeView(data?: Partial<AgentRecords.NativeReport> | null) {
  return {
    backend: data?.backend === 'bmfast' || data?.backend === 'ucode' ? data.backend : 'unknown',
    profile: typeof data?.profile === 'string' && data.profile ? data.profile : 'unknown',
    automatic: data?.autoQualified === true ? 'qualified' : data?.autoQualified === false ? 'not qualified' : 'unknown',
    rules: data?.rulesSafe === true ? 'verified' : data?.rulesSafe === false ? 'unsafe' : 'unknown',
    reason: typeof data?.reason === 'string' ? data.reason : '',
    ruleReason: typeof data?.ruleReason === 'string' ? data.ruleReason : '',
    attention: data?.rulesSafe === false
  }
}
