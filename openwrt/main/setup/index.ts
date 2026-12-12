/**
 * Installing what the router is missing, from the settings page.
 *
 * Before this the module could only say "install ppp, ppp-mod-pppoe and
 * kmod-pppoe yourself, then come back", which is a fine sentence and a poor
 * feature: the user has to find a shell, guess which package manager this
 * firmware ships, and then guess again whether it worked.
 *
 * The set of names is `../packages.ts` and nothing else. No value that arrives
 * from the form ever reaches an install - the three checkboxes select *which*
 * frozen group runs, never *what* runs - and every name is checked against the
 * allowlist again immediately before the job starts.
 *
 * `plan.ts` is the gate an install has to pass and `install.ts` is the job that
 * follows it, one `bm.agent install_package` call per name, polled with
 * `install_status` until the router says it is done. `manager.ts` is the object
 * the module holds and `runtime.ts` is the state it carries. Import this
 * barrel, never a file inside it.
 */
export type { SetupDeps, SetupJobs } from './runtime'
export { SetupManager } from './manager'
