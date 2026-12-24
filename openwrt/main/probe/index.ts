/**
 * What the connected machine can do, and whether this module can manage it.
 *
 * Five files behind one door: `types.ts` is the vocabulary, `bootstrap.ts`
 * asks the opening four questions and reads the answers, `road.ts` is the one
 * orchestrator - the opening round trip, then `bm.agent readiness` when it can
 * be asked - and `readiness.ts` turns either road's answer into the verdict a
 * surface renders. `checks.ts` and `text.ts` hold the card shapes and the
 * shared sentences both roads read from. Import this barrel, never a file
 * inside it.
 */
export {
  AGENT_API,
  AGENT_API_GUARD,
  AGENT_API_UPDATE,
  MIN_AGENT_RELEASE,
  PPPOE_POOL_API,
  PPPOE_DIRECT_API,
  PPPOE_FORCE_API,
  emptyAgentFacts,
  featureApi,
  hasPoolDaemon,
  type AgentCapability,
  type AgentFacts,
  type AgentFeatureInfo,
  type AgentGuard,
  type ForeignRule,
  type MissingPackage,
  type OpenWrtCapabilities,
  type PackageManager,
  type ReadinessCard,
  type ReadinessCheck,
  type ReadinessChip,
  type ReadinessState,
  type ReadinessStatus,
  type ServiceState
} from './types'
export {
  BOOTSTRAP_COMMAND,
  bootstrapRouter,
  emptyBootstrap,
  readBootstrap,
  type BootstrapFacts
} from './bootstrap'
export { installHint, type InstallContext } from './text'
export {
  APK_REQUIRED,
  FW4_MISSING,
  SPACE_BAD_KB,
  SPACE_WARN_KB,
  bootstrapReadiness,
  capabilitiesFromAgent,
  emptyCapabilities,
  judgeAgent,
  releaseAtLeast,
  opkgNotSupported
} from './readiness'
export { readRouter } from './road'
