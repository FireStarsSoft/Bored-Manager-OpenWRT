/**
 * The one way this module finds out what a router can do.
 *
 * Before T83 there were two roads: a router with a 2.6.0 agent answered
 * `bm.agent readiness` for itself, and everything else took a long shell probe
 * that asked eleven questions in one command. The shell probe is gone -
 * `command.ts` and `conflict.ts` went with it - and what is left here is the
 * one orchestrator both roads used to share, now driving the one road that is
 * left: the opening round trip (`bootstrap.ts`), then, only when it can be
 * asked at all, `bm.agent readiness`.
 *
 * `readRouter` never throws and never runs `ctx.exec` itself - every command
 * it sends goes through `bootstrapRouter` or `agentCall`, and every road it
 * can take ends in a verdict, never an exception. That is what lets
 * `runtime/readiness.ts` await it without a `catch`.
 */
import type { ModuleContext } from '@shared/modules'
import { agentCall } from '../agent'
import type { AgentReplies } from '../agent/contract'
import { bootstrapRouter } from './bootstrap'
import { bootstrapReadiness, capabilitiesFromAgent, judgeAgent } from './readiness'
import type { OpenWrtCapabilities } from './types'

export async function readRouter(ctx: ModuleContext): Promise<OpenWrtCapabilities> {
  const boot = await bootstrapRouter(ctx)

  // A half-carried or absent opening answer is a connection problem, not a
  // fact about the router - `judgeAgent` on `boot.agent` here is
  // `emptyAgentFacts()` either way, so the agent row says "not answered" the
  // same way every other row does.
  if (!boot.probed) return bootstrapReadiness(boot, judgeAgent(boot.agent))

  const agent = judgeAgent(boot.agent)
  if (!agent.usable) return bootstrapReadiness(boot, agent)

  // `methods` is the honest gate: a build number says which release is
  // installed, the published list says what THIS process actually serves.
  // Every agent R17 lets through publishes `readiness`, so reaching here
  // without it is a router this module has not met rather than one from
  // before 2.6.0.
  if (!boot.methods.includes('readiness')) {
    return bootstrapReadiness(
      boot,
      agent,
      'This agent does not describe the router; update the router packages.'
    )
  }

  const reply = await agentCall<AgentReplies.ReadinessReply>({ ctx, capability: () => agent }, 'readiness')
  if (!reply.ok || !reply.data) {
    return bootstrapReadiness(
      boot,
      agent,
      reply.error ?? 'The agent did not answer the readiness question.'
    )
  }

  const capabilities = capabilitiesFromAgent(boot, reply.data)
  if (!capabilities) {
    return bootstrapReadiness(
      boot,
      agent,
      'The agent answered readiness without the facts this module reads. Update the router packages.'
    )
  }
  return capabilities
}
