import {
  computeGateState,
  GATE_DECISION_ENTRY_TYPE,
  GATE_REQUEST_ENTRY_TYPE,
  type Decision,
  type GateRequest,
} from './gate.js';

/**
 * Sentry's ask at Moca's approval gate (#262).
 *
 * When Sentry's policy service would ask the user about a call (an interpreter or a script file, which
 * Sentry cannot read, or a call the task does not cover), the call is blocked and the turn stops at the
 * gate: a durable `gate-request` entry, with the next gate id of the session, and the turn's result
 * `stopReason: 'paused'` with the gate. The agent's cooperation is not needed: the extension ends the
 * run itself. The user answers on the next `/turn` with Moca's own gate decision
 * (`{gateId, action: 'approve' | 'reject' | 'abort', feedback?}`); approve and reject go to the service,
 * which learns them for exactly that call (approve: the call may run; reject: a later identical call is
 * refused as the user's decision). `abort` is no decision: the service is not told, so no rule is
 * written and the call stays refused as before (a retry asks again). A `gate-decision` entry closes the
 * gate, and the agent continues with the answer.
 *
 * Only a Sentry gate holds a `/turn` session: a gate of a leaf job is answered as it was before.
 */

/** A Sentry gate's request entry: Moca's gate request, and what the service needs back. */
export interface SentryGateRequest extends GateRequest {
  source: 'sentry';
  /** The service's ask id: the tool call's id. */
  askId: string;
  /** Sentry's reason, for the user. */
  reason: string;
  tool: string;
}

/** The ask of one turn, from the extension's hook to the turn's result. The first ask stops the turn. */
export class SentryGateCapture {
  gate?: SentryGateRequest;
}

export function sentryGateFromEntry(entry: unknown): SentryGateRequest | null {
  const e = entry as { type?: string; customType?: string; data?: Record<string, unknown> } | null;
  if (!e || e.type !== 'custom' || e.customType !== GATE_REQUEST_ENTRY_TYPE) return null;
  const d = e.data;
  if (!d || d.source !== 'sentry') return null;
  if (typeof d.gateId !== 'number' || typeof d.askId !== 'string') return null;
  return {
    gateId: d.gateId,
    summary: String(d.summary ?? ''),
    proposed_action: String(d.proposed_action ?? ''),
    source: 'sentry',
    askId: d.askId,
    reason: String(d.reason ?? ''),
    tool: String(d.tool ?? ''),
  };
}

/** The session's unanswered gate when it is Sentry's; null otherwise. */
export function pendingSentryGate(entries: unknown[]): SentryGateRequest | null {
  const pending = computeGateState(entries).pendingGate;
  if (!pending) return null;
  for (const entry of entries) {
    const gate = sentryGateFromEntry(entry);
    if (gate && gate.gateId === pending.gateId) return gate;
  }
  return null;
}

/** The gate request of a Sentry ask: the call as the agent made it, and Sentry's reason. */
export function sentryGateRequest(
  gateId: number,
  ask: { askId: string; reason: string },
  call: { tool: string; input: unknown },
): SentryGateRequest {
  const command = (call.input as { command?: unknown } | null)?.command;
  const action =
    call.tool === 'bash' && typeof command === 'string'
      ? `run \`${command}\``
      : `${call.tool} ${JSON.stringify(call.input)}`;
  return {
    gateId,
    summary: `Sentry asks whether the agent may ${action}.`,
    proposed_action: action,
    source: 'sentry',
    askId: ask.askId,
    reason: ask.reason,
    tool: call.tool,
  };
}

/** The prompt the agent continues with after the user's answer, when the user wrote none. */
export function sentryContinuation(
  gate: SentryGateRequest,
  action: 'approve' | 'reject' | 'abort',
  feedback?: string,
): string {
  const note = feedback ? ` The user said: ${feedback}` : '';
  if (action === 'abort') {
    return [
      `The user gave no answer about the call that Sentry asked about: ${gate.proposed_action}.${note}`,
      'It stays refused, so do not run it again. Continue the task with what the task allows.',
    ].join(' ');
  }
  if (action === 'approve') {
    return `The user allowed the call that Sentry asked about: ${gate.proposed_action}.${note} Run it again and continue the task.`;
  }
  return [
    `The user denied the call that Sentry asked about: ${gate.proposed_action}.${note}`,
    'Do not run it again, and do not do the same thing another way. Continue the task without it.',
  ].join(' ');
}

/** A gate decision that does not answer the session's pending Sentry gate (422). */
export class GateDecisionError extends Error {
  override name = 'GateDecisionError';
}

/** The service did not take the user's answer (503): the gate stays open, and the client may retry. */
export class SentryAnswerError extends Error {
  override name = 'SentryAnswerError';
}

/** What a turn does about Sentry's gate, before it leases a sandbox. */
export type SentryGatePlan =
  | { kind: 'paused'; gate: SentryGateRequest }
  | { kind: 'run'; prompt: string; userPrompt: boolean };

/**
 * Plan the turn: a pending Sentry gate with no answer holds the session (`paused`, nothing runs); an
 * approve or a reject goes to the service (`sendAnswer`, which throws on a refusal), an abort does not,
 * and each is recorded; the turn runs the user's prompt, or the continuation when there is none. A
 * decision with no pending Sentry gate, or for another gate, is refused.
 */
export async function planSentryGate(
  sink: { getEntries(): unknown[]; appendCustomEntry(type: string, data?: unknown): string },
  turn: { prompt?: string; decision?: Decision },
  sendAnswer: (askId: string, decision: 'allow' | 'deny') => Promise<void>,
): Promise<SentryGatePlan> {
  const pending = pendingSentryGate(sink.getEntries());
  const { decision } = turn;
  if (!decision) {
    if (pending) return { kind: 'paused', gate: pending };
    if (!turn.prompt) throw new GateDecisionError('a turn has a prompt or a gate decision');
    return { kind: 'run', prompt: turn.prompt, userPrompt: true };
  }
  if (!pending || decision.gateId !== pending.gateId) {
    throw new GateDecisionError(
      pending
        ? `the pending gate is ${pending.gateId}, not ${decision.gateId}`
        : 'the session has no pending Sentry gate',
    );
  }
  // An abort is no decision: Sentry learns nothing, so the call stays refused as it was.
  if (decision.action !== 'abort') {
    await sendAnswer(pending.askId, decision.action === 'approve' ? 'allow' : 'deny');
  }
  sink.appendCustomEntry(GATE_DECISION_ENTRY_TYPE, {
    gateId: decision.gateId,
    action: decision.action,
    ...(decision.feedback ? { feedback: decision.feedback } : {}),
  });
  return turn.prompt
    ? { kind: 'run', prompt: turn.prompt, userPrompt: true }
    : {
        kind: 'run',
        prompt: sentryContinuation(pending, decision.action, decision.feedback),
        userPrompt: false,
      };
}
