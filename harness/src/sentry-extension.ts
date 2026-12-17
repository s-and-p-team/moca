import type { ExtensionFactory } from '@earendil-works/pi-coding-agent';

/**
 * Sentry's check of each tool call, before the call goes to the sandbox.
 *
 * Off unless SH_SENTRY_URL is set: with it unset this registers nothing, so Moca behaves as
 * upstream. On, each user turn is sent to Sentry's policy service (`POST <SH_SENTRY_URL>/v1/turns`)
 * before the agent starts on it, with the session id: the service infers the task's policy from
 * the turns. A turn the service did not take is logged, not retried: the session then has no
 * grant for it, so its calls are refused (Sentry fails closed). Each call of a tool in
 * SENTRY_TOOLS is sent to the service
 * (`POST <SH_SENTRY_URL>/v1/decide`, bearer SH_SENTRY_TOKEN) with the session id, the tool, its
 * input and the sandbox's working directory. An allow runs the call. Any other answer blocks it,
 * and the reason goes to the model as the tool's error: a deny gives the service's reason; no
 * answer in SH_SENTRY_TIMEOUT_MS, an HTTP error, or a body that is not a decision gives
 * UNDECIDED. Sentry fails closed: a call that it could not decide never runs.
 *
 * `tool_call` is the hook for this: `{block, reason}` is the loop-control result Pi gives an
 * extension, and later handlers see earlier mutations of `event.input`, so the caller registers
 * this extension LAST, and the input it checks is the input that runs.
 */

/** The tools Sentry decides; a call of any other tool runs as before. */
export const SENTRY_TOOLS: ReadonlySet<string> = new Set([
  'read',
  'write',
  'edit',
  'grep',
  'find',
  'ls',
  'bash',
]);

/** The reason of a call that Sentry could not decide. */
export const UNDECIDED = 'Sentry could not decide on this call, so it is refused.';

/** Longer than the service's pending wait (45 s), so the service's own answer comes first. */
const DEFAULT_TIMEOUT_MS = 50_000;

export interface SentrySettings {
  url: string;
  token: string;
  timeoutMs: number;
}

/** The settings from the environment; null when SH_SENTRY_URL is unset (off). Throws on a refused value. */
export function readSentrySettings(env: NodeJS.ProcessEnv = process.env): SentrySettings | null {
  const url = env.SH_SENTRY_URL?.trim();
  if (!url) return null;
  const token = env.SH_SENTRY_TOKEN?.trim();
  if (!token) throw new Error('SH_SENTRY_URL is set but SH_SENTRY_TOKEN is not');
  const raw = env.SH_SENTRY_TIMEOUT_MS?.trim();
  const timeoutMs = raw ? Number(raw) : DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`SH_SENTRY_TIMEOUT_MS must be a positive integer, not ${JSON.stringify(raw)}`);
  }
  return { url: url.replace(/\/+$/, ''), token, timeoutMs };
}

type Decision = { block: true; reason: string } | Record<string, never>;

/** Sentry's decision on one call: `{}` runs it, `{block, reason}` refuses it. Never throws. */
export async function askSentry(
  settings: SentrySettings,
  call: { sessionId: string; tool: string; toolCallId?: string; input: unknown; cwd: string },
  fetchImpl: typeof fetch = fetch,
): Promise<Decision> {
  try {
    const response = await fetchImpl(`${settings.url}/v1/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${settings.token}` },
      body: JSON.stringify({
        session_id: call.sessionId,
        tool: call.tool,
        input: call.input,
        cwd: call.cwd,
        ...(call.toolCallId ? { tool_call_id: call.toolCallId } : {}),
      }),
      signal: AbortSignal.timeout(settings.timeoutMs),
    });
    if (!response.ok) {
      console.error(`[sentry] ${call.tool}: HTTP ${response.status}; refused`);
      return { block: true, reason: UNDECIDED };
    }
    const body = (await response.json()) as { decision?: unknown; reason?: unknown };
    if (body.decision === 'allow') return {};
    if (body.decision === 'deny' && typeof body.reason === 'string' && body.reason !== '') {
      return { block: true, reason: body.reason };
    }
    console.error(`[sentry] ${call.tool}: not a decision; refused`);
    return { block: true, reason: UNDECIDED };
  } catch (error) {
    console.error(`[sentry] ${call.tool}: ${(error as Error).name}; refused`);
    return { block: true, reason: UNDECIDED };
  }
}

/** Send one user turn to the service. Never throws: a turn it did not take is logged. */
export async function sendTurn(
  settings: SentrySettings,
  turn: { sessionId: string; prompt: string; cwd: string },
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  try {
    const response = await fetchImpl(`${settings.url}/v1/turns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${settings.token}` },
      body: JSON.stringify({ session_id: turn.sessionId, prompt: turn.prompt, cwd: turn.cwd }),
      signal: AbortSignal.timeout(settings.timeoutMs),
    });
    if (response.status === 202) return true;
    console.error(`[sentry] turn: HTTP ${response.status}; the session has no grant for it`);
  } catch (error) {
    console.error(`[sentry] turn: ${(error as Error).name}; the session has no grant for it`);
  }
  return false;
}

/** The extension; `cwd` is the working directory the tools run in (the sandbox's). */
export function sentryExtension(opts: {
  cwd: string;
  settings?: SentrySettings | null;
  fetchImpl?: typeof fetch;
}): ExtensionFactory {
  // Read when the turn is built, so a refused value throws out of the turn rather than at a call.
  const settings = opts.settings === undefined ? readSentrySettings() : opts.settings;
  return (pi) => {
    if (!settings) return;
    pi.on('before_agent_start', async (event, ctx) => {
      await sendTurn(
        settings,
        { sessionId: ctx.sessionManager.getSessionId(), prompt: event.prompt, cwd: opts.cwd },
        opts.fetchImpl,
      );
      return undefined;
    });
    pi.on('tool_call', async (event, ctx) => {
      if (!SENTRY_TOOLS.has(event.toolName)) return {};
      return askSentry(
        settings,
        {
          sessionId: ctx.sessionManager.getSessionId(),
          tool: event.toolName,
          toolCallId: event.toolCallId,
          input: event.input,
          cwd: opts.cwd,
        },
        opts.fetchImpl,
      );
    });
  };
}
