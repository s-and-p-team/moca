import type { ExtensionFactory } from '@earendil-works/pi-coding-agent';
import { GATE_REQUEST_ENTRY_TYPE } from './gate.js';
import { sentryGateRequest, SentryAnswerError, type SentryGateCapture } from './sentry-gate.js';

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
 * With a gate (#262, `sentry-gate.ts`), the calls are sent with `asks: true`: a call Sentry would ask the
 * user about comes back as an ask. It is blocked with Sentry's reason, a durable `gate-request` entry opens
 * Moca's approval gate, and the run is aborted once the blocked call's result is in the session, so the
 * turn ends at the gate whatever the model would do next. A later ask of the same turn is blocked too.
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

/**
 * Whether calls on the sandbox tier `tier` run in a scoped microVM: the tiers of SH_SENTRY_SCOPED_TIERS
 * (comma-separated; default `microvm`), whose worker builds each call's view from its scope. Each of their calls is
 * marked scoped, so Sentry records its scope (aiac-intent #269). Whether Sentry also lets a scoped bash call run code
 * it cannot read (an interpreter, a script; #253) is Sentry's own `scoped_code` setting (aiac-intent #272), not this
 * list. The container tier ignores a scope, so it is never scoped.
 */
export function scopedTier(
  tier: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (!tier) return false;
  const tiers = (env.SH_SENTRY_SCOPED_TIERS ?? 'microvm')
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t !== '' && t !== 'container');
  return tiers.includes(tier);
}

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

/**
 * A call's scope, workspace patterns for the call's sandbox: `hide` leaves paths out (#248); `read` keeps paths
 * read-only and `write` lets them change, any other write being discarded with the call (#249).
 */
export type Scope = { hide: string[]; read?: string[]; write?: string[] };

/**
 * One brokered credential Sentry lends an allowed call (`lend`, aiac-intent #281): the credential, the `host[:port]`
 * it is for, the path prefix and the methods. The harness passes it on the call's Exec as its grant; the host's
 * egress puts the credential's value into the call's matching requests, so the sandbox only ever holds the stand-in.
 */
export type Grant = { credential: string; host: string; pathPrefix: string; methods: string[] };

/** What Sentry gave an allowed bash call, for its Exec: its scope and its grant. */
export type CallScope = { scope?: Scope; grant?: Grant[] };

type Decision =
  | { block: true; reason: string }
  | { ask: { askId: string; reason: string } }
  | { scope?: Scope; grant?: Grant[]; taskId?: number; drop?: string[] };

/** What the agent reads in the blocked call's result when Sentry asked the user. */
export const ASKED_NOTE =
  'Sentry has asked the user about this call, and the turn stops until the user answers.';

/**
 * The scopes of the bash calls Sentry allowed in one turn, keyed by the command, for the sandbox's bash
 * operations to send with the call's Exec (#248). A queue per command: the same command allowed twice in a
 * turn gets its own scope each time. Each scope is taken once.
 *
 * Each entry carries the call's grant too (aiac-intent #281), so a call's Exec gets the credentials Sentry lent that
 * call, and no other run of the command does.
 *
 * It also keeps the latest scope Sentry gave a write or an edit, for the sandbox's file operations (#249): their
 * Execs run in the same view, so a granted write reaches the workspace and nothing else does.
 */
export class ScopeBoard {
  private readonly byCommand = new Map<string, CallScope[]>();
  private fileScope: Scope | undefined;

  setFile(scope: Scope): void {
    this.fileScope = scope;
  }

  /** The latest scope of an allowed write or edit, for its file operations. Bound, as `take`. */
  file = (): Scope | undefined => this.fileScope;

  /** Queue what Sentry gave an allowed run of `command`: its scope, its grant (aiac-intent #281), or both. */
  set(command: string, call: CallScope): void {
    const queue = this.byCommand.get(command) ?? [];
    queue.push(call);
    this.byCommand.set(command, queue);
  }

  /** The scope and grant of the next run of `command`, if Sentry gave any. Bound, so it can be passed as a function. */
  take = (command: string): CallScope | undefined => {
    const queue = this.byCommand.get(command);
    const scope = queue?.shift();
    if (queue && queue.length === 0) this.byCommand.delete(command);
    return scope;
  };
}

/**
 * The session's task as Sentry's decisions name it (`task_id`, contract C5, aiac-intent #283), and the drop the
 * first Exec of a new task carries: the globs of the customer folders that task may not have. The first allowed
 * call whose task this session has not seen sets the drop aside (`decided`), and the first Exec of any tool Sentry
 * decides takes it (`take`, the sandbox's DropBox), once. A drop the Exec failed with comes back for the next
 * Exec, unless the task has changed again since.
 *
 * Kept per session across its turns (`taskDropsFor`), in this process: a session that moves to another replica,
 * or one this process forgot, sees its task as new once more, and its next call drops again, which is harmless,
 * as the drop names only what the task may not have.
 */
export class TaskDrops {
  private lastTaskId: number | undefined;
  private pending: string[] | undefined;
  /** Bumped at each task change, so a drop given back after another change is not restored. */
  private generation = 0;

  /** An allowed call's task and drop. A task the session has not seen replaces any drop still waiting. */
  decided(taskId: number | undefined, drop: string[] | undefined): void {
    if (taskId === undefined || taskId === this.lastTaskId) return;
    this.lastTaskId = taskId;
    this.generation++;
    this.pending = drop && drop.length > 0 ? [...drop] : undefined;
  }

  /** The waiting drop, for one Exec; undefined when none waits. Bound, so it can be passed on. */
  take = (): { drop: string[]; giveBack(): void } | undefined => {
    const drop = this.pending;
    if (!drop) return undefined;
    this.pending = undefined;
    const generation = this.generation;
    return {
      drop,
      giveBack: () => {
        if (this.generation === generation && this.pending === undefined) this.pending = drop;
      },
    };
  };

  /** Forget the task: the session's workspace was reset, so the next allowed call drops again. */
  forget(): void {
    this.lastTaskId = undefined;
    this.pending = undefined;
    this.generation++;
  }
}

/** How many sessions' tasks this process keeps; the oldest goes first (it would only drop again). */
const MAX_SESSION_TASKS = 10_000;
const sessionTasks = new Map<string, TaskDrops>();

/** The session's TaskDrops, kept across its turns in this process. */
export function taskDropsFor(sessionId: string): TaskDrops {
  let drops = sessionTasks.get(sessionId);
  if (drops) {
    // Most recently used last, so the oldest is the first evicted.
    sessionTasks.delete(sessionId);
  } else {
    drops = new TaskDrops();
    if (sessionTasks.size >= MAX_SESSION_TASKS) {
      const oldest = sessionTasks.keys().next().value;
      if (oldest !== undefined) sessionTasks.delete(oldest);
    }
  }
  sessionTasks.set(sessionId, drops);
  return drops;
}

/** Patterns: an array of non-empty strings. */
function isPatterns(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === 'string' && v !== '');
}

/** A body's scope: undefined when absent, null when it is there but not a scope (the call is then refused). */
function readScope(value: unknown): Scope | undefined | null {
  if (value === undefined) return undefined;
  const { hide, read, write } = (value ?? {}) as {
    hide?: unknown;
    read?: unknown;
    write?: unknown;
  };
  if (!isPatterns(hide)) return null;
  if ((read !== undefined && !isPatterns(read)) || (write !== undefined && !isPatterns(write)))
    return null;
  return {
    hide,
    ...(isPatterns(read) && read.length > 0 ? { read } : {}),
    ...(isPatterns(write) && write.length > 0 ? { write } : {}),
  };
}

/** A non-empty string. */
function isName(value: unknown): value is string {
  return typeof value === 'string' && value !== '';
}

/**
 * A body's `lend` (contract C4): undefined when absent, null when it is there but malformed (the call is then
 * refused). Each grant names a credential and a host, a path prefix starting with `/`, and at least one method.
 */
function readLend(value: unknown): Grant[] | undefined | null {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) return null;
  const out: Grant[] = [];
  for (const item of value) {
    const { credential, host, path_prefix, methods } = (item ?? {}) as Record<string, unknown>;
    if (
      !isName(credential) ||
      !isName(host) ||
      !isName(path_prefix) ||
      !path_prefix.startsWith('/')
    )
      return null;
    if (!Array.isArray(methods) || methods.length === 0 || !methods.every(isName)) return null;
    out.push({ credential, host, pathPrefix: path_prefix, methods: [...methods] });
  }
  return out;
}

/** A body's `task_id` (contract C5): undefined when absent, null when it is there but not an integer. */
function readTaskId(value: unknown): number | undefined | null {
  if (value === undefined) return undefined;
  return Number.isSafeInteger(value) ? (value as number) : null;
}

/** A body's `drop` (contract C5): undefined when absent, null when it is there but not a list of globs. */
function readDrop(value: unknown): string[] | undefined | null {
  if (value === undefined) return undefined;
  return isPatterns(value) ? [...value] : null;
}

/** Whether a scope asks anything of the sandbox. */
function hasScope(scope: Scope): boolean {
  return scope.hide.length > 0 || (scope.read?.length ?? 0) > 0 || (scope.write?.length ?? 0) > 0;
}

/**
 * Sentry's decision on one call: `{}` (or `{scope}`) runs it, `{block, reason}` refuses it. Never throws. An
 * allow whose scope is malformed is refused: Sentry fails closed.
 */
export async function askSentry(
  settings: SentrySettings,
  call: {
    sessionId: string;
    tool: string;
    toolCallId?: string;
    input: unknown;
    cwd: string;
    scoped?: boolean;
    /** The harness can ask the user at its gate (#262): an ask comes back as an ask, not a deny. */
    asks?: boolean;
  },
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
        ...(call.scoped ? { scoped: true } : {}),
        ...(call.asks ? { asks: true } : {}),
      }),
      signal: AbortSignal.timeout(settings.timeoutMs),
    });
    if (!response.ok) {
      console.error(`[sentry] ${call.tool}: HTTP ${response.status}; refused`);
      return { block: true, reason: UNDECIDED };
    }
    const body = (await response.json()) as {
      decision?: unknown;
      reason?: unknown;
      scope?: unknown;
      lend?: unknown;
      task_id?: unknown;
      drop?: unknown;
      ask_id?: unknown;
    };
    if (body.decision === 'allow') {
      const scope = readScope(body.scope);
      if (scope === null) {
        console.error(`[sentry] ${call.tool}: a malformed scope; refused`);
        return { block: true, reason: UNDECIDED };
      }
      const grant = readLend(body.lend);
      if (grant === null) {
        console.error(`[sentry] ${call.tool}: a malformed lend; refused`);
        return { block: true, reason: UNDECIDED };
      }
      const taskId = readTaskId(body.task_id);
      const drop = readDrop(body.drop);
      if (taskId === null || drop === null) {
        console.error(`[sentry] ${call.tool}: a malformed task_id or drop; refused`);
        return { block: true, reason: UNDECIDED };
      }
      return {
        ...(scope && hasScope(scope) ? { scope } : {}),
        ...(grant && grant.length > 0 ? { grant } : {}),
        ...(taskId !== undefined ? { taskId } : {}),
        ...(drop && drop.length > 0 ? { drop } : {}),
      };
    }
    if (
      call.asks &&
      body.decision === 'ask' &&
      typeof body.ask_id === 'string' &&
      body.ask_id !== '' &&
      typeof body.reason === 'string' &&
      body.reason !== ''
    ) {
      return { ask: { askId: body.ask_id, reason: body.reason } };
    }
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

/**
 * Send the user's answer to an ask (`POST <url>/v1/sessions/<id>/answers`). Throws SentryAnswerError when the
 * service did not take it: the gate then stays open, so the answer can be sent again.
 */
export async function sendAnswer(
  settings: SentrySettings,
  answer: { sessionId: string; askId: string; decision: 'allow' | 'deny' },
  fetchImpl: typeof fetch = fetch,
): Promise<void> {
  let status: number;
  try {
    const response = await fetchImpl(
      `${settings.url}/v1/sessions/${encodeURIComponent(answer.sessionId)}/answers`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${settings.token}` },
        body: JSON.stringify({ ask_id: answer.askId, decision: answer.decision }),
        signal: AbortSignal.timeout(settings.timeoutMs),
      },
    );
    status = response.status;
  } catch (error) {
    throw new SentryAnswerError(`Sentry did not take the answer: ${(error as Error).name}`);
  }
  if (status !== 200) throw new SentryAnswerError(`Sentry did not take the answer: HTTP ${status}`);
}

/** The extension; `cwd` is the working directory the tools run in (the sandbox's). */
export function sentryExtension(opts: {
  cwd: string;
  settings?: SentrySettings | null;
  fetchImpl?: typeof fetch;
  /** Where an allowed call's scope goes, for the sandbox's operations (#248, #249). Omitted: dropped. */
  scopes?: ScopeBoard;
  /** The session's task and the drop of a new one, for the sandbox's next Exec (aiac-intent #283). Omitted: none. */
  drops?: TaskDrops;
  /** The calls run in a scoped microVM (`scopedTier`): Sentry records their scope, and its `scoped_code` setting
   * decides whether a bash call may run code it cannot read there (#253, aiac-intent #272). */
  scoped?: boolean;
  /**
   * Moca's approval gate for Sentry's asks (#262): the turn's capture, the session the `gate-request` entry
   * goes to, and the gate id it takes. Omitted: an ask is a deny, as before.
   */
  gate?: {
    capture: SentryGateCapture;
    sink: { appendCustomEntry(customType: string, data?: unknown): string };
    nextGateId: number;
  };
  /** False when the turn's prompt is Moca's continuation after a gate, not the user's words. Default true. */
  sendPrompt?: boolean;
}): ExtensionFactory {
  // Read when the turn is built, so a refused value throws out of the turn rather than at a call.
  const settings = opts.settings === undefined ? readSentrySettings() : opts.settings;
  const gate = opts.gate;
  return (pi) => {
    if (!settings) return;
    // The asked call: the run is aborted once its result (Sentry's reason) is in the session. Aborting in the
    // `tool_call` hook itself would replace that result with "Operation aborted".
    let askedCallId: string | undefined;
    pi.on('tool_execution_end', async (event, ctx) => {
      if (askedCallId !== undefined && event.toolCallId === askedCallId) {
        askedCallId = undefined;
        ctx.abort();
      }
    });
    pi.on('before_agent_start', async (event, ctx) => {
      // Moca's own continuation is not a user turn: the user's answer reached the service on its own path.
      if (opts.sendPrompt === false) return undefined;
      await sendTurn(
        settings,
        { sessionId: ctx.sessionManager.getSessionId(), prompt: event.prompt, cwd: opts.cwd },
        opts.fetchImpl,
      );
      return undefined;
    });
    pi.on('tool_call', async (event, ctx) => {
      if (!SENTRY_TOOLS.has(event.toolName)) return {};
      const decision = await askSentry(
        settings,
        {
          sessionId: ctx.sessionManager.getSessionId(),
          tool: event.toolName,
          toolCallId: event.toolCallId,
          input: event.input,
          cwd: opts.cwd,
          // Every call on a scoped tier is marked, when its scope reaches the VM (the board must be there). Sentry
          // relaxes only a bash call, and only when its `scoped_code` setting allows it (aiac-intent #272).
          scoped: opts.scoped === true && opts.scopes !== undefined,
          asks: gate !== undefined,
        },
        opts.fetchImpl,
      );
      if ('ask' in decision) {
        if (!gate) return { block: true, reason: decision.ask.reason }; // Not reached: no ask without `asks`.
        if (gate.capture.gate) {
          // One gate at a time: a second ask of the turn waits for the first answer.
          return { block: true, reason: `${decision.ask.reason} ${ASKED_NOTE}` };
        }
        const request = sentryGateRequest(gate.nextGateId, decision.ask, {
          tool: event.toolName,
          input: event.input,
        });
        gate.capture.gate = request;
        gate.sink.appendCustomEntry(GATE_REQUEST_ENTRY_TYPE, request);
        askedCallId = event.toolCallId;
        return { block: true, reason: `${decision.ask.reason} ${ASKED_NOTE}` };
      }
      if ('block' in decision) return decision;
      // The first allowed call of a new task sets its drop aside for the sandbox's next Exec, whichever tool's it
      // is (aiac-intent #283). Only an allowed call: a refused one runs no Exec, so it does not change the task.
      opts.drops?.decided(decision.taskId, decision.drop);
      const command = (event.input as { command?: unknown }).command;
      // A scope builds the call's view only on a scoped tier (`opts.scoped`): Sentry returns one with every allow,
      // and a tier left out of SH_SENTRY_SCOPED_TIERS runs its calls with no view. A grant rides every bash call.
      const scope = opts.scoped === true ? decision.scope : undefined;
      if ((scope || decision.grant) && event.toolName === 'bash' && typeof command === 'string') {
        // The scope and the grant ride the call's Exec together (aiac-intent #281). A grant on any other tool is
        // dropped: only a bash call reaches the network.
        opts.scopes?.set(command, {
          ...(scope ? { scope } : {}),
          ...(decision.grant ? { grant: decision.grant } : {}),
        });
      }
      if (scope && (event.toolName === 'write' || event.toolName === 'edit')) {
        opts.scopes?.setFile(scope);
      }
      return {};
    });
  };
}
