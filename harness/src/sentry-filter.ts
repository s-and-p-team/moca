import type { SandboxTransport } from '@moca/k8s-sandbox';
import type { SentrySettings } from './sentry-extension.js';
import { forLog } from './sandbox-affinity.js';

/**
 * The workspace's policy filter (Sentry on Moca, aiac-intent #280). Right after the workspace is seeded and before
 * the turn's first tool call, the harness asks Sentry what the company policy keeps from every task
 * (`GET <SH_SENTRY_URL>/v1/sessions/<id>/filter`, contract C1) and, when it names any file, sends the sandbox one
 * filter Exec carrying it: the microVM worker puts each file's stand-in in its place and keeps the originals in
 * the host's root-only store for the run (contracts C2, C3). Once per workspace: a marker in the workspace
 * (FILTER_MARKER, like the seed's) says the filter ran, and a workspace reset, which has no marker, is filtered
 * again. The marker is only an optimisation: the worker merges a filter of a run whose store exists into it (a file
 * that already holds its stand-in keeps its stored original), so a lost marker costs one Exec that changes nothing,
 * never the originals.
 *
 * Checking the marker is itself a whole Exec (a fresh microVM) per turn, so the harness also remembers, in this
 * process, the runs it knows are filtered (FilteredRuns): a run whose filter left the run's store holding a file
 * (the filter Exec's `filtered: <held> held, <new> new` line), or whose marker was seen. A remembered run's turn runs
 * no Exec for the filter step. A filter that held nothing is not remembered, so a project seeded later is filtered
 * on the next turn; a workspace reset forgets the run (run-turn.ts), and a harness restart forgets all of them (the
 * next turn checks the marker again).
 *
 * Fail closed: a filter that cannot be fetched or applied fails the turn (SentryFilterError), so no tool call runs
 * on a workspace that was not filtered. With Sentry off (SH_SENTRY_URL unset) nothing here runs.
 */

/** The marker a filtered workspace carries, relative to it; `.moca-*`, so no patch carries it (PATCH_EXCLUDES). */
export const FILTER_MARKER = '.moca-filtered';

/** The filter could not be fetched or applied: the turn cannot start on a workspace that is not filtered. */
export class SentryFilterError extends Error {
  constructor(why: string) {
    super(`filtering the workspace by the company policy failed (${why})`);
    this.name = 'SentryFilterError';
  }
}

/** One C1 rule. */
export interface FilterRule {
  pattern: string;
  outcome: 'brokered' | 'blocked';
  kind: 'env' | 'file';
  credentials?: Record<string, string>;
}

/** Sentry's filter for a session (C1). */
export interface FilterSpec {
  files: FilterRule[];
  credentials: Record<string, { host: string; header: string; scheme: string }>;
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const isStringMap = (v: unknown): v is Record<string, string> =>
  isObject(v) && Object.values(v).every((x) => typeof x === 'string');

/**
 * C1 as the worker takes it: only the contract's fields, each checked. Anything else in Sentry's answer is
 * dropped (the guest refuses an unknown field); a field of the wrong shape is an error.
 */
export function readFilterSpec(body: unknown): FilterSpec {
  if (!isObject(body) || !Array.isArray(body.files)) throw new SentryFilterError('not a filter');
  const files = body.files.map((f, i): FilterRule => {
    if (
      !isObject(f) ||
      typeof f.pattern !== 'string' ||
      f.pattern === '' ||
      (f.outcome !== 'brokered' && f.outcome !== 'blocked') ||
      (f.kind !== 'env' && f.kind !== 'file') ||
      (f.credentials !== undefined && !isStringMap(f.credentials))
    ) {
      throw new SentryFilterError(`files[${i}] is not a filter rule`);
    }
    return {
      pattern: f.pattern,
      outcome: f.outcome,
      kind: f.kind,
      ...(f.credentials && Object.keys(f.credentials).length > 0
        ? { credentials: { ...f.credentials } }
        : {}),
    };
  });
  const credentials: FilterSpec['credentials'] = {};
  if (body.credentials !== undefined) {
    if (!isObject(body.credentials)) throw new SentryFilterError('credentials is not a map');
    for (const [name, use] of Object.entries(body.credentials)) {
      if (
        !isObject(use) ||
        typeof use.host !== 'string' ||
        typeof use.header !== 'string' ||
        typeof use.scheme !== 'string'
      ) {
        throw new SentryFilterError(`credentials.${forLog(name)} is not a credential's use`);
      }
      credentials[name] = { host: use.host, header: use.header, scheme: use.scheme };
    }
  }
  return { files, credentials };
}

/** Sentry's filter for the session. Throws SentryFilterError when there is none to read. */
export async function fetchFilter(
  settings: SentrySettings,
  sessionId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<FilterSpec> {
  let response: Response;
  try {
    response = await fetchImpl(
      `${settings.url}/v1/sessions/${encodeURIComponent(sessionId)}/filter`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${settings.token}` },
        signal: AbortSignal.timeout(settings.timeoutMs),
      },
    );
  } catch (err) {
    throw new SentryFilterError(`Sentry: ${(err as Error).name}`);
  }
  if (response.status !== 200) throw new SentryFilterError(`Sentry: HTTP ${response.status}`);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new SentryFilterError('Sentry: not JSON');
  }
  return readFilterSpec(body);
}

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/** One Exec: `filtered` when the workspace carries the marker, `absent` otherwise. */
export function buildFilterCheckScript(dir: string): string {
  return `cd ${shq(dir)} || exit 90; if [ -e ${FILTER_MARKER} ]; then echo filtered; else echo absent; fi`;
}

/**
 * One Exec that leaves the marker (to a temporary name, then renamed), and adds it to the workspace repository's
 * `info/exclude` when there is one, as the seed does its own files (best effort).
 */
export function buildFilterMarkScript(dir: string): string {
  const m = FILTER_MARKER;
  return [
    `cd ${shq(dir)} || exit 90`,
    `: >${m}.tmp.$$ && mv -f ${m}.tmp.$$ ${m} || { rm -f ${m}.tmp.$$; exit 91; }`,
    `{ x="$(git rev-parse --git-path info/exclude 2>/dev/null)" && mkdir -p "$(dirname "$x")" && { grep -qxF /${m} "$x" 2>/dev/null || echo /${m} >>"$x"; }; } >/dev/null 2>&1; true`,
  ].join('\n');
}

/** The line a filter Exec's stdout ends with (vmpool's filteredLine): the files the run's store holds, and the new ones. */
const FILTERED_LINE = /^filtered: (\d+) held, (\d+) new$/m;

/** A filter Exec's count, or undefined when its stdout carries none (a worker from before the count). */
export function readFilteredCount(stdout: Buffer): { held: number; fresh: number } | undefined {
  const m = FILTERED_LINE.exec(stdout.toString('utf8'));
  return m ? { held: Number(m[1]), fresh: Number(m[2]) } : undefined;
}

/** How many runs FilteredRuns keeps; the oldest goes first (it only costs that run one marker check). */
export const MAX_FILTERED_RUNS = 10_000;

/**
 * The runs this process knows are filtered: per session (the run's workspace key), the sandbox its workspace is on,
 * so a session on another sandbox is checked again. Bounded, the least recently used dropped first, as the
 * sessions' TaskDrops are.
 */
export class FilteredRuns {
  private readonly runs = new Map<string, string>();
  constructor(private readonly max = MAX_FILTERED_RUNS) {}

  /** Whether the session's workspace on that sandbox is known to be filtered. */
  has(sessionId: string, sandboxId: string): boolean {
    const on = this.runs.get(sessionId);
    if (on === undefined || on !== sandboxId) return false;
    // Most recently used last, so the oldest is the first evicted.
    this.runs.delete(sessionId);
    this.runs.set(sessionId, on);
    return true;
  }

  remember(sessionId: string, sandboxId: string): void {
    this.runs.delete(sessionId);
    if (this.runs.size >= this.max) {
      const oldest = this.runs.keys().next().value;
      if (oldest !== undefined) this.runs.delete(oldest);
    }
    this.runs.set(sessionId, sandboxId);
  }

  /** The session's workspace was reset (or re-seeded): its next turn checks the marker again. */
  forget(sessionId: string): void {
    this.runs.delete(sessionId);
  }

  get size(): number {
    return this.runs.size;
  }
}

/** This process's FilteredRuns. */
export const filteredRuns = new FilteredRuns();

/** What filterWorkspace did. `remembered`: the run is known filtered, and no Exec ran. */
export type FilterOutcome = 'remembered' | 'already' | 'empty' | 'filtered';

/**
 * The turn's filter step: nothing when `run` says the run is known filtered (no Exec at all) or the workspace carries
 * the marker, else the session's filter fetched from Sentry and, when it names any file, applied by one filter Exec;
 * then the marker. With `run`, a marker seen or a filter whose store holds a file is remembered. Throws
 * SentryFilterError on any failure but the marker's own write (the next turn's filter then runs again and changes
 * nothing).
 */
export async function filterWorkspace(
  transport: Pick<SandboxTransport, 'exec'>,
  dir: string,
  sessionId: string,
  settings: SentrySettings,
  fetchImpl: typeof fetch = fetch,
  run?: { runs: FilteredRuns; sandboxId: string },
): Promise<FilterOutcome> {
  if (run?.runs.has(sessionId, run.sandboxId)) return 'remembered';
  const exec = async (what: string, ...args: Parameters<SandboxTransport['exec']>) => {
    try {
      return await transport.exec(...args);
    } catch (err) {
      throw new SentryFilterError(`${what}: ${(err as Error)?.message ?? String(err)}`);
    }
  };
  const check = await exec('marker check', buildFilterCheckScript(dir), { timeout: 30 });
  const seen = check.stdout.toString('utf8').trim();
  if (check.exitCode !== 0 || (seen !== 'filtered' && seen !== 'absent')) {
    throw new SentryFilterError(`marker check exited ${check.exitCode ?? 'none'}`);
  }
  if (seen === 'filtered') {
    run?.runs.remember(sessionId, run.sandboxId);
    return 'already';
  }

  const spec = await fetchFilter(settings, sessionId, fetchImpl);
  if (spec.files.length > 0) {
    const res = await exec('filter', '', {
      kind: 'filter',
      stdin: Buffer.from(JSON.stringify(spec)),
      timeout: 120,
    });
    if (res.exitCode !== 0) throw new SentryFilterError(`filter exited ${res.exitCode ?? 'none'}`);
    // Remembered only when the run's store holds a file: a filter that matched nothing is run again next turn, so a
    // project seeded since is filtered.
    if ((readFilteredCount(res.stdout)?.held ?? 0) > 0)
      run?.runs.remember(sessionId, run.sandboxId);
  }
  try {
    const mark = await transport.exec(buildFilterMarkScript(dir), { timeout: 30 });
    if (mark.exitCode !== 0) throw new Error(`exit ${mark.exitCode ?? 'none'}`);
  } catch (err) {
    // The workspace is filtered: the next turn filters again, and the worker keeps what it stored.
    console.warn(
      `sentry filter: session ${forLog(sessionId)}: could not leave the marker (${forLog(String((err as Error)?.message ?? err))})`,
    );
  }
  return spec.files.length > 0 ? 'filtered' : 'empty';
}
