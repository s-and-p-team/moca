import { describe, expect, it } from 'vitest';
import {
  FILTER_MARKER,
  FilteredRuns,
  filterWorkspace,
  readFilterSpec,
  readFilteredCount,
  SentryFilterError,
} from '../src/sentry-filter.js';

/**
 * Sentry's filter (aiac-intent #280): fetched once per workspace, applied by one filter Exec, and a failure fails
 * the turn.
 */

// timing: Sentry's timeout is not under test and never fires.
const settings = { url: 'http://sentry.test', token: 'tok', timeoutMs: 3_600_000 };

const SPEC = {
  files: [
    {
      pattern: '**/.env*',
      outcome: 'brokered',
      kind: 'env',
      credentials: { COMPANY_API_TOKEN: 'company-api' },
    },
    { pattern: '**/*.pem', outcome: 'blocked', kind: 'file' },
  ],
  credentials: {
    'company-api': { host: 'api.example.internal:443', header: 'Authorization', scheme: 'Bearer' },
  },
};

interface Call {
  command: string;
  opts?: { kind?: 'filter'; stdin?: Buffer };
}

/**
 * A sandbox whose workspace marker is real state: the mark script sets it, the check script reads it. A filter Exec
 * answers `filterOut` as its stdout (the worker's count; none by default, as from a worker before the count).
 */
function fakeSandbox(filterExit = 0, filterOut = '') {
  let marked = false;
  let seeded = false;
  const calls: Call[] = [];
  const transport = {
    exec: async (command: string, opts?: Call['opts']) => {
      calls.push({ command, ...(opts ? { opts } : {}) });
      if (opts?.kind === 'filter') {
        return { stdout: Buffer.from(filterOut), exitCode: filterExit, truncated: false };
      }
      if (command.includes(`if [ -e ${FILTER_MARKER} ]`)) {
        return {
          stdout: Buffer.from(marked ? 'filtered\n' : 'absent\n'),
          exitCode: 0,
          truncated: false,
        };
      }
      if (command.includes(`mv -f ${FILTER_MARKER}.tmp`)) marked = true;
      if (command.includes('.moca-seeded')) {
        // The seed's guard: it runs the seed (and says so) only in a workspace without its marker.
        const ran = !seeded;
        seeded = true;
        return { stdout: Buffer.from(ran ? 'moca-seed-ran\n' : ''), exitCode: 0, truncated: false };
      }
      return { stdout: Buffer.alloc(0), exitCode: 0, truncated: false };
    },
  };
  return {
    transport,
    calls,
    filters: () => calls.filter((c) => c.opts?.kind === 'filter'),
    unmark: () => void (marked = false),
    /** A workspace reset: neither marker is there, and the seed runs again. */
    reset: () => void ((marked = false), (seeded = false)),
  };
}

function fakeSentry(answer: () => Response) {
  const urls: string[] = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    urls.push(String(url));
    expect(init?.method).toBe('GET');
    expect((init?.headers as Record<string, string>).Authorization).toBe('Bearer tok');
    return answer();
  }) as typeof fetch;
  return { fetchImpl, urls };
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('filterWorkspace', () => {
  it('fetches the filter once, sends it as one filter Exec, and leaves the marker', async () => {
    const sb = fakeSandbox();
    const sentry = fakeSentry(() => json({ ...SPEC, extra: 'dropped' }));
    expect(
      await filterWorkspace(sb.transport, '/workspace', 's 1', settings, sentry.fetchImpl),
    ).toBe('filtered');
    expect(sentry.urls).toEqual(['http://sentry.test/v1/sessions/s%201/filter']);
    const [filter] = sb.filters();
    expect(sb.filters()).toHaveLength(1);
    expect(filter.command).toBe('');
    // Only the contract's fields reach the worker, which refuses an unknown one.
    expect(JSON.parse(filter.opts!.stdin!.toString('utf8'))).toEqual(SPEC);

    // The next turn: the marker says the workspace is filtered; nothing is fetched or sent.
    expect(
      await filterWorkspace(sb.transport, '/workspace', 's 1', settings, sentry.fetchImpl),
    ).toBe('already');
    expect(sentry.urls).toHaveLength(1);
    expect(sb.filters()).toHaveLength(1);
  });

  it('an empty filter sends no filter Exec, and is not fetched again', async () => {
    const sb = fakeSandbox();
    const sentry = fakeSentry(() => json({ files: [] }));
    expect(
      await filterWorkspace(sb.transport, '/workspace', 's1', settings, sentry.fetchImpl),
    ).toBe('empty');
    await filterWorkspace(sb.transport, '/workspace', 's1', settings, sentry.fetchImpl);
    expect(sb.filters()).toHaveLength(0);
    expect(sentry.urls).toHaveLength(1);
  });

  it('fails closed: no filter from Sentry, or a filter Exec that fails, is an error', async () => {
    for (const answer of [
      () => json(SPEC, 500), // a valid body on an error status is still no filter
      () => json({ error: 'no' }, 500),
      () => new Response('not json', { status: 200 }),
      () => json({ files: [{ pattern: '**/.env', outcome: 'maybe', kind: 'env' }] }),
    ]) {
      const sb = fakeSandbox();
      await expect(
        filterWorkspace(sb.transport, '/workspace', 's1', settings, fakeSentry(answer).fetchImpl),
      ).rejects.toBeInstanceOf(SentryFilterError);
      expect(sb.filters()).toHaveLength(0);
    }
    const sb = fakeSandbox(1);
    await expect(
      filterWorkspace(
        sb.transport,
        '/workspace',
        's1',
        settings,
        fakeSentry(() => json(SPEC)).fetchImpl,
      ),
    ).rejects.toBeInstanceOf(SentryFilterError);
    // No marker after a failed filter: the next turn tries again.
    expect(sb.calls.some((c) => c.command.includes(`mv -f ${FILTER_MARKER}.tmp`))).toBe(false);
  });

  it("readFilteredCount reads the worker's line, and nothing else", () => {
    expect(readFilteredCount(Buffer.from('filtered: 2 held, 1 new\n'))).toEqual({
      held: 2,
      fresh: 1,
    });
    expect(readFilteredCount(Buffer.from(''))).toBeUndefined();
    expect(readFilteredCount(Buffer.from('filtered: two held, 1 new\n'))).toBeUndefined();
  });

  it('readFilterSpec refuses a credential use of the wrong shape', () => {
    expect(() => readFilterSpec({ files: [], credentials: { a: { host: 1 } } })).toThrow(
      SentryFilterError,
    );
    expect(readFilterSpec({ files: [] })).toEqual({ files: [], credentials: {} });
  });
});

describe('filterWorkspace remembers a filtered run, and then runs no Exec (aiac-intent #280)', () => {
  const turn = (
    sb: ReturnType<typeof fakeSandbox>,
    runs: FilteredRuns,
    sentry = fakeSentry(() => json(SPEC)),
    sandboxId = 'py-1',
  ) =>
    filterWorkspace(sb.transport, '/workspace', 's1', settings, sentry.fetchImpl, {
      runs,
      sandboxId,
    });

  it('after a filter whose store holds files, the next turn runs no Exec', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    expect(await turn(sb, runs)).toBe('filtered');
    const execs = sb.calls.length;
    expect(await turn(sb, runs)).toBe('remembered');
    expect(sb.calls).toHaveLength(execs);
  });

  it('a filter whose store holds none is not remembered: a project seeded later is filtered next turn', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 0 held, 0 new\n');
    expect(await turn(sb, runs)).toBe('filtered');
    expect(runs.has('s1', 'py-1')).toBe(false);
    // The demo seeds its project and removes the marker: the next turn checks, and filters it.
    sb.unmark();
    expect(await turn(sb, runs)).toBe('filtered');
    expect(sb.filters()).toHaveLength(2);
  });

  it('a filter Exec without a count (an older worker) is not remembered', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox();
    await turn(sb, runs);
    expect(runs.has('s1', 'py-1')).toBe(false);
  });

  it('the marker seen is remembered', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(); // a filter with no count: only the marker can say it
    await turn(sb, runs);
    expect(await turn(sb, runs)).toBe('already');
    const execs = sb.calls.length;
    expect(await turn(sb, runs)).toBe('remembered');
    expect(sb.calls).toHaveLength(execs);
  });

  it('a reset forgets: the next turn checks the marker, and filters a workspace without it', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    await turn(sb, runs);
    runs.forget('s1');
    sb.unmark(); // the reset workspace has no marker
    expect(await turn(sb, runs)).toBe('filtered');
    expect(sb.filters()).toHaveLength(2);
  });

  it('a run on another sandbox is checked again', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    await turn(sb, runs);
    sb.unmark();
    expect(await turn(sb, runs, undefined, 'py-2')).toBe('filtered');
  });

  it('is bounded: the least recently used run goes first', () => {
    const runs = new FilteredRuns(2);
    runs.remember('a', 'x');
    runs.remember('b', 'x');
    expect(runs.has('a', 'x')).toBe(true); // a is now the most recently used
    runs.remember('c', 'x');
    expect(runs.size).toBe(2);
    expect(runs.has('b', 'x')).toBe(false);
    expect(runs.has('a', 'x')).toBe(true);
    expect(runs.has('c', 'x')).toBe(true);
  });
});

describe('acquireTurnSandbox filters the workspace when Sentry is on (aiac-intent #280)', () => {
  async function acquire(
    sentryEnv: boolean,
    filterExit = 0,
    o: {
      sb?: ReturnType<typeof fakeSandbox>;
      runs?: FilteredRuns;
      /** The session's previous sandbox, gone: the selection reports its workspace reset. */
      movedFrom?: string;
    } = {},
  ) {
    const { acquireTurnSandbox } = await import('../src/run-turn.js');
    const released: string[] = [];
    const sb = o.sb ?? fakeSandbox(filterExit);
    const sentry = fakeSentry(() => json(SPEC));
    const rec = {
      sandboxId: 'py-1',
      labels: { 'moca.dev/template': 'py312' },
      capabilities: [],
      capacityMax: 4,
      transport: 'grpc' as const,
    };
    const transport = {
      ...sb.transport,
      close: async () => {},
      fastTier: 'per-call-exec' as const,
    };
    const env = {
      KAGENTI_SANDBOX_POOL_SELECTOR: 'app=sbx',
      SH_SANDBOX_DISCOVERY: 'records',
      SH_REMOTE_SANDBOX: '1',
      ...(sentryEnv ? { SH_SENTRY_URL: 'http://sentry.test', SH_SENTRY_TOKEN: 'tok' } : {}),
    } as NodeJS.ProcessEnv;
    const got = acquireTurnSandbox(
      undefined,
      env,
      '/h',
      's-1',
      {
        records: { put: async () => {}, remove: async () => {}, list: async () => [rec] },
        lease: {
          load: async () => 0,
          acquire: async () => true,
          heartbeat: async () => {},
          release: async (p: string) => void released.push(p),
        },
        makeExecClient: () => ({}) as never,
        makeTransport: () => transport as never,
        affinity: {
          get: async () => (o.movedFrom ? { sandboxId: o.movedFrom, tier: '' } : null),
          claim: async (_s: string, e: { sandboxId: string; tier: string }) => e,
          replace: async (_s: string, e: { sandboxId: string; tier: string }) => e,
          detachedSince: async (_id: string, now: number) => (o.movedFrom ? 0 : now),
        },
        sentryFetch: sentry.fetchImpl,
        filteredRuns: o.runs ?? new FilteredRuns(),
      },
      undefined,
      { id: 'py312', seed: 'echo seeded' },
    );
    return { got, sb, sentry, released };
  }

  it('runs the filter right after the seed', async () => {
    const r = await acquire(true);
    await r.got;
    expect(r.sb.calls[0].command).toContain('.moca-seeded');
    expect(r.sb.calls[1].command).toContain(`if [ -e ${FILTER_MARKER} ]`);
    expect(r.sb.calls[2].opts?.kind).toBe('filter');
    expect(r.sentry.urls).toEqual(['http://sentry.test/v1/sessions/s-1/filter']);
  });

  it("a remembered run's next turn runs the seed's Exec only", async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    await (
      await acquire(true, 0, { sb, runs })
    ).got;
    const execs = sb.calls.length;
    const r = await acquire(true, 0, { sb, runs });
    await r.got;
    expect(sb.calls.slice(execs).map((c) => c.command)).toEqual([
      expect.stringContaining('.moca-seeded'),
    ]);
    expect(r.sentry.urls).toHaveLength(0);
  });

  it('a workspace the seed ran in again (a reset) is checked and filtered again', async () => {
    const runs = new FilteredRuns();
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    await (
      await acquire(true, 0, { sb, runs })
    ).got;
    sb.reset();
    await (
      await acquire(true, 0, { sb, runs })
    ).got;
    expect(sb.filters()).toHaveLength(2);
  });

  it('a workspace the selection reports reset is checked and filtered again', async () => {
    const runs = new FilteredRuns();
    runs.remember('s-1', 'py-1'); // stale: the session's workspace on py-1 was filtered before it moved away
    const sb = fakeSandbox(0, 'filtered: 2 held, 2 new\n');
    await sb.transport.exec('[ -e .moca-seeded ]'); // seeded already: only the selection can say it was reset
    const r = await acquire(true, 0, { sb, runs, movedFrom: 'gone-1' });
    const got = await r.got;
    expect(got.placement?.workspaceReset?.from).toBe('gone-1');
    expect(sb.filters()).toHaveLength(1);
  });

  it('a failed filter fails the turn and returns the lease', async () => {
    const r = await acquire(true, 1);
    await expect(r.got).rejects.toBeInstanceOf(SentryFilterError);
    expect(r.released).toEqual(['py-1']);
  });

  it('without Sentry nothing is fetched or filtered', async () => {
    const r = await acquire(false);
    await r.got;
    expect(r.sentry.urls).toHaveLength(0);
    expect(r.sb.calls).toHaveLength(1); // the seed only
  });
});
