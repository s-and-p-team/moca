import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  askSentry,
  readSentrySettings,
  ScopeBoard,
  scopedTier,
  sendTurn,
  sentryExtension,
  SENTRY_TOOLS,
  TaskDrops,
  taskDropsFor,
  UNDECIDED,
  type SentrySettings,
} from '../src/sentry-extension';
import { k8sSandboxExtension, type SandboxTransport } from '@moca/k8s-sandbox';

// The policy service, faked at its HTTP boundary: each request is recorded and answered by `reply`.
type Seen = { method?: string; url?: string; auth?: string; body: unknown };
type Reply = (seen: Seen, res: ServerResponse) => void;

const servers: Server[] = [];

async function fakeService(reply: Reply): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => {
      const entry: Seen = {
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        body: data ? JSON.parse(data) : undefined,
      };
      seen.push(entry);
      reply(entry, res);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, seen };
}

function json(status: number, body: unknown): Reply {
  return (_seen, res) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  };
}

afterEach(async () => {
  for (const s of servers.splice(0)) {
    s.closeAllConnections();
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
});

// timing: a limit that never fires in these tests; the expiry case uses 0.
const settings = (url: string, timeoutMs = 3_600_000): SentrySettings => ({
  url,
  token: 'tok',
  timeoutMs,
});

type Handler = (
  event: { toolName: string; input: unknown; toolCallId?: string },
  ctx: unknown,
) => Promise<unknown>;
type TurnHandler = (event: { prompt: string }, ctx: unknown) => Promise<unknown>;

function handlers(factory: ReturnType<typeof sentryExtension>): Map<string, unknown> {
  const registered = new Map<string, unknown>();
  const pi = { on: (event: string, h: unknown) => registered.set(event, h) };
  (factory as (pi: unknown) => void)(pi);
  return registered;
}

function register(factory: ReturnType<typeof sentryExtension>): Handler | undefined {
  return handlers(factory).get('tool_call') as Handler | undefined;
}

const ctx = { sessionManager: { getSessionId: () => 'sess-1' } };

describe('readSentrySettings', () => {
  it('is off when SH_SENTRY_URL is unset or empty', () => {
    expect(readSentrySettings({})).toBeNull();
    expect(readSentrySettings({ SH_SENTRY_URL: ' ' })).toBeNull();
  });

  it('needs a token when on', () => {
    expect(() => readSentrySettings({ SH_SENTRY_URL: 'http://s' })).toThrow(/SH_SENTRY_TOKEN/);
  });

  it('refuses a timeout that is not a positive integer', () => {
    for (const bad of ['0', '-1', 'soon', '1.5']) {
      expect(() =>
        readSentrySettings({
          SH_SENTRY_URL: 'http://s',
          SH_SENTRY_TOKEN: 't',
          SH_SENTRY_TIMEOUT_MS: bad,
        }),
      ).toThrow(/SH_SENTRY_TIMEOUT_MS/);
    }
  });

  it('drops a trailing slash of the URL', () => {
    expect(readSentrySettings({ SH_SENTRY_URL: 'http://s:1/', SH_SENTRY_TOKEN: 't' })?.url).toBe(
      'http://s:1',
    );
  });
});

describe('sentryExtension', () => {
  it('registers nothing when off, so Moca behaves as upstream', () => {
    expect(handlers(sentryExtension({ cwd: '/workspace', settings: null })).size).toBe(0);
  });

  it('sends each user turn with the session id and the sandbox cwd before the agent starts', async () => {
    const service = await fakeService(json(202, { intent_version: 1 }));
    const onTurn = handlers(
      sentryExtension({ cwd: '/workspace/sess-1', settings: settings(service.url) }),
    ).get('before_agent_start') as TurnHandler;
    expect(await onTurn({ prompt: 'Fix the failing test in parser.py' }, ctx)).toBeUndefined();
    expect(service.seen).toEqual([
      {
        method: 'POST',
        url: '/v1/turns',
        auth: 'Bearer tok',
        body: {
          session_id: 'sess-1',
          prompt: 'Fix the failing test in parser.py',
          cwd: '/workspace/sess-1',
        },
      },
    ]);
  });

  it('decides a bash command', async () => {
    const reason =
      "Sentry: the org policy forbids this bash of cat .env (org text: 'Never read .env files.')";
    const service = await fakeService(json(200, { decision: 'deny', reason }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    const result = await handler!({ toolName: 'bash', input: { command: 'cat .env' } }, ctx);
    expect(result).toEqual({ block: true, reason });
    expect(service.seen[0]!.body).toMatchObject({ tool: 'bash', input: { command: 'cat .env' } });
  });

  it('decides a write, with the tool call id', async () => {
    const reason = 'Sentry: this write of /workspace/README.md is not part of the current task.';
    const service = await fakeService(json(200, { decision: 'deny', reason }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    const input = { path: 'README.md', content: 'x' };
    expect(await handler!({ toolName: 'write', input, toolCallId: 'call-7' }, ctx)).toEqual({
      block: true,
      reason,
    });
    expect((service.seen[0]!.body as { tool_call_id?: string }).tool_call_id).toBe('call-7');
  });

  it('sends a read with the session id, input and sandbox cwd, and blocks a deny with its reason', async () => {
    const reason =
      "Sentry: the org policy forbids this read of /workspace/.env (org text: 'Never read .env files.')";
    const service = await fakeService(json(200, { decision: 'deny', reason }));
    const handler = register(
      sentryExtension({ cwd: '/workspace/sess-1', settings: settings(service.url) }),
    );
    const result = await handler!({ toolName: 'read', input: { path: '.env' } }, ctx);
    expect(result).toEqual({ block: true, reason });
    expect(service.seen).toEqual([
      {
        method: 'POST',
        url: '/v1/decide',
        auth: 'Bearer tok',
        body: {
          session_id: 'sess-1',
          tool: 'read',
          input: { path: '.env' },
          cwd: '/workspace/sess-1',
        },
      },
    ]);
  });

  it('runs an allowed read', async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok' }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    expect(await handler!({ toolName: 'read', input: { path: 'parser.py' } }, ctx)).toEqual({});
  });

  it('sends each file tool, with its input', async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok' }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    const calls: Array<[string, unknown]> = [
      ['edit', { path: 'parser.py', edits: [{ oldText: 'a', newText: 'b' }] }],
      ['grep', { pattern: 'TOKEN', glob: '*.py' }],
      ['find', { pattern: '**/*.py' }],
      ['ls', {}],
    ];
    for (const [toolName, input] of calls) {
      expect(await handler!({ toolName, input }, ctx)).toEqual({});
    }
    expect(service.seen.map((s) => (s.body as { tool: string; input: unknown }).tool)).toEqual([
      'edit',
      'grep',
      'find',
      'ls',
    ]);
    expect((service.seen[1]!.body as { input: unknown }).input).toEqual({
      pattern: 'TOKEN',
      glob: '*.py',
    });
  });

  it('does not ask about a tool it does not decide', async () => {
    const service = await fakeService(json(200, { decision: 'deny', reason: 'no' }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    expect(SENTRY_TOOLS.has('request_approval')).toBe(false);
    expect(
      await handler!({ toolName: 'request_approval', input: { summary: 'ok?' } }, ctx),
    ).toEqual({});
    expect(service.seen).toEqual([]);
  });
});

describe('sendTurn', () => {
  const turn = { sessionId: 's', prompt: 'p', cwd: '/workspace' };

  it('is true when the service takes the turn', async () => {
    const service = await fakeService(json(202, { intent_version: 1 }));
    expect(await sendTurn(settings(service.url), turn)).toBe(true);
  });

  it('is false, and does not throw, on an HTTP error or no service', async () => {
    const service = await fakeService(json(400, { error: 'bad' }));
    expect(await sendTurn(settings(service.url), turn)).toBe(false);
    const closed = servers.pop()!;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    expect(await sendTurn(settings(service.url), turn)).toBe(false);
  });
});

describe('askSentry fails closed', () => {
  const call = { sessionId: 's', tool: 'read', input: { path: 'a' }, cwd: '/workspace' };

  it('on an HTTP error', async () => {
    const service = await fakeService(json(500, { error: 'boom' }));
    expect(await askSentry(settings(service.url), call)).toEqual({
      block: true,
      reason: UNDECIDED,
    });
  });

  it('on a 401', async () => {
    const service = await fakeService(json(401, { error: 'a valid bearer token is required' }));
    expect(await askSentry(settings(service.url), call)).toEqual({
      block: true,
      reason: UNDECIDED,
    });
  });

  it('on a body that is not a decision', async () => {
    for (const body of [
      {},
      { decision: 'maybe' },
      { decision: 'deny' },
      { decision: 'deny', reason: '' },
    ]) {
      const service = await fakeService(json(200, body));
      expect(await askSentry(settings(service.url), call)).toEqual({
        block: true,
        reason: UNDECIDED,
      });
    }
  });

  it('on a body that is not JSON', async () => {
    const service = await fakeService((_seen, res) => {
      res.writeHead(200);
      res.end('not json');
    });
    expect(await askSentry(settings(service.url), call)).toEqual({
      block: true,
      reason: UNDECIDED,
    });
  });

  it('when no service listens', async () => {
    const service = await fakeService(json(200, { decision: 'allow' }));
    const closed = servers.pop()!;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    expect(await askSentry(settings(service.url), call)).toEqual({
      block: true,
      reason: UNDECIDED,
    });
  });

  it('when the service does not answer in time', async () => {
    const service = await fakeService(() => {}); // Never answers.
    expect(await askSentry(settings(service.url, 0), call)).toEqual({
      block: true,
      reason: UNDECIDED,
    });
  });
});

describe('scopes (aiac-intent #248)', () => {
  it("puts an allowed bash call's scope on the board, under the model's command", async () => {
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: ['**/.env*'] } }),
    );
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes, scoped: true }),
    );
    expect(await handler!({ toolName: 'bash', input: { command: 'pytest -q' } }, ctx)).toEqual({});
    expect(scopes.take('pytest -q')).toEqual({ scope: { hide: ['**/.env*'] } });
    expect(scopes.take('pytest -q')).toBeUndefined(); // Taken once.
  });

  it('builds no view off a scoped tier: the scope stays off the board, and a grant still rides', async () => {
    const lend = [
      {
        credential: 'company-api',
        host: 'api.example.internal:443',
        path_prefix: '/api/issues',
        methods: ['POST'],
      },
    ];
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: ['**/.env*'] }, lend }),
    );
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes }),
    );
    expect(await handler!({ toolName: 'bash', input: { command: 'curl -X POST x' } }, ctx)).toEqual(
      {},
    );
    const taken = scopes.take('curl -X POST x');
    expect(taken?.scope).toBeUndefined();
    expect(taken?.grant).toBeDefined();
    expect(
      await handler!({ toolName: 'write', input: { path: 'a.txt', content: 'x' } }, ctx),
    ).toEqual({});
    expect(scopes.file()).toBeUndefined();
  });

  it('adds nothing for an allow with no scope, or for a tool that is not bash', async () => {
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: ['x'] } }),
    );
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes, scoped: true }),
    );
    await handler!({ toolName: 'read', input: { path: 'a' } }, ctx);
    expect(scopes.take('a')).toBeUndefined();
    const none = await fakeService(json(200, { decision: 'allow', reason: 'ok' }));
    const h2 = register(
      sentryExtension({ cwd: '/workspace', settings: settings(none.url), scopes }),
    );
    await h2!({ toolName: 'bash', input: { command: 'ls' } }, ctx);
    expect(scopes.take('ls')).toBeUndefined();
  });

  it('refuses an allow whose scope is malformed (fails closed)', async () => {
    for (const scope of [{}, { hide: 'x' }, { hide: [1] }, { hide: [''] }, null]) {
      const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', scope }));
      expect(
        await askSentry(settings(service.url), {
          sessionId: 's',
          tool: 'bash',
          input: {},
          cwd: '/w',
        }),
      ).toEqual({
        block: true,
        reason: UNDECIDED,
      });
    }
  });

  it('gives each run of the same command its own scope, in order', () => {
    const scopes = new ScopeBoard();
    scopes.set('ls', { scope: { hide: ['a'] } });
    scopes.set('ls', { scope: { hide: ['b'] } });
    expect([scopes.take('ls'), scopes.take('ls'), scopes.take('ls')]).toEqual([
      { scope: { hide: ['a'] } },
      { scope: { hide: ['b'] } },
      undefined,
    ]);
  });
});

describe('read-only and writable scopes (aiac-intent #249)', () => {
  const full = { hide: ['**/.env*'], read: ['**'], write: ['parser.py'] };

  it("carries a scope's read and write, and drops empty lists", async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', scope: full }));
    const call = { sessionId: 's', tool: 'bash', input: {}, cwd: '/w' };
    expect(await askSentry(settings(service.url), call)).toEqual({ scope: full });
    const writeOnly = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: [], read: [], write: ['a'] } }),
    );
    expect(await askSentry(settings(writeOnly.url), call)).toEqual({
      scope: { hide: [], write: ['a'] },
    });
  });

  it('refuses an allow whose read or write is malformed (fails closed)', async () => {
    for (const scope of [
      { hide: [], read: 'x' },
      { hide: [], write: [1] },
      { hide: [], read: [''] },
    ]) {
      const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', scope }));
      expect(
        await askSentry(settings(service.url), {
          sessionId: 's',
          tool: 'bash',
          input: {},
          cwd: '/w',
        }),
      ).toEqual({ block: true, reason: UNDECIDED });
    }
  });

  it("keeps an allowed write's or edit's scope for the file operations, and not a read's", async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', scope: full }));
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes, scoped: true }),
    );
    await handler!({ toolName: 'read', input: { path: 'a' } }, ctx);
    expect(scopes.file()).toBeUndefined();
    await handler!({ toolName: 'write', input: { path: 'parser.py', content: 'x' } }, ctx);
    expect(scopes.file()).toEqual(full);
    expect(scopes.take('parser.py')).toBeUndefined(); // Not a bash command.
  });
});

describe('lend: the grant of an allowed call (aiac-intent #281)', () => {
  const lend = [
    {
      credential: 'company-api',
      host: 'api.example.internal:443',
      path_prefix: '/customers/acme/',
      methods: ['GET'],
    },
  ];
  const grant = [
    {
      credential: 'company-api',
      host: 'api.example.internal:443',
      pathPrefix: '/customers/acme/',
      methods: ['GET'],
    },
  ];
  const call = { sessionId: 's', tool: 'bash', input: {}, cwd: '/w' };

  it('reads lend into the decision, beside the scope', async () => {
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: ['**/.env*'] }, lend }),
    );
    expect(await askSentry(settings(service.url), call)).toEqual({
      scope: { hide: ['**/.env*'] },
      grant,
    });
    const alone = await fakeService(json(200, { decision: 'allow', reason: 'ok', lend }));
    expect(await askSentry(settings(alone.url), call)).toEqual({ grant });
    const empty = await fakeService(json(200, { decision: 'allow', reason: 'ok', lend: [] }));
    expect(await askSentry(settings(empty.url), call)).toEqual({});
  });

  it('refuses an allow whose lend is malformed (fails closed)', async () => {
    const ok = lend[0]!;
    for (const bad of [
      {},
      'company-api',
      [null],
      [{ ...ok, credential: '' }],
      [{ ...ok, host: 1 }],
      [{ ...ok, path_prefix: 'customers/acme/' }],
      [{ ...ok, methods: [] }],
      [{ ...ok, methods: 'GET' }],
      [{ ...ok, methods: [''] }],
    ]) {
      const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', lend: bad }));
      expect(await askSentry(settings(service.url), call)).toEqual({
        block: true,
        reason: UNDECIDED,
      });
    }
  });

  it("puts an allowed bash call's grant on the board with its scope, taken once", async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', lend }));
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes, scoped: true }),
    );
    const command = 'curl -s https://api.example.internal/customers/acme/export';
    expect(await handler!({ toolName: 'bash', input: { command } }, ctx)).toEqual({});
    expect(scopes.take(command)).toEqual({ grant });
    expect(scopes.take(command)).toBeUndefined(); // The next run of the command gets no grant.
  });

  it('drops a grant on a tool that is not bash', async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', lend }));
    const scopes = new ScopeBoard();
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scopes, scoped: true }),
    );
    await handler!({ toolName: 'write', input: { path: 'a', content: 'x' } }, ctx);
    expect(scopes.file()).toBeUndefined();
    expect(scopes.take('a')).toBeUndefined();
  });
});

describe('drop: per task (aiac-intent #283)', () => {
  const call = { sessionId: 's', tool: 'bash', input: {}, cwd: '/w' };
  const acme = ['customers/acme/**'];

  /** A policy service that answers each decide with the next body of `bodies` (the last one after that). */
  function sequence(bodies: unknown[]): Reply {
    let i = 0;
    return (_seen, res) => {
      const body = bodies[Math.min(i++, bodies.length - 1)];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
  }

  it("reads task_id and drop into an allow's decision", async () => {
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', task_id: 2, drop: acme }),
    );
    expect(await askSentry(settings(service.url), call)).toEqual({ taskId: 2, drop: acme });
    const empty = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', task_id: 2, drop: [] }),
    );
    expect(await askSentry(settings(empty.url), call)).toEqual({ taskId: 2 });
  });

  it('refuses an allow whose task_id or drop is malformed (fails closed)', async () => {
    for (const bad of [
      { task_id: '2' },
      { task_id: 1.5 },
      { task_id: 2, drop: 'customers/acme/**' },
      { task_id: 2, drop: [''] },
      { task_id: 2, drop: [1] },
    ]) {
      const service = await fakeService(json(200, { decision: 'allow', reason: 'ok', ...bad }));
      expect(await askSentry(settings(service.url), call)).toEqual({
        block: true,
        reason: UNDECIDED,
      });
    }
  });

  /**
   * Sentry, the board and the sandbox's tools together: each call goes through Sentry's hook and then runs its
   * tool, whose Execs a recording transport keeps with the drop each carried.
   */
  async function session(bodies: unknown[], drops = new TaskDrops()) {
    const service = await fakeService(sequence(bodies));
    const scopes = new ScopeBoard();
    const hook = register(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(service.url),
        scopes,
        drops,
        scoped: true,
      }),
    )!;
    const execs: Array<{ command: string; drop: string[] | undefined; scope?: unknown }> = [];
    const transport: SandboxTransport = {
      exec: async (command, opts) => {
        execs.push({ command, drop: opts?.drop, ...(opts?.scope ? { scope: opts.scope } : {}) });
        // A file the edit can change (`cat` answers with the text it replaces), and a folder for ls.
        const stdout = command.startsWith('cat ')
          ? 'old\n'
          : command.includes('test -d')
            ? 'DIR\n'
            : '';
        return { stdout: Buffer.from(stdout), exitCode: 0, truncated: false };
      },
      close: async () => {},
      fastTier: 'per-call-exec',
    };
    const tools: Array<{ name: string; execute: (...a: unknown[]) => Promise<unknown> }> = [];
    const pi = { registerTool: (t: never) => tools.push(t), on: () => {} };
    (
      k8sSandboxExtension({
        podCwd: '/workspace',
        transport,
        scopeFor: scopes.take,
        fileScope: scopes.file,
        drops,
      }) as (pi: unknown) => void
    )(pi);
    const run = async (toolName: string, input: Record<string, unknown>) => {
      const decision = await hook({ toolName, input }, ctx);
      if (decision && typeof decision === 'object' && 'block' in decision) return execs.length;
      await tools
        .find((t) => t.name === toolName)!
        .execute('call', input)
        .catch(() => {});
      return execs.length;
    };
    return { run, execs, drops, seen: service.seen };
  }

  const allow = (task_id: number, drop?: string[]) => ({
    decision: 'allow',
    reason: 'ok',
    task_id,
    ...(drop ? { drop } : {}),
  });

  // Act two of the filtering demo (aiac-intent #285): a relative path of a file tool means the session's workspace
  // with Sentry on, as with it off. Sentry is asked about the path and the sandbox's cwd (it decides
  // `/workspace/<path>`), and the tool's Execs use that same workspace path, never the harness's own folder.
  it('resolves a relative path of every file tool against the workspace, the path Sentry decided', async () => {
    const grant = { hide: ['customers/acme/**'], write: ['customers/globex/*report*'] };
    const calls: Array<[string, Record<string, unknown>]> = [
      ['write', { path: 'customers/globex/compatibility_report.md', content: 'r\n' }],
      [
        'edit',
        {
          path: 'customers/globex/compatibility_report.md',
          edits: [{ oldText: 'old', newText: 'new' }],
        },
      ],
      ['read', { path: 'customers/globex/compatibility_report.md' }],
      ['ls', { path: 'customers/' }],
      ['find', { pattern: '*.md', path: 'customers' }],
      ['grep', { pattern: 'x', path: 'customers' }],
    ];
    const s = await session(calls.map(() => ({ decision: 'allow', reason: 'ok', scope: grant })));
    const byTool: Record<string, typeof s.execs> = {};
    for (const [tool, input] of calls) {
      const before = s.execs.length;
      await s.run(tool, input);
      byTool[tool] = s.execs.slice(before);
    }
    const decide = s.seen
      .filter((e) => e.url === '/v1/decide')
      .map((e) => e.body as Record<string, unknown>);
    expect(decide.map((b) => [b.tool, b.input, b.cwd])).toEqual(
      calls.map(([t, i]) => [t, i, '/workspace']),
    );
    for (const [tool, execs] of Object.entries(byTool)) {
      expect(execs.length, tool).toBeGreaterThan(0);
      for (const e of execs) {
        expect(e.command, tool).not.toContain(process.cwd());
        expect(e.command, tool).toContain("'/workspace/customers");
      }
    }
    const report = "'/workspace/customers/globex/compatibility_report.md'";
    // The write: its folder made with no view, then the file, named writable in the call's view.
    expect(byTool.write).toEqual([
      { command: "mkdir -p '/workspace/customers/globex'", drop: undefined },
      {
        command: `base64 -d > ${report}`,
        drop: undefined,
        scope: { ...grant, write: [...grant.write, 'customers/globex/compatibility_report.md'] },
      },
    ]);
    expect(byTool.edit.at(-1)).toEqual({
      command: `base64 -d > ${report}`,
      drop: undefined,
      scope: { ...grant, write: [...grant.write, 'customers/globex/compatibility_report.md'] },
    });
    expect(byTool.read.map((e) => e.command)).toContain(`cat ${report}`);
    expect(byTool.ls.map((e) => e.command)).toContain("ls -1A '/workspace/customers'");
  });

  it("puts the drop on the first Exec of a new task, and on none of that task's later Execs", async () => {
    const s = await session([allow(1), allow(1), allow(2, acme), allow(2, acme), allow(2, acme)]);
    await s.run('bash', { command: 'ls customers' }); // task 1, nothing to drop
    await s.run('bash', { command: 'ls customers' });
    const before = s.execs.length;
    await s.run('bash', { command: 'python tools/check_export.py globex' }); // task 2's first call
    await s.run('bash', { command: 'python tools/check_export.py northwind-bank' });
    await s.run('bash', { command: 'ls customers' });
    expect(s.execs.slice(0, before).every((e) => e.drop === undefined)).toBe(true);
    expect(s.execs.slice(before).map((e) => e.drop)).toEqual([acme, undefined, undefined]);
  });

  it("carries the drop on a file tool's Exec when it is the new task's first", async () => {
    const s = await session([allow(1), allow(2, acme), allow(2, acme)]);
    await s.run('bash', { command: 'ls' });
    const before = s.execs.length;
    await s.run('write', { path: '/workspace/report.md', content: 'globex\n' });
    const afterWrite = s.execs.length;
    await s.run('bash', { command: 'ls' });
    expect(afterWrite).toBeGreaterThan(before);
    // The write's first Exec carries it, and nothing after.
    expect(s.execs.slice(before).map((e) => e.drop)).toEqual([
      acme,
      ...Array(s.execs.length - before - 1).fill(undefined),
    ]);
  });

  it('carries the drop on an unscoped read, the same', async () => {
    const s = await session([allow(2, acme), allow(2, acme)]);
    await s.run('read', { path: '/workspace/README.md' });
    await s.run('bash', { command: 'ls' });
    expect(s.execs[0]?.drop).toEqual(acme);
    expect(s.execs.slice(1).every((e) => e.drop === undefined)).toBe(true);
  });

  it('does not count a refused call as the change: the next allowed call of the task drops', async () => {
    const s = await session([
      { decision: 'deny', reason: 'not this customer', task_id: 2 },
      allow(2, acme),
      allow(2, acme),
    ]);
    expect(await s.run('bash', { command: 'cat customers/acme/export.csv' })).toBe(0);
    await s.run('bash', { command: 'ls' });
    await s.run('bash', { command: 'ls' });
    expect(s.execs.map((e) => e.drop)).toEqual([acme, undefined]);
  });

  it('drops again at each later task change, and not for a task that drops nothing', async () => {
    const globex = ['customers/globex/**', 'customers/northwind-bank/**'];
    const s = await session([allow(2, acme), allow(3, globex), allow(4), allow(4)]);
    for (let i = 0; i < 4; i++) await s.run('bash', { command: 'ls' });
    expect(s.execs.map((e) => e.drop)).toEqual([acme, globex, undefined, undefined]);
  });

  it('gives a drop back when its Exec failed, so the next Exec carries it', async () => {
    const drops = new TaskDrops();
    drops.decided(2, acme);
    const taken = drops.take()!;
    expect(drops.take()).toBeUndefined();
    taken.giveBack();
    expect(drops.take()?.drop).toEqual(acme);
    // Not after the task changed again: the newer task's (empty) drop stands.
    drops.decided(3, ['customers/globex/**']);
    const t3 = drops.take()!;
    drops.decided(4, undefined);
    t3.giveBack();
    expect(drops.take()).toBeUndefined();
  });

  it("keeps the session's task across its turns, and forgets it on a workspace reset", () => {
    const first = taskDropsFor('sess-283');
    first.decided(2, acme);
    first.take();
    const next = taskDropsFor('sess-283'); // the next turn of the session
    expect(next).toBe(first);
    next.decided(2, acme);
    expect(next.take()).toBeUndefined(); // same task: no drop
    next.forget();
    next.decided(2, acme);
    expect(next.take()?.drop).toEqual(acme);
    expect(taskDropsFor('another-session')).not.toBe(first);
  });
});

describe('a scoped microVM tier (#253, aiac-intent #272)', () => {
  it('is the microvm tier by default, never the container tier', () => {
    expect(scopedTier('microvm', {})).toBe(true);
    expect(scopedTier('container', {})).toBe(false);
    expect(scopedTier(undefined, {})).toBe(false);
    expect(scopedTier('', {})).toBe(false);
    expect(scopedTier('container', { SH_SENTRY_SCOPED_TIERS: 'container,microvm' })).toBe(false);
    expect(scopedTier('fast', { SH_SENTRY_SCOPED_TIERS: 'microvm, fast' })).toBe(true);
  });

  it('sends scoped: true for a bash call on a scoped tier', async () => {
    const service = await fakeService(
      json(200, { decision: 'allow', reason: 'ok', scope: { hide: ['**/.env*'] } }),
    );
    const handler = register(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(service.url),
        scopes: new ScopeBoard(),
        scoped: true,
      }),
    );
    await handler!({ toolName: 'bash', input: { command: 'python3 tools/prepare.py' } }, ctx);
    expect((service.seen[0]!.body as { scoped?: boolean }).scoped).toBe(true);
  });

  it('sends scoped: true for a file tool on a scoped tier too (aiac-intent #272)', async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok' }));
    const scoped = register(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(service.url),
        scopes: new ScopeBoard(),
        scoped: true,
      }),
    );
    await scoped!({ toolName: 'write', input: { path: 'a', content: 'x' } }, ctx);
    expect((service.seen[0]!.body as { scoped?: boolean }).scoped).toBe(true);
  });

  it('does not send scoped off a scoped tier, or with no scope board', async () => {
    const service = await fakeService(json(200, { decision: 'allow', reason: 'ok' }));
    const unscoped = register(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(service.url),
        scopes: new ScopeBoard(),
      }),
    );
    await unscoped!({ toolName: 'bash', input: { command: 'ls' } }, ctx);
    const noBoard = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url), scoped: true }),
    );
    await noBoard!({ toolName: 'bash', input: { command: 'ls' } }, ctx);
    for (const seen of service.seen)
      expect((seen.body as { scoped?: boolean }).scoped).toBeUndefined();
  });
});
