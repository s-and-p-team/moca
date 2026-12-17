import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  askSentry,
  readSentrySettings,
  sentryExtension,
  SENTRY_TOOLS,
  UNDECIDED,
  type SentrySettings,
} from '../src/sentry-extension';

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

type Handler = (event: { toolName: string; input: unknown }, ctx: unknown) => Promise<unknown>;

function register(factory: ReturnType<typeof sentryExtension>): Handler | undefined {
  let handler: Handler | undefined;
  const pi = {
    on: (event: string, h: Handler) => {
      if (event === 'tool_call') handler = h;
    },
  };
  (factory as (pi: unknown) => void)(pi);
  return handler;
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
    expect(register(sentryExtension({ cwd: '/workspace', settings: null }))).toBeUndefined();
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

  it('does not ask about a tool it does not decide', async () => {
    const service = await fakeService(json(200, { decision: 'deny', reason: 'no' }));
    const handler = register(
      sentryExtension({ cwd: '/workspace', settings: settings(service.url) }),
    );
    expect(SENTRY_TOOLS.has('bash')).toBe(false);
    expect(await handler!({ toolName: 'bash', input: { command: 'ls' } }, ctx)).toEqual({});
    expect(service.seen).toEqual([]);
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
