import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  fauxAssistantMessage,
  fauxToolCall,
  registerFauxProvider,
  type Context,
} from '@earendil-works/pi-ai';
import {
  AuthStorage,
  createAgentSession,
  DefaultResourceLoader,
  ModelRegistry,
  SessionManager,
  SettingsManager,
  type ExtensionAPI,
  type ExtensionFactory,
} from '@earendil-works/pi-coding-agent';
import {
  ASKED_NOTE,
  askSentry,
  sendAnswer,
  sentryExtension,
  type SentrySettings,
} from '../src/sentry-extension';
import {
  GateDecisionError,
  pendingSentryGate,
  planSentryGate,
  SentryAnswerError,
  SentryGateCapture,
  sentryGateRequest,
} from '../src/sentry-gate';
import { computeGateState, GATE_DECISION_ENTRY_TYPE, GATE_REQUEST_ENTRY_TYPE } from '../src/gate';
import { terminalFrame } from '../src/turn-stream';

// Sentry's ask at Moca's approval gate (aiac-intent #262). The policy service is faked at its HTTP boundary.

type Seen = { method?: string; url?: string; body: unknown };
const servers: Server[] = [];
const cleanups: Array<() => void> = [];

async function fakeService(
  reply: (seen: Seen) => { status: number; body: unknown },
): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let data = '';
    req.on('data', (chunk) => (data += chunk));
    req.on('end', () => {
      const entry: Seen = {
        method: req.method,
        url: req.url,
        body: data ? JSON.parse(data) : undefined,
      };
      seen.push(entry);
      const { status, body } = reply(entry);
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, seen };
}

afterEach(async () => {
  for (const c of cleanups.splice(0)) c();
  for (const s of servers.splice(0)) {
    s.closeAllConnections();
    await new Promise<void>((resolve) => s.close(() => resolve()));
  }
});

// timing: a limit that never fires in these tests.
const settings = (url: string): SentrySettings => ({ url, token: 'tok', timeoutMs: 3_600_000 });

const SCRIPT = 'python3 tools/prepare.py';
const REASON =
  'Sentry: the part `python3 tools/prepare.py` of this bash is an interpreter, so the user decides on it.';

/** The service: an ask for the script, an allow for anything else, and 200 for an answer. */
function service(seen: Seen): { status: number; body: unknown } {
  if (seen.url?.endsWith('/answers')) return { status: 200, body: { recorded: true } };
  if (seen.url === '/v1/turns') return { status: 202, body: { intent_version: 1 } };
  const body = seen.body as { input: { command?: string }; tool_call_id?: string; asks?: boolean };
  if (body.input.command === SCRIPT && body.asks) {
    return { status: 200, body: { decision: 'ask', reason: REASON, ask_id: body.tool_call_id } };
  }
  if (body.input.command === SCRIPT)
    return { status: 200, body: { decision: 'deny', reason: REASON } };
  return { status: 200, body: { decision: 'allow', reason: 'ok' } };
}

/** A session's entries, as the gate helpers read them, with a gate-request entry appended like the sink does. */
function entries() {
  const list: unknown[] = [];
  return {
    list,
    getEntries: () => list,
    appendCustomEntry: (customType: string, data?: unknown) => {
      list.push({ type: 'custom', customType, data });
      return String(list.length);
    },
  };
}

describe('askSentry with a gate', () => {
  it('sends asks: true and reads an ask with its id', async () => {
    const svc = await fakeService(service);
    const decision = await askSentry(settings(svc.url), {
      sessionId: 's1',
      tool: 'bash',
      toolCallId: 'call-1',
      input: { command: SCRIPT },
      cwd: '/workspace',
      asks: true,
    });
    expect(decision).toEqual({ ask: { askId: 'call-1', reason: REASON } });
    expect((svc.seen[0]!.body as { asks?: boolean }).asks).toBe(true);
  });

  it('without a gate sends no asks, and an ask from the service is refused (fails closed)', async () => {
    const svc = await fakeService(() => ({
      status: 200,
      body: { decision: 'ask', reason: REASON, ask_id: 'call-1' },
    }));
    const decision = await askSentry(settings(svc.url), {
      sessionId: 's1',
      tool: 'bash',
      toolCallId: 'call-1',
      input: { command: SCRIPT },
      cwd: '/workspace',
    });
    expect('block' in decision).toBe(true);
    expect((svc.seen[0]!.body as { asks?: boolean }).asks).toBeUndefined();
  });
});

describe('the extension at an ask', () => {
  function handlers(factory: ExtensionFactory) {
    const registered = new Map<string, (event: unknown, ctx: unknown) => Promise<unknown>>();
    (factory as (pi: unknown) => void)({ on: (e: string, h: never) => registered.set(e, h) });
    return registered;
  }

  it('blocks the call, opens the gate, and aborts once the call has ended', async () => {
    const svc = await fakeService(service);
    const capture = new SentryGateCapture();
    const sink = entries();
    const on = handlers(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(svc.url),
        gate: { capture, sink, nextGateId: 2 },
      }),
    );
    let aborted = 0;
    const ctx = { sessionManager: { getSessionId: () => 's1' }, abort: () => aborted++ };
    const result = await on.get('tool_call')!(
      { toolName: 'bash', toolCallId: 'call-1', input: { command: SCRIPT } },
      ctx,
    );
    expect(result).toEqual({ block: true, reason: `${REASON} ${ASKED_NOTE}` });
    expect(capture.gate).toMatchObject({
      gateId: 2,
      askId: 'call-1',
      reason: REASON,
      source: 'sentry',
    });
    expect(sink.list).toEqual([
      { type: 'custom', customType: GATE_REQUEST_ENTRY_TYPE, data: capture.gate },
    ]);
    expect(aborted).toBe(0); // Not in the hook: the call's result must keep Sentry's reason.
    await on.get('tool_execution_end')!({ toolCallId: 'other' }, ctx);
    expect(aborted).toBe(0);
    await on.get('tool_execution_end')!({ toolCallId: 'call-1' }, ctx);
    expect(aborted).toBe(1);
  });

  it('blocks a second ask of the turn, with no second gate', async () => {
    const svc = await fakeService(service);
    const capture = new SentryGateCapture();
    const sink = entries();
    const on = handlers(
      sentryExtension({
        cwd: '/workspace',
        settings: settings(svc.url),
        gate: { capture, sink, nextGateId: 0 },
      }),
    );
    const ctx = { sessionManager: { getSessionId: () => 's1' }, abort: () => {} };
    await on.get('tool_call')!(
      { toolName: 'bash', toolCallId: 'c1', input: { command: SCRIPT } },
      ctx,
    );
    const second = await on.get('tool_call')!(
      { toolName: 'bash', toolCallId: 'c2', input: { command: SCRIPT } },
      ctx,
    );
    expect(second).toMatchObject({ block: true });
    expect(sink.list).toHaveLength(1);
    expect(capture.gate?.askId).toBe('c1');
  });

  it("does not send Moca's continuation to the service as a user turn", async () => {
    const svc = await fakeService(service);
    const on = handlers(
      sentryExtension({ cwd: '/workspace', settings: settings(svc.url), sendPrompt: false }),
    );
    await on.get('before_agent_start')!(
      { prompt: 'The user denied …' },
      { sessionManager: { getSessionId: () => 's1' } },
    );
    expect(svc.seen).toEqual([]);
  });
});

describe('planSentryGate', () => {
  const gate = sentryGateRequest(
    0,
    { askId: 'call-1', reason: REASON },
    {
      tool: 'bash',
      input: { command: SCRIPT },
    },
  );

  function opened() {
    const sink = entries();
    sink.appendCustomEntry(GATE_REQUEST_ENTRY_TYPE, gate);
    return sink;
  }

  it('holds a session whose Sentry gate is open: nothing runs', async () => {
    const plan = await planSentryGate(opened(), { prompt: 'go on' }, async () => {
      throw new Error('no answer was given');
    });
    expect(plan).toEqual({ kind: 'paused', gate });
  });

  it("sends a reject to the service as a deny, closes the gate, and continues with Moca's prompt", async () => {
    const svc = await fakeService(service);
    const sink = opened();
    const plan = await planSentryGate(
      sink,
      { decision: { gateId: 0, action: 'reject', feedback: 'not that script' } },
      (askId, decision) => sendAnswer(settings(svc.url), { sessionId: 's/1', askId, decision }),
    );
    expect(svc.seen).toEqual([
      {
        method: 'POST',
        url: '/v1/sessions/s%2F1/answers',
        body: { ask_id: 'call-1', decision: 'deny' },
      },
    ]);
    expect(sink.list.at(-1)).toEqual({
      type: 'custom',
      customType: GATE_DECISION_ENTRY_TYPE,
      data: { gateId: 0, action: 'reject', feedback: 'not that script' },
    });
    expect(computeGateState(sink.list).pendingGate).toBeNull();
    expect(plan).toMatchObject({ kind: 'run', userPrompt: false });
    const prompt = (plan as { prompt: string }).prompt;
    expect(prompt).toContain(`denied the call that Sentry asked about: run \`${SCRIPT}\``);
    expect(prompt).toContain('not that script');
  });

  it("sends an approve as an allow, and runs the user's own words when there are some", async () => {
    const answers: string[] = [];
    const plan = await planSentryGate(
      opened(),
      { prompt: 'yes, run it', decision: { gateId: 0, action: 'approve' } },
      async (_id, decision) => void answers.push(decision),
    );
    expect(answers).toEqual(['allow']);
    expect(plan).toEqual({ kind: 'run', prompt: 'yes, run it', userPrompt: true });
  });

  it('closes the gate on an abort without telling the service: no rule is written', async () => {
    const answers: string[] = [];
    const sink = opened();
    const plan = await planSentryGate(
      sink,
      { decision: { gateId: 0, action: 'abort' } },
      async (_id, decision) => void answers.push(decision),
    );
    expect(answers).toEqual([]);
    expect(computeGateState(sink.list).pendingGate).toBeNull();
    expect(plan).toMatchObject({ kind: 'run', userPrompt: false });
    expect((plan as { prompt: string }).prompt).toContain('gave no answer');
    expect((plan as { prompt: string }).prompt).toContain('It stays refused');
  });

  it('keeps the gate open when the service does not take the answer', async () => {
    const svc = await fakeService(() => ({ status: 500, body: {} }));
    const sink = opened();
    await expect(
      planSentryGate(sink, { decision: { gateId: 0, action: 'reject' } }, (askId, decision) =>
        sendAnswer(settings(svc.url), { sessionId: 's1', askId, decision }),
      ),
    ).rejects.toBeInstanceOf(SentryAnswerError);
    expect(pendingSentryGate(sink.list)).toEqual(gate);
  });

  it('refuses a decision for another gate, or for no gate', async () => {
    const none = async () => {};
    await expect(
      planSentryGate(opened(), { decision: { gateId: 1, action: 'reject' } }, none),
    ).rejects.toBeInstanceOf(GateDecisionError);
    await expect(
      planSentryGate(entries(), { prompt: 'x', decision: { gateId: 0, action: 'reject' } }, none),
    ).rejects.toBeInstanceOf(GateDecisionError);
  });

  it("does not hold a session at a leaf's gate", async () => {
    const sink = entries();
    sink.appendCustomEntry(GATE_REQUEST_ENTRY_TYPE, {
      gateId: 0,
      summary: 's',
      proposed_action: 'p',
    });
    expect(await planSentryGate(sink, { prompt: 'go' }, async () => {})).toEqual({
      kind: 'run',
      prompt: 'go',
      userPrompt: true,
    });
  });
});

describe('the terminal frame of a paused turn', () => {
  it('is done, with the gate', () => {
    const gate = sentryGateRequest(
      0,
      { askId: 'c', reason: REASON },
      { tool: 'bash', input: { command: SCRIPT } },
    );
    expect(terminalFrame({ sessionId: 's', response: '', stopReason: 'paused', gate })).toEqual({
      type: 'done',
      sessionId: 's',
      stopReason: 'paused',
      gate,
    });
  });
});

describe('an ask through real Pi', () => {
  // A bash tool that records what it ran, so the test sees that the asked call never ran.
  function bashTool(ran: string[]): ExtensionFactory {
    return (pi: ExtensionAPI) => {
      pi.registerTool({
        name: 'bash',
        label: 'bash',
        description: 'Run a command',
        parameters: {
          type: 'object',
          properties: { command: { type: 'string' } },
          required: ['command'],
        },
        async execute(_id: string, args: unknown) {
          ran.push((args as { command: string }).command);
          return { content: [{ type: 'text', text: 'done' }] };
        },
      } as never);
    };
  }

  it('stops the turn at the gate: the call does not run, its result keeps the reason, nothing the model says next lands', async () => {
    const svc = await fakeService(service);
    const dir = mkdtempSync(join(tmpdir(), 'sentry-gate-'));
    const faux = registerFauxProvider();
    cleanups.push(() => {
      faux.unregister();
      rmSync(dir, { recursive: true, force: true });
    });
    const model = faux.getModel();
    const authStorage = AuthStorage.inMemory();
    authStorage.setRuntimeApiKey(model.provider, 'faux-key');
    const modelRegistry = ModelRegistry.inMemory(authStorage);
    modelRegistry.registerProvider(model.provider, {
      baseUrl: model.baseUrl,
      apiKey: 'faux-key',
      api: faux.api,
      models: faux.models.map((m) => ({
        id: m.id,
        name: m.name,
        api: m.api,
        reasoning: m.reasoning,
        input: m.input,
        cost: m.cost,
        contextWindow: m.contextWindow,
        maxTokens: m.maxTokens,
        baseUrl: m.baseUrl,
      })),
    });
    const sessionManager = SessionManager.inMemory();
    const capture = new SentryGateCapture();
    const ran: string[] = [];
    const settingsManager = SettingsManager.inMemory();
    const resourceLoader = new DefaultResourceLoader({
      cwd: dir,
      agentDir: dir,
      settingsManager,
      extensionFactories: [
        bashTool(ran),
        sentryExtension({
          cwd: '/workspace',
          settings: settings(svc.url),
          gate: { capture, sink: sessionManager, nextGateId: 0 },
        }),
      ],
      noExtensions: true,
      noContextFiles: true,
      noSkills: true,
      noPromptTemplates: true,
      noThemes: true,
    });
    await resourceLoader.reload();
    const { session } = await createAgentSession({
      cwd: dir,
      agentDir: dir,
      authStorage,
      modelRegistry,
      model,
      resourceLoader,
      sessionManager,
      settingsManager,
      tools: ['bash'], // The test's bash only: no built-in tool runs here.
    });
    const sent: Context[] = [];
    faux.setResponses([
      (context) => {
        sent.push(context);
        return fauxAssistantMessage(
          [
            fauxToolCall('bash', { command: 'pytest -q' }),
            fauxToolCall('bash', { command: SCRIPT }, { id: 'call-9' }),
          ],
          { stopReason: 'toolUse' },
        );
      },
      (context) => {
        sent.push(context);
        return fauxAssistantMessage('the agent went on');
      },
    ]);

    await session.prompt('fix the failing test');

    // The run ended at the gate: the next model response was aborted (faux runs its script step before it checks the
    // signal, so `sent` has the second context), and nothing the model would say next reached the session.
    const last = session.state.messages.at(-1) as { role: string; stopReason?: string };
    expect(last).toMatchObject({ role: 'assistant', stopReason: 'aborted' });
    expect(JSON.stringify(session.state.messages)).not.toContain('the agent went on');
    expect(sent.length).toBeGreaterThan(0);
    expect(capture.gate).toMatchObject({
      gateId: 0,
      askId: 'call-9',
      proposed_action: `run \`${SCRIPT}\``,
    });
    expect(ran).toEqual(['pytest -q']); // The allowed call ran in the test's bash; the asked one did not.
    const gates = sessionManager.getEntries().filter((e) => e.type === 'custom') as Array<{
      customType: string;
      data: unknown;
    }>;
    expect(gates.map((e) => e.customType)).toEqual([GATE_REQUEST_ENTRY_TYPE]);
    expect(pendingSentryGate(sessionManager.getEntries())).toEqual(capture.gate);
    const results = session.state.messages.filter((m) => m.role === 'toolResult') as Array<{
      toolCallId: string;
      content: Array<{ text?: string }>;
    }>;
    const asked = results.find((r) => r.toolCallId === 'call-9');
    expect(asked?.content[0]?.text).toBe(`${REASON} ${ASKED_NOTE}`);
  });
});
