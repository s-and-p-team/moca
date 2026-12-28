import { describe, expect, it, vi } from 'vitest';
import type { ExecInPod } from '../src/transport.js';
import type { SandboxContext } from '../src/transport.js';
import { OUTPUT_TRUNCATED_MARKER } from '../src/transport.js';
import {
  createPodReadOps,
  createPodWriteOps,
  createPodEditOps,
  createPodBashOps,
  scopedExec,
  droppingExec,
  withTarget,
  createPodLsOps,
  createPodFindOps,
} from '../src/operations.js';

const cfg: SandboxContext = {
  podCwd: '/workspace',
  headCwd: '/head',
};

/** Build a fake ExecInPod that returns scripted results and records calls. */
function fakeExec(result: { stdout?: string; exitCode?: number | null; truncated?: boolean }) {
  const calls: Array<{ command: string; stdin?: string }> = [];
  const fn: ExecInPod = async (command, opts) => {
    calls.push({ command, stdin: opts?.stdin?.toString() });
    // `?? 0` would swallow a deliberate null (the truncation signal), so branch on undefined.
    const exitCode = result.exitCode === undefined ? 0 : result.exitCode;
    return {
      stdout: Buffer.from(result.stdout ?? ''),
      exitCode,
      truncated: result.truncated ?? false,
    };
  };
  return { fn, calls };
}

describe('read ops', () => {
  it('reads a file via cat with the mapped path', async () => {
    const { fn, calls } = fakeExec({ stdout: 'hello' });
    const ops = createPodReadOps(fn, cfg);
    const buf = await ops.readFile('/head/a.txt');
    expect(buf.toString()).toBe('hello');
    expect(calls[0].command).toBe("cat '/workspace/a.txt'");
  });

  it('readFile refuses a truncated read instead of returning partial bytes', async () => {
    // The seam signals a cap trip via truncated: true (spec §8). Pi's Edit tool writes
    // back whatever readFile returns, so returning these bytes would truncate the file
    // in the sandbox AND write "[output truncated]" into it.
    const { fn } = fakeExec({
      stdout: 'a'.repeat(64) + OUTPUT_TRUNCATED_MARKER,
      exitCode: null,
      truncated: true,
    });
    const ops = createPodReadOps(fn, cfg);
    await expect(ops.readFile('/head/big.txt')).rejects.toThrow(/output cap.*big\.txt/);
  });

  it('readFile rejects when the cat itself fails', async () => {
    const { fn } = fakeExec({ stdout: '', exitCode: 1 });
    const ops = createPodReadOps(fn, cfg);
    await expect(ops.readFile('/head/missing.txt')).rejects.toThrow(
      /Read failed in pod.*missing\.txt/,
    );
  });

  it('readFile names the cap and the file size, and suggests a range read', async () => {
    // pi-fork's read.ts:277 reads the WHOLE file before applying offset/limit, so a
    // capped file is unreachable through Read even with paging — the model needs to be
    // told to use bash instead, and how big the file is so it can pick a range.
    const calls: string[] = [];
    const fn: ExecInPod = async (command) => {
      calls.push(command);
      if (command.startsWith('stat'))
        return { stdout: Buffer.from('21000000\n'), exitCode: 0, truncated: false };
      return { stdout: Buffer.from('partial'), exitCode: null, truncated: true };
    };
    const ops = createPodReadOps(fn, cfg);
    // Capture once rather than re-invoking per assertion: each call would re-issue the
    // stat, and asserting three separate rejections of the same call is not possible.
    const err = (await ops.readFile('/head/big.json').catch((e) => e)) as Error;
    expect(err.message).toMatch(/exceeds the .* output cap/);
    expect(err.message).toMatch(/21000000/); // the size, so the model can pick a range
    expect(err.message).toMatch(/sed -n/); // the escape hatch
    expect(calls.some((c) => c.startsWith('stat -c %s'))).toBe(true);
  });

  it('readFile still reports a signalled cat distinctly from a cap trip', async () => {
    // truncated: false with a null code is 'no exit status, and NOT our cap'. Blaming
    // the cap here would send the model chasing a size limit that is not the problem.
    const { fn } = fakeExec({ stdout: '', exitCode: null, truncated: false });
    const ops = createPodReadOps(fn, cfg);
    const err = (await ops.readFile('/head/a.txt').catch((e) => e)) as Error;
    expect(err.message).toMatch(/no exit status/);
    expect(err.message).not.toMatch(/output cap/); // must not blame a size limit
  });

  it('readFile survives a stat that fails, omitting the size', async () => {
    const fn: ExecInPod = async (command) =>
      command.startsWith('stat')
        ? { stdout: Buffer.from(''), exitCode: 1, truncated: false }
        : { stdout: Buffer.from('partial'), exitCode: null, truncated: true };
    const ops = createPodReadOps(fn, cfg);
    await expect(ops.readFile('/head/big.json')).rejects.toThrow(/exceeds the .* output cap/);
  });

  it('access rejects when test -r exits non-zero', async () => {
    const { fn } = fakeExec({ exitCode: 1 });
    const ops = createPodReadOps(fn, cfg);
    await expect(ops.access('/head/a.txt')).rejects.toThrow();
  });

  it('detectImageMimeType returns the type for an image, null otherwise', async () => {
    const img = createPodReadOps(fakeExec({ stdout: 'image/png\n' }).fn, cfg);
    expect(await img.detectImageMimeType!('/head/x.png')).toBe('image/png');
    const txt = createPodReadOps(fakeExec({ stdout: 'text/plain\n' }).fn, cfg);
    expect(await txt.detectImageMimeType!('/head/x.txt')).toBeNull();
  });
});

describe('write ops', () => {
  it('writes via base64 -d on stdin', async () => {
    const { fn, calls } = fakeExec({});
    const ops = createPodWriteOps(fn, cfg);
    await ops.writeFile('/head/a.txt', 'hi');
    expect(calls[0].command).toBe("base64 -d > '/workspace/a.txt'");
    expect(calls[0].stdin).toBe(Buffer.from('hi').toString('base64'));
  });

  it('mkdir -p with the mapped dir', async () => {
    const { fn, calls } = fakeExec({});
    await createPodWriteOps(fn, cfg).mkdir('/head/sub');
    expect(calls[0].command).toBe("mkdir -p '/workspace/sub'");
  });
});

describe('edit ops', () => {
  it('access requires read AND write', async () => {
    const { fn, calls } = fakeExec({});
    await createPodEditOps(fn, cfg).access('/head/a.txt');
    expect(calls[0].command).toBe("test -r '/workspace/a.txt' && test -w '/workspace/a.txt'");
  });
});

describe('bash ops', () => {
  it('cds into the mapped cwd then runs the command, returning exitCode', async () => {
    const { fn, calls } = fakeExec({ exitCode: 0 });
    const ops = createPodBashOps(fn, cfg);
    const onData = vi.fn();
    const r = await ops.exec('echo hi', '/head', { onData });
    expect(calls[0].command).toBe("cd '/workspace' && echo hi");
    expect(r).toEqual({ exitCode: 0 });
  });

  it('injects only allowlisted env, as a per-invocation prefix', async () => {
    const { fn, calls } = fakeExec({ exitCode: 0 });
    const ops = createPodBashOps(fn, cfg);
    await ops.exec('echo $LANG', '/head', { onData: vi.fn(), env: { LANG: 'C.UTF-8' } });
    expect(calls[0].command).toBe("cd '/workspace' && env LANG='C.UTF-8' bash -c 'echo $LANG'");
  });

  it('never forwards a non-allowlisted variable, however it is named', async () => {
    const { fn, calls } = fakeExec({ exitCode: 0 });
    const ops = createPodBashOps(fn, cfg);
    await ops.exec('true', '/head', {
      onData: vi.fn(),
      env: {
        TZ: 'UTC',
        ANTHROPIC_API_KEY: 'sk-ant-planted', // notsecret
        SANDBOX_TOKEN: 'planted', // notsecret
        FOO: 'bar',
        'PATH=/evil; rm -rf /': 'y',
      },
    });
    expect(calls[0].command).toBe("cd '/workspace' && env TZ='UTC' bash -c 'true'");
    expect(calls[0].command).not.toContain('planted');
  });

  it('emits the M2 form (no prefix) when nothing allowlisted is present', async () => {
    const { fn, calls } = fakeExec({ exitCode: 0 });
    const ops = createPodBashOps(fn, cfg);
    await ops.exec('echo hi', '/head', { onData: vi.fn(), env: { HOME: '/root', USER: 'x' } });
    expect(calls[0].command).toBe("cd '/workspace' && echo hi");
  });

  it('reports a cap-truncated command as exit 137 rather than success', async () => {
    // Pi's bash tool treats a null exit code as non-failing
    // (pi-fork/.../tools/bash.ts:397: `exitCode !== 0 && exitCode !== null`), so
    // passing the seam's null through told the model a SIGKILLed flood had completed
    // normally (#181). 137 is 128+9, the conventional SIGKILL status — not a
    // fabricated code: the command really was killed by signal 9 at the cap. Pi then
    // throws with the streamed output tail attached, so the model gets both facts.
    const { fn } = fakeExec({ stdout: '', exitCode: null, truncated: true });
    const ops = createPodBashOps(fn, cfg);
    const r = await ops.exec('yes', '/head', { onData: () => {} });
    expect(r.exitCode).toBe(137);
  });

  it('passes a null exit code through untouched when it is NOT a cap trip', async () => {
    // truncated: false with a null code means "signalled, no status" — not our cap.
    // Mapping that to 137 too would invent a cause, so it stays null and Pi keeps
    // treating it as it does today.
    const { fn } = fakeExec({ stdout: '', exitCode: null, truncated: false });
    const ops = createPodBashOps(fn, cfg);
    const r = await ops.exec('something-signalled', '/head', { onData: () => {} });
    expect(r.exitCode).toBeNull();
  });

  it('passes a genuine non-zero exit code through unchanged', async () => {
    const { fn } = fakeExec({ stdout: '', exitCode: 3, truncated: false });
    const ops = createPodBashOps(fn, cfg);
    const r = await ops.exec('false', '/head', { onData: () => {} });
    expect(r.exitCode).toBe(3);
  });
});

describe('ls ops', () => {
  it('readdir splits lines and drops blanks', async () => {
    const { fn, calls } = fakeExec({ stdout: 'a.txt\nb\n\n' });
    const entries = await createPodLsOps(fn, cfg).readdir('/head');
    expect(entries).toEqual(['a.txt', 'b']);
    expect(calls[0].command).toBe("ls -1A '/workspace'");
  });

  it('stat reports directory vs file', async () => {
    const dir = await createPodLsOps(fakeExec({ stdout: 'DIR\n' }).fn, cfg).stat('/head/d');
    expect((await dir).isDirectory()).toBe(true);
    const file = await createPodLsOps(fakeExec({ stdout: 'FILE\n' }).fn, cfg).stat('/head/f');
    expect((await file).isDirectory()).toBe(false);
  });

  it('readdir refuses a truncated listing instead of returning a partial list with the marker as an entry', async () => {
    // A cap trip (e.g. a directory with ~200k entries) means what came back is not a
    // trustworthy directory listing — it may even contain OUTPUT_TRUNCATED_MARKER as a
    // bogus "entry".
    const { fn } = fakeExec({
      stdout: 'a.txt\nb.txt\n' + OUTPUT_TRUNCATED_MARKER,
      exitCode: null,
      truncated: true,
    });
    const ops = createPodLsOps(fn, cfg);
    await expect(ops.readdir('/head/big-dir')).rejects.toThrow(/output cap.*big-dir/);
  });
});

describe('find ops', () => {
  it('globs via rg --files, honouring the ignore list and stripping ./', async () => {
    const { fn, calls } = fakeExec({ stdout: 'src/a.ts\nb.ts\n' });
    const ops = createPodFindOps(fn, cfg);
    const results = await ops.glob('*.ts', '/head', {
      ignore: ['**/node_modules/**', '**/.git/**'],
      limit: 100,
    });
    expect(results).toEqual(['src/a.ts', 'b.ts']);
    expect(calls[0].command).toBe(
      "cd '/workspace' && rg --files --hidden -g '*.ts' " +
        "-g '!**/node_modules/**' -g '!**/.git/**' | head -n 100; " +
        'rc=${PIPESTATUS[0]}; [ "$rc" = 0 ] || [ "$rc" = 1 ] || [ "$rc" = 141 ] || exit "$rc"',
    );
  });

  it('emits no ignore globs when the ignore list is empty', async () => {
    const { fn, calls } = fakeExec({ stdout: '' });
    const ops = createPodFindOps(fn, cfg);
    await ops.glob('*.go', '/head', { ignore: [], limit: 50 });
    expect(calls[0].command).toBe(
      "cd '/workspace' && rg --files --hidden -g '*.go' | head -n 50; " +
        'rc=${PIPESTATUS[0]}; [ "$rc" = 0 ] || [ "$rc" = 1 ] || [ "$rc" = 141 ] || exit "$rc"',
    );
  });

  it('returns an empty result when ripgrep finds no matches', async () => {
    const { fn } = fakeExec({ stdout: '', exitCode: 1 });
    const ops = createPodFindOps(fn, cfg);
    await expect(ops.glob('*.go', '/head', { ignore: [], limit: 50 })).resolves.toEqual([]);
  });

  it('rejects a ripgrep failure instead of returning an empty result', async () => {
    const { fn } = fakeExec({ exitCode: 2 });
    const ops = createPodFindOps(fn, cfg);
    await expect(ops.glob('[', '/head', { ignore: [], limit: 50 })).rejects.toThrow(
      'glob failed in pod',
    );
  });

  it('glob refuses a truncated listing instead of returning a partial list with the marker as a path', async () => {
    // A cap trip means what came back is not a trustworthy file list — it may even
    // contain OUTPUT_TRUNCATED_MARKER as a bogus "path" entry.
    const { fn } = fakeExec({
      stdout: 'src/a.ts\nb.ts\n' + OUTPUT_TRUNCATED_MARKER,
      exitCode: null,
      truncated: true,
    });
    const ops = createPodFindOps(fn, cfg);
    await expect(ops.glob('*.ts', '/head', { ignore: [], limit: 5 })).rejects.toThrow(/output cap/);
  });

  it('glob rejects when rg itself fails (e.g. a bad pattern) instead of returning an empty list', async () => {
    const { fn } = fakeExec({ stdout: '', exitCode: 2 });
    const ops = createPodFindOps(fn, cfg);
    await expect(ops.glob('[', '/head', { ignore: [], limit: 100 })).rejects.toThrow(
      /glob failed in pod/,
    );
  });

  it('glob reports a cap trip distinctly from an rg failure', async () => {
    const { fn } = fakeExec({ stdout: 'a.ts\n', exitCode: null, truncated: true });
    const ops = createPodFindOps(fn, cfg);
    await expect(ops.glob('*.ts', '/head', { ignore: [], limit: 100 })).rejects.toThrow(
      /output cap/,
    );
  });

  it('exists uses test -e on the mapped path', async () => {
    const { fn, calls } = fakeExec({ exitCode: 0 });
    expect(await createPodFindOps(fn, cfg).exists('/head/x')).toBe(true);
    expect(calls[0].command).toBe("test -e '/workspace/x'");
  });
});

describe('bash ops scope (aiac-intent #248)', () => {
  it("sends the scope the authority gave the command, looked up by the model's command", async () => {
    const seen: Array<{ hide: string[] } | undefined> = [];
    const fn: ExecInPod = async (_command, opts) => {
      seen.push(opts?.scope);
      return { stdout: Buffer.from(''), exitCode: 0, truncated: false };
    };
    const asked: string[] = [];
    const ops = createPodBashOps(fn, cfg, (command) => {
      asked.push(command);
      return command === 'pytest -q' ? { scope: { hide: ['**/.env*'] } } : undefined;
    });
    await ops.exec('pytest -q', '/head', { onData: vi.fn() });
    await ops.exec('ls', '/head', { onData: vi.fn() });
    expect(asked).toEqual(['pytest -q', 'ls']);
    expect(seen).toEqual([{ hide: ['**/.env*'] }, undefined]);
  });

  it('sends no scope without a lookup, as before', async () => {
    const seen: unknown[] = [];
    const fn: ExecInPod = async (_command, opts) => {
      seen.push(opts && 'scope' in opts);
      return { stdout: Buffer.from(''), exitCode: 0, truncated: false };
    };
    await createPodBashOps(fn, cfg).exec('ls', '/head', { onData: vi.fn() });
    expect(seen).toEqual([false]);
  });
});

describe('bash ops grant (aiac-intent #281)', () => {
  it('sends the grant the authority gave the command beside its scope, and none when it gave none', async () => {
    const seen: Array<{ scope: unknown; grant: unknown }> = [];
    const fn: ExecInPod = async (_command, opts) => {
      seen.push({ scope: opts?.scope, grant: opts?.grant });
      return { stdout: Buffer.from(''), exitCode: 0, truncated: false };
    };
    const grant = [
      {
        credential: 'company-api',
        host: 'api.example.internal:443',
        pathPrefix: '/customers/acme/',
        methods: ['GET'],
      },
    ];
    const ops = createPodBashOps(fn, cfg, (command) =>
      command === 'curl a'
        ? { grant }
        : command === 'curl b'
          ? { scope: { hide: ['x'] }, grant: [] }
          : undefined,
    );
    await ops.exec('curl a', '/head', { onData: vi.fn() });
    await ops.exec('curl b', '/head', { onData: vi.fn() });
    expect(seen).toEqual([
      { scope: undefined, grant },
      { scope: { hide: ['x'] }, grant: undefined },
    ]);
  });
});

describe('file ops scope (aiac-intent #249)', () => {
  it("sends the latest write's scope with every Exec of a scoped exec, and the command's own opts", async () => {
    const seen: unknown[] = [];
    const fn: ExecInPod = async (_command, opts) => {
      seen.push(opts);
      return { stdout: Buffer.from(''), exitCode: 0, truncated: false };
    };
    let current: { hide: string[]; write?: string[] } | undefined = {
      hide: [],
      write: ['README.md'],
    };
    const exec = scopedExec(fn, () => current);
    // timing: a value passed through to the fake exec, never armed by anything.
    await exec('mkdir -p /ws', { timeout: 3600 });
    current = undefined;
    await exec('base64 -d > /ws/a', { stdin: Buffer.from('') });
    expect(seen).toEqual([
      { timeout: 3600, scope: { hide: [], write: ['README.md'] } },
      { stdin: Buffer.from('') },
    ]);
  });

  it("runs an edit's access test and read with no view, and only its write in the write's view (#250)", async () => {
    const seen: Array<{ command: string; scope?: unknown }> = [];
    const reply = { stdout: Buffer.from('x'), exitCode: 0, truncated: false };
    const ops = createPodEditOps(
      async (command, opts) => (seen.push({ command, scope: opts?.scope }), reply),
      cfg,
      () => ({ hide: [], write: ['**/*.txt'] }),
    );
    await ops.access('/head/a.txt');
    await ops.readFile('/head/a.txt');
    await ops.writeFile('/head/a.txt', 'y');
    expect(seen.map((s) => s.scope)).toEqual([
      undefined,
      undefined,
      { hide: [], write: ['**/*.txt', 'a.txt'] },
    ]);
    expect(seen[2].command).toBe("base64 -d > '/workspace/a.txt'");
  });

  // Act two of the filtering demo (aiac-intent #285): the task grants `customers/globex/*report*`, the folder is
  // not there yet. The write's folder used to be made in the view (and discarded with it), and the new file, which
  // only the wildcard names, would have been discarded too: "Write failed in pod".
  it("makes the write's folder with no view, and writes the file with itself named writable", async () => {
    const seen: Array<{ command: string; scope?: unknown }> = [];
    const reply = { stdout: Buffer.from(''), exitCode: 0, truncated: false };
    const ops = createPodWriteOps(
      async (command, opts) => (seen.push({ command, scope: opts?.scope }), reply),
      cfg,
      () => ({ hide: ['customers/acme/**'], write: ['customers/globex/*report*'] }),
    );
    await ops.mkdir('/head/customers/globex');
    await ops.writeFile('/head/customers/globex/compatibility_report.md', 'r');
    expect(seen).toEqual([
      { command: "mkdir -p '/workspace/customers/globex'", scope: undefined },
      {
        command: "base64 -d > '/workspace/customers/globex/compatibility_report.md'",
        scope: {
          hide: ['customers/acme/**'],
          write: ['customers/globex/*report*', 'customers/globex/compatibility_report.md'],
        },
      },
    ]);
  });

  it('names the sandbox path when a write fails', async () => {
    const ops = createPodWriteOps(
      async () => ({ stdout: Buffer.from(''), exitCode: 1, truncated: false }),
      cfg,
    );
    await expect(ops.writeFile('/head/customers/r.md', 'r')).rejects.toThrow(
      'Write failed in pod: /workspace/customers/r.md',
    );
  });

  it('adds the target only to a scope that lists paths, and only a workspace literal', () => {
    const listed = { hide: [], read: ['**'], write: ['docs/**'] };
    expect(withTarget(listed, '/workspace/a/b.md', '/workspace')).toEqual({
      ...listed,
      write: ['docs/**', 'a/b.md'],
    });
    expect(withTarget({ hide: [], read: ['**'] }, '/workspace/a.md', '/workspace').write).toEqual([
      'a.md',
    ]);
    const hideOnly = { hide: ['secret/**'] };
    expect(withTarget(hideOnly, '/workspace/a.md', '/workspace')).toBe(hideOnly);
    for (const outside of ['/etc/passwd', '/workspace', '/workspace/../etc/x', '/workspacex/a']) {
      expect(withTarget(listed, outside, '/workspace')).toBe(listed);
    }
    for (const pattern of [
      '/workspace/a*.md',
      '/workspace/a?.md',
      '/workspace/[a].md',
      '/workspace/a\\.md',
    ]) {
      expect(withTarget(listed, pattern, '/workspace')).toBe(listed);
    }
    expect(withTarget(listed, '/workspace/docs/../a/./b.md', '/workspace').write).toEqual([
      'docs/**',
      'a/b.md',
    ]);
  });

  it('is exec itself without a scope source, as before', () => {
    const fn: ExecInPod = async () => ({ stdout: Buffer.from(''), exitCode: 0, truncated: false });
    expect(scopedExec(fn)).toBe(fn);
  });
});

describe('the drop of a new task (aiac-intent #283)', () => {
  const reply = { stdout: Buffer.from(''), exitCode: 0, truncated: false };
  /** A one-slot box, as the harness's TaskDrops: take once; giveBack refills an empty slot. */
  const box = (drop?: string[]) => {
    let pending = drop;
    return {
      take: () => {
        const d = pending;
        if (!d) return undefined;
        pending = undefined;
        return { drop: d, giveBack: () => void (pending ??= d) };
      },
    };
  };

  it("puts the waiting drop on the next Exec only, beside the command's own opts", async () => {
    const seen: unknown[] = [];
    const exec = droppingExec(
      async (_command, opts) => (seen.push(opts), reply),
      box(['customers/acme/**']),
    );
    // timing: a value passed through to the fake exec, never armed by anything.
    await exec('ls', { timeout: 3600, scope: { hide: ['x'] } });
    await exec('ls');
    expect(seen).toEqual([
      { timeout: 3600, scope: { hide: ['x'] }, drop: ['customers/acme/**'] },
      undefined,
    ]);
  });

  it('gives the drop back when its Exec fails, so the next Exec carries it', async () => {
    const seen: unknown[] = [];
    let fail = true;
    const exec = droppingExec(
      async (_command, opts) => {
        seen.push(opts?.drop);
        if (fail) throw new Error('guest-agent: drop: remove customers/acme: EBUSY');
        return reply;
      },
      box(['customers/acme/**']),
    );
    await expect(exec('ls')).rejects.toThrow(/drop/);
    fail = false;
    await exec('ls');
    await exec('ls');
    expect(seen).toEqual([['customers/acme/**'], ['customers/acme/**'], undefined]);
  });

  it('is exec itself without a box, as before', () => {
    const fn: ExecInPod = async () => reply;
    expect(droppingExec(fn)).toBe(fn);
  });

  it('composes with a scoped exec: a write carries both its scope and the drop', async () => {
    const seen: unknown[] = [];
    const exec = scopedExec(
      droppingExec(async (_command, opts) => (seen.push(opts), reply), box(['customers/acme/**'])),
      () => ({ hide: [], write: ['report.md'] }),
    );
    await exec('base64 -d > /ws/report.md', {});
    expect(seen).toEqual([
      { scope: { hide: [], write: ['report.md'] }, drop: ['customers/acme/**'] },
    ]);
  });
});
