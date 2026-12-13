import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runShell } from '../src/process.ts';

const base = { cwd: tmpdir(), env: process.env, timeoutMs: 20000 };

test('a command that exits non-zero reports failed with its exit code and output', async () => {
  const result = await runShell({ ...base, command: 'echo out; echo err >&2; exit 3' });
  assert.equal(result.status, 'failed');
  assert.equal(result.exitCode, 3);
  assert.equal(result.stdout.toString().trim(), 'out');
  assert.equal(result.stderr.toString().trim(), 'err');
});

test('a command that exits zero reports ok', async () => {
  const result = await runShell({ ...base, command: 'echo fine' });
  assert.equal(result.status, 'ok');
  assert.equal(result.exitCode, 0);
});

test('a working directory that does not exist reports error, not a hang', async () => {
  const result = await runShell({ ...base, cwd: join(tmpdir(), 'pi-vault-no-such-dir-0f3a'), command: 'echo never' });
  assert.equal(result.status, 'error');
  assert.equal(result.exitCode, null);
  assert.equal(result.stdout.length, 0);
});
