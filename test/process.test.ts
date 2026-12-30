import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runShell } from '../src/process.ts';

const base = { cwd: tmpdir(), env: process.env, timeoutMs: 20000 };

test('a working directory that does not exist reports error, not a hang', async () => {
  const result = await runShell({ ...base, cwd: join(tmpdir(), 'pi-vault-no-such-dir-0f3a'), command: 'echo never' });
  assert.equal(result.status, 'error');
  assert.equal(result.exitCode, null);
  assert.equal(result.stdout.length, 0);
});
