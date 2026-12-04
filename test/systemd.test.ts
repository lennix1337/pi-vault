import assert from 'node:assert/strict';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { resolveState } from '../src/state.ts';
import { parseVaultFile } from '../src/store.ts';
import { runVault } from '../src/vault-run.ts';

function reference(credential: string) {
  return parseVaultFile(JSON.stringify({ version: 1, secrets: { IMAGE_KEY: { source: 'systemd', credential } } }));
}

test('systemd reference rejects paths; no credential directory means unavailable', async () => {
  for (const id of ['../outside', '/absolute', 'inner/path', '..', 'a\\b']) {
    assert.throws(() => reference(id), /not a valid/);
  }
  const state = await resolveState(reference('image_key'), {});
  assert.equal(state.unavailable.get('IMAGE_KEY'), 'missing');
  assert.deepEqual(state.values, []);
});

test('a systemd credential is injected by name and masked; unsafe entries are refused', { skip: process.platform !== 'linux' }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'pi-vault-systemd-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const value = ['TEST', 'CREDENTIAL', '001'].join('-');
  await writeFile(join(dir, 'image_key'), value, { mode: 0o400 });
  await writeFile(join(dir, 'oversized'), Buffer.alloc(4097, 65), { mode: 0o400 });
  await writeFile(join(dir, 'shared'), value, { mode: 0o644 });
  await writeFile(join(dir, 'binary'), `${value}\0`, { mode: 0o400 });
  await symlink(join(dir, 'image_key'), join(dir, 'alias'));
  const env = { CREDENTIALS_DIRECTORY: dir };
  const state = await resolveState(reference('image_key'), env);
  assert.deepEqual(state.entries, [{ name: 'IMAGE_KEY', source: 'systemd' }]);
  const report = await runVault({ command: 'printf %s "{{secret:IMAGE_KEY}}"' }, { cwd: dir, state });
  assert.equal(report.status, 'ok');
  assert.equal(report.stdout, '[REDACTED:IMAGE_KEY]');
  for (const id of ['alias', 'oversized', 'shared', 'binary']) {
    const refused = await resolveState(reference(id), env);
    assert.equal(refused.unavailable.get('IMAGE_KEY'), 'unavailable');
    assert.deepEqual(refused.values, []);
  }
});
