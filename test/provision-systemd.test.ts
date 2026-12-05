import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import test, { type TestContext } from 'node:test';
import { provisionCredential } from '../src/provision-systemd.ts';

const id = 'image_api_key';
const value = ['fake', 'image', 'credential'].join('-');
const sealed = Buffer.from('fixture-encrypted-envelope');

async function fixture(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'pi-vault-provision-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return join(directory, 'image.cred');
}

test('provisions and rotates a protected credential without storing the input', { skip: process.platform !== 'linux' }, async t => {
  const output = await fixture(t);
  const encrypt = async (name: string, input: Buffer): Promise<Buffer> => {
    assert.equal(name, id);
    assert.equal(input.toString(), value);
    return sealed;
  };
  const input = () => Readable.from([Buffer.from(value.slice(0, 4)), Buffer.from(`${value.slice(4)}\n`)]);
  await provisionCredential(id, output, input(), encrypt);
  assert.deepEqual(await readFile(output), sealed);
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  await provisionCredential(id, output, input(), async () => Buffer.from('rotated'));
  assert.equal(await readFile(output, 'utf8'), 'rotated');
});

test('rejects invalid or incomplete input and retains the previous encrypted credential', { skip: process.platform !== 'linux' }, async t => {
  const output = await fixture(t);
  await provisionCredential(id, output, Readable.from([Buffer.from(`${value}\n`)]), async () => sealed);
  for (const frame of [value, `${value}\nextra`, 'short\n', '\u20ac\u20ac\u20ac\n', `${value}\0\n`, `${'x'.repeat(4097)}\n`, Buffer.from([0xff, ...Buffer.from(`${value}\n`)])]) {
    await assert.rejects(provisionCredential(id, output, Readable.from([Buffer.from(frame)]), async () => sealed), /invalid credential input/);
  }
  await assert.rejects(provisionCredential('../escape', output, Readable.from([]), async () => sealed), /invalid provisioning target/);
  await assert.rejects(provisionCredential(id, output, Readable.from([Buffer.from(`${value}\n`)]), async () => {
    throw new Error(value);
  }), error => String(error) === 'Error: credential encryption failed');
  assert.deepEqual(await readFile(output), sealed);
});

test('counts a leading BOM like the vault reader does', { skip: process.platform !== 'linux' }, async t => {
  const output = await fixture(t);
  await provisionCredential(id, output, Readable.from([Buffer.from('\uFEFFabcdefg\n')]), async () => sealed);
  assert.deepEqual(await readFile(output), sealed);
});
