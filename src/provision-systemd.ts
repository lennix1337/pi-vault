import { spawnSync } from 'node:child_process';
import { mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
import { MIN_SECRET_LENGTH } from './redact.ts';
import { SYSTEMD_CREDENTIAL } from './store.ts';

const MAX_BYTES = 4096;

type Encrypt = (id: string, input: Buffer) => Buffer | Promise<Buffer>;

function sealWithHostKey(id: string, input: Buffer): Buffer {
  const result = spawnSync('/usr/bin/systemd-creds', ['encrypt', '--with-key=host', `--name=${id}`, '-', '-'], {
    input, stdio: ['pipe', 'pipe', 'ignore'], maxBuffer: 16384, timeout: 10000,
    env: { PATH: '/usr/bin:/bin' },
  });
  if (result.status !== 0 || !result.stdout?.length) throw new Error('credential encryption failed');
  return result.stdout;
}

async function readFrame(source: AsyncIterable<Buffer>, bytes: Buffer): Promise<Buffer> {
  let size = 0;
  try {
    for await (const chunk of source) {
      if (size + chunk.length > bytes.length) throw new Error();
      chunk.copy(bytes, size);
      size += chunk.length;
    }
    const value = bytes.subarray(0, size - 1);
    if (size < 2 || bytes[size - 1] !== 10 || value.includes(10) || value.includes(13) || value.includes(0)) throw new Error();
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(value);
    if (text.length < MIN_SECRET_LENGTH) throw new Error();
    return value;
  } catch {
    throw new Error('invalid credential input');
  }
}

export async function provisionCredential(id: string, output: string, source: AsyncIterable<Buffer>, encrypt: Encrypt = sealWithHostKey): Promise<void> {
  if (process.platform !== 'linux' || !SYSTEMD_CREDENTIAL.test(id) || !isAbsolute(output)) {
    throw new Error('invalid provisioning target');
  }
  const bytes = Buffer.alloc(MAX_BYTES + 1);
  let ciphertext: Buffer;
  try {
    const value = await readFrame(source, bytes);
    try {
      ciphertext = await encrypt(id, value);
    } catch {
      throw new Error('credential encryption failed');
    }
  } finally {
    bytes.fill(0);
  }
  const staging = await mkdtemp(`${dirname(output)}/.pi-vault-`);
  try {
    const file = `${staging}/sealed`;
    await writeFile(file, ciphertext, { mode: 0o600, flag: 'wx' });
    await rename(file, output);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [id, output] = process.argv.slice(2);
  try {
    if (process.argv.length !== 4 || process.stdin.isTTY) throw new Error();
    await provisionCredential(id, output, process.stdin);
    process.stdout.write('credential provisioned\n');
  } catch {
    process.stderr.write('credential provisioning failed\n');
    process.exitCode = 1;
  }
}
