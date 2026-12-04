import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { SYSTEMD_CREDENTIAL } from './store.ts';

const MAX_BYTES = 4096;

type CredentialResult = { readonly value: string } | { readonly code: 'missing' | 'unsupported' | 'unavailable' };

export async function readSystemdCredential(directory: string | undefined, id: string): Promise<CredentialResult> {
  if (!directory) return { code: 'missing' };
  if (process.platform !== 'linux') return { code: 'unsupported' };
  if (!isAbsolute(directory) || !SYSTEMD_CREDENTIAL.test(id)) return { code: 'unavailable' };

  try {
    // O_NONBLOCK avoids waiting on a FIFO before fstat can reject it.
    const file = await open(join(directory, id), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      if (!info.isFile() || (info.mode & 0o077) !== 0 || info.size > MAX_BYTES) return { code: 'unavailable' };
      const bytes = Buffer.alloc(MAX_BYTES + 1);
      const { bytesRead } = await file.read(bytes);
      if (bytesRead !== info.size || bytesRead > MAX_BYTES) return { code: 'unavailable' };
      const value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, bytesRead));
      if (value.includes('\0')) return { code: 'unavailable' };
      return { value };
    } finally {
      await file.close();
    }
  } catch (error) {
    return { code: (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'missing' : 'unavailable' };
  }
}
