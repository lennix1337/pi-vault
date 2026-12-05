import { spawnSync } from 'node:child_process';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { SYSTEMD_CREDENTIAL } from './store.ts';

const MAX_BYTES = 4096;

type CredentialResult = { readonly value: string } | { readonly code: 'missing' | 'unsupported' | 'unavailable' };

const CHECK_SERVICE_ACL = `
import os, struct, sys
uid = os.geteuid()
expected = struct.pack('<I' + 'HHI' * 5, 2,
    1, 4, 0xffffffff, 2, 4, uid, 4, 0, 0xffffffff,
    16, 4, 0xffffffff, 32, 0, 0xffffffff)
sys.exit(os.getxattr(0, 'system.posix_acl_access') != expected)
`;

function hasServiceReadAcl(fd: number): boolean {
  return spawnSync('/usr/bin/python3', ['-I', '-c', CHECK_SERVICE_ACL], {
    stdio: [fd, 'ignore', 'ignore'], timeout: 2000,
  }).status === 0;
}

export async function readSystemdCredential(directory: string | undefined, id: string): Promise<CredentialResult> {
  if (!directory) return { code: 'missing' };
  if (process.platform !== 'linux') return { code: 'unsupported' };
  if (!isAbsolute(directory) || !SYSTEMD_CREDENTIAL.test(id)) return { code: 'unavailable' };

  try {
    const file = await open(join(directory, id), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size > MAX_BYTES) return { code: 'unavailable' };
      if ((info.mode & 0o077) !== 0 && !(info.uid === 0 && (info.mode & 0o777) === 0o440 && hasServiceReadAcl(file.fd))) {
        return { code: 'unavailable' };
      }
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
