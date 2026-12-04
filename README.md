# pi-vault

[![npm](https://img.shields.io/npm/v/@lennix1337/pi-vault)](https://www.npmjs.com/package/@lennix1337/pi-vault)
[![check](https://github.com/lennix1337/pi-vault/actions/workflows/check.yml/badge.svg)](https://github.com/lennix1337/pi-vault/actions/workflows/check.yml)
[![license](https://img.shields.io/npm/l/@lennix1337/pi-vault)](LICENSE)

Install: `pi install npm:@lennix1337/pi-vault`

Use credentials without the model seeing them. The vault keeps secret values where Windows protects them, and gives the model only their names. A command that needs a secret receives it in its environment for that one run; the output comes back with every occurrence of the value masked.

Status: in daily use in the author's Pi (loaded from a local checkout); published on npm as `@lennix1337/pi-vault`. Built after a Stripe live key reached the model's context.

## What the model gets

| Tool | Does |
|---|---|
| `vault_list` | Lists secret names, where each is kept and whether it resolves. Never returns a value. |
| `vault_run` | Runs one shell command with named secrets injected as environment variables of that command. `{{secret:NAME}}` becomes `${NAME}`. The output is masked before it is returned. |

Hooks, for every Pi session that loads the package:

- `tool_call`: refuses any tool call whose arguments contain a stored value (raw, base64, or base64 inside a larger payload such as a Basic authorization header) or a token shape. Bash and PowerShell commands lose the environment variables that carry vault values, so the model's own commands cannot print them.
- `tool_result`: masks stored values, in the same forms, and token shapes in the text and details of every tool result, including `read` and bash output.

Masked token shapes: `sk_live_`, `rk_live_`, `whsec_`, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack `xox*`, AWS `AKIA`/`ASIA` keys, Google `AIza` keys, JWTs, and PEM private key blocks.

## Where values live

`vault.json` (default `%USERPROFILE%\.pi-vault\vault.json`, or `PI_VAULT_DIR`) maps each secret name to a reference. It never holds a plaintext value.

| Source | Reference | Value kept in |
|---|---|---|
| `dpapi` (Windows) | hex blob | encrypted by DPAPI for the current Windows user |
| `credman` (Windows) | Credential Manager target `pi-vault:NAME` | Windows Credential Manager, generic credential |
| `env` (any OS) | name of an environment variable of the Pi process | that variable |
| `systemd` (Linux) | credential ID | the service's systemd credential directory |

Values are decrypted in memory when Pi starts and again when `vault.json` changes on disk. Nothing writes them anywhere else.

## Operator: add a secret

Run this in your own terminal, not in a Pi session. The model cannot run it: it needs an interactive terminal and reads the value with no echo.

```
cd C:\projetos\pi-vault
npm install                       # once
npm run vault -- add STRIPE_KEY                       # Windows: DPAPI (default)
npm run vault -- add GITHUB_TOKEN --source credman    # Windows: Credential Manager
npm run vault -- link STRIPE_LEGACY --env STRIPE_LEGACY_KEY   # value stays in an environment variable
npm run vault -- check            # shows ready or unavailable, never values
npm run vault -- list             # names and sources
npm run vault -- remove NAME      # forgets NAME (deletes a Credential Manager entry)
```

- The value is typed at a hidden prompt. It is never accepted from arguments, pipes, files or the model. The value must be at least 8 characters.
- `add` refuses an existing name unless you pass `--replace`.
- A Credential Manager value is limited to 2048 bytes.
- Rotate a key at its provider after any exposure, and then run `add ... --replace`.

## Linux services: link a managed credential

Provision a service-specific credential through your secret manager and systemd `LoadCredentialEncrypted=`. Use a dedicated service account with no unrelated shell sessions. The service configuration and `vault.json` contain identifiers, not the value.

```
npm run vault -- link IMAGE_API_KEY --systemd image_api_key
```

Register the reference in the same vault directory used by the service. `vault check IMAGE_API_KEY` reports readiness when run inside the provisioned service context. The vault accepts a private regular file of up to 4096 bytes with UTF-8 text and no NUL bytes. It rejects broad access. For root-owned credentials delivered by a system unit, it accepts the read-only ACL that grants access only to the service UID and root. This check requires `/usr/bin/python3`; if the ACL cannot be verified, the vault refuses the credential. It accepts IDs of up to 128 ASCII characters: letters, digits, `_`, `.`, `+` and `-`, starting with a letter, digit or `_`. Store the exact value without a trailing newline. Restart the service after rotation so systemd and Pi read the new value.

A command running as the service account can read its credential files directly; this is not isolation from arbitrary shell execution as that account. Keep production credentials out of a general-purpose agent service. Use a scoped test credential or a separate service that exposes only the approved operation.

### Automated provisioning to an isolated Linux service

`node /opt/pi-vault/src/provision-systemd.ts image_api_key /etc/credstore.encrypted/image_api_key` is a receiver for a trusted provisioning job, not a Pi tool. It takes one UTF-8 value followed by a single LF on stdin, encrypts it with the destination host's systemd key, and atomically replaces the encrypted file. Invalid inputs and encryption failures leave the previous file intact. It emits only status, never the input or the encryption tool's diagnostics.

- Install the receiver and its dependencies under an administrator-owned path. Allow only the provisioning identity to run the fixed command with access to the systemd host key. Fix the credential ID and output path in the administrator's configuration; keep the output directory private and outside the agent's write access.
- Have the secret manager or a source-host job deliver the value directly over an authenticated encrypted channel. For SSH, pin the destination host key, use a dedicated client key, and restrict that key on the receiver to the exact command: no shell, PTY, forwarding, or caller-supplied arguments. Bound the session duration. Do not pipe through Pi, record session input, or enable shell tracing.
- Load the encrypted file with `LoadCredentialEncrypted=image_api_key:/etc/credstore.encrypted/image_api_key` on the isolated consumer service. Restart that consumer only after a successful rotation. Do not attach the credential to the general Pi service. The agent may invoke the consumer's approved operation, not read the credential or call an arbitrary command under the consumer's account.

## The model's view of a run

```
vault_run  command: curl -s -u "{{secret:STRIPE_KEY}}:" https://api.stripe.com/v1/balance
result     {"status":"ok","exitCode":0,"injected":["STRIPE_KEY"],"stdout":"...[REDACTED:STRIPE_KEY]...", ...}
```

A command that contains a value, or a token shape, is refused with the name of what was found, never the value. Output is masked in full before it is cut to the display window.

## Design notes

- Values are passed to the child only through its environment. Other vault values are removed from the child environment, so a command sees only the secrets it was granted.
- Windows decryption runs in one Windows PowerShell process per start or change. The script exchanges values as base64, so no console code page can corrupt a secret, and no value appears on a command line. DPAPI uses `System.Security.Cryptography.ProtectedData`, not the SecureString cmdlets (those fail to auto-load on some systems).
- Shell: the same resolution as Pi's bash tool (`getShellConfig` from `@earendil-works/pi-coding-agent`).
- A value shorter than 8 characters is never injected: masking it would hide ordinary text.
- If `vault.json` cannot be read, `vault_run` refuses to run and the shape-based masking still applies.

## Risks and limits

- **The command decides where a secret goes.** The vault keeps a value out of the model's context, not out of the command. A command the model writes can send `$STRIPE_KEY` to any host. Gate `vault_run` with an approval (OptChat effect approvals) and keep it out of unattended runs.
- **Masking is by value and by shape.** A stored value is masked raw, as base64, and as base64 inside a larger payload (`Authorization: Basic base64(user:value)`, the `auth` field of a Docker config). Inside a larger payload up to 2 base64 characters at the edges of the value stay visible: each also encodes a neighbouring byte, and together they show at most 4 bits of the first byte and 4 of the last. Not masked: base64 broken across lines (the `base64` command wraps at 76 characters, which splits a payload longer than 57 bytes), URL encoding, hex, a value split across lines, reversed text. A new token format is not masked until its shape is added.
- **Environment-sourced values** exist in the Pi process environment. The bash and PowerShell prefixes remove them from the model's commands, but a process started by Pi itself (an extension, a subagent) still inherits them.
- **Same-user malware can decrypt DPAPI and read Credential Manager.** Both protect against other Windows accounts and offline copies of `vault.json`, not against code running as you.
- **Plaintext is in memory** in the Pi process and in the child that was granted it.
- A tool call refused by the `tool_call` hook does not run. Whether Pi keeps a refused call's arguments in the session history was not verified. A value that reached Pi before this package was loaded is not removed from history.

## Tests

`npm run verify` (TypeScript, then `npm test`); `npm run mutations` removes each of ten guards (base64 masking alone and inside a larger payload, the minimum length of that inner stretch, stdout/stderr masking, placeholder grant, unknown name, carrier scrub, literal refusal, value-free listing) in a disposable copy and requires a test to fail. The Windows tests use real DPAPI and a temporary Credential Manager entry with a fake value, deleted afterwards; they are skipped elsewhere. Injection, redaction, refusal, timeout, abort and the CLI run against the real shell.

## Install

`pi install npm:@lennix1337/pi-vault`, `pi install git:github.com/lennix1337/pi-vault`, or add a checkout's path to `packages` in `~/.pi/agent/settings.json`, then reload Pi. A fresh session discovers the packaged `pi-vault` skill. A `v*` tag runs `.github/workflows/release.yml` (npm publish with provenance through trusted publishing).
