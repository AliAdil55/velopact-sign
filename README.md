# `@velopact/sign`

Zero-knowledge PDF e-signature SDK and CLI for [Velopact](https://velopact.com).
Encrypts every PDF and metadata payload on the caller's machine using AES-256-GCM before upload so Velopact servers receive ciphertext only.

## Install

```bash
npm install @velopact/sign
```

Or run the CLI directly without installing globally:

```bash
npx -y @velopact/sign send contract.pdf --signer "Jordan Lee <jordan@example.com>"
```

## Quick start (SDK)

```js
import { readFileSync } from 'node:fs'
import { createRoom } from '@velopact/sign'

const room = await createRoom({
  pdf: new Uint8Array(readFileSync('contract.pdf')),
  title: 'Services Agreement',
  senderName: 'Alex Rivera',
  signers: [{ name: 'Jordan Lee', email: 'jordan@example.com' }],
})

console.log(room.roomId)
console.log(room.nextStep)
```

## Functions

| Function | CLI equivalent | What it does |
|---|---|---|
| `createRoom()` | `velopact send` | Encrypts PDF + metadata locally, uploads ciphertext chunks, returns signing links and `nextStep` |
| `prepareHandoff()` | `velopact handoff` | Creates a single-use encrypted handoff draft for human review in browser |
| `getStatus()` | `velopact status` | Reads room progress (`signedCount`, `signerCount`, steps, roles, timestamps) |
| `downloadSigned()` | `velopact download` | Downloads and decrypts the signed PDF locally, verifying SHA-256, event chain, and Ed25519 seal |
| `downloadArchive()` | `velopact archive` | Downloads verified signed PDF plus audit manifest and event chain |
| `verifyFile()` / `verifyHash()` | `velopact verify` | Verifies a signed PDF's SHA-256 against the public verification record (file is never uploaded) |
| `voidRoom()` / `deleteRoom()` | `velopact void` / `delete` | Voids an open room or deletes encrypted blobs |

## What Velopact servers see vs. never see

- **Server receives:** AES-256-GCM ciphertext chunks, opaque SHA-256 hashes of auth tokens, signer step/role numbers, and timestamps.
- **Server never receives:** Plaintext PDFs, document titles, signer names or emails, or `#k=` encryption keys.
- **No automated sending or signing:** Neither the SDK nor the CLI signs on behalf of a signer or emails links automatically. Every creation call returns `nextStep` instructing the human or caller to deliver links directly.

## Limits

- Free without API key: up to 10 rooms/month per IP, 10 MB per PDF, up to 5 signers per room.
- With an account API key (`X-Velopact-Key: vp_live_...`): inherits your account's paid plan limits.
- Room keys created via the CLI are stored locally in `~/.velopact/rooms.json` with `0600` permissions.
