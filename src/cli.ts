import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  createRoom,
  DEFAULT_BASE_URL,
  deleteRoom,
  downloadArchive,
  downloadSigned,
  getStatus,
  prepareHandoff,
  verifyFile,
  voidRoom,
  type SdkClientOptions,
} from './client'
import { VelopactError } from './errors'

export interface CliIo {
  stdout: (line: string) => void
  stderr: (line: string) => void
  fetch?: typeof globalThis.fetch
  storePath?: string
  env?: Record<string, string | undefined>
}

interface StoredCliRoom {
  roomId: string
  title: string
  manageLink: string
  statusToken: string
  signerLinks: Array<{ name: string; email?: string; link: string }>
  createdAt: string
}

function resolveStorePath(io: CliIo): string {
  if (io.storePath) return io.storePath
  const envPath = (io.env ?? process.env).VELOPACT_STORE_PATH
  if (envPath) return envPath
  return path.join(os.homedir(), '.velopact', 'rooms.json')
}

export function loadCliRooms(storePath: string): Record<string, StoredCliRoom> {
  if (!existsSync(storePath)) return {}
  try {
    const parsed = JSON.parse(readFileSync(storePath, 'utf8')) as Record<string, StoredCliRoom>
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

export function saveCliRoom(storePath: string, entry: StoredCliRoom): void {
  const dir = path.dirname(storePath)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const all = loadCliRooms(storePath)
  all[entry.roomId] = entry
  writeFileSync(storePath, JSON.stringify(all, null, 2), { mode: 0o600 })
  try {
    chmodSync(storePath, 0o600)
  } catch {
    // ignore on platforms without POSIX chmod
  }
}

function parseSignerSpec(raw: string): { name: string; email?: string } {
  const trimmed = raw.trim()
  const match = /^(.*?)<([^<>\s]+@[^<>\s]+)>$/.exec(trimmed)
  if (match) {
    const name = match[1].trim() || match[2].trim()
    return { name, email: match[2].trim() }
  }
  return { name: trimmed }
}

function resolveManageLink(target: string, storePath: string): string {
  if (/^https?:\/\//i.test(target) && target.includes('#')) {
    return target
  }
  const saved = loadCliRooms(storePath)[target]
  if (!saved?.manageLink) {
    throw new VelopactError(
      'not_found',
      `Room "${target}" not found in ${storePath}. Pass the full manage link instead.`,
      404,
    )
  }
  return saved.manageLink
}

function parseArgs(argv: string[]) {
  const positionals: string[] = []
  const flags: Record<string, string[]> = {}
  const bools = new Set<string>()

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--json' || arg === '--show-links' || arg === '--help' || arg === '-h' || arg === '--delete-record') {
      bools.add(arg)
      continue
    }
    if (arg.startsWith('--') || arg === '-o') {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) {
        bools.add(arg)
      } else {
        if (!flags[arg]) flags[arg] = []
        flags[arg].push(next)
        i += 1
      }
      continue
    }
    positionals.push(arg)
  }

  return { positionals, flags, bools }
}

const HELP_TEXT = `velopact - Zero-knowledge PDF e-signature CLI (@velopact/sign)

Usage:
  velopact send <file.pdf> --signer "Name <email>" [--title "..."] [--sender "..."] [--expires 14] [--order parallel|sequential] [--show-links] [--json]
  velopact handoff --title "..." --signer "Name <email>" [--note "..."] [--json]
  velopact status <roomId | manage-link> [--json]
  velopact download <roomId | manage-link> [-o signed.pdf] [--json]
  velopact archive <roomId | manage-link> [-o archive.json] [--json]
  velopact verify <file.pdf> [--json]
  velopact void <roomId | manage-link> [--json]
  velopact delete <roomId | manage-link> [--delete-record] [--json]

Exit codes:
  0  Success
  1  Error (network, API, or file read/write error)
  2  Invalid command or arguments
  3  Verification failed (document not found or hash/chain/seal invalid)
`

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  const { positionals, flags, bools } = parseArgs(argv)
  const cmd = positionals[0]
  const jsonMode = bools.has('--json')
  const showLinks = bools.has('--show-links')
  const env = io.env ?? process.env
  const storePath = resolveStorePath(io)
  const clientOpts: SdkClientOptions = {
    baseUrl: flags['--base-url']?.[0] || env.VELOPACT_BASE_URL || DEFAULT_BASE_URL,
    apiKey: flags['--api-key']?.[0] || env.VELOPACT_API_KEY,
    fetch: io.fetch,
  }

  if (!cmd || bools.has('--help') || bools.has('-h')) {
    io.stdout(HELP_TEXT)
    return 0
  }

  try {
    if (cmd === 'send') {
      const filePath = positionals[1]
      const rawSigners = flags['--signer'] || []
      if (!filePath || rawSigners.length === 0) {
        io.stderr('Usage: velopact send <file.pdf> --signer "Name <email>" [--title "..."]')
        return 2
      }
      if (!existsSync(filePath)) {
        io.stderr(`File not found: ${filePath}`)
        return 1
      }
      const pdfBytes = new Uint8Array(readFileSync(filePath))
      const expiresRaw = Number(flags['--expires']?.[0] ?? 14)
      if (expiresRaw !== 7 && expiresRaw !== 14 && expiresRaw !== 30) {
        io.stderr('--expires must be 7, 14, or 30.')
        return 2
      }
      const orderRaw = (flags['--order']?.[0] ?? 'parallel') as 'parallel' | 'sequential' | 'steps'
      if (orderRaw !== 'parallel' && orderRaw !== 'sequential' && orderRaw !== 'steps') {
        io.stderr('--order must be parallel, sequential, or steps.')
        return 2
      }
      const title = flags['--title']?.[0] || path.basename(filePath, path.extname(filePath))
      const senderName = flags['--sender']?.[0] || env.VELOPACT_SENDER_NAME || 'Sender'
      const signers = rawSigners.map(parseSignerSpec)

      const res = await createRoom({
        ...clientOpts,
        pdf: pdfBytes,
        title,
        fileName: path.basename(filePath),
        senderName,
        signers,
        expiresInDays: expiresRaw,
        order: orderRaw,
        note: flags['--note']?.[0],
      })

      saveCliRoom(storePath, {
        roomId: res.roomId,
        title,
        manageLink: res.manageLink,
        statusToken: res.statusToken,
        signerLinks: res.signerLinks.map((s) => ({ name: s.name, email: s.email, link: s.link })),
        createdAt: new Date().toISOString(),
      })

      if (jsonMode) {
        io.stderr('These links contain the document key.')
        io.stdout(JSON.stringify({ ...res, storePath }, null, 2))
        return 0
      }

      io.stdout(`Room created: ${res.roomId}`)
      io.stdout(`Signer links: ${res.signerLinks.length}`)
      io.stdout(`Keys saved (0600): ${storePath}`)
      io.stdout(`Next step: ${res.nextStep}`)
      if (showLinks) {
        io.stderr('These links contain the document key.')
        for (const sl of res.signerLinks) {
          io.stdout(`  ${sl.name}: ${sl.link}`)
        }
        io.stdout(`  Manage: ${res.manageLink}`)
      } else {
        io.stdout('Pass --show-links or --json to print signing links containing the encryption key.')
      }
      return 0
    }

    if (cmd === 'handoff') {
      const title = flags['--title']?.[0]
      const rawSigners = flags['--signer'] || []
      if (!title || rawSigners.length === 0) {
        io.stderr('Usage: velopact handoff --title "..." --signer "Name <email>"')
        return 2
      }
      const res = await prepareHandoff({
        ...clientOpts,
        title,
        signers: rawSigners.map(parseSignerSpec),
        note: flags['--note']?.[0],
      })
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2))
      } else {
        io.stdout(`Handoff link: ${res.handoffUrl}`)
        io.stdout(`Next step: ${res.nextStep}`)
      }
      return 0
    }

    if (cmd === 'status') {
      const target = positionals[1]
      if (!target) {
        io.stderr('Usage: velopact status <roomId | manage-link>')
        return 2
      }
      const manageLink = resolveManageLink(target, storePath)
      const res = await getStatus({ manageLink }, clientOpts)
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2))
      } else {
        io.stdout(`Room ${res.roomId}: ${res.status} (${res.signedCount}/${res.signerCount} signed)`)
      }
      return 0
    }

    if (cmd === 'download') {
      const target = positionals[1]
      if (!target) {
        io.stderr('Usage: velopact download <roomId | manage-link> [-o output.pdf]')
        return 2
      }
      const manageLink = resolveManageLink(target, storePath)
      const res = await downloadSigned({ manageLink }, clientOpts)
      const outPath = flags['-o']?.[0] || flags['--output']?.[0] || `${res.roomId}-signed.pdf`
      writeFileSync(outPath, res.pdfBytes)
      if (jsonMode) {
        io.stdout(
          JSON.stringify(
            {
              roomId: res.roomId,
              outputPath: outPath,
              sha256: res.sha256,
              chainValid: res.chainValid,
              sealValid: res.sealValid,
              verified: res.verified,
            },
            null,
            2,
          ),
        )
      } else {
        io.stdout(`Saved ${outPath} (SHA-256: ${res.sha256}, verified: ${res.verified})`)
      }
      return res.verified ? 0 : 3
    }

    if (cmd === 'archive') {
      const target = positionals[1]
      if (!target) {
        io.stderr('Usage: velopact archive <roomId | manage-link> [-o archive-dir-or-file]')
        return 2
      }
      const manageLink = resolveManageLink(target, storePath)
      const res = await downloadArchive({ manageLink }, clientOpts)
      const outPdf = flags['-o']?.[0] || flags['--output']?.[0] || `${res.roomId}-signed.pdf`
      const outManifest = `${outPdf}.manifest.json`
      writeFileSync(outPdf, res.pdfBytes)
      writeFileSync(outManifest, JSON.stringify({ manifest: res.manifest, events: res.events }, null, 2))
      if (jsonMode) {
        io.stdout(
          JSON.stringify(
            {
              roomId: res.roomId,
              pdfPath: outPdf,
              manifestPath: outManifest,
              verified: res.verified,
              manifest: res.manifest,
            },
            null,
            2,
          ),
        )
      } else {
        io.stdout(`Archive saved: ${outPdf} + ${outManifest} (verified: ${res.verified})`)
      }
      return res.verified ? 0 : 3
    }

    if (cmd === 'verify') {
      const filePath = positionals[1]
      if (!filePath) {
        io.stderr('Usage: velopact verify <file.pdf>')
        return 2
      }
      if (!existsSync(filePath)) {
        io.stderr(`File not found: ${filePath}`)
        return 1
      }
      const bytes = new Uint8Array(readFileSync(filePath))
      const res = await verifyFile(bytes, clientOpts)
      const ok = res.found && res.chainValid !== false && res.sealValid !== false
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2))
      } else if (ok) {
        io.stdout(`Verified: ${res.sha256} (room ${res.record?.roomId}, chainValid=${res.chainValid})`)
      } else {
        io.stdout(`Verification failed: ${res.sha256} (found=${res.found})`)
      }
      return ok ? 0 : 3
    }

    if (cmd === 'void') {
      const target = positionals[1]
      if (!target) {
        io.stderr('Usage: velopact void <roomId | manage-link>')
        return 2
      }
      const manageLink = resolveManageLink(target, storePath)
      const res = await voidRoom({ manageLink }, clientOpts)
      if (jsonMode) io.stdout(JSON.stringify(res, null, 2))
      else io.stdout(`Room ${res.roomId} voided.`)
      return 0
    }

    if (cmd === 'delete') {
      const target = positionals[1]
      if (!target) {
        io.stderr('Usage: velopact delete <roomId | manage-link> [--delete-record]')
        return 2
      }
      const manageLink = resolveManageLink(target, storePath)
      const res = await deleteRoom({ manageLink, keepRecord: !bools.has('--delete-record') }, clientOpts)
      if (jsonMode) io.stdout(JSON.stringify(res, null, 2))
      else io.stdout(`Room ${res.roomId} deleted.`)
      return 0
    }

    io.stderr(`Unknown command: ${cmd}. Run "velopact --help" for usage.`)
    return 2
  } catch (err) {
    const msg = err instanceof VelopactError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : String(err)
    if (jsonMode) {
      io.stdout(JSON.stringify({ ok: false, error: msg }, null, 2))
    } else {
      io.stderr(`Error: ${msg}`)
    }
    return 1
  }
}
