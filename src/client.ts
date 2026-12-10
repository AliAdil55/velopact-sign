import {
  b64u,
  buildLink,
  decryptBlob,
  decryptJson,
  deriveRoom,
  encryptBlob,
  encryptJson,
  joinChunks,
  newRoomId,
  newRoomKey,
  newSignerId,
  newToken,
  parseLink,
  sha256Hex,
  splitChunks,
  tokenHash,
  unb64u,
} from './sign-crypto'
import { verifyChain, verifySeal, type SignEvent } from './sign-chain'
import { VelopactError } from './errors'

export const SDK_VERSION = '1.0.1'
export const DEFAULT_BASE_URL = 'https://velopact.com'
export const NEXT_STEP_SHARE_LINKS =
  'Share each link with its signer yourself. Velopact does not send them.'

export interface SdkClientOptions {
  baseUrl?: string
  fetch?: typeof globalThis.fetch
  apiKey?: string
}

export interface SdkSignerInput {
  name: string
  email?: string
  role?: 'signer' | 'approver'
  step?: number
}

export interface SdkFieldInput {
  id: string
  type: 'signature' | 'initials' | 'name' | 'date' | 'text' | 'checkbox' | 'select' | 'attachment'
  page: number
  x: number
  y: number
  w: number
  h: number
  required?: boolean
  label?: string
  placeholder?: string
  maxLength?: number
  options?: string[]
  filledBy?: 'signer' | 'sender'
  value?: string
  accept?: Array<'pdf' | 'image'>
}

export interface CreateRoomInput extends SdkClientOptions {
  pdf: Uint8Array | ArrayBuffer
  title: string
  fileName?: string
  senderName: string
  senderEmail?: string
  signers: SdkSignerInput[]
  signaturePage?: boolean
  fields?: Record<number, SdkFieldInput[]>
  order?: 'parallel' | 'sequential' | 'steps'
  expiresInDays?: 7 | 14 | 30
  note?: string
  locale?: string
  workspaceId?: string
  accessCode?: string
  hasBrand?: boolean
  showSignedLine?: boolean
}

export interface CreateRoomOutput {
  roomId: string
  manageLink: string
  readOnlyLink: string
  signerLinks: Array<{
    signerId: string
    name: string
    email?: string
    role: 'signer' | 'approver'
    step: number
    link: string
  }>
  statusToken: string
  expiresAt: number
  nextStep: string
}

export interface PrepareHandoffInput extends SdkClientOptions {
  title: string
  signers: Array<{ name: string; email?: string }>
  note?: string
  expiresInDays?: 7 | 14 | 30
}

export interface PrepareHandoffOutput {
  handoffUrl: string
  expiresAt: number
  nextStep: string
}

export interface GetStatusOutput {
  roomId: string
  status: string
  signerCount: number
  signedCount: number
  currentStep?: number | null
  createdAt: number
  expiresAt: number
  completedAt: number | null
  signers: Array<{
    position: number
    step?: number
    role?: string
    status: string
    openedAt: number | null
    signedAt: number | null
    name?: string
  }>
}

export interface DownloadSignedOutput {
  roomId: string
  status: string
  pdfBytes: Uint8Array
  sha256: string
  chainValid: boolean
  sealValid: boolean | null
  sealKid: string | null
  verified: boolean
}

export interface DownloadArchiveOutput extends DownloadSignedOutput {
  manifest: {
    v: 1
    roomId: string
    title: string
    status: string
    finalSha256: string
    completedAt: number | null
    chainHead: string
    chainValid: boolean
    sealValid: boolean | null
    sealKid: string | null
    documents?: Array<{ title: string; fileName: string; fromPage: number; toPage: number; sha256: string }>
    eventsCount: number
  }
  events: SignEvent[]
}

export interface VerifyResultOutput {
  found: boolean
  sha256: string
  chainValid: boolean | null
  sealValid: boolean | null
  record?: {
    roomId: string
    finalSha256: string
    completedAt: number
    signerCount: number
    chainHead: string
  }
  seal?: string | null
  sealKid?: string | null
}

function normalizeBaseUrl(baseUrl?: string): string {
  return (baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, '')
}

function makeHeaders(opts: SdkClientOptions, extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': `velopact-sdk/${SDK_VERSION}`,
    ...extra,
  }
  if (opts.apiKey) {
    headers['X-Velopact-Key'] = opts.apiKey
  }
  return headers
}

async function parseErrorResponse(res: Response): Promise<VelopactError> {
  const retryHeader = res.headers.get('Retry-After')
  const retryAfterSec = retryHeader && /^\d+$/.test(retryHeader) ? Number(retryHeader) : undefined
  try {
    const body = (await res.json()) as { error?: { code?: string; message?: string } }
    if (body?.error?.code) {
      return new VelopactError(body.error.code, body.error.message || `HTTP ${res.status}`, res.status, retryAfterSec)
    }
  } catch {
    // non-json error
  }
  return new VelopactError('server_error', `Velopact API request failed with HTTP ${res.status}`, res.status, retryAfterSec)
}

function isPdfBytes(bytes: Uint8Array): boolean {
  return (
    bytes.byteLength >= 5 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46 &&
    bytes[4] === 0x2d
  )
}

export interface SealKeysJson {
  current?: string
  keys?: Array<{
    kid: string
    publicJwk?: JsonWebKey
    jwk?: JsonWebKey
  }>
}

/**
 * Single shared seal-key reader for SDK, CLI, and local MCP.
 * Reads production `publicJwk` first, keeping `jwk` as a fallback.
 */
export function resolveSealKeyJwk(data: SealKeysJson | null | undefined, sealKid: string): JsonWebKey | null {
  if (!data || !Array.isArray(data.keys)) return null
  const key = data.keys.find((k) => k && k.kid === sealKid)
  if (!key) return null
  const jwk = key.publicJwk ?? key.jwk
  if (!jwk || typeof jwk !== 'object') return null
  return jwk
}

async function verifySealAgainstKeys(
  baseUrl: string,
  fetchImpl: typeof globalThis.fetch,
  opts: SdkClientOptions,
  record: { roomId: string; finalSha256: string; completedAt: number; signerCount: number; chainHead: string },
  seal: string | null | undefined,
  sealKid: string | null | undefined,
): Promise<boolean | null> {
  if (!seal || !sealKid) return null
  try {
    const res = await fetchImpl(`${baseUrl}/.well-known/velopact-seal.json`, {
      headers: makeHeaders(opts),
    })
    if (!res.ok) return null
    const data = (await res.json()) as SealKeysJson
    const jwk = resolveSealKeyJwk(data, sealKid)
    if (!jwk) return false
    return await verifySeal(jwk, record, seal)
  } catch {
    return null
  }
}

export interface WorkspacePolicySnapshot {
  workspaceId: string
  rev: number
  policy: {
    defaultExpiryDays: 7 | 14 | 30
    maxExpiryDays: 7 | 14 | 30
    allowPublicForms: boolean
    allowBulkSend: boolean
    allowApiKeys: boolean
    whoCanVoid: 'creator' | 'admins'
    whoCanDelete: 'creator' | 'admins'
    whoCanInvite: 'admins' | 'members'
    requireAccessCode: boolean
    requireSigningOrder: boolean
    requireIdentity: boolean
    showSignedLine: boolean
    requireBrand: boolean
    allowedAfterSignDomains: string[]
  }
}

export async function getWorkspacePolicies(
  workspaceId: string,
  opts: SdkClientOptions = {},
): Promise<WorkspacePolicySnapshot> {
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)
  const res = await fetchImpl(`${baseUrl}/api/account/workspaces/${encodeURIComponent(workspaceId)}/policies`, {
    headers: makeHeaders(opts),
  })
  if (!res.ok) throw await parseErrorResponse(res)
  const data = (await res.json()) as WorkspacePolicySnapshot
  return data
}

/**
 * Encrypts a PDF locally on the caller's machine and creates a zero-knowledge Velopact signing room.
 * Never signs on behalf of a signer and never sends emails automatically.
 */
export async function createRoom(input: CreateRoomInput): Promise<CreateRoomOutput> {
  const fetchImpl = input.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(input.baseUrl)
  const pdfBytes = input.pdf instanceof Uint8Array ? input.pdf : new Uint8Array(input.pdf)

  if (!isPdfBytes(pdfBytes)) {
    throw new VelopactError('bad_request', 'Input bytes are not a valid PDF (%PDF- header missing).', 400)
  }
  if (pdfBytes.byteLength > 10 * 1024 * 1024) {
    throw new VelopactError('too_large', 'PDF exceeds the 10 MB signing limit.', 413)
  }
  if (!input.title.trim()) {
    throw new VelopactError('bad_request', 'title is required.', 400)
  }
  if (!Array.isArray(input.signers) || input.signers.length < 1 || input.signers.length > 5) {
    throw new VelopactError('bad_request', 'signers must contain between 1 and 5 entries.', 400)
  }

  // W70 Step 5: Enforce workspace client policies BEFORE encryption when workspaceId is provided
  if (input.workspaceId) {
    const snap = await getWorkspacePolicies(input.workspaceId, input)
    const pol = snap.policy
    const exp = input.expiresInDays ?? pol.defaultExpiryDays
    if (exp > pol.maxExpiryDays) {
      throw new VelopactError('policy_violation', `Team policy limits room expiry to ${pol.maxExpiryDays} days.`, 403)
    }
    if (pol.requireAccessCode && !input.accessCode?.trim()) {
      throw new VelopactError('policy_violation', 'Team policy requires an accessCode on every signing room.', 403)
    }
    if (pol.requireSigningOrder && input.signers.length > 1 && (!input.order || input.order === 'parallel')) {
      throw new VelopactError('policy_violation', 'Team policy requires sequential or stepped signing order.', 403)
    }
    if (pol.requireBrand && !input.hasBrand) {
      throw new VelopactError('policy_violation', 'Team policy requires sender branding on every signing room.', 403)
    }
    if (pol.showSignedLine && input.showSignedLine === false) {
      throw new VelopactError('policy_violation', 'Team policy requires keeping signature caption enabled.', 403)
    }
  }

  let pageCount = 1
  try {
    const pdfLib = await import('pdf-lib')
    const doc = await pdfLib.PDFDocument.load(pdfBytes, { ignoreEncryption: false })
    pageCount = doc.getPageCount()
  } catch {
    // Optional pdf-lib fallback: count /Type /Page tokens roughly
    const raw = new TextDecoder('latin1').decode(pdfBytes)
    const matches = raw.match(/\/Type\s*\/Page\b/g)
    if (matches && matches.length > 0) pageCount = matches.length
  }

  const roomId = newRoomId()
  const keyBytes = newRoomKey()
  const roomKey = b64u(keyBytes)
  const secrets = await deriveRoom(roomId, keyBytes)
  const manageToken = newToken()
  const manageHash = await tokenHash(manageToken)

  const order = input.order ?? 'parallel'
  const expiresInDays = input.expiresInDays ?? 14
  const preparedSigners = await Promise.all(
    input.signers.map(async (s, idx) => {
      if (!s.name || !s.name.trim()) {
        throw new VelopactError('bad_request', `Signer #${idx + 1} is missing a name.`, 400)
      }
      const id = newSignerId()
      const token = newToken()
      const tHash = await tokenHash(token)
      const step = order === 'sequential' ? idx + 1 : s.step ?? 1
      const role = s.role === 'approver' ? ('approver' as const) : ('signer' as const)
      const customFields = input.fields?.[idx]
      const fields: SdkFieldInput[] =
        role === 'approver'
          ? []
          : customFields && customFields.length > 0
            ? customFields
            : [
                {
                  id: `sig_${idx + 1}`,
                  type: 'signature',
                  page: pageCount,
                  x: 0.12,
                  y: Math.min(0.84, 0.72 + idx * 0.06),
                  w: 0.3,
                  h: 0.08,
                  required: true,
                  filledBy: 'signer',
                },
              ]
      return { id, token, tokenHash: tHash, position: idx + 1, name: s.name.trim(), email: s.email?.trim(), role, step, fields }
    }),
  )

  const docSha256 = await sha256Hex(pdfBytes)
  const metaV2 = {
    v: 2 as const,
    title: input.title.trim().slice(0, 120),
    fileName: input.fileName || `${input.title.trim().replace(/[^A-Za-z0-9_-]+/g, '-').slice(0, 48) || 'document'}.pdf`,
    pages: pageCount,
    docSha256,
    createdAt: new Date().toISOString(),
    sender: {
      name: input.senderName.trim() || 'Document sender',
      ...(input.senderEmail?.trim() ? { email: input.senderEmail.trim() } : {}),
    },
    ...(input.note?.trim() ? { note: input.note.trim().slice(0, 1000) } : {}),
    locale: input.locale || 'en',
    signaturePage: Boolean(input.signaturePage),
    order,
    signatureCaption: true,
    signers: preparedSigners.map((s) => ({
      id: s.id,
      position: s.position,
      step: s.step,
      role: s.role,
      name: s.name,
      ...(s.email ? { email: s.email } : {}),
      fields: s.fields,
    })),
  }

  const encryptedMeta = await encryptJson(secrets.metaKey, roomId, 'meta', 0, metaV2)
  const sealedDoc = await encryptBlob(secrets.docKey, roomId, 'doc', 0, pdfBytes)
  const chunks = splitChunks(sealedDoc)
  const cipherSha256 = await sha256Hex(sealedDoc)

  const createRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms`, {
    method: 'POST',
    headers: makeHeaders(input, { 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      id: roomId,
      readHash: secrets.readHash,
      statusHash: secrets.statusHash,
      manageHash,
      signers: preparedSigners.map((s) => ({
        id: s.id,
        tokenHash: s.tokenHash,
        step: s.step,
        role: s.role,
      })),
      meta: encryptedMeta,
      expiresInDays,
      source: 'agent',
    }),
  })
  if (!createRes.ok) throw await parseErrorResponse(createRes)
  const created = (await createRes.json()) as { id: string; uploadId: string; expiresAt: number }

  for (let seq = 0; seq < chunks.length; seq += 1) {
    const putRes = await fetchImpl(
      `${baseUrl}/api/sign/v1/uploads/${encodeURIComponent(created.uploadId)}/chunks/${seq}`,
      {
        method: 'PUT',
        headers: makeHeaders(input, {
          Authorization: `Bearer ${manageToken}`,
          'Content-Type': 'application/octet-stream',
        }),
        body: chunks[seq] as unknown as BodyInit,
      },
    )
    if (!putRes.ok) throw await parseErrorResponse(putRes)
  }

  const pubRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}/publish`, {
    method: 'POST',
    headers: makeHeaders(input, {
      Authorization: `Bearer ${manageToken}`,
      'Content-Type': 'application/json',
    }),
    body: JSON.stringify({
      uploadId: created.uploadId,
      chunks: chunks.length,
      size: sealedDoc.byteLength,
      cipherSha256,
    }),
  })
  if (!pubRes.ok) throw await parseErrorResponse(pubRes)

  return {
    roomId,
    manageLink: buildLink(baseUrl, { roomId, k: roomKey, manageToken }),
    readOnlyLink: buildLink(baseUrl, { roomId, k: roomKey }),
    signerLinks: preparedSigners.map((s) => ({
      signerId: s.id,
      name: s.name,
      ...(s.email ? { email: s.email } : {}),
      role: s.role,
      step: s.step,
      link: buildLink(baseUrl, { roomId, k: roomKey, signerId: s.id, signerToken: s.token }),
    })),
    statusToken: secrets.statusToken,
    expiresAt: created.expiresAt,
    nextStep: NEXT_STEP_SHARE_LINKS,
  }
}

export async function prepareHandoff(input: PrepareHandoffInput): Promise<PrepareHandoffOutput> {
  const fetchImpl = input.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(input.baseUrl)
  const res = await fetchImpl(`${baseUrl}/mcp`, {
    method: 'POST',
    headers: makeHeaders(input, {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    }),
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'velopact_sign_prepare_handoff',
        arguments: {
          title: input.title,
          signers: input.signers,
          ...(input.note ? { note: input.note } : {}),
          ...(input.expiresInDays ? { expiresInDays: input.expiresInDays } : {}),
        },
      },
    }),
  })
  if (!res.ok) throw await parseErrorResponse(res)
  const rpc = (await res.json()) as {
    result?: {
      isError?: boolean
      structuredContent?: { handoffUrl?: string; expiresAt?: number; nextStep?: string }
      content?: Array<{ text?: string }>
    }
    error?: { message?: string }
  }
  if (rpc.error || rpc.result?.isError) {
    throw new VelopactError('bad_request', rpc.error?.message || rpc.result?.content?.[0]?.text || 'Handoff failed.', 400)
  }
  const sc = rpc.result?.structuredContent
  if (sc?.handoffUrl) {
    return {
      handoffUrl: sc.handoffUrl,
      expiresAt: sc.expiresAt ?? Date.now() + 3_600_000,
      nextStep: sc.nextStep || 'Open this handoff link in a browser to review, encrypt, and send.',
    }
  }
  const parsed = JSON.parse(rpc.result?.content?.[0]?.text || '{}') as {
    handoffUrl?: string
    expiresAt?: number
    nextStep?: string
  }
  if (!parsed.handoffUrl) {
    throw new VelopactError('server_error', 'Missing handoffUrl in server response.', 500)
  }
  return {
    handoffUrl: parsed.handoffUrl,
    expiresAt: parsed.expiresAt ?? Date.now() + 3_600_000,
    nextStep: parsed.nextStep || 'Open this handoff link in a browser to review, encrypt, and send.',
  }
}

export async function getStatus(
  target: { roomId: string; statusToken: string } | { manageLink: string },
  opts: SdkClientOptions = {},
): Promise<GetStatusOutput> {
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)

  let roomId: string
  let statusToken: string
  let metaNames: string[] | null = null

  if ('manageLink' in target) {
    const parsed = parseLink(target.manageLink)
    if (!parsed.k) throw new VelopactError('bad_request', 'manageLink is missing #k= encryption key.', 400)
    roomId = parsed.roomId
    const secrets = await deriveRoom(roomId, unb64u(parsed.k))
    statusToken = secrets.statusToken
    try {
      const roomRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}`, {
        headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` }),
      })
      if (roomRes.ok) {
        const roomData = (await roomRes.json()) as { meta?: string | null }
        if (roomData.meta) {
          const meta = await decryptJson<{ signers?: Array<{ name?: string }> }>(
            secrets.metaKey,
            roomId,
            'meta',
            0,
            roomData.meta,
          )
          if (Array.isArray(meta.signers)) {
            metaNames = meta.signers.map((s) => s.name || '')
          }
        }
      }
    } catch {
      // Status still works without decrypted names
    }
  } else {
    roomId = target.roomId
    statusToken = target.statusToken
  }

  const res = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}/status`, {
    headers: makeHeaders(opts, { Authorization: `Bearer ${statusToken}` }),
  })
  if (!res.ok) throw await parseErrorResponse(res)
  const data = (await res.json()) as GetStatusOutput & { id?: string }

  return {
    roomId: data.id || roomId,
    status: data.status,
    signerCount: data.signerCount,
    signedCount: data.signedCount,
    currentStep: data.currentStep,
    createdAt: data.createdAt,
    expiresAt: data.expiresAt,
    completedAt: data.completedAt,
    signers: (data.signers || []).map((s, idx) => ({
      ...s,
      ...(metaNames && metaNames[idx] ? { name: metaNames[idx] } : {}),
    })),
  }
}

export async function downloadArchive(
  target: { manageLink: string },
  opts: SdkClientOptions = {},
): Promise<DownloadArchiveOutput> {
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)
  const parsed = parseLink(target.manageLink)
  if (!parsed.k) throw new VelopactError('bad_request', 'manageLink is missing #k= encryption key.', 400)

  const secrets = await deriveRoom(parsed.roomId, unb64u(parsed.k))
  const [roomRes, evRes] = await Promise.all([
    fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}`, {
      headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` }),
    }),
    fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/events`, {
      headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` }),
    }),
  ])
  if (!roomRes.ok) throw await parseErrorResponse(roomRes)
  if (!evRes.ok) throw await parseErrorResponse(evRes)

  const room = (await roomRes.json()) as {
    id: string
    status: string
    signerCount: number
    currentVersion: number
    meta: string | null
    finalSha256: string | null
    chainHead: string
    seal: string | null
    sealKid: string | null
    completedAt: number | null
    versions: Array<{ version: number; chunks: number; docSha256: string | null }>
  }
  const evData = (await evRes.json()) as { events: SignEvent[] }

  const latest = room.versions.find((v) => v.version === room.currentVersion)
  if (!latest) throw new VelopactError('not_found', 'No document version available.', 404)

  const chunks = await Promise.all(
    Array.from({ length: latest.chunks }, async (_, seq) => {
      const cRes = await fetchImpl(
        `${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/versions/${latest.version}/chunks/${seq}`,
        { headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` }) },
      )
      if (!cRes.ok) throw await parseErrorResponse(cRes)
      return new Uint8Array(await cRes.arrayBuffer())
    }),
  )

  const pdfBytes = await decryptBlob(secrets.docKey, parsed.roomId, 'doc', latest.version, joinChunks(chunks))
  const actualSha = await sha256Hex(pdfBytes)
  const meta = room.meta
    ? await decryptJson<{
        title?: string
        docSha256?: string
        documents?: Array<{ title: string; fileName: string; fromPage: number; toPage: number; sha256: string }>
      }>(secrets.metaKey, parsed.roomId, 'meta', 0, room.meta)
    : null

  const expectedSha = room.finalSha256 || latest.docSha256 || meta?.docSha256
  if (expectedSha && actualSha !== expectedSha) {
    throw new VelopactError('integrity_failed', 'Decrypted PDF SHA-256 does not match server record.', 422)
  }

  const chainCheck = await verifyChain(evData.events || [])
  const chainValid = chainCheck.ok && (evData.events.length === 0 || chainCheck.head === room.chainHead)

  let sealValid: boolean | null = null
  if (room.completedAt && room.finalSha256) {
    sealValid = await verifySealAgainstKeys(
      baseUrl,
      fetchImpl,
      opts,
      {
        roomId: room.id,
        finalSha256: room.finalSha256,
        completedAt: room.completedAt,
        signerCount: room.signerCount,
        chainHead: room.chainHead,
      },
      room.seal,
      room.sealKid,
    )
  }

  const verified = room.status === 'completed' ? chainValid && sealValid === true : chainValid && sealValid !== false

  return {
    roomId: room.id,
    status: room.status,
    pdfBytes,
    sha256: actualSha,
    chainValid,
    sealValid,
    sealKid: room.sealKid,
    verified,
    manifest: {
      v: 1,
      roomId: room.id,
      title: meta?.title || 'Document',
      status: room.status,
      finalSha256: actualSha,
      completedAt: room.completedAt,
      chainHead: room.chainHead,
      chainValid,
      sealValid,
      sealKid: room.sealKid,
      ...(meta?.documents ? { documents: meta.documents } : {}),
      eventsCount: (evData.events || []).length,
    },
    events: evData.events || [],
  }
}

export async function downloadSigned(
  target: { manageLink: string },
  opts: SdkClientOptions = {},
): Promise<DownloadSignedOutput> {
  const full = await downloadArchive(target, opts)
  return {
    roomId: full.roomId,
    status: full.status,
    pdfBytes: full.pdfBytes,
    sha256: full.sha256,
    chainValid: full.chainValid,
    sealValid: full.sealValid,
    sealKid: full.sealKid,
    verified: full.verified,
  }
}

export async function verifyHash(sha256: string, opts: SdkClientOptions = {}): Promise<VerifyResultOutput> {
  const clean = sha256.trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new VelopactError('bad_request', 'sha256 must be a 64-character lowercase hex string.', 400)
  }
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)
  const res = await fetchImpl(`${baseUrl}/api/sign/v1/verify/${clean}`, {
    headers: makeHeaders(opts),
  })
  if (!res.ok) throw await parseErrorResponse(res)
  const data = (await res.json()) as {
    found: boolean
    record?: {
      roomId: string
      finalSha256: string
      completedAt: number
      signerCount: number
      chainHead: string
    }
    seal?: string | null
    sealKid?: string | null
    events?: SignEvent[]
  }
  if (!data.found || !data.record) {
    return { found: false, sha256: clean, chainValid: null, sealValid: null }
  }
  const hashBound = data.record.finalSha256.toLowerCase() === clean
  const chainCheck = data.events ? await verifyChain(data.events) : { ok: true, head: data.record.chainHead }
  const chainValid = hashBound && chainCheck.ok && chainCheck.head === data.record.chainHead
  const sealValid = hashBound
    ? await verifySealAgainstKeys(baseUrl, fetchImpl, opts, data.record, data.seal, data.sealKid)
    : false
  return {
    found: true,
    sha256: clean,
    chainValid,
    sealValid,
    record: data.record,
    seal: data.seal,
    sealKid: data.sealKid,
  }
}

export async function verifyFile(
  bytes: Uint8Array | ArrayBuffer,
  opts: SdkClientOptions = {},
): Promise<VerifyResultOutput> {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  const hash = await sha256Hex(u8)
  return verifyHash(hash, opts)
}

export async function voidRoom(
  target: { manageLink: string },
  opts: SdkClientOptions = {},
): Promise<{ ok: true; roomId: string; status: 'voided' }> {
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)
  const parsed = parseLink(target.manageLink)
  if (!parsed.manageToken) {
    throw new VelopactError('bad_request', 'manageLink is missing manageToken (&m=).', 400)
  }
  const res = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/void`, {
    method: 'POST',
    headers: makeHeaders(opts, { Authorization: `Bearer ${parsed.manageToken}` }),
  })
  if (!res.ok) throw await parseErrorResponse(res)
  return { ok: true, roomId: parsed.roomId, status: 'voided' }
}

export async function deleteRoom(
  target: { manageLink: string; keepRecord?: boolean },
  opts: SdkClientOptions = {},
): Promise<{ ok: true; roomId: string }> {
  const fetchImpl = opts.fetch ?? globalThis.fetch
  const baseUrl = normalizeBaseUrl(opts.baseUrl)
  const parsed = parseLink(target.manageLink)
  if (!parsed.manageToken) {
    throw new VelopactError('bad_request', 'manageLink is missing manageToken (&m=).', 400)
  }
  const keep = target.keepRecord === false ? 'false' : 'true'
  const res = await fetchImpl(
    `${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}?keepRecord=${keep}`,
    {
      method: 'DELETE',
      headers: makeHeaders(opts, { Authorization: `Bearer ${parsed.manageToken}` }),
    },
  )
  if (!res.ok) throw await parseErrorResponse(res)
  return { ok: true, roomId: parsed.roomId }
}
