// packages/sign/src/cli.ts
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

// packages/sign/src/sign-crypto.ts
var SIGN_V = "vp-sign-v1";
var CHUNK_BYTES = 524288;
var MAX_DOC_BYTES = 10 * 1024 * 1024;
var te = new TextEncoder();
var td = new TextDecoder();
var subtle = globalThis.crypto.subtle;
var bs = (u) => u;
function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}
function b64u(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function unb64u(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad_base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - s.length % 4);
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function hex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}
async function sha256(data) {
  return new Uint8Array(await subtle.digest("SHA-256", bs(data)));
}
async function sha256Hex(data) {
  return hex(await sha256(typeof data === "string" ? te.encode(data) : data));
}
var newRoomId = () => b64u(randomBytes(16));
var newRoomKey = () => randomBytes(32);
var newToken = () => b64u(randomBytes(32));
var newSignerId = () => b64u(randomBytes(6));
async function deriveRoom(roomId, roomKey) {
  if (roomKey.length !== 32) throw new Error("bad_room_key");
  if (!/^[A-Za-z0-9_-]{22}$/.test(roomId)) throw new Error("bad_room_id");
  const base = await subtle.importKey("raw", bs(roomKey), "HKDF", false, ["deriveBits", "deriveKey"]);
  const params = (label) => ({
    name: "HKDF",
    hash: "SHA-256",
    salt: bs(te.encode(roomId)),
    info: bs(te.encode(`${SIGN_V}/${label}`))
  });
  const aes = (label) => subtle.deriveKey(params(label), base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const token = async (label) => b64u(new Uint8Array(await subtle.deriveBits(params(label), base, 256)));
  const [docKey, metaKey, evidenceKey, readToken, statusToken] = await Promise.all([
    aes("doc"),
    aes("meta"),
    aes("evidence"),
    token("read"),
    token("status")
  ]);
  return {
    roomId,
    docKey,
    metaKey,
    evidenceKey,
    readToken,
    statusToken,
    readHash: await sha256Hex(unb64u(readToken)),
    statusHash: await sha256Hex(unb64u(statusToken))
  };
}
var tokenHash = (token) => sha256Hex(unb64u(token));
var aad = (roomId, kind, n) => te.encode(`${SIGN_V}|${roomId}|${kind}|${n}`);
async function encryptBlob(key, roomId, kind, n, plain, iv = randomBytes(12)) {
  if (iv.length !== 12) throw new Error("bad_iv");
  const ct = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(aad(roomId, kind, n)) }, key, bs(plain))
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}
async function decryptBlob(key, roomId, kind, n, sealed) {
  if (sealed.length < 12 + 16) throw new Error("blob_too_short");
  try {
    return new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: bs(sealed.subarray(0, 12)), additionalData: bs(aad(roomId, kind, n)) },
        key,
        bs(sealed.subarray(12))
      )
    );
  } catch {
    throw new Error("decrypt_failed");
  }
}
var encryptJson = async (key, roomId, kind, n, value) => b64u(await encryptBlob(key, roomId, kind, n, te.encode(JSON.stringify(value))));
var decryptJson = async (key, roomId, kind, n, b64) => JSON.parse(td.decode(await decryptBlob(key, roomId, kind, n, unb64u(b64))));
function splitChunks(bytes, size = CHUNK_BYTES) {
  const out = [];
  for (let i = 0; i < bytes.length; i += size) out.push(bytes.subarray(i, i + size));
  return out;
}
function joinChunks(chunks) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
var T43 = /^[A-Za-z0-9_-]{43}$/;
function buildLink(origin, p) {
  const f = [];
  if (p.k) f.push(`k=${p.k}`);
  if (p.kw) f.push(`kw=${p.kw}`);
  if (p.signerId && p.signerToken) f.push(`s=${p.signerId}.${p.signerToken}`);
  if (p.manageToken) f.push(`m=${p.manageToken}`);
  return `${origin.replace(/\/$/, "")}/s/${p.roomId}#${f.join("&")}`;
}
function parseLink(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const m = /^\/s\/([A-Za-z0-9_-]{22})\/?$/.exec(u.pathname);
  if (!m) return null;
  const q = new URLSearchParams(u.hash.replace(/^#/, ""));
  const out = { roomId: m[1] };
  const k = q.get("k");
  const kw = q.get("kw");
  if (k) {
    if (!T43.test(k)) return null;
    out.k = k;
  }
  if (kw) {
    if (!/^[A-Za-z0-9_-]{80}$/.test(kw)) return null;
    out.kw = kw;
  }
  if (!out.k && !out.kw) return null;
  const s = q.get("s");
  if (s) {
    const sm = /^([A-Za-z0-9_-]{8})\.([A-Za-z0-9_-]{43})$/.exec(s);
    if (!sm) return null;
    out.signerId = sm[1];
    out.signerToken = sm[2];
  }
  const mt = q.get("m");
  if (mt) {
    if (!T43.test(mt)) return null;
    out.manageToken = mt;
  }
  return out;
}

// packages/sign/src/sign-chain.ts
var te2 = new TextEncoder();
var subtle2 = globalThis.crypto.subtle;
var bs2 = (u) => u;
var GENESIS = "0".repeat(64);
var hex2 = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
var sha256Hex2 = async (s) => hex2(new Uint8Array(await subtle2.digest("SHA-256", bs2(te2.encode(s)))));
var eventHash = (prevHash, seq, type, actor, at, data) => sha256Hex2(`${prevHash}
${seq}
${type}
${actor}
${at}
${data}`);
async function verifyChain(events) {
  let prevHash = GENESIS;
  let seq = 0;
  for (const e of events) {
    seq += 1;
    const expect = await eventHash(prevHash, seq, e.type, e.actor, e.at, e.data);
    if (e.seq !== seq || e.prevHash !== prevHash || e.hash !== expect) return { ok: false, brokenAt: seq, head: prevHash };
    prevHash = e.hash;
  }
  return { ok: true, head: prevHash };
}
var sealMessage = (r) => [
  "velopact-seal-v1",
  `room:${r.roomId}`,
  `doc:${r.finalSha256}`,
  `at:${new Date(r.completedAt).toISOString()}`,
  `signers:${r.signerCount}`,
  `chain:${r.chainHead}`
].join("\n");
var unb64 = (s) => {
  const n = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(n + "=".repeat((4 - n.length % 4) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
async function verifySeal(publicJwk, record, seal) {
  try {
    const key = await subtle2.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return await subtle2.verify({ name: "Ed25519" }, key, bs2(unb64(seal)), bs2(te2.encode(sealMessage(record))));
  } catch {
    return false;
  }
}

// packages/sign/src/errors.ts
var VelopactError = class extends Error {
  code;
  status;
  retryAfterSec;
  constructor(code, message, status = 400, retryAfterSec) {
    super(message);
    this.name = "VelopactError";
    this.code = code;
    this.status = status;
    this.retryAfterSec = retryAfterSec;
  }
};

// packages/sign/src/client.ts
var SDK_VERSION = "1.0.1";
var DEFAULT_BASE_URL = "https://velopact.com";
var NEXT_STEP_SHARE_LINKS = "Share each link with its signer yourself. Velopact does not send them.";
function normalizeBaseUrl(baseUrl) {
  return (baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
}
function makeHeaders(opts, extra) {
  const headers = {
    "User-Agent": `velopact-sdk/${SDK_VERSION}`,
    ...extra
  };
  if (opts.apiKey) {
    headers["X-Velopact-Key"] = opts.apiKey;
  }
  return headers;
}
async function parseErrorResponse(res) {
  const retryHeader = res.headers.get("Retry-After");
  const retryAfterSec = retryHeader && /^\d+$/.test(retryHeader) ? Number(retryHeader) : void 0;
  try {
    const body = await res.json();
    if (body?.error?.code) {
      return new VelopactError(body.error.code, body.error.message || `HTTP ${res.status}`, res.status, retryAfterSec);
    }
  } catch {
  }
  return new VelopactError("server_error", `Velopact API request failed with HTTP ${res.status}`, res.status, retryAfterSec);
}
function isPdfBytes(bytes) {
  return bytes.byteLength >= 5 && bytes[0] === 37 && bytes[1] === 80 && bytes[2] === 68 && bytes[3] === 70 && bytes[4] === 45;
}
function resolveSealKeyJwk(data, sealKid) {
  if (!data || !Array.isArray(data.keys)) return null;
  const key = data.keys.find((k) => k && k.kid === sealKid);
  if (!key) return null;
  const jwk = key.publicJwk ?? key.jwk;
  if (!jwk || typeof jwk !== "object") return null;
  return jwk;
}
async function verifySealAgainstKeys(baseUrl, fetchImpl, opts, record, seal, sealKid) {
  if (!seal || !sealKid) return null;
  try {
    const res = await fetchImpl(`${baseUrl}/.well-known/velopact-seal.json`, {
      headers: makeHeaders(opts)
    });
    if (!res.ok) return null;
    const data = await res.json();
    const jwk = resolveSealKeyJwk(data, sealKid);
    if (!jwk) return false;
    return await verifySeal(jwk, record, seal);
  } catch {
    return null;
  }
}
async function getWorkspacePolicies(workspaceId, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const res = await fetchImpl(`${baseUrl}/api/account/workspaces/${encodeURIComponent(workspaceId)}/policies`, {
    headers: makeHeaders(opts)
  });
  if (!res.ok) throw await parseErrorResponse(res);
  const data = await res.json();
  return data;
}
async function createRoom(input) {
  const fetchImpl = input.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(input.baseUrl);
  const pdfBytes = input.pdf instanceof Uint8Array ? input.pdf : new Uint8Array(input.pdf);
  if (!isPdfBytes(pdfBytes)) {
    throw new VelopactError("bad_request", "Input bytes are not a valid PDF (%PDF- header missing).", 400);
  }
  if (pdfBytes.byteLength > 10 * 1024 * 1024) {
    throw new VelopactError("too_large", "PDF exceeds the 10 MB signing limit.", 413);
  }
  if (!input.title.trim()) {
    throw new VelopactError("bad_request", "title is required.", 400);
  }
  if (!Array.isArray(input.signers) || input.signers.length < 1 || input.signers.length > 5) {
    throw new VelopactError("bad_request", "signers must contain between 1 and 5 entries.", 400);
  }
  if (input.workspaceId) {
    const snap = await getWorkspacePolicies(input.workspaceId, input);
    const pol = snap.policy;
    const exp = input.expiresInDays ?? pol.defaultExpiryDays;
    if (exp > pol.maxExpiryDays) {
      throw new VelopactError("policy_violation", `Team policy limits room expiry to ${pol.maxExpiryDays} days.`, 403);
    }
    if (pol.requireAccessCode && !input.accessCode?.trim()) {
      throw new VelopactError("policy_violation", "Team policy requires an accessCode on every signing room.", 403);
    }
    if (pol.requireSigningOrder && input.signers.length > 1 && (!input.order || input.order === "parallel")) {
      throw new VelopactError("policy_violation", "Team policy requires sequential or stepped signing order.", 403);
    }
    if (pol.requireBrand && !input.hasBrand) {
      throw new VelopactError("policy_violation", "Team policy requires sender branding on every signing room.", 403);
    }
    if (pol.showSignedLine && input.showSignedLine === false) {
      throw new VelopactError("policy_violation", "Team policy requires keeping signature caption enabled.", 403);
    }
  }
  let pageCount = 1;
  try {
    const pdfLib = await import("pdf-lib");
    const doc = await pdfLib.PDFDocument.load(pdfBytes, { ignoreEncryption: false });
    pageCount = doc.getPageCount();
  } catch {
    const raw = new TextDecoder("latin1").decode(pdfBytes);
    const matches = raw.match(/\/Type\s*\/Page\b/g);
    if (matches && matches.length > 0) pageCount = matches.length;
  }
  const roomId = newRoomId();
  const keyBytes = newRoomKey();
  const roomKey = b64u(keyBytes);
  const secrets = await deriveRoom(roomId, keyBytes);
  const manageToken = newToken();
  const manageHash = await tokenHash(manageToken);
  const order = input.order ?? "parallel";
  const expiresInDays = input.expiresInDays ?? 14;
  const preparedSigners = await Promise.all(
    input.signers.map(async (s, idx) => {
      if (!s.name || !s.name.trim()) {
        throw new VelopactError("bad_request", `Signer #${idx + 1} is missing a name.`, 400);
      }
      const id = newSignerId();
      const token = newToken();
      const tHash = await tokenHash(token);
      const step = order === "sequential" ? idx + 1 : s.step ?? 1;
      const role = s.role === "approver" ? "approver" : "signer";
      const customFields = input.fields?.[idx];
      const fields = role === "approver" ? [] : customFields && customFields.length > 0 ? customFields : [
        {
          id: `sig_${idx + 1}`,
          type: "signature",
          page: pageCount,
          x: 0.12,
          y: Math.min(0.84, 0.72 + idx * 0.06),
          w: 0.3,
          h: 0.08,
          required: true,
          filledBy: "signer"
        }
      ];
      return { id, token, tokenHash: tHash, position: idx + 1, name: s.name.trim(), email: s.email?.trim(), role, step, fields };
    })
  );
  const docSha256 = await sha256Hex(pdfBytes);
  const metaV2 = {
    v: 2,
    title: input.title.trim().slice(0, 120),
    fileName: input.fileName || `${input.title.trim().replace(/[^A-Za-z0-9_-]+/g, "-").slice(0, 48) || "document"}.pdf`,
    pages: pageCount,
    docSha256,
    createdAt: (/* @__PURE__ */ new Date()).toISOString(),
    sender: {
      name: input.senderName.trim() || "Document sender",
      ...input.senderEmail?.trim() ? { email: input.senderEmail.trim() } : {}
    },
    ...input.note?.trim() ? { note: input.note.trim().slice(0, 1e3) } : {},
    locale: input.locale || "en",
    signaturePage: Boolean(input.signaturePage),
    order,
    signatureCaption: true,
    signers: preparedSigners.map((s) => ({
      id: s.id,
      position: s.position,
      step: s.step,
      role: s.role,
      name: s.name,
      ...s.email ? { email: s.email } : {},
      fields: s.fields
    }))
  };
  const encryptedMeta = await encryptJson(secrets.metaKey, roomId, "meta", 0, metaV2);
  const sealedDoc = await encryptBlob(secrets.docKey, roomId, "doc", 0, pdfBytes);
  const chunks = splitChunks(sealedDoc);
  const cipherSha256 = await sha256Hex(sealedDoc);
  const createRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms`, {
    method: "POST",
    headers: makeHeaders(input, { "Content-Type": "application/json" }),
    body: JSON.stringify({
      id: roomId,
      readHash: secrets.readHash,
      statusHash: secrets.statusHash,
      manageHash,
      signers: preparedSigners.map((s) => ({
        id: s.id,
        tokenHash: s.tokenHash,
        step: s.step,
        role: s.role
      })),
      meta: encryptedMeta,
      expiresInDays,
      source: "agent"
    })
  });
  if (!createRes.ok) throw await parseErrorResponse(createRes);
  const created = await createRes.json();
  for (let seq = 0; seq < chunks.length; seq += 1) {
    const putRes = await fetchImpl(
      `${baseUrl}/api/sign/v1/uploads/${encodeURIComponent(created.uploadId)}/chunks/${seq}`,
      {
        method: "PUT",
        headers: makeHeaders(input, {
          Authorization: `Bearer ${manageToken}`,
          "Content-Type": "application/octet-stream"
        }),
        body: chunks[seq]
      }
    );
    if (!putRes.ok) throw await parseErrorResponse(putRes);
  }
  const pubRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}/publish`, {
    method: "POST",
    headers: makeHeaders(input, {
      Authorization: `Bearer ${manageToken}`,
      "Content-Type": "application/json"
    }),
    body: JSON.stringify({
      uploadId: created.uploadId,
      chunks: chunks.length,
      size: sealedDoc.byteLength,
      cipherSha256
    })
  });
  if (!pubRes.ok) throw await parseErrorResponse(pubRes);
  return {
    roomId,
    manageLink: buildLink(baseUrl, { roomId, k: roomKey, manageToken }),
    readOnlyLink: buildLink(baseUrl, { roomId, k: roomKey }),
    signerLinks: preparedSigners.map((s) => ({
      signerId: s.id,
      name: s.name,
      ...s.email ? { email: s.email } : {},
      role: s.role,
      step: s.step,
      link: buildLink(baseUrl, { roomId, k: roomKey, signerId: s.id, signerToken: s.token })
    })),
    statusToken: secrets.statusToken,
    expiresAt: created.expiresAt,
    nextStep: NEXT_STEP_SHARE_LINKS
  };
}
async function prepareHandoff(input) {
  const fetchImpl = input.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(input.baseUrl);
  const res = await fetchImpl(`${baseUrl}/mcp`, {
    method: "POST",
    headers: makeHeaders(input, {
      "Content-Type": "application/json",
      Accept: "application/json"
    }),
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "velopact_sign_prepare_handoff",
        arguments: {
          title: input.title,
          signers: input.signers,
          ...input.note ? { note: input.note } : {},
          ...input.expiresInDays ? { expiresInDays: input.expiresInDays } : {}
        }
      }
    })
  });
  if (!res.ok) throw await parseErrorResponse(res);
  const rpc = await res.json();
  if (rpc.error || rpc.result?.isError) {
    throw new VelopactError("bad_request", rpc.error?.message || rpc.result?.content?.[0]?.text || "Handoff failed.", 400);
  }
  const sc = rpc.result?.structuredContent;
  if (sc?.handoffUrl) {
    return {
      handoffUrl: sc.handoffUrl,
      expiresAt: sc.expiresAt ?? Date.now() + 36e5,
      nextStep: sc.nextStep || "Open this handoff link in a browser to review, encrypt, and send."
    };
  }
  const parsed = JSON.parse(rpc.result?.content?.[0]?.text || "{}");
  if (!parsed.handoffUrl) {
    throw new VelopactError("server_error", "Missing handoffUrl in server response.", 500);
  }
  return {
    handoffUrl: parsed.handoffUrl,
    expiresAt: parsed.expiresAt ?? Date.now() + 36e5,
    nextStep: parsed.nextStep || "Open this handoff link in a browser to review, encrypt, and send."
  };
}
async function getStatus(target, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  let roomId;
  let statusToken;
  let metaNames = null;
  if ("manageLink" in target) {
    const parsed = parseLink(target.manageLink);
    if (!parsed.k) throw new VelopactError("bad_request", "manageLink is missing #k= encryption key.", 400);
    roomId = parsed.roomId;
    const secrets = await deriveRoom(roomId, unb64u(parsed.k));
    statusToken = secrets.statusToken;
    try {
      const roomRes = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}`, {
        headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` })
      });
      if (roomRes.ok) {
        const roomData = await roomRes.json();
        if (roomData.meta) {
          const meta = await decryptJson(
            secrets.metaKey,
            roomId,
            "meta",
            0,
            roomData.meta
          );
          if (Array.isArray(meta.signers)) {
            metaNames = meta.signers.map((s) => s.name || "");
          }
        }
      }
    } catch {
    }
  } else {
    roomId = target.roomId;
    statusToken = target.statusToken;
  }
  const res = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(roomId)}/status`, {
    headers: makeHeaders(opts, { Authorization: `Bearer ${statusToken}` })
  });
  if (!res.ok) throw await parseErrorResponse(res);
  const data = await res.json();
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
      ...metaNames && metaNames[idx] ? { name: metaNames[idx] } : {}
    }))
  };
}
async function downloadArchive(target, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const parsed = parseLink(target.manageLink);
  if (!parsed.k) throw new VelopactError("bad_request", "manageLink is missing #k= encryption key.", 400);
  const secrets = await deriveRoom(parsed.roomId, unb64u(parsed.k));
  const [roomRes, evRes] = await Promise.all([
    fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}`, {
      headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` })
    }),
    fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/events`, {
      headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` })
    })
  ]);
  if (!roomRes.ok) throw await parseErrorResponse(roomRes);
  if (!evRes.ok) throw await parseErrorResponse(evRes);
  const room = await roomRes.json();
  const evData = await evRes.json();
  const latest = room.versions.find((v) => v.version === room.currentVersion);
  if (!latest) throw new VelopactError("not_found", "No document version available.", 404);
  const chunks = await Promise.all(
    Array.from({ length: latest.chunks }, async (_, seq) => {
      const cRes = await fetchImpl(
        `${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/versions/${latest.version}/chunks/${seq}`,
        { headers: makeHeaders(opts, { Authorization: `Bearer ${secrets.readToken}` }) }
      );
      if (!cRes.ok) throw await parseErrorResponse(cRes);
      return new Uint8Array(await cRes.arrayBuffer());
    })
  );
  const pdfBytes = await decryptBlob(secrets.docKey, parsed.roomId, "doc", latest.version, joinChunks(chunks));
  const actualSha = await sha256Hex(pdfBytes);
  const meta = room.meta ? await decryptJson(secrets.metaKey, parsed.roomId, "meta", 0, room.meta) : null;
  const expectedSha = room.finalSha256 || latest.docSha256 || meta?.docSha256;
  if (expectedSha && actualSha !== expectedSha) {
    throw new VelopactError("integrity_failed", "Decrypted PDF SHA-256 does not match server record.", 422);
  }
  const chainCheck = await verifyChain(evData.events || []);
  const chainValid = chainCheck.ok && (evData.events.length === 0 || chainCheck.head === room.chainHead);
  let sealValid = null;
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
        chainHead: room.chainHead
      },
      room.seal,
      room.sealKid
    );
  }
  const verified = room.status === "completed" ? chainValid && sealValid === true : chainValid && sealValid !== false;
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
      title: meta?.title || "Document",
      status: room.status,
      finalSha256: actualSha,
      completedAt: room.completedAt,
      chainHead: room.chainHead,
      chainValid,
      sealValid,
      sealKid: room.sealKid,
      ...meta?.documents ? { documents: meta.documents } : {},
      eventsCount: (evData.events || []).length
    },
    events: evData.events || []
  };
}
async function downloadSigned(target, opts = {}) {
  const full = await downloadArchive(target, opts);
  return {
    roomId: full.roomId,
    status: full.status,
    pdfBytes: full.pdfBytes,
    sha256: full.sha256,
    chainValid: full.chainValid,
    sealValid: full.sealValid,
    sealKid: full.sealKid,
    verified: full.verified
  };
}
async function verifyHash(sha2562, opts = {}) {
  const clean = sha2562.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new VelopactError("bad_request", "sha256 must be a 64-character lowercase hex string.", 400);
  }
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const res = await fetchImpl(`${baseUrl}/api/sign/v1/verify/${clean}`, {
    headers: makeHeaders(opts)
  });
  if (!res.ok) throw await parseErrorResponse(res);
  const data = await res.json();
  if (!data.found || !data.record) {
    return { found: false, sha256: clean, chainValid: null, sealValid: null };
  }
  const hashBound = data.record.finalSha256.toLowerCase() === clean;
  const chainCheck = data.events ? await verifyChain(data.events) : { ok: true, head: data.record.chainHead };
  const chainValid = hashBound && chainCheck.ok && chainCheck.head === data.record.chainHead;
  const sealValid = hashBound ? await verifySealAgainstKeys(baseUrl, fetchImpl, opts, data.record, data.seal, data.sealKid) : false;
  return {
    found: true,
    sha256: clean,
    chainValid,
    sealValid,
    record: data.record,
    seal: data.seal,
    sealKid: data.sealKid
  };
}
async function verifyFile(bytes, opts = {}) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const hash = await sha256Hex(u8);
  return verifyHash(hash, opts);
}
async function voidRoom(target, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const parsed = parseLink(target.manageLink);
  if (!parsed.manageToken) {
    throw new VelopactError("bad_request", "manageLink is missing manageToken (&m=).", 400);
  }
  const res = await fetchImpl(`${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}/void`, {
    method: "POST",
    headers: makeHeaders(opts, { Authorization: `Bearer ${parsed.manageToken}` })
  });
  if (!res.ok) throw await parseErrorResponse(res);
  return { ok: true, roomId: parsed.roomId, status: "voided" };
}
async function deleteRoom(target, opts = {}) {
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const baseUrl = normalizeBaseUrl(opts.baseUrl);
  const parsed = parseLink(target.manageLink);
  if (!parsed.manageToken) {
    throw new VelopactError("bad_request", "manageLink is missing manageToken (&m=).", 400);
  }
  const keep = target.keepRecord === false ? "false" : "true";
  const res = await fetchImpl(
    `${baseUrl}/api/sign/v1/rooms/${encodeURIComponent(parsed.roomId)}?keepRecord=${keep}`,
    {
      method: "DELETE",
      headers: makeHeaders(opts, { Authorization: `Bearer ${parsed.manageToken}` })
    }
  );
  if (!res.ok) throw await parseErrorResponse(res);
  return { ok: true, roomId: parsed.roomId };
}

// packages/sign/src/cli.ts
function resolveStorePath(io) {
  if (io.storePath) return io.storePath;
  const envPath = (io.env ?? process.env).VELOPACT_STORE_PATH;
  if (envPath) return envPath;
  return path.join(os.homedir(), ".velopact", "rooms.json");
}
function loadCliRooms(storePath) {
  if (!existsSync(storePath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(storePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}
function saveCliRoom(storePath, entry) {
  const dir = path.dirname(storePath);
  mkdirSync(dir, { recursive: true, mode: 448 });
  const all = loadCliRooms(storePath);
  all[entry.roomId] = entry;
  writeFileSync(storePath, JSON.stringify(all, null, 2), { mode: 384 });
  try {
    chmodSync(storePath, 384);
  } catch {
  }
}
function parseSignerSpec(raw) {
  const trimmed = raw.trim();
  const match = /^(.*?)<([^<>\s]+@[^<>\s]+)>$/.exec(trimmed);
  if (match) {
    const name = match[1].trim() || match[2].trim();
    return { name, email: match[2].trim() };
  }
  return { name: trimmed };
}
function resolveManageLink(target, storePath) {
  if (/^https?:\/\//i.test(target) && target.includes("#")) {
    return target;
  }
  const saved = loadCliRooms(storePath)[target];
  if (!saved?.manageLink) {
    throw new VelopactError(
      "not_found",
      `Room "${target}" not found in ${storePath}. Pass the full manage link instead.`,
      404
    );
  }
  return saved.manageLink;
}
function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  const bools = /* @__PURE__ */ new Set();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json" || arg === "--show-links" || arg === "--help" || arg === "-h" || arg === "--delete-record") {
      bools.add(arg);
      continue;
    }
    if (arg.startsWith("--") || arg === "-o") {
      const next = argv[i + 1];
      if (next === void 0 || next.startsWith("--")) {
        bools.add(arg);
      } else {
        if (!flags[arg]) flags[arg] = [];
        flags[arg].push(next);
        i += 1;
      }
      continue;
    }
    positionals.push(arg);
  }
  return { positionals, flags, bools };
}
var HELP_TEXT = `velopact - Zero-knowledge PDF e-signature CLI (@velopact/sign)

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
`;
async function runCli(argv, io) {
  const { positionals, flags, bools } = parseArgs(argv);
  const cmd = positionals[0];
  const jsonMode = bools.has("--json");
  const showLinks = bools.has("--show-links");
  const env = io.env ?? process.env;
  const storePath = resolveStorePath(io);
  const clientOpts = {
    baseUrl: flags["--base-url"]?.[0] || env.VELOPACT_BASE_URL || DEFAULT_BASE_URL,
    apiKey: flags["--api-key"]?.[0] || env.VELOPACT_API_KEY,
    fetch: io.fetch
  };
  if (!cmd || bools.has("--help") || bools.has("-h")) {
    io.stdout(HELP_TEXT);
    return 0;
  }
  try {
    if (cmd === "send") {
      const filePath = positionals[1];
      const rawSigners = flags["--signer"] || [];
      if (!filePath || rawSigners.length === 0) {
        io.stderr('Usage: velopact send <file.pdf> --signer "Name <email>" [--title "..."]');
        return 2;
      }
      if (!existsSync(filePath)) {
        io.stderr(`File not found: ${filePath}`);
        return 1;
      }
      const pdfBytes = new Uint8Array(readFileSync(filePath));
      const expiresRaw = Number(flags["--expires"]?.[0] ?? 14);
      if (expiresRaw !== 7 && expiresRaw !== 14 && expiresRaw !== 30) {
        io.stderr("--expires must be 7, 14, or 30.");
        return 2;
      }
      const orderRaw = flags["--order"]?.[0] ?? "parallel";
      if (orderRaw !== "parallel" && orderRaw !== "sequential" && orderRaw !== "steps") {
        io.stderr("--order must be parallel, sequential, or steps.");
        return 2;
      }
      const title = flags["--title"]?.[0] || path.basename(filePath, path.extname(filePath));
      const senderName = flags["--sender"]?.[0] || env.VELOPACT_SENDER_NAME || "Sender";
      const signers = rawSigners.map(parseSignerSpec);
      const res = await createRoom({
        ...clientOpts,
        pdf: pdfBytes,
        title,
        fileName: path.basename(filePath),
        senderName,
        signers,
        expiresInDays: expiresRaw,
        order: orderRaw,
        note: flags["--note"]?.[0]
      });
      saveCliRoom(storePath, {
        roomId: res.roomId,
        title,
        manageLink: res.manageLink,
        statusToken: res.statusToken,
        signerLinks: res.signerLinks.map((s) => ({ name: s.name, email: s.email, link: s.link })),
        createdAt: (/* @__PURE__ */ new Date()).toISOString()
      });
      if (jsonMode) {
        io.stderr("These links contain the document key.");
        io.stdout(JSON.stringify({ ...res, storePath }, null, 2));
        return 0;
      }
      io.stdout(`Room created: ${res.roomId}`);
      io.stdout(`Signer links: ${res.signerLinks.length}`);
      io.stdout(`Keys saved (0600): ${storePath}`);
      io.stdout(`Next step: ${res.nextStep}`);
      if (showLinks) {
        io.stderr("These links contain the document key.");
        for (const sl of res.signerLinks) {
          io.stdout(`  ${sl.name}: ${sl.link}`);
        }
        io.stdout(`  Manage: ${res.manageLink}`);
      } else {
        io.stdout("Pass --show-links or --json to print signing links containing the encryption key.");
      }
      return 0;
    }
    if (cmd === "handoff") {
      const title = flags["--title"]?.[0];
      const rawSigners = flags["--signer"] || [];
      if (!title || rawSigners.length === 0) {
        io.stderr('Usage: velopact handoff --title "..." --signer "Name <email>"');
        return 2;
      }
      const res = await prepareHandoff({
        ...clientOpts,
        title,
        signers: rawSigners.map(parseSignerSpec),
        note: flags["--note"]?.[0]
      });
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2));
      } else {
        io.stdout(`Handoff link: ${res.handoffUrl}`);
        io.stdout(`Next step: ${res.nextStep}`);
      }
      return 0;
    }
    if (cmd === "status") {
      const target = positionals[1];
      if (!target) {
        io.stderr("Usage: velopact status <roomId | manage-link>");
        return 2;
      }
      const manageLink = resolveManageLink(target, storePath);
      const res = await getStatus({ manageLink }, clientOpts);
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2));
      } else {
        io.stdout(`Room ${res.roomId}: ${res.status} (${res.signedCount}/${res.signerCount} signed)`);
      }
      return 0;
    }
    if (cmd === "download") {
      const target = positionals[1];
      if (!target) {
        io.stderr("Usage: velopact download <roomId | manage-link> [-o output.pdf]");
        return 2;
      }
      const manageLink = resolveManageLink(target, storePath);
      const res = await downloadSigned({ manageLink }, clientOpts);
      const outPath = flags["-o"]?.[0] || flags["--output"]?.[0] || `${res.roomId}-signed.pdf`;
      writeFileSync(outPath, res.pdfBytes);
      if (jsonMode) {
        io.stdout(
          JSON.stringify(
            {
              roomId: res.roomId,
              outputPath: outPath,
              sha256: res.sha256,
              chainValid: res.chainValid,
              sealValid: res.sealValid,
              verified: res.verified
            },
            null,
            2
          )
        );
      } else {
        io.stdout(`Saved ${outPath} (SHA-256: ${res.sha256}, verified: ${res.verified})`);
      }
      return res.verified ? 0 : 3;
    }
    if (cmd === "archive") {
      const target = positionals[1];
      if (!target) {
        io.stderr("Usage: velopact archive <roomId | manage-link> [-o archive-dir-or-file]");
        return 2;
      }
      const manageLink = resolveManageLink(target, storePath);
      const res = await downloadArchive({ manageLink }, clientOpts);
      const outPdf = flags["-o"]?.[0] || flags["--output"]?.[0] || `${res.roomId}-signed.pdf`;
      const outManifest = `${outPdf}.manifest.json`;
      writeFileSync(outPdf, res.pdfBytes);
      writeFileSync(outManifest, JSON.stringify({ manifest: res.manifest, events: res.events }, null, 2));
      if (jsonMode) {
        io.stdout(
          JSON.stringify(
            {
              roomId: res.roomId,
              pdfPath: outPdf,
              manifestPath: outManifest,
              verified: res.verified,
              manifest: res.manifest
            },
            null,
            2
          )
        );
      } else {
        io.stdout(`Archive saved: ${outPdf} + ${outManifest} (verified: ${res.verified})`);
      }
      return res.verified ? 0 : 3;
    }
    if (cmd === "verify") {
      const filePath = positionals[1];
      if (!filePath) {
        io.stderr("Usage: velopact verify <file.pdf>");
        return 2;
      }
      if (!existsSync(filePath)) {
        io.stderr(`File not found: ${filePath}`);
        return 1;
      }
      const bytes = new Uint8Array(readFileSync(filePath));
      const res = await verifyFile(bytes, clientOpts);
      const ok = res.found && res.chainValid === true && res.sealValid === true;
      if (jsonMode) {
        io.stdout(JSON.stringify(res, null, 2));
      } else if (ok) {
        io.stdout(`Verified: ${res.sha256} (room ${res.record?.roomId}, chainValid=${res.chainValid})`);
      } else {
        io.stdout(`Verification failed: ${res.sha256} (found=${res.found})`);
      }
      return ok ? 0 : 3;
    }
    if (cmd === "void") {
      const target = positionals[1];
      if (!target) {
        io.stderr("Usage: velopact void <roomId | manage-link>");
        return 2;
      }
      const manageLink = resolveManageLink(target, storePath);
      const res = await voidRoom({ manageLink }, clientOpts);
      if (jsonMode) io.stdout(JSON.stringify(res, null, 2));
      else io.stdout(`Room ${res.roomId} voided.`);
      return 0;
    }
    if (cmd === "delete") {
      const target = positionals[1];
      if (!target) {
        io.stderr("Usage: velopact delete <roomId | manage-link> [--delete-record]");
        return 2;
      }
      const manageLink = resolveManageLink(target, storePath);
      const res = await deleteRoom({ manageLink, keepRecord: !bools.has("--delete-record") }, clientOpts);
      if (jsonMode) io.stdout(JSON.stringify(res, null, 2));
      else io.stdout(`Room ${res.roomId} deleted.`);
      return 0;
    }
    io.stderr(`Unknown command: ${cmd}. Run "velopact --help" for usage.`);
    return 2;
  } catch (err) {
    const msg = err instanceof VelopactError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : String(err);
    if (jsonMode) {
      io.stdout(JSON.stringify({ ok: false, error: msg }, null, 2));
    } else {
      io.stderr(`Error: ${msg}`);
    }
    return 1;
  }
}
export {
  loadCliRooms,
  runCli,
  saveCliRoom
};
