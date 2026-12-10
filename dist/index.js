var __defProp = Object.defineProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// packages/sign/src/sign-crypto.ts
var sign_crypto_exports = {};
__export(sign_crypto_exports, {
  CHUNK_BYTES: () => CHUNK_BYTES,
  MAX_DOC_BYTES: () => MAX_DOC_BYTES,
  MAX_SIGNERS: () => MAX_SIGNERS,
  PBKDF2_ITERATIONS: () => PBKDF2_ITERATIONS,
  SIGN_V: () => SIGN_V,
  b64u: () => b64u,
  buildLink: () => buildLink,
  decryptBlob: () => decryptBlob,
  decryptJson: () => decryptJson,
  deriveRoom: () => deriveRoom,
  encryptBlob: () => encryptBlob,
  encryptJson: () => encryptJson,
  hex: () => hex,
  joinChunks: () => joinChunks,
  newAccessCode: () => newAccessCode,
  newRoomId: () => newRoomId,
  newRoomKey: () => newRoomKey,
  newSignerId: () => newSignerId,
  newToken: () => newToken,
  parseLink: () => parseLink,
  randomBytes: () => randomBytes,
  sha256: () => sha256,
  sha256Hex: () => sha256Hex,
  splitChunks: () => splitChunks,
  tokenHash: () => tokenHash,
  unb64u: () => unb64u,
  unwrapKeyWithCode: () => unwrapKeyWithCode,
  wrapKeyWithCode: () => wrapKeyWithCode
});
var SIGN_V = "vp-sign-v1";
var CHUNK_BYTES = 524288;
var MAX_DOC_BYTES = 10 * 1024 * 1024;
var MAX_SIGNERS = 5;
var PBKDF2_ITERATIONS = 6e5;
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
function newAccessCode() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  let out = "";
  while (out.length < 10) {
    const b = randomBytes(1)[0];
    if (b < 248) out += alphabet[b % 31];
  }
  return `${out.slice(0, 5)}-${out.slice(5)}`;
}
async function codeKey(roomId, code) {
  const norm = code.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const base = await subtle.importKey("raw", bs(te.encode(norm)), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bs(te.encode(`${SIGN_V}/code|${roomId}`)), iterations: PBKDF2_ITERATIONS },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function wrapKeyWithCode(roomKey, roomId, code) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(te.encode(`${SIGN_V}|${roomId}|kw`)) }, await codeKey(roomId, code), bs(roomKey))
  );
  return b64u(joinChunks([iv, ct]));
}
async function unwrapKeyWithCode(kw, roomId, code) {
  const raw = unb64u(kw);
  try {
    return new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: bs(raw.subarray(0, 12)), additionalData: bs(te.encode(`${SIGN_V}|${roomId}|kw`)) },
        await codeKey(roomId, code),
        bs(raw.subarray(12))
      )
    );
  } catch {
    throw new Error("wrong_code");
  }
}

// packages/sign/src/sign-chain.ts
var sign_chain_exports = {};
__export(sign_chain_exports, {
  GENESIS: () => GENESIS,
  appendEvent: () => appendEvent,
  canonicalJson: () => canonicalJson,
  eventHash: () => eventHash,
  generateSealKeyPair: () => generateSealKeyPair,
  sealMessage: () => sealMessage,
  signSeal: () => signSeal,
  signText: () => signText,
  verifyChain: () => verifyChain,
  verifySeal: () => verifySeal,
  verifyText: () => verifyText
});
var te2 = new TextEncoder();
var subtle2 = globalThis.crypto.subtle;
var bs2 = (u) => u;
var GENESIS = "0".repeat(64);
var hex2 = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
var sha256Hex2 = async (s) => hex2(new Uint8Array(await subtle2.digest("SHA-256", bs2(te2.encode(s)))));
function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const o = value;
  return `{${Object.keys(o).filter((k) => o[k] !== void 0).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`).join(",")}}`;
}
var eventHash = (prevHash, seq, type, actor, at, data) => sha256Hex2(`${prevHash}
${seq}
${type}
${actor}
${at}
${data}`);
async function appendEvent(prev, type, actor, at, dataObj) {
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.hash : GENESIS;
  const data = canonicalJson(dataObj);
  return { seq, type, actor, at, data, prevHash, hash: await eventHash(prevHash, seq, type, actor, at, data) };
}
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
var b64u2 = (bytes) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
var unb64 = (s) => {
  const n = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(n + "=".repeat((4 - n.length % 4) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
async function signSeal(privatePkcs8B64, record) {
  const key = await subtle2.importKey("pkcs8", bs2(unb64(privatePkcs8B64)), { name: "Ed25519" }, false, ["sign"]);
  return b64u2(new Uint8Array(await subtle2.sign({ name: "Ed25519" }, key, bs2(te2.encode(sealMessage(record))))));
}
async function verifySeal(publicJwk, record, seal) {
  try {
    const key = await subtle2.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return await subtle2.verify({ name: "Ed25519" }, key, bs2(unb64(seal)), bs2(te2.encode(sealMessage(record))));
  } catch {
    return false;
  }
}
async function signText(privatePkcs8B64, message) {
  if (message.startsWith("velopact-seal-v1")) throw new Error("reserved_prefix");
  const key = await subtle2.importKey("pkcs8", bs2(unb64(privatePkcs8B64)), { name: "Ed25519" }, false, ["sign"]);
  return b64u2(new Uint8Array(await subtle2.sign({ name: "Ed25519" }, key, bs2(te2.encode(message)))));
}
async function verifyText(publicJwk, message, signature) {
  try {
    if (message.startsWith("velopact-seal-v1")) return false;
    const key = await subtle2.importKey("jwk", publicJwk, { name: "Ed25519" }, false, ["verify"]);
    return await subtle2.verify({ name: "Ed25519" }, key, bs2(unb64(signature)), bs2(te2.encode(message)));
  } catch {
    return false;
  }
}
async function generateSealKeyPair() {
  const pair = await subtle2.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const publicJwk = await subtle2.exportKey("jwk", pair.publicKey);
  const pkcs8 = new Uint8Array(await subtle2.exportKey("pkcs8", pair.privateKey));
  const b64 = btoa(String.fromCharCode(...pkcs8));
  return { publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x }, privatePkcs8B64: b64 };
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
async function verifyHash(sha2563, opts = {}) {
  const clean = sha2563.trim().toLowerCase();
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

// packages/sign/src/sign-extras.ts
var sign_extras_exports = {};
__export(sign_extras_exports, {
  GOOGLE_ISSUERS: () => GOOGLE_ISSUERS,
  MICROSOFT_ISSUERS: () => MICROSOFT_ISSUERS,
  PBKDF2_ITERATIONS: () => PBKDF2_ITERATIONS2,
  domainClaimMessage: () => domainClaimMessage,
  idTokenEmail: () => idTokenEmail,
  idTokenSubject: () => idTokenSubject,
  identityNonce: () => identityNonce,
  keyCheck: () => keyCheck,
  logLeaf: () => logLeaf,
  merkleProof: () => merkleProof,
  merkleRoot: () => merkleRoot,
  newBoxKeyPair: () => newBoxKeyPair,
  newRecoveryCodes: () => newRecoveryCodes,
  normalizeCode: () => normalizeCode,
  openBox: () => openBox,
  sealBox: () => sealBox,
  signWebhook: () => signWebhook,
  unwrapSecret: () => unwrapSecret,
  vapidAuthHeader: () => vapidAuthHeader,
  verifyIdToken: () => verifyIdToken,
  verifyMerkleProof: () => verifyMerkleProof,
  verifyWebhook: () => verifyWebhook,
  wrapSecret: () => wrapSecret
});
var te3 = new TextEncoder();
var subtle3 = globalThis.crypto.subtle;
var bs3 = (u) => u;
var rand = (n) => {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
};
var cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};
var b64u3 = (bytes) => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
var unb64u2 = (s) => {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad_base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
var hex3 = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
var sha2562 = async (b) => new Uint8Array(await subtle3.digest("SHA-256", bs3(b)));
var PBKDF2_ITERATIONS2 = 6e5;
var normalizeCode = (code) => code.toUpperCase().replace(/[^A-Z0-9]/g, "");
function newRecoveryCodes(count = 8) {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const one = () => {
    let out = "";
    while (out.length < 15) {
      const b = rand(1)[0];
      if (b < 248) out += alphabet[b % 31];
    }
    return `${out.slice(0, 5)}-${out.slice(5, 10)}-${out.slice(10)}`;
  };
  return Array.from({ length: count }, one);
}
async function passwordKey(password, salt, iterations) {
  const base = await subtle3.importKey("raw", bs3(te3.encode(password.normalize("NFKC"))), "PBKDF2", false, ["deriveKey"]);
  return subtle3.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: bs3(salt), iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function wrapSecret(secret, password, context, iterations = PBKDF2_ITERATIONS2) {
  const salt = rand(16);
  const iv = rand(12);
  const key = await passwordKey(password, salt, iterations);
  const ct = new Uint8Array(await subtle3.encrypt({ name: "AES-GCM", iv: bs3(iv), additionalData: bs3(te3.encode(`vp-wrap-v1|${context}`)) }, key, bs3(secret)));
  return b64u3(cat(salt, iv, ct));
}
async function unwrapSecret(wrapped, password, context, iterations = PBKDF2_ITERATIONS2) {
  const raw = unb64u2(wrapped);
  if (raw.length < 16 + 12 + 16) throw new Error("wrong_password");
  try {
    const key = await passwordKey(password, raw.subarray(0, 16), iterations);
    return new Uint8Array(await subtle3.decrypt({ name: "AES-GCM", iv: bs3(raw.subarray(16, 28)), additionalData: bs3(te3.encode(`vp-wrap-v1|${context}`)) }, key, bs3(raw.subarray(28))));
  } catch {
    throw new Error("wrong_password");
  }
}
async function newBoxKeyPair() {
  const pair = await subtle3.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = await subtle3.exportKey("jwk", pair.publicKey);
  const priv = await subtle3.exportKey("jwk", pair.privateKey);
  return { publicJwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }, privateJwk: { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y, d: priv.d } };
}
async function boxKey(shared, ephRaw, recipientRaw, context) {
  const base = await subtle3.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle3.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: bs3(cat(ephRaw, recipientRaw)), info: bs3(te3.encode(`vp-box-v1|${context}`)) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function sealBox(recipientPublicJwk, plain, context) {
  const recipient = await subtle3.importKey("jwk", recipientPublicJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
  const recipientRaw = new Uint8Array(await subtle3.exportKey("raw", recipient));
  const eph = await subtle3.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ephRaw = new Uint8Array(await subtle3.exportKey("raw", eph.publicKey));
  const shared = await subtle3.deriveBits({ name: "ECDH", public: recipient }, eph.privateKey, 256);
  const iv = rand(12);
  const key = await boxKey(shared, ephRaw, recipientRaw, context);
  const ct = new Uint8Array(await subtle3.encrypt({ name: "AES-GCM", iv: bs3(iv), additionalData: bs3(te3.encode(`vp-box-v1|${context}`)) }, key, bs3(plain)));
  return cat(ephRaw, iv, ct);
}
async function openBox(recipient, sealed, context) {
  if (sealed.length < 65 + 12 + 16) throw new Error("box_open_failed");
  try {
    const priv = await subtle3.importKey("jwk", recipient.privateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pub = await subtle3.importKey("jwk", recipient.publicJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
    const recipientRaw = new Uint8Array(await subtle3.exportKey("raw", pub));
    const ephRaw = sealed.subarray(0, 65);
    const eph = await subtle3.importKey("raw", bs3(ephRaw), { name: "ECDH", namedCurve: "P-256" }, true, []);
    const shared = await subtle3.deriveBits({ name: "ECDH", public: eph }, priv, 256);
    const key = await boxKey(shared, ephRaw, recipientRaw, context);
    return new Uint8Array(
      await subtle3.decrypt({ name: "AES-GCM", iv: bs3(sealed.subarray(65, 77)), additionalData: bs3(te3.encode(`vp-box-v1|${context}`)) }, key, bs3(sealed.subarray(77)))
    );
  } catch {
    throw new Error("box_open_failed");
  }
}
var leafHash = (leaf) => sha2562(cat(Uint8Array.of(0), leaf));
var nodeHash = (l, r) => sha2562(cat(Uint8Array.of(1), l, r));
var split = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
var logLeaf = (sealMessage2, seal) => te3.encode(`velopact-log-v1
${sealMessage2}
seal:${seal}`);
async function merkleRoot(leaves) {
  if (leaves.length === 0) return sha2562(new Uint8Array(0));
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = split(leaves.length);
  return nodeHash(await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k)));
}
async function merkleProof(leaves, index) {
  if (index < 0 || index >= leaves.length) throw new Error("bad_index");
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (index < k) return [...await merkleProof(leaves.slice(0, k), index), await merkleRoot(leaves.slice(k))];
  return [...await merkleProof(leaves.slice(k), index - k), await merkleRoot(leaves.slice(0, k))];
}
async function verifyMerkleProof(leaf, index, size, proof, root) {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = await leafHash(leaf);
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = await nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = await nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && hex3(r) === hex3(root);
}
async function signWebhook(secret, timestampSec, body) {
  const key = await subtle3.importKey("raw", bs3(te3.encode(secret)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await subtle3.sign("HMAC", key, bs3(te3.encode(`${timestampSec}.${body}`))));
  return `t=${timestampSec},v1=${hex3(mac)}`;
}
async function verifyWebhook(secret, header, body, nowSec, toleranceSec = 300) {
  const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(header);
  if (!m) return false;
  const t = Number(m[1]);
  if (Math.abs(nowSec - t) > toleranceSec) return false;
  const expect = await signWebhook(secret, t, body);
  let diff = expect.length ^ header.length;
  for (let i = 0; i < expect.length; i++) diff |= expect.charCodeAt(i) ^ header.charCodeAt(i % header.length);
  return diff === 0;
}
async function identityNonce(roomId, signerId, baseDocSha256) {
  return b64u3(await sha2562(te3.encode(`vp-idp-v1|${roomId}|${signerId}|${baseDocSha256}`)));
}
var GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];
var MICROSOFT_ISSUERS = [/^https:\/\/login\.microsoftonline\.com\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/v2\.0$/];
var jsonPart = (part) => {
  try {
    const v = JSON.parse(new TextDecoder().decode(unb64u2(part)));
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("bad_token");
    return v;
  } catch {
    throw new Error("bad_token");
  }
};
async function verifyIdToken(idToken, check) {
  const parts = idToken.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) throw new Error("bad_token");
  const header = jsonPart(parts[0]);
  const claims = jsonPart(parts[1]);
  if (header.alg !== "RS256") throw new Error("bad_alg");
  if (check.jwk.kid !== void 0 && header.kid !== check.jwk.kid) throw new Error("bad_kid");
  if (check.jwk.kty !== "RSA" || typeof check.jwk.n !== "string" || typeof check.jwk.e !== "string") throw new Error("bad_kid");
  let ok = false;
  try {
    const key = await subtle3.importKey("jwk", { kty: "RSA", n: check.jwk.n, e: check.jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await subtle3.verify({ name: "RSASSA-PKCS1-v1_5" }, key, bs3(unb64u2(parts[2])), bs3(te3.encode(`${parts[0]}.${parts[1]}`)));
  } catch {
    ok = false;
  }
  if (!ok) throw new Error("bad_signature");
  const skew = check.skewSec ?? 60;
  const iss = claims.iss;
  if (typeof iss !== "string" || !check.issuers.some((i) => typeof i === "string" ? i === iss : i.test(iss))) throw new Error("bad_issuer");
  const aud = claims.aud;
  const audOk = typeof aud === "string" ? aud === check.audience : Array.isArray(aud) && aud.includes(check.audience) && (aud.length === 1 || claims.azp === check.audience);
  if (!audOk) throw new Error("bad_audience");
  if (claims.azp !== void 0 && claims.azp !== check.audience) throw new Error("bad_audience");
  if (typeof claims.exp !== "number" || check.nowSec > claims.exp + skew) throw new Error("expired");
  if (typeof claims.iat === "number" && claims.iat > check.nowSec + skew) throw new Error("not_yet_valid");
  if (typeof claims.nbf === "number" && claims.nbf > check.nowSec + skew) throw new Error("not_yet_valid");
  if (typeof claims.nonce !== "string" || claims.nonce !== check.nonce) throw new Error("bad_nonce");
  if (typeof claims.sub !== "string" || claims.sub.length === 0) throw new Error("bad_token");
  return claims;
}
var truthy = (v) => v === true || v === "true" || v === 1 || v === "1";
function idTokenEmail(provider, claims) {
  const email = claims.email;
  if (typeof email !== "string" || !/^[^@\s]+@[^@\s]+$/.test(email)) return null;
  const verified = provider === "google" ? truthy(claims.email_verified) : truthy(claims.xms_edov);
  return verified ? email.toLowerCase() : null;
}
function idTokenSubject(provider, claims) {
  if (provider === "google") return `google:${claims.sub}`;
  if (typeof claims.tid !== "string" || typeof claims.oid !== "string") throw new Error("bad_token");
  return `microsoft:${claims.tid}:${claims.oid}`;
}
async function keyCheck(publicJwk) {
  if (publicJwk.kty !== "EC" || publicJwk.crv !== "P-256" || typeof publicJwk.x !== "string" || typeof publicJwk.y !== "string") throw new Error("bad_key");
  const canon = `{"crv":"P-256","kty":"EC","x":"${publicJwk.x}","y":"${publicJwk.y}"}`;
  const h = await sha2562(te3.encode(canon));
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let bits = 0n;
  for (let i = 0; i < 8; i++) bits = bits << 8n | BigInt(h[i]);
  let out = "";
  for (let i = 0; i < 12; i++) out += alphabet[Number(bits >> BigInt(59 - 5 * i) & 31n)];
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8)}`;
}
var domainClaimMessage = (workspaceId, domain, issuedAtIso) => `velopact-domain-v1
${workspaceId}
${domain.toLowerCase()}
${issuedAtIso}`;
async function vapidAuthHeader(privateJwk, publicKeyB64u, audience, subject, nowSec, ttlSec = 12 * 3600) {
  if (ttlSec > 24 * 3600) throw new Error("ttl_too_long");
  const key = await subtle3.importKey("jwk", privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64u3(te3.encode('{"typ":"JWT","alg":"ES256"}'));
  const body = b64u3(te3.encode(JSON.stringify({ aud: audience, exp: nowSec + ttlSec, sub: subject })));
  const sig = new Uint8Array(await subtle3.sign({ name: "ECDSA", hash: "SHA-256" }, key, bs3(te3.encode(`${head}.${body}`))));
  return `vapid t=${head}.${body}.${b64u3(sig)}, k=${publicKeyB64u}`;
}
export {
  DEFAULT_BASE_URL,
  NEXT_STEP_SHARE_LINKS,
  SDK_VERSION,
  VelopactError,
  sign_chain_exports as chain,
  createRoom,
  sign_crypto_exports as crypto,
  deleteRoom,
  downloadArchive,
  downloadSigned,
  sign_extras_exports as extras,
  getStatus,
  getWorkspacePolicies,
  prepareHandoff,
  resolveSealKeyJwk,
  verifyFile,
  verifyHash,
  voidRoom
};
