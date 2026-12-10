/**
 * Velopact · sign-extras v1 · эталон для волн W51-W100.
 *
 * Без зависимостей: только WebCrypto. Работает в браузере, в Cloudflare Workers и в Node 20+.
 * В проект копируется как есть: src/sign/extras.ts (и functions/_lib/sign/extras.ts для серверных частей).
 * Правило P12 действует и здесь: алгоритмы, строки контекста и раскладку байтов менять нельзя.
 *
 * Что внутри:
 *   1. wrapSecret / unwrapSecret   обёртка секрета паролем или кодом восстановления (W52)
 *   2. sealBox / openBox           шифрование для владельца открытого ключа, ECDH P-256 (W57, W69)
 *   3. merkleRoot / merkleProof / verifyMerkleProof   журнал прозрачности по RFC 6962 (W77)
 *   4. signWebhook / verifyWebhook подпись веб-хука HMAC-SHA-256 (W65)
 *   5. identityNonce               привязка входа через Google или Microsoft к документу (W76)
 *   6. newRecoveryCodes, normalizeCode
 *   7. verifyIdToken, idTokenEmail, idTokenSubject   проверка токена Google и Microsoft (W75, W76)
 *   8. keyCheck                    отпечаток ключа участника для сверки голосом (W69)
 *   9. domainClaimMessage          строка утверждения о домене пространства (W75)
 *  10. vapidAuthHeader             заголовок Web Push без тела по RFC 8292 (W62)
 */

const te = new TextEncoder();
const subtle = globalThis.crypto.subtle;
const bs = (u: Uint8Array): BufferSource => u as unknown as BufferSource;

const rand = (n: number): Uint8Array => {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
};
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};
const b64u = (bytes: Uint8Array): string => {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s: string): Uint8Array => {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad_base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (b: Uint8Array): Promise<Uint8Array> => new Uint8Array(await subtle.digest("SHA-256", bs(b)));

export const PBKDF2_ITERATIONS = 600_000;

/* ---------- 1. Обёртка секрета паролем ---------- */

/** Коды: верхний регистр, только буквы и цифры. Парольные фразы передаются как есть после NFKC. */
export const normalizeCode = (code: string): string => code.toUpperCase().replace(/[^A-Z0-9]/g, "");

/** Восемь кодов вида ABCDE-FGHJK-MNPQR: 15 знаков из 31, около 74 бит каждый. */
export function newRecoveryCodes(count: number = 8): string[] {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const one = (): string => {
    let out = "";
    while (out.length < 15) {
      const b = rand(1)[0];
      if (b < 248) out += alphabet[b % 31];
    }
    return `${out.slice(0, 5)}-${out.slice(5, 10)}-${out.slice(10)}`;
  };
  return Array.from({ length: count }, one);
}

async function passwordKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", bs(te.encode(password.normalize("NFKC"))), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: bs(salt), iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/**
 * context отличает назначения: "vault|<userId>|passphrase", "vault|<userId>|recovery|<n>".
 * Результат: base64url от salt(16) || iv(12) || шифротекст с тегом.
 */
export async function wrapSecret(secret: Uint8Array, password: string, context: string, iterations: number = PBKDF2_ITERATIONS): Promise<string> {
  const salt = rand(16);
  const iv = rand(12);
  const key = await passwordKey(password, salt, iterations);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(te.encode(`vp-wrap-v1|${context}`)) }, key, bs(secret)));
  return b64u(cat(salt, iv, ct));
}

/** Бросает wrong_password при неверном пароле, чужом контексте или испорченных данных. */
export async function unwrapSecret(wrapped: string, password: string, context: string, iterations: number = PBKDF2_ITERATIONS): Promise<Uint8Array> {
  const raw = unb64u(wrapped);
  if (raw.length < 16 + 12 + 16) throw new Error("wrong_password");
  try {
    const key = await passwordKey(password, raw.subarray(0, 16), iterations);
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: bs(raw.subarray(16, 28)), additionalData: bs(te.encode(`vp-wrap-v1|${context}`)) }, key, bs(raw.subarray(28))));
  } catch {
    throw new Error("wrong_password");
  }
}

/* ---------- 2. Шифрование для владельца открытого ключа ---------- */

export type BoxKeyPair = { publicJwk: JsonWebKey; privateJwk: JsonWebKey };

/** Пара живёт в связке ключей владельца. Открытая часть отдаётся тем, кто ему пишет. */
export async function newBoxKeyPair(): Promise<BoxKeyPair> {
  const pair = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const pub = await subtle.exportKey("jwk", pair.publicKey);
  const priv = await subtle.exportKey("jwk", pair.privateKey);
  return { publicJwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }, privateJwk: { kty: priv.kty, crv: priv.crv, x: priv.x, y: priv.y, d: priv.d } };
}

async function boxKey(shared: ArrayBuffer, ephRaw: Uint8Array, recipientRaw: Uint8Array, context: string): Promise<CryptoKey> {
  const base = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: bs(cat(ephRaw, recipientRaw)), info: bs(te.encode(`vp-box-v1|${context}`)) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Шифрует plain так, что открыть может только владелец закрытого ключа.
 * Результат: открытый ключ отправителя (65 байт) || iv(12) || шифротекст с тегом.
 */
export async function sealBox(recipientPublicJwk: JsonWebKey, plain: Uint8Array, context: string): Promise<Uint8Array> {
  const recipient = await subtle.importKey("jwk", recipientPublicJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
  const recipientRaw = new Uint8Array(await subtle.exportKey("raw", recipient));
  const eph = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const ephRaw = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const shared = await subtle.deriveBits({ name: "ECDH", public: recipient }, eph.privateKey, 256);
  const iv = rand(12);
  const key = await boxKey(shared, ephRaw, recipientRaw, context);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: bs(iv), additionalData: bs(te.encode(`vp-box-v1|${context}`)) }, key, bs(plain)));
  return cat(ephRaw, iv, ct);
}

/** Бросает box_open_failed при чужом ключе, чужом контексте или испорченных данных. */
export async function openBox(recipient: BoxKeyPair, sealed: Uint8Array, context: string): Promise<Uint8Array> {
  if (sealed.length < 65 + 12 + 16) throw new Error("box_open_failed");
  try {
    const priv = await subtle.importKey("jwk", recipient.privateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pub = await subtle.importKey("jwk", recipient.publicJwk, { name: "ECDH", namedCurve: "P-256" }, true, []);
    const recipientRaw = new Uint8Array(await subtle.exportKey("raw", pub));
    const ephRaw = sealed.subarray(0, 65);
    const eph = await subtle.importKey("raw", bs(ephRaw), { name: "ECDH", namedCurve: "P-256" }, true, []);
    const shared = await subtle.deriveBits({ name: "ECDH", public: eph }, priv, 256);
    const key = await boxKey(shared, ephRaw, recipientRaw, context);
    return new Uint8Array(
      await subtle.decrypt({ name: "AES-GCM", iv: bs(sealed.subarray(65, 77)), additionalData: bs(te.encode(`vp-box-v1|${context}`)) }, key, bs(sealed.subarray(77))),
    );
  } catch {
    throw new Error("box_open_failed");
  }
}

/* ---------- 3. Журнал прозрачности: дерево Меркла по RFC 6962 ---------- */

const leafHash = (leaf: Uint8Array) => sha256(cat(Uint8Array.of(0), leaf));
const nodeHash = (l: Uint8Array, r: Uint8Array) => sha256(cat(Uint8Array.of(1), l, r));
const split = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

/** Лист журнала: запись о завершении вместе с печатью. Одинаково считают сервер и проверяющий. */
export const logLeaf = (sealMessage: string, seal: string): Uint8Array => te.encode(`velopact-log-v1\n${sealMessage}\nseal:${seal}`);

export async function merkleRoot(leaves: Uint8Array[]): Promise<Uint8Array> {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = split(leaves.length);
  return nodeHash(await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k)));
}

/** Путь включения листа index в дерево из всех leaves. */
export async function merkleProof(leaves: Uint8Array[], index: number): Promise<Uint8Array[]> {
  if (index < 0 || index >= leaves.length) throw new Error("bad_index");
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (index < k) return [...(await merkleProof(leaves.slice(0, k), index)), await merkleRoot(leaves.slice(k))];
  return [...(await merkleProof(leaves.slice(k), index - k)), await merkleRoot(leaves.slice(0, k))];
}

/** Проверка пути по RFC 9162, раздел 2.1.3.2. Работает без остальных листьев. */
export async function verifyMerkleProof(leaf: Uint8Array, index: number, size: number, proof: Uint8Array[], root: Uint8Array): Promise<boolean> {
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
  return sn === 0 && hex(r) === hex(root);
}

/* ---------- 4. Подпись веб-хука ---------- */

/** Заголовок Velopact-Signature: "t=<unix секунды>,v1=<hex HMAC-SHA-256 от строки t.body>". */
export async function signWebhook(secret: string, timestampSec: number, body: string): Promise<string> {
  const key = await subtle.importKey("raw", bs(te.encode(secret)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await subtle.sign("HMAC", key, bs(te.encode(`${timestampSec}.${body}`))));
  return `t=${timestampSec},v1=${hex(mac)}`;
}

/** Получатель веб-хука. toleranceSec защищает от повтора старого запроса. */
export async function verifyWebhook(secret: string, header: string, body: string, nowSec: number, toleranceSec: number = 300): Promise<boolean> {
  const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(header);
  if (!m) return false;
  const t = Number(m[1]);
  if (Math.abs(nowSec - t) > toleranceSec) return false;
  const expect = await signWebhook(secret, t, body);
  let diff = expect.length ^ header.length;
  for (let i = 0; i < expect.length; i++) diff |= expect.charCodeAt(i) ^ header.charCodeAt(i % header.length);
  return diff === 0;
}

/* ---------- 5. Привязка входа к документу ---------- */

/**
 * Значение nonce для входа через Google или Microsoft. Оно попадает в подписанный провайдером токен
 * и доказывает: этот аккаунт вошёл именно ради этого места в этой комнате и этого документа.
 */
export async function identityNonce(roomId: string, signerId: string, baseDocSha256: string): Promise<string> {
  return b64u(await sha256(te.encode(`vp-idp-v1|${roomId}|${signerId}|${baseDocSha256}`)));
}

/* ---------- 6. Токен провайдера входа ---------- */

export type IdTokenClaims = Record<string, unknown> & { iss: string; sub: string; exp: number };

export type IdTokenCheck = {
  /** Открытый ключ провайдера с тем же kid, что в заголовке токена. */
  jwk: JsonWebKey & { kid?: string };
  /** Наш идентификатор приложения у провайдера. */
  audience: string;
  /** Разрешённые издатели. Строка сравнивается целиком, RegExp обязан покрывать всю строку (^ и $). */
  issuers: (string | RegExp)[];
  /** Ожидаемый nonce. При подписи это identityNonce(roomId, signerId, baseDocSha256). */
  nonce: string;
  nowSec: number;
  /** Допуск на расхождение часов, по умолчанию 60 секунд. */
  skewSec?: number;
};

export const GOOGLE_ISSUERS: (string | RegExp)[] = ["https://accounts.google.com", "accounts.google.com"];
export const MICROSOFT_ISSUERS: (string | RegExp)[] = [/^https:\/\/login\.microsoftonline\.com\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/v2\.0$/];

const jsonPart = (part: string): Record<string, unknown> => {
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(unb64u(part)));
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("bad_token");
    return v as Record<string, unknown>;
  } catch {
    throw new Error("bad_token");
  }
};

/**
 * Проверяет подпись RS256 и поля iss, aud, azp, exp, iat, nbf, nonce. Возвращает поля токена.
 * Ошибки: bad_token, bad_alg, bad_kid, bad_signature, bad_issuer, bad_audience, expired, not_yet_valid, bad_nonce.
 * Почту из токена показывай как подтверждённую только через idTokenEmail().
 */
export async function verifyIdToken(idToken: string, check: IdTokenCheck): Promise<IdTokenClaims> {
  const parts = idToken.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) throw new Error("bad_token");
  const header = jsonPart(parts[0]);
  const claims = jsonPart(parts[1]);
  if (header.alg !== "RS256") throw new Error("bad_alg");
  if (check.jwk.kid !== undefined && header.kid !== check.jwk.kid) throw new Error("bad_kid");
  if (check.jwk.kty !== "RSA" || typeof check.jwk.n !== "string" || typeof check.jwk.e !== "string") throw new Error("bad_kid");
  let ok = false;
  try {
    const key = await subtle.importKey("jwk", { kty: "RSA", n: check.jwk.n, e: check.jwk.e, alg: "RS256", ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, bs(unb64u(parts[2])), bs(te.encode(`${parts[0]}.${parts[1]}`)));
  } catch {
    ok = false;
  }
  if (!ok) throw new Error("bad_signature");
  const skew = check.skewSec ?? 60;
  const iss = claims.iss;
  if (typeof iss !== "string" || !check.issuers.some((i) => (typeof i === "string" ? i === iss : i.test(iss)))) throw new Error("bad_issuer");
  const aud = claims.aud;
  const audOk = typeof aud === "string" ? aud === check.audience : Array.isArray(aud) && aud.includes(check.audience) && (aud.length === 1 || claims.azp === check.audience);
  if (!audOk) throw new Error("bad_audience");
  if (claims.azp !== undefined && claims.azp !== check.audience) throw new Error("bad_audience");
  if (typeof claims.exp !== "number" || check.nowSec > claims.exp + skew) throw new Error("expired");
  if (typeof claims.iat === "number" && claims.iat > check.nowSec + skew) throw new Error("not_yet_valid");
  if (typeof claims.nbf === "number" && claims.nbf > check.nowSec + skew) throw new Error("not_yet_valid");
  if (typeof claims.nonce !== "string" || claims.nonce !== check.nonce) throw new Error("bad_nonce");
  if (typeof claims.sub !== "string" || claims.sub.length === 0) throw new Error("bad_token");
  return claims as IdTokenClaims;
}

const truthy = (v: unknown): boolean => v === true || v === "true" || v === 1 || v === "1";

/**
 * Почта, которую можно показать как подтверждённую, или null.
 * Google: только при email_verified.
 * Microsoft: только при xms_edov (владелец домена почты подтверждён). Поле email у Microsoft может задать
 * администратор чужого арендатора, поэтому без xms_edov оно годится только как подпись для показа.
 */
export function idTokenEmail(provider: "google" | "microsoft", claims: IdTokenClaims): string | null {
  const email = claims.email;
  if (typeof email !== "string" || !/^[^@\s]+@[^@\s]+$/.test(email)) return null;
  const verified = provider === "google" ? truthy(claims.email_verified) : truthy(claims.xms_edov);
  return verified ? email.toLowerCase() : null;
}

/** Постоянный идентификатор аккаунта. Google: sub. Microsoft: tid и oid. Почта для этого не годится. */
export function idTokenSubject(provider: "google" | "microsoft", claims: IdTokenClaims): string {
  if (provider === "google") return `google:${claims.sub}`;
  if (typeof claims.tid !== "string" || typeof claims.oid !== "string") throw new Error("bad_token");
  return `microsoft:${claims.tid}:${claims.oid}`;
}

/* ---------- 7. Сверка ключа участника и утверждение о домене ---------- */

/**
 * Отпечаток открытого ключа ящика: SHA-256 от записи JWK по RFC 7638, первые 60 бит, вид ABCD-EFGH-JKLM.
 * Администратор сверяет его с участником голосом или в переписке вне Velopact перед выдачей ключа пространства.
 */
export async function keyCheck(publicJwk: JsonWebKey): Promise<string> {
  if (publicJwk.kty !== "EC" || publicJwk.crv !== "P-256" || typeof publicJwk.x !== "string" || typeof publicJwk.y !== "string") throw new Error("bad_key");
  const canon = `{"crv":"P-256","kty":"EC","x":"${publicJwk.x}","y":"${publicJwk.y}"}`;
  const h = await sha256(te.encode(canon));
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let bits = 0n;
  for (let i = 0; i < 8; i++) bits = (bits << 8n) | BigInt(h[i]);
  let out = "";
  for (let i = 0; i < 12; i++) out += alphabet[Number((bits >> BigInt(59 - 5 * i)) & 31n)];
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8)}`;
}

/** Строка, которую сервер подписывает ключом печати через signText() из sign-chain.ts. issuedAtIso в UTC. */
export const domainClaimMessage = (workspaceId: string, domain: string, issuedAtIso: string): string =>
  `velopact-domain-v1\n${workspaceId}\n${domain.toLowerCase()}\n${issuedAtIso}`;

/* ---------- 8. Web Push без тела ---------- */

/**
 * Заголовок Authorization для запроса на адрес push-подписки (RFC 8292). Тела у запроса нет.
 * privateJwk лежит в секрете VAPID_PRIVATE_JWK, publicKeyB64u в /.well-known/velopact-push.json.
 * audience: источник адреса подписки (https://host). subject: "mailto:" или адрес https.
 */
export async function vapidAuthHeader(privateJwk: JsonWebKey, publicKeyB64u: string, audience: string, subject: string, nowSec: number, ttlSec: number = 12 * 3600): Promise<string> {
  if (ttlSec > 24 * 3600) throw new Error("ttl_too_long");
  const key = await subtle.importKey("jwk", privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64u(te.encode('{"typ":"JWT","alg":"ES256"}'));
  const body = b64u(te.encode(JSON.stringify({ aud: audience, exp: nowSec + ttlSec, sub: subject })));
  const sig = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, bs(te.encode(`${head}.${body}`))));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${publicKeyB64u}`;
}
