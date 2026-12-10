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
export declare const PBKDF2_ITERATIONS = 600000;
/** Коды: верхний регистр, только буквы и цифры. Парольные фразы передаются как есть после NFKC. */
export declare const normalizeCode: (code: string) => string;
/** Восемь кодов вида ABCDE-FGHJK-MNPQR: 15 знаков из 31, около 74 бит каждый. */
export declare function newRecoveryCodes(count?: number): string[];
/**
 * context отличает назначения: "vault|<userId>|passphrase", "vault|<userId>|recovery|<n>".
 * Результат: base64url от salt(16) || iv(12) || шифротекст с тегом.
 */
export declare function wrapSecret(secret: Uint8Array, password: string, context: string, iterations?: number): Promise<string>;
/** Бросает wrong_password при неверном пароле, чужом контексте или испорченных данных. */
export declare function unwrapSecret(wrapped: string, password: string, context: string, iterations?: number): Promise<Uint8Array>;
export type BoxKeyPair = {
    publicJwk: JsonWebKey;
    privateJwk: JsonWebKey;
};
/** Пара живёт в связке ключей владельца. Открытая часть отдаётся тем, кто ему пишет. */
export declare function newBoxKeyPair(): Promise<BoxKeyPair>;
/**
 * Шифрует plain так, что открыть может только владелец закрытого ключа.
 * Результат: открытый ключ отправителя (65 байт) || iv(12) || шифротекст с тегом.
 */
export declare function sealBox(recipientPublicJwk: JsonWebKey, plain: Uint8Array, context: string): Promise<Uint8Array>;
/** Бросает box_open_failed при чужом ключе, чужом контексте или испорченных данных. */
export declare function openBox(recipient: BoxKeyPair, sealed: Uint8Array, context: string): Promise<Uint8Array>;
/** Лист журнала: запись о завершении вместе с печатью. Одинаково считают сервер и проверяющий. */
export declare const logLeaf: (sealMessage: string, seal: string) => Uint8Array;
export declare function merkleRoot(leaves: Uint8Array[]): Promise<Uint8Array>;
/** Путь включения листа index в дерево из всех leaves. */
export declare function merkleProof(leaves: Uint8Array[], index: number): Promise<Uint8Array[]>;
/** Проверка пути по RFC 9162, раздел 2.1.3.2. Работает без остальных листьев. */
export declare function verifyMerkleProof(leaf: Uint8Array, index: number, size: number, proof: Uint8Array[], root: Uint8Array): Promise<boolean>;
/** Заголовок Velopact-Signature: "t=<unix секунды>,v1=<hex HMAC-SHA-256 от строки t.body>". */
export declare function signWebhook(secret: string, timestampSec: number, body: string): Promise<string>;
/** Получатель веб-хука. toleranceSec защищает от повтора старого запроса. */
export declare function verifyWebhook(secret: string, header: string, body: string, nowSec: number, toleranceSec?: number): Promise<boolean>;
/**
 * Значение nonce для входа через Google или Microsoft. Оно попадает в подписанный провайдером токен
 * и доказывает: этот аккаунт вошёл именно ради этого места в этой комнате и этого документа.
 */
export declare function identityNonce(roomId: string, signerId: string, baseDocSha256: string): Promise<string>;
export type IdTokenClaims = Record<string, unknown> & {
    iss: string;
    sub: string;
    exp: number;
};
export type IdTokenCheck = {
    /** Открытый ключ провайдера с тем же kid, что в заголовке токена. */
    jwk: JsonWebKey & {
        kid?: string;
    };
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
export declare const GOOGLE_ISSUERS: (string | RegExp)[];
export declare const MICROSOFT_ISSUERS: (string | RegExp)[];
/**
 * Проверяет подпись RS256 и поля iss, aud, azp, exp, iat, nbf, nonce. Возвращает поля токена.
 * Ошибки: bad_token, bad_alg, bad_kid, bad_signature, bad_issuer, bad_audience, expired, not_yet_valid, bad_nonce.
 * Почту из токена показывай как подтверждённую только через idTokenEmail().
 */
export declare function verifyIdToken(idToken: string, check: IdTokenCheck): Promise<IdTokenClaims>;
/**
 * Почта, которую можно показать как подтверждённую, или null.
 * Google: только при email_verified.
 * Microsoft: только при xms_edov (владелец домена почты подтверждён). Поле email у Microsoft может задать
 * администратор чужого арендатора, поэтому без xms_edov оно годится только как подпись для показа.
 */
export declare function idTokenEmail(provider: "google" | "microsoft", claims: IdTokenClaims): string | null;
/** Постоянный идентификатор аккаунта. Google: sub. Microsoft: tid и oid. Почта для этого не годится. */
export declare function idTokenSubject(provider: "google" | "microsoft", claims: IdTokenClaims): string;
/**
 * Отпечаток открытого ключа ящика: SHA-256 от записи JWK по RFC 7638, первые 60 бит, вид ABCD-EFGH-JKLM.
 * Администратор сверяет его с участником голосом или в переписке вне Velopact перед выдачей ключа пространства.
 */
export declare function keyCheck(publicJwk: JsonWebKey): Promise<string>;
/** Строка, которую сервер подписывает ключом печати через signText() из sign-chain.ts. issuedAtIso в UTC. */
export declare const domainClaimMessage: (workspaceId: string, domain: string, issuedAtIso: string) => string;
/**
 * Заголовок Authorization для запроса на адрес push-подписки (RFC 8292). Тела у запроса нет.
 * privateJwk лежит в секрете VAPID_PRIVATE_JWK, publicKeyB64u в /.well-known/velopact-push.json.
 * audience: источник адреса подписки (https://host). subject: "mailto:" или адрес https.
 */
export declare function vapidAuthHeader(privateJwk: JsonWebKey, publicKeyB64u: string, audience: string, subject: string, nowSec: number, ttlSec?: number): Promise<string>;
