/**
 * Velopact · sign-crypto v1 · эталонная реализация клиентского шифрования комнаты подписи.
 *
 * Без зависимостей. Работает в браузере, в Cloudflare Workers и в Node 20+ (везде WebCrypto).
 * В проект копируется как есть: src/sign/crypto.ts. Менять алгоритмы, строки info, формат AAD
 * и раскладку байтов НЕЛЬЗЯ: по ним собраны контрольные векторы (vectors.json) и старые ссылки.
 *
 * Схема:
 *   roomKey (32 случайных байта) живёт только во фрагменте ссылки, после #k=, и на сервер не уходит.
 *   HKDF-SHA-256(roomKey, salt = roomId) даёт пять независимых значений:
 *     /doc       ключ AES-256-GCM для PDF
 *     /meta      ключ AES-256-GCM для метаданных (название, имена, поля)
 *     /evidence  ключ AES-256-GCM для доказательств подписанта
 *     /read      токен чтения (сервер хранит только его SHA-256)
 *     /status    токен статуса для ИИ-агента (только счётчики, без шифротекста)
 *   Блок = IV(12 байт) || AES-GCM(ciphertext || tag). AAD = "vp-sign-v1|roomId|kind|n".
 */
export declare const SIGN_V = "vp-sign-v1";
export declare const CHUNK_BYTES = 524288;
export declare const MAX_DOC_BYTES: number;
export declare const MAX_SIGNERS = 5;
export declare const PBKDF2_ITERATIONS = 600000;
export type BlobKind = "doc" | "meta" | "evidence";
export declare function randomBytes(n: number): Uint8Array;
export declare function b64u(bytes: Uint8Array): string;
export declare function unb64u(s: string): Uint8Array;
export declare function hex(bytes: Uint8Array): string;
export declare function sha256(data: Uint8Array): Promise<Uint8Array>;
export declare function sha256Hex(data: Uint8Array | string): Promise<string>;
/** 16 байт, 22 символа base64url. Создаёт клиент, сервер проверяет уникальность. */
export declare const newRoomId: () => string;
/** 32 байта. Никогда не отправляется на сервер. */
export declare const newRoomKey: () => Uint8Array;
/** 32 байта, 43 символа. Для manageToken и signerToken. */
export declare const newToken: () => string;
/** 6 байт, 8 символов. */
export declare const newSignerId: () => string;
export type RoomSecrets = {
    roomId: string;
    docKey: CryptoKey;
    metaKey: CryptoKey;
    evidenceKey: CryptoKey;
    /** Bearer-токен для GET комнаты и блоков. */
    readToken: string;
    /** Bearer-токен только для статуса (его можно дать ИИ-агенту). */
    statusToken: string;
    /** hex SHA-256 от токенов: именно их клиент отдаёт серверу при создании комнаты. */
    readHash: string;
    statusHash: string;
};
export declare function deriveRoom(roomId: string, roomKey: Uint8Array): Promise<RoomSecrets>;
/** hex SHA-256 от токена: так сервер хранит manageToken и signerToken. */
export declare const tokenHash: (token: string) => Promise<string>;
/**
 * n: для doc это номер версии документа (0 = оригинал, 1.. = после каждой подписи),
 *    для meta всегда 0, для evidence это position подписанта (1..5).
 * iv передавать только в тестах с контрольными векторами.
 */
export declare function encryptBlob(key: CryptoKey, roomId: string, kind: BlobKind, n: number, plain: Uint8Array, iv?: Uint8Array): Promise<Uint8Array>;
/** Бросает исключение, если изменён хоть один бит, перепутана комната, тип или номер версии. */
export declare function decryptBlob(key: CryptoKey, roomId: string, kind: BlobKind, n: number, sealed: Uint8Array): Promise<Uint8Array>;
export declare const encryptJson: (key: CryptoKey, roomId: string, kind: BlobKind, n: number, value: unknown) => Promise<string>;
export declare const decryptJson: <T>(key: CryptoKey, roomId: string, kind: BlobKind, n: number, b64: string) => Promise<T>;
export declare function splitChunks(bytes: Uint8Array, size?: number): Uint8Array[];
export declare function joinChunks(chunks: Uint8Array[]): Uint8Array;
export type LinkParts = {
    roomId: string;
    /** roomKey в base64url (43 символа). Пусто, если ключ закрыт кодом доступа (тогда есть kw). */
    k?: string;
    /** roomKey, завёрнутый кодом доступа: результат wrapKeyWithCode. */
    kw?: string;
    signerId?: string;
    signerToken?: string;
    manageToken?: string;
};
/** https://velopact.com/s/<roomId>#k=<key>&s=<signerId>.<signerToken> */
export declare function buildLink(origin: string, p: LinkParts): string;
/** null, если ссылка обрезана или испорчена. Тогда показываем экран «ссылка неполная». */
export declare function parseLink(url: string): LinkParts | null;
/** Код из 10 символов без похожих букв: около 50 бит. Его отправитель передаёт другим каналом. */
export declare function newAccessCode(): string;
export declare function wrapKeyWithCode(roomKey: Uint8Array, roomId: string, code: string): Promise<string>;
/** Бросает wrong_code, если код неверный. */
export declare function unwrapKeyWithCode(kw: string, roomId: string, code: string): Promise<Uint8Array>;
