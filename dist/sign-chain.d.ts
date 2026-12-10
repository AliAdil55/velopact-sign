/**
 * Velopact · sign-chain v1 · эталон журнала событий и печати сервера.
 *
 * Работает в Cloudflare Workers, в браузере и в Node 20+. В проект копируется как есть:
 * functions/_lib/sign/chain.ts (сервер) и src/sign/chain.ts (клиент, проверка).
 *
 * Журнал: каждое событие хранит хеш предыдущего. Изменить или убрать событие задним числом
 * нельзя: цепочка перестанет сходиться, а голова цепочки (chainHead) входит в печать.
 * Печать: подпись Ed25519 сервера под строкой sealMessage(). Открытый ключ лежит на
 * /.well-known/velopact-seal.json, поэтому печать проверяется без участия Velopact.
 */
export declare const GENESIS: string;
export type SignEventType = "room_created" | "document_uploaded" | "opened" | "signed" | "declined" | "completed" | "voided" | "expired" | "purged" | "step_started" | "approved" | "extended" | "suspended" | "reinstated";
export type SignEvent = {
    seq: number;
    type: SignEventType;
    /** "sender", "system" или signerId. */
    actor: string;
    /** Время сервера, unix ms. */
    at: number;
    /** Строка canonicalJson от данных события. Без имён и почты: сервер их не знает. */
    data: string;
    prevHash: string;
    hash: string;
};
/** JSON с ключами по алфавиту и без пробелов: одна и та же строка на любой платформе. */
export declare function canonicalJson(value: unknown): string;
export declare const eventHash: (prevHash: string, seq: number, type: string, actor: string, at: number, data: string) => Promise<string>;
/** prev = последнее событие комнаты или null для первого. */
export declare function appendEvent(prev: Pick<SignEvent, "seq" | "hash"> | null, type: SignEventType, actor: string, at: number, dataObj: Record<string, unknown>): Promise<SignEvent>;
/** Клиент вызывает это на странице проверки и в комнате. */
export declare function verifyChain(events: SignEvent[]): Promise<{
    ok: boolean;
    brokenAt?: number;
    head: string;
}>;
export type SealRecord = {
    roomId: string;
    /** hex SHA-256 итогового PDF (открытого текста). Его считает клиент подписанта. */
    finalSha256: string;
    /** Время сервера, unix ms. */
    completedAt: number;
    signerCount: number;
    chainHead: string;
};
/** Ровно эта строка подписывается. Менять формат нельзя: старые печати перестанут проверяться. */
export declare const sealMessage: (r: SealRecord) => string;
/**
 * Сервер. privatePkcs8B64 берётся из секрета SEAL_PRIVATE_KEY и нигде не логируется.
 * Если Workers ответит NotSupportedError на имя "Ed25519", сверься с документацией
 * Web Crypto в Workers: в старых версиях имя было { name: "NODE-ED25519", namedCurve: "NODE-ED25519" }.
 */
export declare function signSeal(privatePkcs8B64: string, record: SealRecord): Promise<string>;
/** Клиент и кто угодно снаружи. publicJwk берётся из /.well-known/velopact-seal.json по kid. */
export declare function verifySeal(publicJwk: JsonWebKey, record: SealRecord, seal: string): Promise<boolean>;
/**
 * Подпись произвольной строки тем же ключом печати. Нужна для утверждения о домене пространства (W75).
 * Строку собирает domainClaimMessage() из sign-extras.ts. Строки формата печати этой функцией не подписываются.
 */
export declare function signText(privatePkcs8B64: string, message: string): Promise<string>;
export declare function verifyText(publicJwk: JsonWebKey, message: string, signature: string): Promise<boolean>;
/** Только для tools/gen-secret.mjs и тестов. */
export declare function generateSealKeyPair(): Promise<{
    publicJwk: JsonWebKey;
    privatePkcs8B64: string;
}>;
