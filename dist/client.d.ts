import { type SignEvent } from './sign-chain';
export declare const SDK_VERSION = "1.0.1";
export declare const DEFAULT_BASE_URL = "https://velopact.com";
export declare const NEXT_STEP_SHARE_LINKS = "Share each link with its signer yourself. Velopact does not send them.";
export interface SdkClientOptions {
    baseUrl?: string;
    fetch?: typeof globalThis.fetch;
    apiKey?: string;
}
export interface SdkSignerInput {
    name: string;
    email?: string;
    role?: 'signer' | 'approver';
    step?: number;
}
export interface SdkFieldInput {
    id: string;
    type: 'signature' | 'initials' | 'name' | 'date' | 'text' | 'checkbox' | 'select' | 'attachment';
    page: number;
    x: number;
    y: number;
    w: number;
    h: number;
    required?: boolean;
    label?: string;
    placeholder?: string;
    maxLength?: number;
    options?: string[];
    filledBy?: 'signer' | 'sender';
    value?: string;
    accept?: Array<'pdf' | 'image'>;
}
export interface CreateRoomInput extends SdkClientOptions {
    pdf: Uint8Array | ArrayBuffer;
    title: string;
    fileName?: string;
    senderName: string;
    senderEmail?: string;
    signers: SdkSignerInput[];
    signaturePage?: boolean;
    fields?: Record<number, SdkFieldInput[]>;
    order?: 'parallel' | 'sequential' | 'steps';
    expiresInDays?: 7 | 14 | 30;
    note?: string;
    locale?: string;
    workspaceId?: string;
    accessCode?: string;
    hasBrand?: boolean;
    showSignedLine?: boolean;
}
export interface CreateRoomOutput {
    roomId: string;
    manageLink: string;
    readOnlyLink: string;
    signerLinks: Array<{
        signerId: string;
        name: string;
        email?: string;
        role: 'signer' | 'approver';
        step: number;
        link: string;
    }>;
    statusToken: string;
    expiresAt: number;
    nextStep: string;
}
export interface PrepareHandoffInput extends SdkClientOptions {
    title: string;
    signers: Array<{
        name: string;
        email?: string;
    }>;
    note?: string;
    expiresInDays?: 7 | 14 | 30;
}
export interface PrepareHandoffOutput {
    handoffUrl: string;
    expiresAt: number;
    nextStep: string;
}
export interface GetStatusOutput {
    roomId: string;
    status: string;
    signerCount: number;
    signedCount: number;
    currentStep?: number | null;
    createdAt: number;
    expiresAt: number;
    completedAt: number | null;
    signers: Array<{
        position: number;
        step?: number;
        role?: string;
        status: string;
        openedAt: number | null;
        signedAt: number | null;
        name?: string;
    }>;
}
export interface DownloadSignedOutput {
    roomId: string;
    status: string;
    pdfBytes: Uint8Array;
    sha256: string;
    chainValid: boolean;
    sealValid: boolean | null;
    sealKid: string | null;
    verified: boolean;
}
export interface DownloadArchiveOutput extends DownloadSignedOutput {
    manifest: {
        v: 1;
        roomId: string;
        title: string;
        status: string;
        finalSha256: string;
        completedAt: number | null;
        chainHead: string;
        chainValid: boolean;
        sealValid: boolean | null;
        sealKid: string | null;
        documents?: Array<{
            title: string;
            fileName: string;
            fromPage: number;
            toPage: number;
            sha256: string;
        }>;
        eventsCount: number;
    };
    events: SignEvent[];
}
export interface VerifyResultOutput {
    found: boolean;
    sha256: string;
    chainValid: boolean | null;
    sealValid: boolean | null;
    record?: {
        roomId: string;
        finalSha256: string;
        completedAt: number;
        signerCount: number;
        chainHead: string;
    };
    seal?: string | null;
    sealKid?: string | null;
}
export interface SealKeysJson {
    current?: string;
    keys?: Array<{
        kid: string;
        publicJwk?: JsonWebKey;
        jwk?: JsonWebKey;
    }>;
}
/**
 * Single shared seal-key reader for SDK, CLI, and local MCP.
 * Reads production `publicJwk` first, keeping `jwk` as a fallback.
 */
export declare function resolveSealKeyJwk(data: SealKeysJson | null | undefined, sealKid: string): JsonWebKey | null;
export interface WorkspacePolicySnapshot {
    workspaceId: string;
    rev: number;
    policy: {
        defaultExpiryDays: 7 | 14 | 30;
        maxExpiryDays: 7 | 14 | 30;
        allowPublicForms: boolean;
        allowBulkSend: boolean;
        allowApiKeys: boolean;
        whoCanVoid: 'creator' | 'admins';
        whoCanDelete: 'creator' | 'admins';
        whoCanInvite: 'admins' | 'members';
        requireAccessCode: boolean;
        requireSigningOrder: boolean;
        requireIdentity: boolean;
        showSignedLine: boolean;
        requireBrand: boolean;
        allowedAfterSignDomains: string[];
    };
}
export declare function getWorkspacePolicies(workspaceId: string, opts?: SdkClientOptions): Promise<WorkspacePolicySnapshot>;
/**
 * Encrypts a PDF locally on the caller's machine and creates a zero-knowledge Velopact signing room.
 * Never signs on behalf of a signer and never sends emails automatically.
 */
export declare function createRoom(input: CreateRoomInput): Promise<CreateRoomOutput>;
export declare function prepareHandoff(input: PrepareHandoffInput): Promise<PrepareHandoffOutput>;
export declare function getStatus(target: {
    roomId: string;
    statusToken: string;
} | {
    manageLink: string;
}, opts?: SdkClientOptions): Promise<GetStatusOutput>;
export declare function downloadArchive(target: {
    manageLink: string;
}, opts?: SdkClientOptions): Promise<DownloadArchiveOutput>;
export declare function downloadSigned(target: {
    manageLink: string;
}, opts?: SdkClientOptions): Promise<DownloadSignedOutput>;
export declare function verifyHash(sha256: string, opts?: SdkClientOptions): Promise<VerifyResultOutput>;
export declare function verifyFile(bytes: Uint8Array | ArrayBuffer, opts?: SdkClientOptions): Promise<VerifyResultOutput>;
export declare function voidRoom(target: {
    manageLink: string;
}, opts?: SdkClientOptions): Promise<{
    ok: true;
    roomId: string;
    status: 'voided';
}>;
export declare function deleteRoom(target: {
    manageLink: string;
    keepRecord?: boolean;
}, opts?: SdkClientOptions): Promise<{
    ok: true;
    roomId: string;
}>;
