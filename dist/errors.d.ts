export declare class VelopactError extends Error {
    readonly code: string;
    readonly status: number;
    readonly retryAfterSec?: number;
    constructor(code: string, message: string, status?: number, retryAfterSec?: number);
}
