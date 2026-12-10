export class VelopactError extends Error {
  readonly code: string
  readonly status: number
  readonly retryAfterSec?: number

  constructor(code: string, message: string, status: number = 400, retryAfterSec?: number) {
    super(message)
    this.name = 'VelopactError'
    this.code = code
    this.status = status
    this.retryAfterSec = retryAfterSec
  }
}
