# Changelog

## 1.0.1 (2026-12-10)
- 1.0.0 reported sealValid=false for genuine sealed documents. Fixed.
- Read Ed25519 seal verification keys from `publicJwk` (with `jwk` fallback) via a single shared `resolveSealKeyJwk()` helper across SDK, CLI, and bundled local MCP.
- Enforce N15: `downloadSigned`, `downloadArchive`, and `velopact verify` require a valid Ed25519 completion seal bound to both the PDF SHA-256 hash and the audit event chain head before reporting verified.

## 1.0.0 (2026-12-10)
- Initial release of `@velopact/sign` zero-knowledge PDF e-signature SDK and CLI.
