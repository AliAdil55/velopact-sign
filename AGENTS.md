# AGENTS.md — Using `@velopact/sign` as an AI Coding Agent

## Rules for agents
1. **Never sign on behalf of a human.**
2. **Never email or message signing links yourself.** Always show the links only to the user who asked you to create the room and tell them to share each link with its signer.
3. **Never commit `~/.velopact/rooms.json`** or any URL containing `#k=` to git.

## Commands

```bash
# Encrypt a local PDF and create a signing room (prints links only with --show-links or --json)
npx -y @velopact/sign send ./contract.pdf \
  --title "Mutual NDA" \
  --signer "Jordan Lee <jordan@example.com>" \
  --expires 14 \
  --json

# Prepare a browser handoff without uploading a PDF
npx -y @velopact/sign handoff --title "Mutual NDA" --signer "Jordan Lee <jordan@example.com>" --json

# Check signing room status
npx -y @velopact/sign status <roomId> --json

# Download and cryptographically verify the signed PDF
npx -y @velopact/sign download <roomId> -o ./contract-signed.pdf --json

# Verify a local PDF file (uploads only the SHA-256 hash)
npx -y @velopact/sign verify ./contract-signed.pdf --json
```

## Exit codes
- `0`: Success
- `1`: Runtime, network, API, or file error
- `2`: Invalid CLI arguments
- `3`: Verification failed (document not found, tampered hash, broken chain, or invalid seal)
