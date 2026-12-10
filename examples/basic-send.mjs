import { readFileSync } from 'node:fs'
import { createRoom } from '../dist/index.js'

const pdfPath = process.argv[2]
if (!pdfPath) {
  console.error('Usage: node basic-send.mjs <contract.pdf>')
  process.exit(2)
}

const pdf = new Uint8Array(readFileSync(pdfPath))
const room = await createRoom({
  pdf,
  title: 'Services Agreement',
  senderName: 'Alex Rivera',
  signers: [{ name: 'Jordan Lee', email: 'jordan@example.com' }],
  expiresInDays: 14,
})

console.log('Room created:', room.roomId)
console.log('Next step:', room.nextStep)
