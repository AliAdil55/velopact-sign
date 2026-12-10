import { createRoom } from '../dist/index.js'

/**
 * Web-standard Fetch route handler that encrypts an uploaded PDF locally
 * and creates a Velopact signing room without ever exposing plaintext to Velopact servers.
 */
export async function handleUploadForSignature(request, opts = {}) {
  const form = await request.formData()
  const file = form.get('pdf')
  const signerName = String(form.get('signerName') || '').trim()
  const title = String(form.get('title') || 'Agreement').trim()
  if (!(file instanceof Blob) || !signerName) {
    return new Response(JSON.stringify({ error: 'pdf file and signerName are required' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    })
  }

  const pdf = new Uint8Array(await file.arrayBuffer())
  const room = await createRoom({
    pdf,
    title,
    senderName: String(form.get('senderName') || 'Document Sender'),
    signers: [{ name: signerName }],
    baseUrl: opts.baseUrl,
    fetch: opts.fetch,
    apiKey: opts.apiKey,
  })

  return new Response(JSON.stringify(room), {
    status: 201,
    headers: { 'Content-Type': 'application/json' },
  })
}
