// Reading untrusted response bodies.

/**
 * Read a response body, or undefined once it exceeds max bytes. A streamed
 * body is cancelled at the cap, before the rest is held in memory; a runtime
 * that gives no stream buffers the body first.
 */
export async function readCapped(res: Response, max: number): Promise<Uint8Array | undefined> {
  if (res.body == null) {
    const body = new Uint8Array(await res.arrayBuffer())
    return body.length > max ? undefined : body
  }
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) {
      break
    }
    length += value.length
    if (length > max) {
      await reader.cancel()
      return undefined
    }
    chunks.push(value)
  }
  const body = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.length
  }
  return body
}
