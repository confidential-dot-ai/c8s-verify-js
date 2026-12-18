// Reading untrusted response bodies.

/**
 * Read a response body, or undefined once it exceeds max bytes. A streamed
 * body is cancelled at the cap, before the rest is held in memory; a runtime
 * that gives no stream buffers the body first. The cancel is not awaited: a
 * stream that never settles it, or rejects it, still yields undefined.
 */
export async function readCapped(res: Response, max: number): Promise<Uint8Array | undefined> {
  if (res.body == null) {
    const body = new Uint8Array(await res.arrayBuffer())
    return body.length > max ? undefined : body
  }
  // Copied into one buffer that at most doubles: a chunk is released once
  // copied, so many small chunks cost no more than their bytes.
  const reader = res.body.getReader()
  let buf = new Uint8Array(Math.min(max, 64 << 10))
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) {
      break
    }
    if (value.length > max - length) {
      void reader.cancel().catch(() => undefined)
      return undefined
    }
    if (length + value.length > buf.length) {
      const grown = new Uint8Array(Math.min(max, Math.max(buf.length * 2, length + value.length)))
      grown.set(buf.subarray(0, length))
      buf = grown
    }
    buf.set(value, length)
    length += value.length
  }
  // A view, not a copy: the buffer is at most twice the body, and a copy
  // would hold both.
  return buf.subarray(0, length)
}
