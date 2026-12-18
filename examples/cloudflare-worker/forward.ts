// Forwards one incoming request through a holder of a shared session. It
// imports nothing, so tests can drive it with a holder from the source tree.

/** The part of `Holder` from `@confidential.ai/c8s-verify/holder` this file uses. */
export interface Sender {
  readonly ended: string | undefined;
  fetch(
    path: string,
    init: { method: string; headers: [string, string][]; body?: Uint8Array },
  ): Promise<{ status: number; headersList: [string, string][]; body: ReadableStream<Uint8Array> }>;
}

// The router refuses a sealed request over 8 MiB, request ID, timestamp, CBOR
// envelope, headers and tag included. Workers cap request headers at 128 KiB,
// so this leaves room for them and the envelope.
export const MAX_UPLOAD_BYTES = (8 << 20) - (256 << 10);
// Statuses whose Response must have a null body.
const NULL_BODY = [204, 205, 304];

export const unavailable = (error: string) => Response.json({ error }, { status: 503 });

/** A sealed refusal naming the digest the router applies now. */
export interface DigestRefusal {
  code: "route_digest_changed" | "router_digest_changed";
  routeDigest?: Uint8Array;
  taCertPem?: string;
}

/** The sealed digest refusal `e` reports, if it is one. */
function digestRefusal(e: unknown): DigestRefusal | undefined {
  const details = (e as { details?: Record<string, unknown> } | null)?.details;
  const code = details?.code;
  if (details?.sealed !== true || (code !== "route_digest_changed" && code !== "router_digest_changed")) {
    return undefined;
  }
  return {
    code,
    ...(details.routeDigest instanceof Uint8Array && { routeDigest: details.routeDigest }),
    ...(typeof details.taCertPem === "string" && { taCertPem: details.taCertPem }),
  };
}

/** Whether `e` says the session had ended before the request was sent, so the router did not run it. */
function endedBeforeSending(e: unknown): boolean {
  const details = (e as { details?: Record<string, unknown> } | null)?.details;
  return details?.ended !== undefined && details.sent !== true;
}

const tunnelFailed = (refused?: { status: number; code?: string; sealed: boolean }) =>
  Response.json({ error: "tunnel_failed", ...(refused !== undefined && { refused }) }, { status: 502 });

/** The router's refusal `e` reports, sealed or not, such as a rate limit's 429 or `tunnel_busy`. */
function refusalOf(e: unknown): { status: number; code?: string; sealed: boolean } | undefined {
  const details = (e as { details?: Record<string, unknown> } | null)?.details;
  if (typeof details?.status !== "number") {
    return undefined;
  }
  return {
    status: details.status,
    ...(typeof details.code === "string" && { code: details.code }),
    sealed: details.sealed === true,
  };
}

/**
 * The answer to a request that failed without a response: 503 only when its
 * session ended before it was sent. A 502 names the router's refusal, if any,
 * so callers can back off; an unsealed one is unauthenticated.
 */
function failedBeforeResponse(e: unknown): Response {
  return endedBeforeSending(e) ? unavailable("session_ended") : tunnelFailed(refusalOf(e));
}

/**
 * Whether the backend gets the client's header `name`: not Host, nor a claim
 * about the client's address or proxies, nor what Cloudflare adds about the
 * client (`CF-Connecting-IP`, `CF-IPCountry`, `True-Client-IP`, ...).
 */
function passesToBackend(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower !== "host" &&
    lower !== "forwarded" &&
    lower !== "x-real-ip" &&
    lower !== "true-client-ip" &&
    lower !== "cdn-loop" &&
    !lower.startsWith("x-forwarded-") &&
    !lower.startsWith("cf-")
  );
}

/** The request body, or undefined when it exceeds `max` bytes. */
async function readUpload(request: Request, max: number): Promise<Uint8Array | undefined> {
  if (Number(request.headers.get("content-length") ?? 0) > max) {
    return undefined;
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  const reader = request.body?.getReader();
  while (reader !== undefined) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    length += value.length;
    if (length > max) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

/**
 * Seal `request` into the session and stream the decrypted response back.
 * Answers 413 for an upload too large to seal, 502 when the tunnel fails, and
 * 503 when the session ended before the request was sent or on a digest
 * refusal, which it also hands to `onRefusal`: a following session stays live
 * for requests under the new digests, a strict one has ended.
 */
export async function forward(
  request: Request,
  h: Sender,
  onRefusal?: (refusal: DigestRefusal) => void,
): Promise<Response> {
  let body: Uint8Array | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    body = await readUpload(request, MAX_UPLOAD_BYTES);
    if (body === undefined) {
      return Response.json({ error: "upload_too_large" }, { status: 413 });
    }
  }
  const url = new URL(request.url);
  const headers = [...request.headers].filter(([name]) => passesToBackend(name));
  let res;
  try {
    res = await h.fetch(url.pathname + url.search, { method: request.method, headers, body });
  } catch (e) {
    const refusal = digestRefusal(e);
    if (refusal === undefined) {
      return failedBeforeResponse(e);
    }
    onRefusal?.(refusal);
    return unavailable(refusal.code);
  }
  // The body keeps the backend's Content-Encoding: send it as is, not encoded again.
  const init = { status: res.status, headers: res.headersList, encodeBody: "manual" };
  if (!NULL_BODY.includes(res.status)) {
    try {
      // A response cut short errors this stream, which aborts the client's response.
      return new Response(res.body, init);
    } catch {
      // A status or header the runtime cannot send, such as 101 or 600.
      await res.body.cancel().catch(() => undefined);
      return tunnelFailed();
    }
  }
  // No body to forward, but the response must still end with its final frame.
  try {
    const reader = res.body.getReader();
    while (!(await reader.read()).done) {
      // Discarded.
    }
    return new Response(null, init);
  } catch {
    return tunnelFailed();
  }
}
