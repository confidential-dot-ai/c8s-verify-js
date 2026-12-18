// Forwards one incoming request through a sender of a key record. It imports
// nothing, so tests can drive it with a sender from the source tree.

/** The part of `Sender` from `@confidential.ai/c8s-verify/sender` this file uses. */
export interface Sender {
  readonly ended: string | undefined;
  fetch(
    path: string,
    init: { method: string; headers: [string, string][]; body?: Uint8Array; signal?: AbortSignal },
  ): Promise<{ status: number; headersList: [string, string][]; body: ReadableStream<Uint8Array> }>;
}

/**
 * The largest upload the Worker buffers by default. The router takes up to
 * 8 MiB sealed; a lower cap bounds what one request holds in the isolate.
 */
export const DEFAULT_MAX_UPLOAD_BYTES = 1 << 20;
/** The largest cap: the router refuses a sealed request over 8 MiB, envelope, headers and ciphertext included. */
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

/** Whether `e` says the sender had ended before the request was sent, so the router did not run it. */
function endedBeforeSending(e: unknown): boolean {
  const details = (e as { details?: Record<string, unknown> } | null)?.details;
  return details?.ended !== undefined && details.sent !== true;
}

const tooLarge = () => Response.json({ error: "upload_too_large" }, { status: 413 });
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
 * sender ended before it was sent. A 502 names the router's refusal, if any,
 * so callers can back off; an unsealed one is unauthenticated.
 */
function failedBeforeResponse(e: unknown): Response {
  return endedBeforeSending(e) ? unavailable("sender_ended") : tunnelFailed(refusalOf(e));
}

/** Options for {@link forward}. */
export interface ForwardOptions {
  /** Largest upload body to buffer, in bytes; default {@link DEFAULT_MAX_UPLOAD_BYTES}. */
  maxUpload?: number;
  /**
   * Authorization header value for the backend (for example `"Bearer ..."`),
   * replacing any caller-supplied `Authorization` header. End-user
   * `Authorization` headers are dropped by default.
   */
  providerAuthorization?: string;
  /**
   * Forward the caller's `Authorization` header as is when no
   * `providerAuthorization` is set. Default false.
   */
  forwardAuthorization?: boolean;
}

/**
 * Whether the backend gets the client's header `name`: not Host, nor cookies,
 * nor caller Authorization (unless opted in), nor a claim about the client's
 * address or proxies, nor what Cloudflare adds about the client
 * (`CF-Connecting-IP`, `CF-IPCountry`, `True-Client-IP`, ...).
 */
export function passesToBackend(name: string, forwardAuthorization = false): boolean {
  const lower = name.toLowerCase();
  return (
    lower !== "host" &&
    lower !== "cookie" &&
    (forwardAuthorization || lower !== "authorization") &&
    lower !== "forwarded" &&
    lower !== "x-real-ip" &&
    lower !== "true-client-ip" &&
    lower !== "cdn-loop" &&
    !lower.startsWith("x-forwarded-") &&
    !lower.startsWith("cf-")
  );
}

/**
 * The request body in one buffer, or undefined when it exceeds `max` bytes.
 * A declared Content-Length over `max` is refused before anything is read,
 * and sizes the buffer; without one, the buffer grows as the body arrives.
 */
async function readUpload(request: Request, max: number): Promise<Uint8Array | undefined> {
  const declared = request.headers.get("content-length");
  const length = declared === null ? undefined : Number(declared);
  if (length !== undefined && !(Number.isSafeInteger(length) && length >= 0 && length <= max)) {
    return undefined;
  }
  let out = new Uint8Array(length ?? Math.min(max, 64 << 10));
  let filled = 0;
  const reader = request.body?.getReader();
  while (reader !== undefined) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (filled + value.length > (length ?? max)) {
      await reader.cancel();
      return undefined;
    }
    if (filled + value.length > out.length) {
      const grown = new Uint8Array(Math.min(max, Math.max(out.length * 2, filled + value.length)));
      grown.set(out.subarray(0, filled));
      out = grown;
    }
    out.set(value, filled);
    filled += value.length;
  }
  return out.subarray(0, filled);
}

/**
 * Seal `request` to the router key and stream the decrypted response back.
 * Answers 413 for an upload over `maxUpload` bytes (default 1 MiB), 502 when
 * the tunnel fails, and 503 when the sender ended before the request was
 * sent or on a digest refusal, which it also hands to `onRefusal`. The
 * client's disconnect aborts the request and its response.
 */
export async function forward(
  request: Request,
  sender: Sender,
  onRefusal?: (refusal: DigestRefusal) => void,
  options: number | ForwardOptions = DEFAULT_MAX_UPLOAD_BYTES,
): Promise<Response> {
  const opts = typeof options === "number" ? { maxUpload: options } : options;
  const maxUpload = opts.maxUpload ?? DEFAULT_MAX_UPLOAD_BYTES;
  let body: Uint8Array | undefined;
  if (request.method !== "GET" && request.method !== "HEAD") {
    body = await readUpload(request, Math.min(maxUpload, MAX_UPLOAD_BYTES));
    if (body === undefined) {
      return tooLarge();
    }
  }
  const url = new URL(request.url);
  const forwardAuth = opts.providerAuthorization === undefined && opts.forwardAuthorization === true;
  const headers = [...request.headers].filter(([name]) => passesToBackend(name, forwardAuth));
  if (opts.providerAuthorization !== undefined) {
    headers.push(["authorization", opts.providerAuthorization]);
  }
  let res;
  try {
    res = await sender.fetch(url.pathname + url.search, { method: request.method, headers, body, signal: request.signal });
  } catch (e) {
    const refusal = digestRefusal(e);
    if (refusal === undefined) {
      return failedBeforeResponse(e);
    }
    onRefusal?.(refusal);
    return unavailable(refusal.code);
  }
  const responseHeaders: [string, string][] = res.headersList.some(
    ([name]) => name.toLowerCase() === "cache-control",
  )
    ? res.headersList
    : [...res.headersList, ["cache-control", "no-store"]];
  // The body keeps the backend's Content-Encoding: send it as is, not encoded again.
  const init = { status: res.status, headers: responseHeaders, encodeBody: "manual" };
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
    const first = await reader.read();
    if (!first.done) {
      await reader.cancel().catch(() => undefined);
      return tunnelFailed();
    }
    return new Response(null, init);
  } catch {
    return tunnelFailed();
  }
}
