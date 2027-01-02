// The spec's `https` type (schemas/common.schema.json), checked as the c8s Go parser does.

// The spec's `https` pattern, its tail visible ASCII other than backslash (`format: uri`).
const HTTPS_URL =
  /^https:\/\/(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]{1,5})?([/?#][!-[\]-~]*)?$/
// url.Parse checks percent escapes in the path and fragment, not in the query.
const QUERY = /^([^?#]*)\?[^#]*/
const BAD_ESCAPE = /%(?![0-9a-fA-F]{2})/

/** Whether `text` matches the spec's `https` type and Go's url.Parse accepts it. */
export function isHttpsUrl(text: string): boolean {
  const match = HTTPS_URL.exec(text)
  if (match === null) {
    return false
  }
  const [, host, tail = ""] = match
  return isParsedHost(host) && !BAD_ESCAPE.test(tail.replace(QUERY, "$1"))
}

// url.Parse takes a bracketed host only as an IPv6 address, as the WHATWG URL parser does.
function isParsedHost(host: string): boolean {
  return !host.startsWith("[") || URL.canParse(`https://${host}/`)
}
