// INVARIANT: compares only the values @sigstore/verify 3.1.0 passes to `isDeepStrictEqual`.
function isPlainObjectOrArray(value) {
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === Array.prototype
}

function sameBytes(a, b) {
  return a.length === b.length && a.every((byte, i) => byte === b[i])
}

function sameRecord(a, b) {
  const keys = Object.keys(a)
  return (
    Array.isArray(a) === Array.isArray(b) &&
    keys.length === Object.keys(b).length &&
    keys.every((key) => Object.hasOwn(b, key) && isDeepStrictEqual(a[key], b[key]))
  )
}

export function isDeepStrictEqual(a, b) {
  if (typeof a !== "object" || a === null || typeof b !== "object" || b === null) {
    return Object.is(a, b)
  }
  if (Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) {
    return false
  }
  if (a instanceof Date) {
    return Object.is(a.getTime(), b.getTime())
  }
  if (a instanceof Uint8Array) {
    return sameBytes(a, b)
  }
  if (isPlainObjectOrArray(a)) {
    return sameRecord(a, b)
  }
  throw new Error("unsupported value in isDeepStrictEqual")
}
