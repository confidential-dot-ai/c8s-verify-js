// RFC 3339 date-time strings of signed documents, spelled as the attestation-spec
// common.schema.json `timestamp` type allows.

/** An instant: whole Unix seconds and the nanoseconds after them. */
export interface Timestamp {
  seconds: number
  nanos: number
}

const DATE = "([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
const TIME = "([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9]|60)"
const FRACTION = "(?:\\.([0-9]{1,9}))?"
const OFFSET = "(?:[Zz]|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))"
// The schema `timestamp` pattern with at most 9 fraction digits.
const DATE_TIME = new RegExp(`^${DATE}[Tt]${TIME}${FRACTION}${OFFSET}$`)

/**
 * The instant `text` names. Throws an Error that does not quote `text` for a time
 * outside the schema pattern with at most 9 fraction digits, a day its month lacks,
 * or second 60 outside 23:59 UTC on 30 June or 31 December. A leap second reads as
 * the next second.
 */
export function parseTimestamp(text: string): Timestamp {
  const match = DATE_TIME.exec(text)
  if (match === null) {
    throw new Error("not an RFC 3339 date-time with at most 9 fraction digits")
  }
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number)
  const minuteStart =
    utcMidnight(year, month, day) + hour * 3600 + (minute - offsetMinutes(match)) * 60
  if (second === 60 && !isLeapSecondSlot(minuteStart)) {
    throw new Error("second 60 is valid only at 23:59 UTC on 30 June or 31 December")
  }
  return {
    seconds: minuteStart + second,
    nanos: Number((match[7] ?? "").padEnd(9, "0")),
  }
}

/** Unix seconds at 00:00 UTC of a day; throws for a day its month lacks. */
function utcMidnight(year: number, month: number, day: number): number {
  const date = new Date(0)
  date.setUTCFullYear(year, month - 1, day)
  if (date.getUTCMonth() !== month - 1) {
    throw new Error("the day does not exist in its month")
  }
  return date.getTime() / 1000
}

/** The UTC offset, in minutes, of a `DATE_TIME` match. */
function offsetMinutes(match: RegExpExecArray): number {
  const [sign, hours, minutes] = match.slice(8)
  if (sign === undefined) {
    return 0
  }
  const offset = Number(hours) * 60 + Number(minutes)
  return sign === "-" ? -offset : offset
}

/** The minute that starts at `minuteStart` (Unix seconds) is 23:59 UTC on 30 June or 31 December. */
function isLeapSecondSlot(minuteStart: number): boolean {
  const date = new Date(minuteStart * 1000)
  const month = date.getUTCMonth()
  const day = date.getUTCDate()
  const halfYearEnd = (month === 5 && day === 30) || (month === 11 && day === 31)
  return halfYearEnd && date.getUTCHours() === 23 && date.getUTCMinutes() === 59
}
