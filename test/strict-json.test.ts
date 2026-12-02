import { test } from "node:test";
import assert from "node:assert/strict";

import { parseStrictJson, type JsonValue } from "../src/strict-json.js";

const enc = (s: string) => new TextEncoder().encode(s);

function member(doc: JsonValue, name: string): JsonValue {
  assert.equal(doc.kind, "object");
  const v = doc.kind === "object" ? doc.members.get(name) : undefined;
  assert.ok(v, name);
  return v;
}

test("values carry the byte span they were parsed from", () => {
  const bytes = enc('{"é":"ü\\u003c","a": {"b":[1, true]} }');
  const doc = parseStrictJson(bytes);
  const text = (v: JsonValue) => new TextDecoder().decode(bytes.subarray(v.start, v.end));
  assert.equal(text(member(doc, "é")), '"ü\\u003c"');
  assert.equal(text(member(doc, "a")), '{"b":[1, true]}');
  const s = member(doc, "é");
  assert.equal(s.kind === "string" && s.value, "ü<");
  assert.deepEqual([doc.start, doc.end], [0, bytes.length]);
});

test("decodes escapes and multi-byte text around them", () => {
  const doc = parseStrictJson(enc('"a\\n€\\ud83d\\ude00b\\/"'));
  assert.equal(doc.kind === "string" && doc.value, "a\n€😀b/");
});

test("refuses what encoding/json would reinterpret", () => {
  const cases: [string, Uint8Array][] = [
    ["duplicate member", enc('{"a":1,"a":2}')],
    ["trailing data", enc("{} {}")],
    ["lone surrogate", enc('"\\udc00"')],
    ["invalid UTF-8", new Uint8Array([0x22, 0xff, 0x22])],
    ["byte order mark", new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])],
    ["control character", enc('"a\nb"')],
    ["empty", enc("")],
  ];
  for (const [name, bytes] of cases) {
    assert.throws(() => parseStrictJson(bytes), Error, name);
  }
});
