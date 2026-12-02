// Golden vectors shared with c8s pkg/policylog and TEErminator: copied byte
// for byte from c8s pkg/policylog/testdata, never edited here.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { sha256, sha384 } from "@noble/hashes/sha2.js";

import {
  POLICY_LOG_ERROR_CODES,
  PolicyLogVerifier,
  checkLeaf,
  headStamp,
  logEventLine,
  parsePolicyPin,
  policyPin,
  verifyPolicyLog,
  type LogRef,
  type NodeImage,
  type PolicyLog,
} from "../src/policylog.js";
import { C8sVerifyError } from "../src/errors.js";
import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes } from "../src/base64.js";
import { extendRegister } from "../src/rtmr3.js";
import { decodePEM } from "../src/pem.js";
import { ecdsaDerToRaw, parseCertificate } from "../src/x509.js";
import {
  INT,
  OCT,
  OID_112_DER,
  SEQ,
  encodeHeadStamp,
  extension,
  mintLeaf,
  tlv,
} from "./mint-cert.js";
import { loadFixtures } from "./helpers.js";

const VECTORS = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "test-vectors",
  "policy_log_vectors.json",
);

interface Ref {
  seq: number;
  hash: string;
}

interface Vectors {
  format: string;
  error_codes: string[];
  cluster: string;
  policy_keys_pem: string;
  pin: string;
  ca_key_pem: string;
  signers: Record<string, string>;
  pages: string[];
  head: Ref;
  entries: { seq: number; type: string; hash: string; signer: string; event: string }[];
  manifests: { seq: number; hash: string; type: string; manifest: Record<string, string> }[];
  documents: {
    seq: number;
    allowlist: string;
    allowlist_b64: string;
    routes: string;
    routes_b64: string;
    nodes: string;
    nodes_document: string;
    accepted: string;
    accepted_builds: { measurements: string; version: string }[] | null;
    policy_keys: string;
  }[];
  journal: { name: string; lines: string[]; position: Ref | null; error: string }[];
  rtmr3: {
    image: string;
    launch_file_b64: string;
    launch_file_digest: string;
    seed: string;
    lines: string[];
    rtmr3: string;
    position: Ref;
  };
  leaf: { name: string; not_before: number; not_after: number; now: number; error: string }[];
  freshness: { name: string; position: number; stamp: Ref; error: string }[];
  state: {
    name: string;
    position: number;
    stamp: Ref;
    allowlist: string;
    routes: string;
    error: string;
  }[];
  floor: { name: string; position: number; floor: Ref; error: string }[];
  node_images: {
    name: string;
    stamp: Ref;
    images:
      | {
          name: string;
          tee: string;
          launch_file_b64: string;
          launch_file_digest: string;
          origin: string;
        }[]
      | null;
    error: string;
  }[];
  node_image_in_force: {
    name: string;
    stamp: Ref;
    image: string;
    position: number;
    error: string;
  }[];
  unproven_position: {
    name: string;
    stamp: Ref;
    opted_in: boolean;
    position: Ref | null;
    error: string;
  }[];
  invalid: { name: string; pin: string; pages: string[]; error: string }[];
}

const vectors: Vectors = JSON.parse(await readFile(VECTORS, "utf8"));
const enc = (s: string) => new TextEncoder().encode(s);
const pages = (list: string[]) => list.map(enc);
const log: PolicyLog = await verifyPolicyLog(vectors.pin, pages(vectors.pages));

/** The code a call fails with, "" when it succeeds. */
function code(fn: () => unknown): string {
  try {
    fn();
    return "";
  } catch (e) {
    if (e instanceof C8sVerifyError) return e.code;
    throw e;
  }
}

async function asyncCode(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
    return "";
  } catch (e) {
    if (e instanceof C8sVerifyError) return e.code;
    throw e;
  }
}

test("vectors: format and error codes", () => {
  assert.equal(vectors.format, "c8s-policy-log-vectors/v1");
  assert.deepEqual(vectors.error_codes, POLICY_LOG_ERROR_CODES);
});

test("vectors: the pin parses and is computed from the policy keys", async () => {
  assert.deepEqual(parsePolicyPin(vectors.pin), {
    cluster: vectors.cluster,
    digest: vectors.pin.slice(vectors.cluster.length + 1),
  });
  assert.equal(await policyPin(vectors.cluster, vectors.policy_keys_pem), vectors.pin);
});

test("vectors: the valid log verifies to its head, with the genesis CA key", () => {
  assert.deepEqual(log.head, vectors.head);
  assert.equal(log.cluster, vectors.cluster);
  const ca = decodePEM(vectors.ca_key_pem, "PUBLIC KEY")[0];
  assert.equal(
    code(() => log.checkCA(ca)),
    "",
  );
  assert.equal(
    code(() => log.checkCA(new Uint8Array(0))),
    "wrong_ca",
  );
  const other = decodePEM(vectors.signers.policy, "PUBLIC KEY")[0];
  assert.equal(
    code(() => log.checkCA(other)),
    "wrong_ca",
  );
});

test("vectors: entries hash, link, carry their event and verify under their signer", async () => {
  const entries = vectors.pages.flatMap(
    (p) => (JSON.parse(p) as { entries: { body: string; sig: string }[] }).entries,
  );
  assert.equal(entries.length, vectors.entries.length);
  for (const [i, want] of vectors.entries.entries()) {
    assert.ok(log.holds({ seq: want.seq, hash: want.hash }), `entry ${i}`);
    const policy = log.policy.find((e) => e.seq === want.seq);
    assert.equal(policy !== undefined, want.event !== "", `entry ${i} is a policy entry`);
    if (want.event !== "") assert.equal(logEventLine(want.hash), want.event);
    // An independent check of the signature profile: ECDSA over domain || body.
    const key = await crypto.subtle.importKey(
      "spki",
      decodePEM(vectors.signers[want.signer], "PUBLIC KEY")[0],
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      ecdsaDerToRaw(base64ToBytes(entries[i].sig), 32),
      concatBytes(enc("c8s-cds-chain-sign-v1\0"), base64ToBytes(entries[i].body)),
    );
    assert.ok(ok, `entry ${i} signed by ${want.signer}`);
  }
});

test("vectors: manifests are the signed manifest of every policy entry", () => {
  assert.deepEqual(
    log.policy.map((e) => ({ seq: e.seq, hash: e.hash, type: e.type, manifest: e.manifest })),
    vectors.manifests,
  );
});

test("vectors: documents in force at each seq", () => {
  const digest = (b?: Uint8Array) => (b === undefined ? "" : `sha256:${bytesToHex(sha256(b))}`);
  for (const want of vectors.documents) {
    const d = log.documents(want.seq);
    assert.ok(d, `documents(${want.seq})`);
    assert.deepEqual(
      {
        seq: want.seq,
        allowlist: digest(d.allowlist),
        allowlist_b64: d.allowlist ? bytesToBase64(d.allowlist) : "",
        routes: digest(d.routes),
        routes_b64: d.routes ? bytesToBase64(d.routes) : "",
        nodes: d.nodes === "" ? "" : digest(enc(d.nodes)),
        nodes_document: d.nodes,
        accepted: `${d.accepted.seq}:${d.accepted.hash}`,
        accepted_builds: d.acceptedBuilds,
        policy_keys: `sha256:${d.policyKeys}`,
      },
      want,
      `documents(${want.seq})`,
    );
  }
  assert.equal(log.documents(log.head.seq + 1), undefined);
});

test("vectors: journal lines map to positions", () => {
  for (const tc of vectors.journal) {
    let got: LogRef | undefined;
    assert.equal(
      code(() => (got = log.position(tc.lines))),
      tc.error,
      `journal ${tc.name}`,
    );
    if (tc.position !== null) assert.deepEqual(got, tc.position, `journal ${tc.name}`);
  }
});

test("vectors: RTMR[3] replays the event lines from the image's register origin", () => {
  const r = vectors.rtmr3;
  const file = base64ToBytes(r.launch_file_b64);
  assert.equal(bytesToHex(sha384(file)), r.launch_file_digest);
  const seed = sha384(concatBytes(new Uint8Array(48), sha384(file)));
  assert.equal(bytesToHex(seed), r.seed);
  let reg = seed;
  for (const line of r.lines) reg = extendRegister(reg, line);
  assert.equal(bytesToHex(reg), r.rtmr3);
  assert.deepEqual(log.position(r.lines), r.position);
  const image = log.nodeImages(r.position).find((i) => i.name === r.image);
  assert.ok(image);
  assert.equal(bytesToHex(image.origin!), r.seed);
  assert.deepEqual(image.launchFile, file);
});

test("vectors: freshness, state, floor, leaf and unproven position checks", () => {
  for (const tc of vectors.freshness) {
    assert.equal(
      code(() => log.checkFresh(tc.position, tc.stamp)),
      tc.error,
      `freshness ${tc.name}`,
    );
  }
  for (const tc of vectors.state) {
    assert.equal(
      code(() => log.checkState(tc.position, tc.stamp, tc.allowlist, tc.routes)),
      tc.error,
      `state ${tc.name}`,
    );
  }
  for (const tc of vectors.floor) {
    assert.equal(
      code(() => log.checkFloor(tc.position, tc.floor)),
      tc.error,
      `floor ${tc.name}`,
    );
  }
  for (const tc of vectors.leaf) {
    const at = (s: number) => new Date(s * 1000);
    assert.equal(
      code(() => checkLeaf(at(tc.not_before), at(tc.not_after), at(tc.now))),
      tc.error,
      `leaf ${tc.name}`,
    );
  }
  for (const tc of vectors.unproven_position) {
    let got: LogRef | undefined;
    assert.equal(
      code(() => (got = log.unprovenPosition(tc.stamp, tc.opted_in))),
      tc.error,
      `unproven position ${tc.name}`,
    );
    if (tc.position !== null) assert.deepEqual(got, tc.position, `unproven position ${tc.name}`);
  }
});

test("vectors: node images eligible at a stamp, and in force at a position", () => {
  const view = (images: NodeImage[]) =>
    images.map((i) => ({
      name: i.name,
      tee: i.tee,
      launch_file_b64: bytesToBase64(i.launchFile),
      launch_file_digest: bytesToHex(i.launchFileDigest),
      origin: i.origin ? bytesToHex(i.origin) : "",
    }));
  for (const tc of vectors.node_images) {
    let images: NodeImage[] = [];
    assert.equal(
      code(() => (images = log.nodeImages(tc.stamp))),
      tc.error,
      `node images ${tc.name}`,
    );
    assert.deepEqual(tc.error === "" ? view(images) : null, tc.images, `node images ${tc.name}`);
  }
  for (const tc of vectors.node_image_in_force) {
    const image = log.nodeImages(tc.stamp).find((i) => i.name === tc.image);
    assert.ok(image, `node image in force ${tc.name}`);
    assert.equal(
      code(() => log.checkNodeImage(tc.position, image)),
      tc.error,
      `node image in force ${tc.name}`,
    );
  }
});

test("vectors: every invalid log fails with its code", async () => {
  assert.ok(vectors.invalid.length > 0);
  for (const tc of vectors.invalid) {
    assert.equal(
      await asyncCode(() => verifyPolicyLog(tc.pin, pages(tc.pages))),
      tc.error,
      `invalid ${tc.name}`,
    );
  }
});

test("a verifier continues page by page and a failure is final", async () => {
  const verifier = new PolicyLogVerifier(vectors.pin);
  const first = await verifier.addPage(enc(vectors.pages[0]));
  assert.equal(first.entries, verifier.next);
  await verifier.addPage(enc(vectors.pages[1]));
  assert.deepEqual(verifier.log().head, vectors.head);
  // Replaying the first page breaks the linkage.
  await assert.rejects(verifier.addPage(enc(vectors.pages[0])), { code: "log_invalid" });
  await assert.rejects(verifier.addPage(enc(vectors.pages[1])), { code: "log_invalid" });
  assert.throws(() => verifier.log(), { code: "log_invalid" });
});

test("without WebCrypto, policy keys fail as unsupported, not as bad input", async () => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, "crypto")!;
  Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });
  try {
    await assert.rejects(policyPin(vectors.cluster, vectors.policy_keys_pem), {
      code: "unsupported",
    });
    await assert.rejects(verifyPolicyLog(vectors.pin, pages(vectors.pages)), {
      code: "unsupported",
    });
  } finally {
    Object.defineProperty(globalThis, "crypto", saved);
  }
});

test("a pin outside <cluster>:<digest> is a usage error", () => {
  for (const pin of [
    "lane",
    "Lane:" + "0".repeat(64),
    "lane:" + "0".repeat(63),
    "lane:" + "A".repeat(64),
  ]) {
    assert.throws(() => parsePolicyPin(pin), { code: "invalid_request" }, pin);
  }
});

test("headStamp reads the leaf's non-critical head stamp, strictly", async () => {
  const { caDer, caKeyPem } = await loadFixtures();
  const hash = new Uint8Array(32).fill(0xab);
  const leaf = (...extensions: number[][]) =>
    parseCertificate(mintLeaf(caDer, caKeyPem, { extensions }).leafDer);
  const stamp = (v: Uint8Array | number[]) => extension(OID_112_DER, v);
  // A length in long form where the short form fits: BER, not DER.
  const longForm = (tag: number, ...content: number[][]) => {
    const body = content.flat();
    return [tag, 0x81, body.length, ...body];
  };

  assert.deepEqual(headStamp(leaf(stamp(encodeHeadStamp(11, hash)))), {
    seq: 11,
    hash: bytesToHex(hash),
  });
  assert.deepEqual(headStamp(leaf(stamp(encodeHeadStamp(200, hash)))).seq, 200);

  const cases: [string, number[][]][] = [
    ["missing", []],
    ["critical", [SEQ(OID_112_DER, tlv(0x01, [0xff]), OCT(encodeHeadStamp(11, hash)))]],
    ["short hash", [stamp(SEQ(INT(11), OCT(hash.subarray(1))))]],
    ["negative seq", [stamp(SEQ(tlv(0x02, [0x80]), OCT(hash)))]],
    ["non-minimal seq", [stamp(SEQ(tlv(0x02, [0x00, 0x05]), OCT(hash)))]],
    ["empty seq", [stamp(SEQ(tlv(0x02, []), OCT(hash)))]],
    ["long-form SEQUENCE length", [stamp(longForm(0x30, INT(11), OCT(hash)))]],
    ["long-form seq length", [stamp(SEQ(longForm(0x02, [11]), OCT(hash)))]],
    ["long-form hash length", [stamp(SEQ(INT(11), longForm(0x04, [...hash])))]],
    ["extra element", [stamp(SEQ(INT(11), OCT(hash), INT(1)))]],
    ["trailing bytes", [stamp([...encodeHeadStamp(11, hash), 0])]],
    ["not a SEQUENCE", [stamp(OCT(hash))]],
    ["seq past 2^53", [stamp(encodeHeadStamp(1n << 60n, hash))]],
  ];
  for (const [name, extensions] of cases) {
    assert.throws(() => headStamp(leaf(...extensions)), { code: "stamp_unknown" }, name);
  }
});
