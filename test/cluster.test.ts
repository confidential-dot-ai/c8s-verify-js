// C8sClient with a policy pin: the log, the head stamp, the node position and
// the state checks, end to end over a mocked router. The hardware quote is the
// recorded TDX fixture, its claims replaced by what each case needs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { sha256, sha384 } from "@noble/hashes/sha2.js";

import { C8sClient, type C8sClientOptions, type LogRef } from "../src/index.js";
import { C8sVerifyError } from "../src/errors.js";
import { injectVerifiers, type Verifiers } from "../src/verify.js";
import { verifyAzSnp, verifyAzTdx, verifyTdx } from "../src/wasm-loader.js";
import { extendRegister } from "../src/rtmr3.js";
import {
  base64UrlToBytes,
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from "../src/base64.js";
import type { XWingKeyPair } from "../src/keyagreement.js";
import type { Evidence } from "../src/hcl.js";
import { buildBundle, loadFixtures } from "./helpers.js";
import {
  OID_112_DER,
  OID_15_DER,
  encodeHeadStamp,
  encodeMatchedWorkload,
  extension,
  mintLeaf,
} from "./mint-cert.js";
import {
  LogWriter,
  eventLine,
  generatePolicyKey,
  publicKeyPem,
  type Entry,
} from "./policy-log-writer.js";

const urlOf = (input: RequestInfo | URL) =>
  input instanceof Request ? input.url : input instanceof URL ? input.href : input;

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
const VECTORS = join(dirname(fileURLToPath(import.meta.url)), "..", "test-vectors");

const MRTD = "a1".repeat(48);
const RTMR1 = "b1".repeat(48);
const RTMR2 = "b2".repeat(48);
const SNP_MEASUREMENT = "c1".repeat(48);
const LAUNCH_FILE = 'schemaVersion: c8s-worker/v1\nta:\n  chain: "0:<genesis>"\n';
const ORIGIN = sha384(concatBytes(new Uint8Array(48), sha384(utf8ToBytes(LAUNCH_FILE))));
const ROUTES = utf8ToBytes('{"schema":"c8s.routes/v1","revision":1}');
const ALLOWLIST = { schema: "c8s.allowlist/v1", workloads: { web: { label: "<web> & co" } } };

const tdxEvidence: Evidence = JSON.parse(
  await readFile(join(FIXTURES, "c8s-verify-v1", "tdx-bundle.json"), "utf8"),
).evidence;

/** A cluster with a log of: genesis, policy, secret, routes, nodes, secret. */
async function cluster(tee: "tdx" | "sev-snp" = "tdx", fields: Record<string, unknown> = {}) {
  const { meshCaPem } = await loadFixtures();
  const log = new LogWriter("lane", generatePolicyKey(), publicKeyPem(meshCaPem));
  const policy = log.policy(ALLOWLIST);
  log.secret();
  const routes = log.routesEntry(ROUTES);
  const image =
    tee === "tdx"
      ? { name: "worker", mrtd: MRTD, rtmr: [null, RTMR1, RTMR2, null], launch_file: LAUNCH_FILE }
      : { name: "worker", measurement: SNP_MEASUREMENT, launch_file: LAUNCH_FILE };
  const nodes = log.nodesEntry({
    schema_version: "2",
    tee,
    measurements: [{ ...image, ...fields }],
  });
  const tail = log.secret();
  return { log, policy, routes, nodes, tail };
}

interface Node {
  /** The entries whose events the node extended, in order. */
  journal: Entry[];
  /** The head the leaf is stamped with. */
  stamp: LogRef;
  /** The allowlist bytes the leaf's stamp commits. */
  allowlist?: Uint8Array;
  routes?: Uint8Array;
  platform?: "tdx" | "snp";
  mrtd?: string;
  /** Validity of the leaf, in seconds from now. */
  validity?: [number, number];
  /** Extra lines the node reports after its journal. */
  extraLines?: string[];
  /** Stamp the leaf twice. */
  twoStamps?: boolean;
}

/** Counts of the requests a mocked router served. */
interface Served {
  log: number;
  attest: number;
}

/** A router of `log` whose node is `node(attempt)`. */
function router(log: LogWriter, node: (attempt: number) => Node, served: Served): typeof fetch {
  return async (input, init) => {
    const url = new URL(urlOf(input));
    if (url.pathname === "/.well-known/c8s/log") {
      served.log++;
      return new Response(log.page(Number(url.searchParams.get("from"))), { status: 200 });
    }
    const n = node(served.attest++);
    const { nonce, xwing_ek } = JSON.parse(init?.body as string);
    const { caDer, caKeyPem } = await loadFixtures();
    const now = Date.now();
    const [from, to] = n.validity ?? [-10, 50];
    const allowlist = n.allowlist ?? utf8ToBytes(JSON.stringify(ALLOWLIST));
    const leaf = mintLeaf(caDer, caKeyPem, {
      notBefore: new Date(now + from * 1000),
      notAfter: new Date(now + to * 1000),
      extensions: [
        extension(OID_112_DER, encodeHeadStamp(n.stamp.seq, hexToBytes(n.stamp.hash))),
        ...(n.twoStamps
          ? [extension(OID_112_DER, encodeHeadStamp(n.stamp.seq, hexToBytes(n.stamp.hash)))]
          : []),
        extension(OID_15_DER, encodeMatchedWorkload("web", "3", sha256(allowlist))),
      ],
    });
    const built = await buildBundle(base64UrlToBytes(nonce), {
      evidence: tdxEvidence,
      platform: n.platform ?? "tdx",
      leaf,
      routeDigest: sha256(n.routes ?? ROUTES),
      clientKeyPair: { ek: base64UrlToBytes(xwing_ek) } as XWingKeyPair,
    });
    const lines = [...n.journal.map((e) => eventLine(e.hash)), ...(n.extraLines ?? [])];
    let rtmr3 = ORIGIN;
    for (const line of n.journal.map((e) => eventLine(e.hash))) rtmr3 = extendRegister(rtmr3, line);
    nodeClaims.set(built.bundle.nonce, { mrtd: n.mrtd ?? MRTD, rtmr3: bytesToHex(rtmr3) });
    return Response.json({ ...built.bundle, measured_policies: lines });
  };
}

/** The claims the stub verifiers report, by the bundle nonce they answer. */
const nodeClaims = new Map<string, { mrtd: string; rtmr3: string }>();
let lastClaims: { mrtd: string; rtmr3: string } = { mrtd: MRTD, rtmr3: "" };

/** The fixture TD's quote, reporting the registers the mocked node set. */
const verifiers: Verifiers = {
  verifyAzSnp,
  verifyAzTdx,
  async verifyTdx(evidence, reportData, _initData, _rtmr3, collateral) {
    const out = JSON.parse(await verifyTdx(evidence, undefined, undefined, undefined, collateral));
    out.claims.launch_digest = lastClaims.mrtd;
    out.claims.platform_data.rtmr_1 = RTMR1;
    out.claims.platform_data.rtmr_2 = RTMR2;
    out.claims.platform_data.rtmr_3 = lastClaims.rtmr3;
    out.report_data_match = reportData === undefined ? null : true;
    return JSON.stringify(out);
  },
  verifySnp() {
    return Promise.resolve(
      JSON.stringify({
        signature_valid: true,
        platform: "snp",
        report_version: 3,
        report_data_match: true,
        claims: {
          launch_digest: SNP_MEASUREMENT,
          init_data: bytesToHex(sha256(utf8ToBytes(LAUNCH_FILE))),
        },
      }),
    );
  },
};

/** Route the stub's claims by the bundle the client is verifying. */
function client(opts: C8sClientOptions): C8sClient {
  const fetch = opts.fetch!;
  return injectVerifiers(
    new C8sClient({
      ...opts,
      fetch: async (input, init) => {
        const res = await fetch(input, init);
        if (urlOf(input).endsWith("/attest-pq") && res.ok) {
          const body = await res.clone().json();
          lastClaims = nodeClaims.get(body.nonce)!;
        }
        return res;
      },
    }),
    verifiers,
  );
}

const fails = (code: string) => (e: unknown) => {
  assert.ok(e instanceof C8sVerifyError, String(e));
  assert.equal(e.code, code, e.message);
  return true;
};

test("a policy pin verifies the cluster from its log alone", async () => {
  const { log, policy, routes, nodes, tail } = await cluster();
  const served = { log: 0, attest: 0 };
  const floors: LogRef[] = [];
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), served),
    onLogFloor: (floor) => {
      floors.push(floor);
    },
  });
  const session = await c.connect();
  const a = session.attestation;
  assert.equal(a.trustClass, "specific-cluster");
  assert.equal(a.routePolicy, "policy-signed");
  assert.equal(a.verdict, "verified");
  assert.deepEqual(
    a.measuredPolicies,
    [policy, routes, nodes].map((e) => eventLine(e.hash)),
  );
  const position = { seq: nodes.seq, hash: nodes.hash };
  const head = { seq: tail.seq, hash: tail.hash };
  assert.deepEqual(a.policyLog, {
    cluster: "lane",
    head,
    stamp: head,
    position,
    proof: "register",
    manifest: session.policyLog!.policy.at(-1)!.manifest,
    nodeImage: "worker",
  });
  assert.deepEqual(c.logFloor, position);
  assert.deepEqual(floors, [position]);
  const docs = session.policyLog!.documents(position.seq)!;
  assert.equal(new TextDecoder().decode(docs.allowlist), JSON.stringify(ALLOWLIST));
  assert.deepEqual(docs.routes, ROUTES);
  // Pages of two entries, then the last page ends at its head.
  assert.equal(served.log, 3);
});

test("a policy pin refuses every other trust input", () => {
  const legacy: Partial<C8sClientOptions>[] = [
    { measurements: ["m"] },
    { tdxImage: { mrtd: MRTD, rtmr1: RTMR1, rtmr2: RTMR2 } },
    { meshCaPem: "pem" },
    { allowlist: "{}" },
    { expectedRtmr3: MRTD },
    { operatorPublicKeyPem: "pem" },
    { rtmrs: { 3: MRTD } },
    { pinPolicies: [] },
    { allowPartial: true },
    { initDataHash: "00".repeat(32) },
    { routeDigests: ["00".repeat(32)] },
    { routeOperatorKeys: "pem" },
    { routeFloor: { revision: 1, digest: "00".repeat(32) } },
    { platform: "az-tdx" },
    { logFloor: { seq: -1, hash: "00".repeat(32) } },
    { maxLogEntries: 0 },
    { requireFreshness: false },
  ];
  for (const opts of legacy) {
    assert.throws(
      () =>
        new C8sClient({ baseUrl: "http://lb.test", policyPin: `lane:${"0".repeat(64)}`, ...opts }),
      fails("invalid_request"),
      JSON.stringify(opts),
    );
  }
  assert.throws(
    () => new C8sClient({ baseUrl: "http://lb.test", policyPin: "lane" }),
    fails("invalid_request"),
  );
  assert.throws(
    () =>
      new C8sClient({
        baseUrl: "http://lb.test",
        meshCaPem: "pem",
        measurements: ["m"],
        logFloor: { seq: 1, hash: "00".repeat(32) },
      }),
    fails("invalid_request"),
  );
});

test("the log caps fail with log_invalid", async () => {
  const { log, policy, routes, nodes } = await cluster();
  const caps: Partial<C8sClientOptions>[] = [
    { maxLogEntries: 3 },
    { maxLogPageBytes: 100 },
    { maxLogBytes: log.page(0).length + 10 },
  ];
  for (const opts of caps) {
    const c = client({
      baseUrl: "http://lb.test",
      policyPin: log.pin,
      fetch: router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), {
        log: 0,
        attest: 0,
      }),
      ...opts,
    });
    await assert.rejects(c.connect(), fails("log_invalid"), JSON.stringify(opts));
  }
});

test("an attest-pq endpoint that fails is evidence_invalid", async () => {
  const { log, policy } = await cluster();
  const mocked = router(log, () => ({ journal: [policy], stamp: log.head }), { log: 0, attest: 0 });
  for (const [answer, code] of [
    [() => Promise.resolve(new Response("unavailable", { status: 503 })), "verification_failed"],
    [() => Promise.reject(new TypeError("network down")), undefined],
  ] as const) {
    const c = client({
      baseUrl: "http://lb.test",
      policyPin: log.pin,
      fetch: (input, init) =>
        urlOf(input).endsWith("/attest-pq") ? answer() : mocked(input, init),
    });
    await assert.rejects(c.connect(), (e: unknown) => {
      fails("evidence_invalid")(e);
      assert.equal((e as C8sVerifyError).details.code, code);
      return true;
    });
  }
});

test("a long-lived client re-syncs without counting empty pages against its caps", async () => {
  const { log, policy, routes, nodes } = await cluster();
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    maxLogBytes: 3 * log.page(0).length,
    fetch: router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), {
      log: 0,
      attest: 0,
    }),
  });
  for (let i = 0; i < 5; i++) await c.connect();
});

test("a cluster without a log fails with log_unavailable, without a handshake", async () => {
  let attests = 0;
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: `lane:${"0".repeat(64)}`,
    fetch: (input) => {
      if (urlOf(input).includes("/log")) {
        return Promise.resolve(new Response("not found", { status: 404 }));
      }
      attests++;
      return Promise.resolve(new Response("{}", { status: 500 }));
    },
  });
  await assert.rejects(c.connect(), fails("log_unavailable"));
  assert.equal(attests, 0);
});

test("the golden vector log pages verify, and a mesh CA other than its genesis CA is refused", async () => {
  const vectors = JSON.parse(await readFile(join(VECTORS, "policy_log_vectors.json"), "utf8"));
  const first = JSON.parse(vectors.pages[0]);
  const served = { log: 0, attest: 0 };
  const node = router(
    new LogWriter("lane", generatePolicyKey(), publicKeyPem((await loadFixtures()).meshCaPem)),
    () => ({ journal: [], stamp: vectors.head }),
    served,
  );
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(urlOf(input));
    if (url.pathname !== "/.well-known/c8s/log") return node(input, init);
    served.log++;
    const from = Number(url.searchParams.get("from"));
    const page =
      from === 0
        ? vectors.pages[0]
        : from === first.entries.length
          ? vectors.pages[1]
          : JSON.stringify({ v: 1, cluster: "lane", head: vectors.head, entries: [] });
    return new Response(page, { status: 200 });
  };
  const c = client({ baseUrl: "http://lb.test", policyPin: vectors.pin, fetch });
  await assert.rejects(c.connect(), fails("wrong_ca"));
  // The second vector page names a stale head, so the client asks once more.
  assert.equal(served.log, 3);
});

test("a log under another policy key set fails with wrong_pin", async () => {
  const { log, policy } = await cluster();
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: `lane:${"ab".repeat(32)}`,
    fetch: router(log, () => ({ journal: [policy], stamp: log.head }), { log: 0, attest: 0 }),
  });
  await assert.rejects(c.connect(), fails("wrong_pin"));
});

test("a node behind the stamped head gets one more handshake, then node_stale", async () => {
  const { log, policy, routes, nodes } = await cluster();
  // The newest policy entry re-signs the routes in force: only the position moves.
  const newer = log.routesEntry(ROUTES);
  const served = { log: 0, attest: 0 };
  const stale = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), served),
  });
  await assert.rejects(stale.connect(), fails("node_stale"));
  assert.equal(served.attest, 2);

  const caughtUp = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(
      log,
      (attempt) => ({
        journal: attempt === 0 ? [policy, routes, nodes] : [policy, routes, nodes, newer],
        stamp: log.head,
      }),
      { log: 0, attest: 0 },
    ),
  });
  const session = await caughtUp.connect();
  assert.equal(session.attestation.policyLog?.position.seq, newer.seq);
});

test("a head stamp past the fetched log is looked up once more", async () => {
  const { log, policy, routes, nodes, tail } = await cluster();
  const full = log.entries.length;
  let visible = full - 1;
  const served = { log: 0, attest: 0 };
  const mocked = router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), served);
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const url = new URL(urlOf(input));
    if (url.pathname !== "/.well-known/c8s/log") {
      visible = full;
      return mocked(input, init);
    }
    served.log++;
    const from = Number(url.searchParams.get("from"));
    const page = JSON.parse(log.page(from, Math.max(0, Math.min(2, visible - from))));
    page.head = log.entries[visible - 1] && {
      seq: visible - 1,
      hash: log.entries[visible - 1].hash,
    };
    return new Response(JSON.stringify(page), { status: 200 });
  };
  const session = await client({ baseUrl: "http://lb.test", policyPin: log.pin, fetch }).connect();
  assert.equal(session.attestation.policyLog?.head.seq, tail.seq);

  const unknown = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(log, () => ({ journal: [policy], stamp: { seq: 40, hash: nodes.hash } }), {
      log: 0,
      attest: 0,
    }),
  });
  await assert.rejects(unknown.connect(), fails("stamp_unknown"));
});

test("each check fails closed with its code", async () => {
  const { log, policy, routes, nodes, tail } = await cluster();
  const genesis = log.entries[0];
  const ok: Node = { journal: [policy, routes, nodes], stamp: log.head };
  const cases: [string, Partial<Node>, string, Partial<C8sClientOptions>?][] = [
    ["leaf valid for more than a minute", { validity: [-10, 51] }, "leaf_invalid"],
    // Well past the allowance: notBefore is truncated to whole seconds.
    ["leaf valid from more than 5 min ahead", { validity: [330, 390] }, "leaf_invalid"],
    ["leaf stamped twice", { twoStamps: true }, "stamp_unknown"],
    ["stamp before the first policy entry", { stamp: genesis }, "stamp_unknown"],
    ["MRTD of no image", { mrtd: "ff".repeat(48) }, "node_image_denied"],
    ["lines reported past the register", { extraLines: [eventLine(tail.hash)] }, ""],
    ["journal out of order", { journal: [routes, policy] }, "journal_unmapped"],
    ["empty journal", { journal: [] }, "journal_empty"],
    [
      "a position before the nodes entry",
      { journal: [policy, routes], stamp: routes },
      "node_image_denied",
    ],
    ["allowlist of no manifest", { allowlist: utf8ToBytes("{}") }, "state_mismatch"],
    ["routes of no manifest", { routes: utf8ToBytes("{}") }, "state_mismatch"],
    [
      "a floor the log does not hold",
      {},
      "below_floor",
      { logFloor: { seq: nodes.seq, hash: policy.hash } },
    ],
    [
      "a floor past the position",
      {},
      "below_floor",
      { logFloor: { seq: tail.seq, hash: tail.hash } },
    ],
    ["a floor past the head", {}, "below_floor", { logFloor: { seq: 9, hash: nodes.hash } }],
    ["SEV-SNP evidence for a TDX cluster", { platform: "snp" }, "node_image_denied"],
  ];
  for (const [name, node, code, opts] of cases) {
    const c = client({
      baseUrl: "http://lb.test",
      policyPin: log.pin,
      fetch: router(log, () => ({ ...ok, ...node }), { log: 0, attest: 0 }),
      ...opts,
    });
    if (code === "") {
      await c.connect();
      continue;
    }
    await assert.rejects(c.connect(), fails(code), name);
  }
});

test("a measurement pinned as an array matches no evidence", async () => {
  for (const fields of [{ mrtd: [MRTD] }, { rtmr: [null, [RTMR1], RTMR2, null] }]) {
    const { log, policy, routes, nodes } = await cluster("tdx", fields);
    const c = client({
      baseUrl: "http://lb.test",
      policyPin: log.pin,
      fetch: router(log, () => ({ journal: [policy, routes, nodes], stamp: log.head }), {
        log: 0,
        attest: 0,
      }),
    });
    await assert.rejects(c.connect(), fails("node_image_denied"), JSON.stringify(fields));
  }
});

test("a journal line that is no policy entry's event fails with journal_unmapped", async () => {
  const { log, policy, routes } = await cluster();
  const secret = log.entries[2];
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(log, () => ({ journal: [policy, secret, routes], stamp: log.head }), {
      log: 0,
      attest: 0,
    }),
  });
  await assert.rejects(c.connect(), fails("journal_unmapped"));
});

test("evidence that fails verification is evidence_invalid, with its own code", async () => {
  const { log, policy } = await cluster();
  const mocked = router(log, () => ({ journal: [policy], stamp: log.head }), { log: 0, attest: 0 });
  const c = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: async (input, init) => {
      const res = await mocked(input, init);
      if (!urlOf(input).endsWith("/attest-pq")) return res;
      const bundle = await res.json();
      const ek: string = bundle.xwing_ek;
      return Response.json({ ...bundle, xwing_ek: (ek.startsWith("A") ? "B" : "A") + ek.slice(1) });
    },
  });
  await assert.rejects(c.connect(), (e: unknown) => {
    assert.ok(e instanceof C8sVerifyError);
    assert.equal(e.code, "evidence_invalid");
    assert.equal(e.details.code, "key_binding");
    return true;
  });
});

test("SEV-SNP has no register: position_unproven unless the caller opts in", async () => {
  const { log, nodes } = await cluster("sev-snp");
  const node = () => ({ journal: [], stamp: log.head, platform: "snp" as const });
  const strict = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    fetch: router(log, node, { log: 0, attest: 0 }),
  });
  await assert.rejects(strict.connect(), fails("position_unproven"));

  const optedIn = client({
    baseUrl: "http://lb.test",
    policyPin: log.pin,
    allowUnprovenPosition: true,
    fetch: router(log, node, { log: 0, attest: 0 }),
  });
  const session = await optedIn.connect();
  assert.equal(session.attestation.policyLog?.proof, "trust-authority");
  assert.deepEqual(session.attestation.policyLog?.position, { seq: nodes.seq, hash: nodes.hash });
});
