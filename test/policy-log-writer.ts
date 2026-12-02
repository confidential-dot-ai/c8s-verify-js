// Writes a policy log the way c8s does, for client tests that need a log
// whose genesis names the demo mesh CA. Independent of src/policylog.ts on
// purpose: the manifests and digests here are computed from the format, so
// the verifier is checked against bytes it did not produce. node:crypto
// signing; never imported from src/.

import { createPublicKey, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { sha256 } from "@noble/hashes/sha2.js";

import { bytesToBase64, bytesToHex, concatBytes, utf8ToBytes } from "../src/base64.js";

const ZERO_HASH = "0".repeat(64);

/** A generated P-256 policy key. */
export interface PolicyKey {
  privateKey: KeyObject;
  pem: string;
}

export function generatePolicyKey(): PolicyKey {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { privateKey, pem: publicKey.export({ type: "spki", format: "pem" }).toString() };
}

/** The PUBLIC KEY PEM of a certificate's key. */
export function publicKeyPem(certPem: string): string {
  return createPublicKey(certPem).export({ type: "spki", format: "pem" }).toString();
}

export interface Entry {
  seq: number;
  hash: string;
  type: string;
  body: Uint8Array;
  sig: Uint8Array;
}

const digest = (b: Uint8Array | undefined) =>
  b === undefined ? "" : `sha256:${bytesToHex(sha256(b))}`;

/** Appends entries to a log, folding the manifest every policy entry must carry. */
export class LogWriter {
  readonly entries: Entry[] = [];
  private allowlist?: Uint8Array;
  private routes?: Uint8Array;
  private nodes = "";
  private accepted = "";
  private policyKeys = "";

  constructor(
    readonly cluster: string,
    private signer: PolicyKey,
    caKeyPem: string,
  ) {
    this.policyKeys = keySetDigest([signer.pem]);
    this.append("genesis", {
      endpoints: ["a:1"],
      members: [],
      operator_keys: signer.pem,
      ca_key: caKeyPem,
      accepted: [{ measurements: "{}", version: "v1.0.0" }],
      policy_keys: signer.pem,
    });
    this.accepted = `0:${this.entries[0].hash}`;
  }

  /** The policy pin of the log. */
  get pin(): string {
    return `${this.cluster}:${keySetDigest([this.signer.pem])}`;
  }

  get head(): Entry {
    return this.entries[this.entries.length - 1];
  }

  policy(allowlist: unknown): Entry {
    this.allowlist = utf8ToBytes(JSON.stringify(allowlist));
    return this.append("policy", { allowlist }, true);
  }

  routesEntry(manifest: Uint8Array): Entry {
    this.routes = manifest;
    return this.append("routes", { manifest: bytesToBase64(manifest) }, true);
  }

  nodesEntry(document: unknown): Entry {
    this.nodes = JSON.stringify(document);
    return this.append("nodes", { nodes: this.nodes }, true);
  }

  secret(): Entry {
    return this.append("secret", { path: "x", value: "y" });
  }

  /** The log page `from` serves, holding at most `size` entries. */
  page(from: number, size = 2): string {
    return JSON.stringify({
      v: 1,
      cluster: this.cluster,
      head: { seq: this.head.seq, hash: this.head.hash },
      entries: this.entries.slice(from, from + size).map((e) => ({
        body: bytesToBase64(e.body),
        sig: bytesToBase64(e.sig),
      })),
    });
  }

  private append(type: string, payload: unknown, policy = false): Entry {
    const seq = this.entries.length;
    const prev = seq === 0 ? ZERO_HASH : this.head.hash;
    const manifest = policy
      ? {
          manifest: {
            allowlist: digest(this.allowlist),
            routes: digest(this.routes),
            nodes: this.nodes === "" ? "" : digest(utf8ToBytes(this.nodes)),
            accepted: this.accepted,
            policy_keys: `sha256:${this.policyKeys}`,
          },
        }
      : {};
    const body = utf8ToBytes(
      JSON.stringify({ v: 1, cluster: this.cluster, seq, prev, type, ...manifest, payload }),
    );
    const sig = new Uint8Array(
      sign(
        "sha256",
        concatBytes(utf8ToBytes("c8s-cds-chain-sign-v1\0"), body),
        this.signer.privateKey,
      ),
    );
    const hash = bytesToHex(sha256(concatBytes(utf8ToBytes("c8s-cds-chain-entry-v1\0"), body)));
    const entry = { seq, hash, type, body, sig };
    this.entries.push(entry);
    return entry;
  }
}

/** The policy key set digest of PEM keys, one key per PEM. */
export function keySetDigest(pems: string[]): string {
  const fingerprints = [
    ...new Set(
      pems.map((pem) =>
        bytesToHex(
          sha256(new Uint8Array(createPublicKey(pem).export({ type: "spki", format: "der" }))),
        ),
      ),
    ),
  ].sort();
  return bytesToHex(
    sha256(
      concatBytes(
        utf8ToBytes("c8s-policy-key-set-v1\0"),
        ...fingerprints.map((f) => Uint8Array.from(f.match(/../g)!, (b) => parseInt(b, 16))),
      ),
    ),
  );
}

/** The journal line of an entry. */
export function eventLine(hash: string): string {
  const bytes = Uint8Array.from(hash.match(/../g)!, (b) => parseInt(b, 16));
  return `sha256:${bytesToHex(sha256(concatBytes(utf8ToBytes("c8s-log-event/v1\0"), bytes)))}`;
}
