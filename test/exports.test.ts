// The breaking release removes the attestation WASM interface: no
// initialization, asset subpath or raw verifier call is exported.

import { test } from "node:test"
import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { promisify } from "node:util"

import * as api from "../src/index.js"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")

test("the WASM verifier interface is not exported", () => {
  for (const name of ["initVerifier", "collateralNeeded", "evaluateEnvelope", "verifyEnvelope"]) {
    assert.equal(name in api, false, name)
  }
})

test("the package exposes no WASM asset subpath", async () => {
  const pkg = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as {
    exports: Record<string, unknown>
  }
  assert.deepEqual(Object.keys(pkg.exports), [".", "./package.json"])
})

const STALE_WASM_PATHS = [
  "src/wasm/attestation_wasm.js",
  "src/wasm/attestation_wasm.d.ts",
  "src/wasm/attestation_wasm_bg.wasm",
  "dist/wasm/attestation_wasm.js",
  "dist/wasm/attestation_wasm.d.ts",
  "dist/wasm/attestation_wasm_bg.wasm",
  "dist/wasm-loader.js",
  "dist/wasm-loader.js.map",
  "dist/wasm-loader.d.ts",
  "dist/wasm-loader.d.ts.map",
]

const isWasmPath = (path: string) =>
  path.startsWith("src/wasm/") || path.startsWith("dist/wasm/") || path.includes("wasm-loader")

async function writeFiles(dir: string, paths: string[]): Promise<void> {
  for (const path of paths) {
    await mkdir(dirname(join(dir, path)), {
      recursive: true,
    })
    await writeFile(join(dir, path), "")
  }
}

/** npm as an executable plus leading arguments; Windows needs `shell` to run npm.cmd. */
function npmCommand(): { file: string; args: string[]; shell: boolean } {
  const npmCli = process.env.npm_execpath
  if (npmCli !== undefined) {
    return {
      file: process.execPath,
      args: [npmCli],
      shell: false,
    }
  }
  return {
    file: "npm",
    args: [],
    shell: process.platform === "win32",
  }
}

async function packedPaths(dir: string): Promise<string[]> {
  const npm = npmCommand()
  const { stdout } = await promisify(execFile)(
    npm.file,
    [...npm.args, "pack", "--dry-run", "--json", "--ignore-scripts"],
    {
      shell: npm.shell,
      cwd: dir,
      timeout: 60_000,
    },
  )
  const [pack] = JSON.parse(stdout) as [{ files: { path: string }[] }]
  return pack.files.map((file) => file.path)
}

test("the package leaves out WASM verifier files left over from an earlier build", async () => {
  const dir = await mkdtemp(join(tmpdir(), "c8s-verify-pack-"))
  try {
    await copyFile(join(ROOT, "package.json"), join(dir, "package.json"))
    await writeFiles(dir, ["src/index.ts", "dist/index.js", ...STALE_WASM_PATHS])
    const packed = await packedPaths(dir)
    assert.ok(packed.includes("src/index.ts"))
    assert.ok(packed.includes("dist/index.js"))
    assert.deepEqual(packed.filter(isWasmPath), [])
  } finally {
    await rm(dir, {
      recursive: true,
      force: true,
    })
  }
})
