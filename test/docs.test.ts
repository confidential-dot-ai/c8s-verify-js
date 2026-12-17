import { test } from "node:test"
import assert from "node:assert/strict"
import { readdir, readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..")

// Every fenced block, whatever its language: examples also live in shell
// heredocs.
async function markdownCode(file: string): Promise<string> {
  const text = await readFile(join(ROOT, file), "utf8")
  return [...text.matchAll(/^```\w*\n([\s\S]*?)^```/gm)].map((m) => m[1]).join("\n")
}

// The usage sketch in the module's leading comment.
async function headerCode(file: string): Promise<string> {
  const text = await readFile(join(ROOT, file), "utf8")
  const header = text.slice(0, text.search(/^(?!\/\/)/m))
  return header.replace(/^\/\/ ?/gm, "")
}

function calls(code: string): string[] {
  const found = []
  for (const m of code.matchAll(
    /(?:new C8sClient|createPinnedClient|createPublishedClient|verifyEvidence|verify(?:Azure)?(?:Snp|Tdx)Evidence)\(/g,
  )) {
    let depth = 0
    let end = m.index + m[0].length - 1
    for (; end < code.length; end++) {
      if (code[end] === "(") {
        depth++
      }
      if (code[end] === ")" && --depth === 0) {
        break
      }
    }
    found.push(
      code
        .slice(m.index, end + 1)
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/(^|\s)\/\/.*$/gm, "$1"),
    )
  }
  return found
}

async function docSources(): Promise<Record<string, string>> {
  const names = await readdir(join(ROOT, "docs"))
  const entries = names.filter((name) => name.endsWith(".md")).sort()
  const out: Record<string, string> = {}
  for (const name of entries) {
    const rel = `docs/${name}`
    out[rel] = await markdownCode(rel)
  }
  return out
}

function assertCollateral(file: string, found: string[]): void {
  for (const call of found) {
    const tdx = /platform: "(az-)?tdx"|taImages|^verify(?:Azure)?TdxEvidence/.test(call)
    const key = tdx ? "tdxCollateral" : "snpCrl"
    assert.match(call, new RegExp(`\\b${key}\\b`), `${file}: ${call}`)
  }
}

test("every documented client and verifyEvidence call passes its platform's collateral", async () => {
  const required = {
    "README.md": await markdownCode("README.md"),
    "TEST.md": await markdownCode("TEST.md"),
    "src/index.ts": await headerCode("src/index.ts"),
  }
  for (const [file, code] of Object.entries(required)) {
    const found = calls(code)
    assert.ok(found.length > 0, `${file}: no calls found`)
    assertCollateral(file, found)
  }
  let docCalls = 0
  for (const [file, code] of Object.entries(await docSources())) {
    const found = calls(code)
    docCalls += found.length
    assertCollateral(file, found)
  }
  assert.ok(docCalls > 0, "docs/: no calls found")
})
