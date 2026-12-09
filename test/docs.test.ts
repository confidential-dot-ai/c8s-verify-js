import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

async function markdownCode(file: string): Promise<string[]> {
  const text = await readFile(join(ROOT, file), "utf8");
  return [...text.matchAll(/^```js\n([\s\S]*?)^```/gm)].map((m) => m[1]);
}

// The usage sketch in the module's leading comment.
async function headerCode(file: string): Promise<string> {
  const text = await readFile(join(ROOT, file), "utf8");
  const header = text.slice(0, text.search(/^(?!\/\/)/m));
  return header.replace(/^\/\/ ?/gm, "");
}

// Each `new C8sClient(...)` and `verifyEvidence(...)` call, comments removed,
// so a comment naming the option does not stand in for it.
function calls(code: string): string[] {
  const found = [];
  for (const m of code.matchAll(/new C8sClient\(|verifyEvidence\(/g)) {
    let depth = 0;
    let end = m.index + m[0].length - 1;
    for (; end < code.length; end++) {
      if (code[end] === "(") depth++;
      if (code[end] === ")" && --depth === 0) break;
    }
    found.push(
      code
        .slice(m.index, end + 1)
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/(^|\s)\/\/.*$/gm, "$1"),
    );
  }
  return found;
}

test("every documented client and verifyEvidence call passes its platform's collateral", async () => {
  const sources = {
    "README.md": (await markdownCode("README.md")).join("\n"),
    "TEST.md": (await markdownCode("TEST.md")).join("\n"),
    "src/index.ts": await headerCode("src/index.ts"),
  };
  let checked = 0;
  for (const [file, code] of Object.entries(sources)) {
    for (const call of calls(code)) {
      const tdx = /platform: "(az-)?tdx"|taImages/.test(call);
      const key = tdx ? "tdxCollateral" : "snpCrl";
      assert.match(call, new RegExp(`\\b${key}\\b`), `${file}: ${call}`);
      checked++;
    }
  }
  assert.ok(checked >= 6, `checked ${checked} calls`);
});
