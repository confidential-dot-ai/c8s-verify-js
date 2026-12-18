import { fail } from "./errors.js"

/**
 * The platform tags this library verifies, compared exactly. The WASM verifier
 * also routes the Azure and GCP platforms; they are refused here because
 * their evidence cannot yet be pinned beyond the cloud's own firmware.
 */
const ROUTED_PLATFORMS = new Set(["snp", "tdx"])

/** Refuse a platform this library does not route, typed `invalid_request`. */
export function validatePlatform(platform: string): void {
  if (!ROUTED_PLATFORMS.has(platform)) {
    fail(
      "invalid_request",
      `unsupported platform ${JSON.stringify(platform)}: want one of ${[...ROUTED_PLATFORMS].map((p) => JSON.stringify(p)).join(" | ")}`,
    )
  }
}

/** As {@link validatePlatform}, for a platform a response or envelope may omit. */
export function validateNamedPlatform(platform: unknown): void {
  if (platform !== undefined) {
    validatePlatform(typeof platform === "string" ? platform : JSON.stringify(platform))
  }
}
