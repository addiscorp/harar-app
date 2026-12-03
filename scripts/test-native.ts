// The app's seal is CryptoKit's (modules/simien-enclave/ios/Seal.swift) and
// the machine's is noble's (src/protocol/seal.ts): this proves they agree, on a
// Mac with Xcode (macOS 26 for CryptoKit's ML-KEM). The machine seals a share
// to a device (v1); Swift opens it and seals it to throwaway P-256 and
// ML-KEM-768 keys (v2: CryptoKit encapsulates); the machine opens that (noble
// decapsulates) and gets the same share.
//
//   bun scripts/test-native.ts
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { equal, keyPair, randomBytes } from "../src/protocol/crypto";
import { fromB64, toB64 } from "../src/protocol/encoding";
import { hybridKeyPair, openHybrid, seal, type HybridKeys, type HybridSealed, type Sealed } from "../src/protocol/seal";

const root = join(import.meta.dir, "..");
mkdirSync(join(root, ".tmp"), { recursive: true, mode: 0o700 });
const dir = mkdtempSync(join(root, ".tmp", "native-"));
const bin = join(dir, "reseal");
const built = spawnSync(
  "xcrun",
  ["swiftc", "-O", "-o", bin, join(root, "modules/simien-enclave/ios/Seal.swift"), join(root, "modules/simien-enclave/test/main.swift")],
  { stdio: "inherit" },
);
if (built.status !== 0) throw new Error("swiftc failed");

function reseal(c: { device: Uint8Array; sealed: Sealed; context: Uint8Array; to: HybridKeys; nextContext: Uint8Array }) {
  const file = join(dir, "case.json");
  writeFileSync(
    file,
    JSON.stringify({
      device: toB64(c.device),
      sealed: c.sealed,
      context: toB64(c.context),
      to: toB64(c.to.ec.publicKey),
      toKem: toB64(c.to.kem.publicKey),
      nextContext: toB64(c.nextContext),
    }),
  );
  const run = spawnSync(bin, [file], { encoding: "utf8" });
  if (run.status !== 0) throw new Error(`reseal exited ${run.status}: ${run.stderr}`);
  return JSON.parse(run.stdout) as HybridSealed | { error: string };
}

const refuses = (f: () => unknown) => {
  try {
    f();
    return false;
  } catch {
    return true;
  }
};

let failed = 0;
const check = (name: string, ok: boolean) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}`);
  if (!ok) failed++;
};

for (let i = 0; i < 20; i++) {
  const device = keyPair();
  const throwaway = hybridKeyPair();
  const share = randomBytes(32);
  const context = randomBytes(32);
  const nextContext = randomBytes(32);
  const sealed = seal(device.publicKey, share, context);
  const out = reseal({ device: device.secretKey, sealed, context, to: throwaway, nextContext });
  if ("error" in out) {
    check(`case ${i}: CryptoKit opens noble's seal (${out.error})`, false);
    continue;
  }
  if (i === 0) {
    check("CryptoKit opens noble's seal and seals again", true);
    check("CryptoKit's seal carries an ML-KEM-768 ciphertext", fromB64(out.kem).length === 1088);
    check("noble opens CryptoKit's hybrid seal: the same share", equal(openHybrid(throwaway, out, nextContext), share));
    check("CryptoKit's seal is bound to its context", refuses(() => openHybrid(throwaway, out, context)));
    // Each half is needed: another ML-KEM key, or another P-256 key, opens nothing.
    const otherKem = { ...throwaway, kem: hybridKeyPair().kem };
    check("the right P-256 key with the wrong ML-KEM key opens nothing", refuses(() => openHybrid(otherKem, out, nextContext)));
    const otherEc = { ...throwaway, ec: keyPair() };
    check("the right ML-KEM key with the wrong P-256 key opens nothing", refuses(() => openHybrid(otherEc, out, nextContext)));
    const { kem: _, ...classical } = out;
    check("noble refuses the seal without its ML-KEM half", refuses(() => openHybrid(throwaway, classical, nextContext)));
    const wrong = reseal({ device: device.secretKey, sealed, context: nextContext, to: throwaway, nextContext });
    check("CryptoKit refuses a share sealed for another context", "error" in wrong);
    const other = reseal({ device: keyPair().secretKey, sealed, context, to: throwaway, nextContext });
    check("CryptoKit refuses a share sealed to another device", "error" in other);
  } else if (!equal(openHybrid(throwaway, out, nextContext), share)) check(`case ${i}: the same share`, false);
}
check("20 random shares round-trip", failed === 0);
process.exit(failed ? 1 : 0);
