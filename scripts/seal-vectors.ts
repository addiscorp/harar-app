// Known-answer vectors for the v2 (hybrid) seal: every input, randomness
// included, and every output, so another implementation proves it agrees byte
// for byte. harar's Rust side (server/src/unseal.rs) carries the same file and
// reproduces each case: the same ML-KEM-768 keys from the seed, the same
// encapsulation, the same key and ciphertext, and opens it.
//
//   bun scripts/seal-vectors.ts           # writes tests/vectors/seal-v2.json
//
// The inputs come from SHA-256 of fixed labels, so the file only changes when
// the seal does; tests/seal.test.ts fails when it is out of date.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { p256 } from "@noble/curves/nist.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { concatBytes, sha256, utf8ToBytes } from "../src/protocol/crypto";
import { toB64 } from "../src/protocol/encoding";
import { sealHybridWith, type HybridSealed } from "../src/protocol/seal";

export interface SealVector {
  name: string;
  throwawayEcSecret: string;
  throwawayKemSeed: string;
  ephemeralSecret: string;
  kemRandomness: string;
  iv: string;
  context: string;
  plaintext: string;
  throwaway: string;
  throwawayKem: string;
  sealed: HybridSealed;
}

const bytes = (label: string, n: number) => {
  let out = new Uint8Array(0);
  for (let i = 0; out.length < n; i++) out = concatBytes(out, sha256(utf8ToBytes(`${label}/${i}`)));
  return out.slice(0, n);
};

/** A P-256 secret key from a label: the first candidate below the order. */
const ecSecret = (label: string) => {
  for (let i = 0; ; i++) {
    const k = bytes(`${label}#${i}`, 32);
    if (p256.utils.isValidSecretKey(k)) return k;
  }
};

export function vector(name: string, plaintextBytes: number): SealVector {
  const at = (field: string) => `simien seal v2 vector/${name}/${field}`;
  const throwawayEcSecret = ecSecret(at("throwaway"));
  const throwawayKemSeed = bytes(at("throwaway-kem-seed"), 64);
  const ephemeralSecret = ecSecret(at("ephemeral"));
  const kemRandomness = bytes(at("kem-randomness"), 32);
  const iv = bytes(at("iv"), 12);
  const context = bytes(at("context"), 32);
  const plaintext = bytes(at("plaintext"), plaintextBytes);
  const throwaway = p256.getPublicKey(throwawayEcSecret, false);
  const throwawayKem = ml_kem768.keygen(throwawayKemSeed).publicKey;
  const sealed = sealHybridWith({ ec: throwaway, kem: throwawayKem }, plaintext, context, {
    e: ephemeralSecret,
    m: kemRandomness,
    iv,
  });
  return {
    name,
    throwawayEcSecret: toB64(throwawayEcSecret),
    throwawayKemSeed: toB64(throwawayKemSeed),
    ephemeralSecret: toB64(ephemeralSecret),
    kemRandomness: toB64(kemRandomness),
    iv: toB64(iv),
    context: toB64(context),
    plaintext: toB64(plaintext),
    throwaway: toB64(throwaway),
    throwawayKem: toB64(throwawayKem),
    sealed,
  };
}

/** A share is 32 bytes; the other lengths keep AES-GCM honest. */
export const vectors = () => [vector("share", 32), vector("empty", 0), vector("long", 100)];

export const VECTORS_PATH = join(import.meta.dir, "..", "tests", "vectors", "seal-v2.json");

if (import.meta.main) {
  writeFileSync(VECTORS_PATH, JSON.stringify(vectors(), null, 2) + "\n");
  console.log(`wrote ${VECTORS_PATH}`);
}
