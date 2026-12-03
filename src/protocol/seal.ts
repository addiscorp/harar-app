// Sealing a share to a public key, two ways:
//
// v1, `seal`/`open`: ECDH P-256 → HKDF-SHA256 → AES-256-GCM. Only for the
//   share a device keeps at rest, sealed to its Secure Enclave key at pairing.
// v2, `sealHybrid`/`openHybrid`: the unseal answer. Its AES key comes from both
//   an ECDH P-256 secret and an ML-KEM-768 (FIPS 203) encapsulation to the
//   instance's throwaway keys, so a recorded answer stays sealed while either
//   one holds, P-256 or ML-KEM (harvest now, decrypt later). The design note is
//   harar's docs/unseal-hybrid-seal.md; harar's Rust side
//   (server/src/unseal.rs) checks itself against tests/vectors/seal-v2.json.
//
// The machine's side (and tests) only. The app never imports this: on a phone
// the same seals are CryptoKit's, in modules/simien-enclave/ios/Seal.swift, and
// the two must agree byte for byte (npm run test:native).
// The ECDH secret is the bare x-coordinate (32 bytes, what CryptoKit's
// sharedSecretFromKeyAgreement gives).
import { p256 } from "@noble/curves/nist.js";
import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { isPublicKey, keyPair, type KeyPair } from "./crypto";
import { fromB64, toB64 } from "./encoding";

/** A v1 seal: P-256 alone. */
export interface Sealed {
  /** The sender's one-time public key (base64url). */
  epk: string;
  /** AES-GCM nonce (base64url, 12 bytes). */
  iv: string;
  /** Ciphertext and tag (base64url). */
  ct: string;
}

/** A v2 seal: P-256 and ML-KEM-768. */
export interface HybridSealed extends Sealed {
  /** The ML-KEM-768 ciphertext (base64url, 1088 bytes). */
  kem: string;
}

/** Where a v2 seal goes: an instance's throwaway public keys. */
export interface HybridPublic {
  /** Uncompressed P-256 (65 bytes). */
  ec: Uint8Array;
  /** ML-KEM-768 encapsulation key (1184 bytes). */
  kem: Uint8Array;
}

/** An instance's throwaway keys for one unseal: made fresh, used once. */
export interface HybridKeys {
  ec: KeyPair;
  kem: KeyPair;
}

export const KEM_PUBLIC_KEY_BYTES = 1184;
export const KEM_CIPHERTEXT_BYTES = 1088;
const LABEL_V1 = "simien seal v1";
const LABEL_V2 = "simien seal v2";

/** Thrown for a seal without its ML-KEM half where v2 is required: never
 *  opened with P-256 alone. */
export class ClassicalSealRefused extends Error {
  constructor() {
    super(
      "refused a classical-only (v1) seal: an unseal answer must be sealed with ML-KEM-768 as well as P-256 (protocol v2); update the Simien app",
    );
    this.name = "ClassicalSealRefused";
  }
}

function agree(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  return p256.getSharedSecret(secretKey, publicKey, true).slice(1);
}

/** What one seal binds to: a label, and the context it was sealed for (a
 *  request's hash), so a sealed value can't be replayed into another. */
function sealKey(secret: Uint8Array, ephemeral: Uint8Array, to: Uint8Array, context: Uint8Array): Uint8Array {
  return hkdf(sha256, secret, context, concatBytes(utf8ToBytes(LABEL_V1), ephemeral, to), 32);
}

/** Encrypts `plaintext` so only the holder of `to`'s secret key can open it,
 *  and only for `context`. v1: P-256 alone. */
export function seal(to: Uint8Array, plaintext: Uint8Array, context: Uint8Array): Sealed {
  const e = keyPair();
  const secret = agree(e.secretKey, to);
  const key = sealKey(secret, e.publicKey, to, context);
  const iv = randomBytes(12);
  const ct = gcm(key, iv, context).encrypt(plaintext);
  key.fill(0);
  secret.fill(0);
  e.secretKey.fill(0);
  return { epk: toB64(e.publicKey), iv: toB64(iv), ct: toB64(ct) };
}

export function open(secretKey: Uint8Array, sealed: Sealed, context: Uint8Array): Uint8Array {
  const to = p256.getPublicKey(secretKey, false);
  const secret = agree(secretKey, fromB64(sealed.epk));
  const key = sealKey(secret, fromB64(sealed.epk), to, context);
  secret.fill(0);
  try {
    return gcm(key, fromB64(sealed.iv), context).decrypt(fromB64(sealed.ct));
  } finally {
    key.fill(0);
  }
}

// ---------- v2: hybrid ----------

/** The transcript a v2 key binds to: both public keys the share is sealed to,
 *  and both halves of the seal (the sender's ECDH key and the ML-KEM
 *  ciphertext). Every field has a fixed length, checked here. */
export interface Transcript {
  epk: Uint8Array;
  to: Uint8Array;
  toKem: Uint8Array;
  kem: Uint8Array;
}

function expectLength(name: string, bytes: Uint8Array, n: number) {
  if (bytes.length !== n) throw new Error(`${name} is ${bytes.length} bytes, not ${n}`);
}

/** The v2 AES key: HKDF-SHA256 over ecdh ‖ mlkem, salted with the context,
 *  with the label and the whole transcript as info. Either secret alone, with
 *  the other unknown, leaves the key unknown. */
export function hybridKey(ecSecret: Uint8Array, kemSecret: Uint8Array, t: Transcript, context: Uint8Array): Uint8Array {
  expectLength("the ECDH secret", ecSecret, 32);
  expectLength("the ML-KEM secret", kemSecret, 32);
  expectLength("the sender's P-256 key", t.epk, 65);
  expectLength("the P-256 key sealed to", t.to, 65);
  expectLength("the ML-KEM key sealed to", t.toKem, KEM_PUBLIC_KEY_BYTES);
  expectLength("the ML-KEM ciphertext", t.kem, KEM_CIPHERTEXT_BYTES);
  const ikm = concatBytes(ecSecret, kemSecret);
  try {
    return hkdf(sha256, ikm, context, concatBytes(utf8ToBytes(LABEL_V2), t.epk, t.to, t.toKem, t.kem), 32);
  } finally {
    ikm.fill(0);
  }
}

/** Fresh throwaway keys for one unseal request. */
export function hybridKeyPair(): HybridKeys {
  const kem = ml_kem768.keygen();
  return { ec: keyPair(), kem: { secretKey: kem.secretKey, publicKey: kem.publicKey } };
}

export function wipeHybridKeys(k: HybridKeys) {
  k.ec.secretKey.fill(0);
  k.kem.secretKey.fill(0);
}

/** Seals `plaintext` to an instance's throwaway keys, for `context`. */
export function sealHybrid(to: HybridPublic, plaintext: Uint8Array, context: Uint8Array): HybridSealed {
  return sealHybridWith(to, plaintext, context, { e: p256.utils.randomSecretKey(), m: randomBytes(32), iv: randomBytes(12) });
}

/** sealHybrid with its randomness given: for the cross-language vectors
 *  (scripts/seal-vectors.ts) and tests only. Reusing any of it is fatal. */
export function sealHybridWith(
  to: HybridPublic,
  plaintext: Uint8Array,
  context: Uint8Array,
  r: { e: Uint8Array; m: Uint8Array; iv: Uint8Array },
): HybridSealed {
  if (!isPublicKey(to.ec)) throw new Error("not a P-256 throwaway key");
  expectLength("the ML-KEM key sealed to", to.kem, KEM_PUBLIC_KEY_BYTES);
  const epk = p256.getPublicKey(r.e, false);
  const ecSecret = agree(r.e, to.ec);
  // noble checks the encapsulation key (FIPS 203 §7.2) and throws on a bad one.
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(to.kem, r.m);
  const key = hybridKey(ecSecret, sharedSecret, { epk, to: to.ec, toKem: to.kem, kem: cipherText }, context);
  ecSecret.fill(0);
  sharedSecret.fill(0);
  try {
    const ct = gcm(key, r.iv, context).encrypt(plaintext);
    return { epk: toB64(epk), kem: toB64(cipherText), iv: toB64(r.iv), ct: toB64(ct) };
  } finally {
    key.fill(0);
  }
}

/** Opens a v2 seal with the throwaway keys it was sealed to. A seal without
 *  its ML-KEM half is refused (ClassicalSealRefused), never opened with
 *  P-256 alone. */
export function openHybrid(keys: HybridKeys, sealed: HybridSealed | Sealed, context: Uint8Array): Uint8Array {
  if (!("kem" in sealed) || typeof sealed.kem !== "string") throw new ClassicalSealRefused();
  const epk = fromB64(sealed.epk);
  const kem = fromB64(sealed.kem);
  if (!isPublicKey(epk)) throw new Error("not a P-256 sender key");
  expectLength("the ML-KEM ciphertext", kem, KEM_CIPHERTEXT_BYTES);
  const iv = fromB64(sealed.iv);
  expectLength("the nonce", iv, 12);
  const ecSecret = agree(keys.ec.secretKey, epk);
  const kemSecret = ml_kem768.decapsulate(kem, keys.kem.secretKey);
  const key = hybridKey(ecSecret, kemSecret, { epk, to: keys.ec.publicKey, toKem: keys.kem.publicKey, kem }, context);
  ecSecret.fill(0);
  kemSecret.fill(0);
  try {
    return gcm(key, iv, context).decrypt(fromB64(sealed.ct));
  } finally {
    key.fill(0);
  }
}
