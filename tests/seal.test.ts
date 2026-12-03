// The v2 (hybrid) seal: its known-answer vectors, which harar's Rust side
// reproduces too; that its key needs both secrets; and that a classical-only
// (v1) seal or peer is refused by name, never opened.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { keyPair, randomBytes, sign } from "../src/protocol/crypto";
import { fromB64, toB64, toHex } from "../src/protocol/encoding";
import { acceptPairing, acceptUnseal, hello, newMachine, startPairing, unsealRequest } from "../src/protocol/machine";
import {
  CANNOT_UNSEAL,
  CLASSICAL_VERSION,
  answerUnseal,
  bytesOf,
  finishPairing,
  hashOf,
  pairRequest,
  requestProblem,
  unsealWarning,
  type UnsealAnswer,
} from "../src/protocol/messages";
import {
  ClassicalSealRefused,
  hybridKey,
  hybridKeyPair,
  openHybrid,
  seal,
  sealHybrid,
  type HybridKeys,
  type Transcript,
} from "../src/protocol/seal";
import { VECTORS_PATH, vectors, type SealVector } from "../scripts/seal-vectors";
import { softwareDevice } from "./device";

const keysOf = (v: SealVector): HybridKeys => {
  const ec = fromB64(v.throwawayEcSecret);
  const kem = ml_kem768.keygen(fromB64(v.throwawayKemSeed));
  return { ec: { secretKey: ec, publicKey: p256.getPublicKey(ec, false) }, kem };
};

test("the vectors file is what the seal makes today, and each case opens", () => {
  const file = JSON.parse(readFileSync(VECTORS_PATH, "utf8")) as SealVector[];
  expect(file).toEqual(vectors());
  expect(file.length).toBeGreaterThan(0);
  for (const v of file) {
    const keys = keysOf(v);
    expect(toB64(keys.kem.publicKey)).toBe(v.throwawayKem);
    expect(fromB64(v.sealed.kem).length).toBe(1088);
    expect(toB64(openHybrid(keys, v.sealed, fromB64(v.context)))).toBe(v.plaintext);
  }
});

test("the hybrid key changes when either secret changes, or any part of the transcript", () => {
  const ec = randomBytes(32);
  const kem = randomBytes(32);
  const context = randomBytes(32);
  const t: Transcript = { epk: randomBytes(65), to: randomBytes(65), toKem: randomBytes(1184), kem: randomBytes(1088) };
  const base = hybridKey(ec, kem, t, context);
  const flip = (b: Uint8Array, i = 0) => {
    const c = b.slice();
    c[i] ^= 1;
    return c;
  };
  const variants = [
    hybridKey(flip(ec), kem, t, context),
    hybridKey(ec, flip(kem), t, context),
    hybridKey(ec, kem, { ...t, epk: flip(t.epk, 64) }, context),
    hybridKey(ec, kem, { ...t, to: flip(t.to, 64) }, context),
    hybridKey(ec, kem, { ...t, toKem: flip(t.toKem, 1183) }, context),
    hybridKey(ec, kem, { ...t, kem: flip(t.kem, 1087) }, context),
    hybridKey(ec, kem, t, flip(context)),
  ];
  for (const v of variants) expect(toB64(v)).not.toBe(toB64(base));
  expect(new Set(variants.map(toB64)).size).toBe(variants.length);
  // The same inputs, the same key: it is a function of them alone.
  expect(toB64(hybridKey(ec, kem, t, context))).toBe(toB64(base));
});

test("each half is needed: the other P-256 key or the other ML-KEM key opens nothing", () => {
  const keys = hybridKeyPair();
  const context = randomBytes(32);
  const sealed = sealHybrid({ ec: keys.ec.publicKey, kem: keys.kem.publicKey }, randomBytes(32), context);
  expect(() => openHybrid({ ...keys, kem: hybridKeyPair().kem }, sealed, context)).toThrow();
  expect(() => openHybrid({ ...keys, ec: keyPair() }, sealed, context)).toThrow();
  // A swapped ML-KEM ciphertext, from another seal to the same keys.
  const other = sealHybrid({ ec: keys.ec.publicKey, kem: keys.kem.publicKey }, randomBytes(32), context);
  expect(() => openHybrid(keys, { ...sealed, kem: other.kem }, context)).toThrow();
});

test("a classical-only (v1) seal is refused where v2 is required, never opened", () => {
  const keys = hybridKeyPair();
  const context = randomBytes(32);
  const share = randomBytes(32);
  // What an old app sends: sealed to the P-256 throwaway alone.
  const classical = seal(keys.ec.publicKey, share, context);
  expect(() => openHybrid(keys, classical, context)).toThrow(ClassicalSealRefused);
  // Stripping the ML-KEM half off a v2 seal is the same refusal.
  const { kem: _, ...stripped } = sealHybrid({ ec: keys.ec.publicKey, kem: keys.kem.publicKey }, share, context);
  expect(() => openHybrid(keys, stripped, context)).toThrow(ClassicalSealRefused);
});

const now = new Date("2026-12-03T10:00:00Z");
const start = (m: ReturnType<typeof newMachine>) =>
  unsealRequest(m, { service: "harar", version: "0.5.0", binary: "cdhash:ab12", boot: "boot-1", config: "c0ffee", started: now, now });

function paired() {
  const m = newMachine("simien", ["harar"]);
  const device = softwareDevice();
  const code = startPairing(m);
  const r = pairRequest(hello(m), device, code);
  return { m, device, pinned: finishPairing(r, acceptPairing(m, r), code) };
}

test("the instance refuses an old app's v1 answer by name, even when signed by a paired device", async () => {
  const { m } = paired();
  const { request, throwaway } = start(m);
  // An old app on a paired device signs a v1 body whose share is sealed to the
  // P-256 throwaway alone.
  const signer = keyPair();
  m.devices.push({ name: "old app", signing: toB64(signer.publicKey) });
  const share = randomBytes(32);
  const body = {
    v: CLASSICAL_VERSION,
    type: "unseal-answer" as const,
    request: toHex(hashOf(request.body)),
    device: toB64(signer.publicKey),
    share: seal(throwaway.ec.publicKey, share, hashOf(request.body)),
  };
  const old = { body, sig: toB64(sign(signer.secretKey, bytesOf(body))) } as unknown as UnsealAnswer;
  expect(() => acceptUnseal(m, request, throwaway, old)).toThrow(ClassicalSealRefused);
  // A v2 body carrying a v1 seal is refused the same way.
  const mixed = { ...body, v: 2 };
  const forged = { body: mixed, sig: toB64(sign(signer.secretKey, bytesOf(mixed))) } as unknown as UnsealAnswer;
  expect(() => acceptUnseal(m, request, throwaway, forged)).toThrow(ClassicalSealRefused);
});

test("the app refuses an old machine's v1 request, saying which side to update", async () => {
  const { m, device, pinned } = paired();
  const { request } = start(m);
  // What harar before v2 asks: v1, a P-256 throwaway alone, signed by the machine.
  const { throwawayKem: _, ...rest } = request.body;
  const v1 = { ...rest, v: CLASSICAL_VERSION };
  const old = { body: v1, sig: toB64(sign(m.key.secretKey, bytesOf(v1))) } as unknown as typeof request;
  expect(requestProblem(old, pinned, now, new Set())).toContain("protocol v1");
  expect(requestProblem(old, pinned, now, new Set())).toContain("update harar");
  // A v2 request that lost its ML-KEM key is refused too.
  const noKem = { ...rest, v: 2 };
  const stripped = { body: noKem, sig: toB64(sign(m.key.secretKey, bytesOf(noKem))) } as unknown as typeof request;
  expect(requestProblem(stripped, pinned, now, new Set())).toBe("no post-quantum (ML-KEM-768) throwaway key");
  // And the current one is fine, and answered with a hybrid seal.
  expect(requestProblem(request, pinned, now, new Set())).toBeNull();
  const answer = await answerUnseal(device, pinned, request);
  expect(fromB64(answer.body.share.kem).length).toBe(1088);
});

test("pairing across versions fails by name, on both sides", () => {
  const m = newMachine("simien", ["harar"]);
  const code = startPairing(m);
  const device = softwareDevice();
  // A new app meets an old machine: its hello says v1.
  expect(() => pairRequest({ ...hello(m), v: CLASSICAL_VERSION }, device, code)).toThrow("update harar");
  // An old app meets a new machine: its pair request says v1.
  const r = pairRequest(hello(m), device, code);
  expect(() => acceptPairing(m, { ...r, body: { ...r.body, v: CLASSICAL_VERSION } })).toThrow("update the Simien app");
});

test("a nonce that isn't 12 bytes is refused, as Rust refuses it", () => {
  const keys = hybridKeyPair();
  const context = randomBytes(32);
  const sealed = sealHybrid({ ec: keys.ec.publicKey, kem: keys.kem.publicKey }, randomBytes(32), context);
  expect(() => openHybrid(keys, { ...sealed, iv: toB64(randomBytes(16)) }, context)).toThrow("the nonce is 16 bytes, not 12");
});

test("a phone that can't unseal (below iOS 26) never pairs, so it never holds a share it can't hand over", () => {
  const m = newMachine("simien", ["harar"]);
  const code = startPairing(m);
  const old = softwareDevice("iPhone XS", false);
  expect(() => pairRequest(hello(m), old, code)).toThrow(CANNOT_UNSEAL);
  // Refused before anything reached the machine: its share and its code are untouched.
  expect(m.personShare).not.toBeNull();
  expect(m.pairing?.attempts).toBe(0);
  expect(m.devices).toEqual([]);
  // A phone that can unseal pairs with the same code.
  const r = pairRequest(hello(m), softwareDevice(), code);
  expect(finishPairing(r, acceptPairing(m, r), code).name).toBe("simien");
  // One already paired below iOS 26 is warned; one that can unseal, or has paired nothing, isn't.
  expect(unsealWarning({ canUnseal: false }, 1)).toContain(CANNOT_UNSEAL);
  expect(unsealWarning({ canUnseal: true }, 1)).toBeNull();
  expect(unsealWarning({ canUnseal: false }, 0)).toBeNull();
});
