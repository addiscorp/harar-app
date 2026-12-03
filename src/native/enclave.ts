// The Secure Enclave module (modules/simien-enclave) as a protocol Device.
// It exists only in a native build on an iPhone; on the web, in Expo Go or in
// the simulator there is no Enclave, and the app says so instead of faking one.
import { requireOptionalNativeModule, type EventSubscription } from "expo";
import { fromB64, toB64 } from "../protocol/encoding";
import type { Device, HybridSealed, Sealed } from "../protocol/messages";

interface Native {
  isAvailable(): boolean;
  /** iOS 26 or later: CryptoKit's ML-KEM, which unsealing needs. */
  canUnseal(): boolean;
  createDevice(tag: string): Promise<{ signing: string; agreement: string }>;
  publicKeys(tag: string): Promise<{ signing: string; agreement: string } | null>;
  authenticate(reason: string): Promise<boolean>;
  sign(tag: string, message: string): Promise<string>;
  /** Opens the share at rest (v1) and seals it to `to` and `toKem` (v2,
   *  P-256 and ML-KEM-768); needs iOS 26 for CryptoKit's ML-KEM. */
  reseal(tag: string, sealed: Sealed, context: string, to: string, toKem: string, newContext: string): Promise<HybridSealed>;
  endApproval(): void;
  startBrowsing(): void;
  stopBrowsing(): void;
  addListener(event: "onService", listener: (s: FoundService) => void): EventSubscription;
}

export interface FoundService {
  name: string;
  host?: string;
  port?: number;
  gone?: boolean;
}

const native = requireOptionalNativeModule<Native>("SimienEnclave");

export const enclaveAvailable = () => Boolean(native?.isAvailable());

/** Whether this phone can unseal (iOS 26+). Without the native module there
 *  is no Enclave either, and enclaveDevice says so. */
export const canUnseal = () => Boolean(native?.canUnseal());

const TAG = "device-v1";

/** This phone's device: its keys, made on first use. */
export async function enclaveDevice(name: string): Promise<Device> {
  if (!native || !native.isAvailable()) throw new Error("This needs an iPhone with a Secure Enclave (not the simulator).");
  const keys = (await native.publicKeys(TAG)) ?? (await native.createDevice(TAG));
  return {
    name,
    canUnseal: native.canUnseal(),
    signingKey: fromB64(keys.signing),
    agreementKey: fromB64(keys.agreement),
    sign: async (m) => fromB64(await native.sign(TAG, toB64(m))),
    reseal: (sealed, context, to, newContext) =>
      native.reseal(TAG, sealed, toB64(context), toB64(to.ec), toB64(to.kem), toB64(newContext)),
  };
}

/** One Face ID for one approval; the key operations after it use it. */
export async function approveWithFaceId(reason: string, run: () => Promise<void>) {
  if (!native) throw new Error("No Secure Enclave here.");
  await native.authenticate(reason);
  try {
    await run();
  } finally {
    native.endApproval();
  }
}

/** Machines advertising _simien._tcp on the local network. */
export function browse(found: (s: FoundService) => void): () => void {
  if (!native) return () => {};
  const sub = native.addListener("onService", found);
  native.startBrowsing();
  return () => {
    sub.remove();
    native.stopBrowsing();
  };
}
