// The protocol's seals (src/protocol/seal.ts) in CryptoKit, so the app's only
// encryption is the OS's. Byte for byte the same as the machine's: npm run
// test:native.
//
// v1, the share at rest on this device: ECDH P-256 → HKDF-SHA256 → AES-256-GCM.
// v2, the unseal answer: the AES key from ECDH P-256 and ML-KEM-768 together
// (HKDF-SHA256 over both secrets and the whole transcript), so a recorded answer
// stays sealed while either holds. ML-KEM is CryptoKit's, from iOS 26.
import CryptoKit
import Foundation

struct Sealed {
  /// The sender's one-time public key (x963, 65 bytes).
  let epk: Data
  /// AES-GCM nonce (12 bytes).
  let iv: Data
  /// Ciphertext and tag.
  let ct: Data
}

/// A v2 seal: `Sealed` plus the ML-KEM-768 ciphertext.
struct HybridSealed {
  let epk: Data
  /// The ML-KEM-768 ciphertext (1088 bytes).
  let kem: Data
  let iv: Data
  let ct: Data
}

struct SealError: Error, CustomStringConvertible {
  let description: String
  init(_ d: String) { description = d }
}

enum Seal {
  static let kemPublicKeyBytes = 1184
  static let kemCiphertextBytes = 1088

  /// What one seal binds to: a label, and the context it was sealed for, so a
  /// sealed value can't be replayed into another.
  static func key(_ secret: SharedSecret, epk: Data, to: Data, context: Data) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(
      using: SHA256.self, salt: context, sharedInfo: Data("simien seal v1".utf8) + epk + to, outputByteCount: 32)
  }

  /// The v2 key: HKDF-SHA256 over ecdh ‖ mlkem, salted with the context, with
  /// the label and the transcript (both keys sealed to, both halves of the
  /// seal) as info. Every transcript field has a fixed length.
  static func hybridKey(
    ecdh: SharedSecret, mlkem: SymmetricKey, epk: Data, to: Data, toKem: Data, kem: Data, context: Data
  ) throws -> SymmetricKey {
    guard epk.count == 65, to.count == 65, toKem.count == kemPublicKeyBytes, kem.count == kemCiphertextBytes else {
      throw SealError("a v2 seal's transcript has the wrong lengths")
    }
    var ikm = ecdh.withUnsafeBytes { Data($0) } + mlkem.withUnsafeBytes { Data($0) }
    defer { ikm.resetBytes(in: 0..<ikm.count) }
    guard ikm.count == 64 else { throw SealError("a v2 seal needs two 32-byte secrets") }
    return HKDF<SHA256>.deriveKey(
      inputKeyMaterial: SymmetricKey(data: ikm), salt: context,
      info: Data("simien seal v2".utf8) + epk + to + toKem + kem, outputByteCount: 32)
  }

  /// Opens a share sealed to this device for `context` (v1; `agree` is ECDH
  /// with `to`'s secret key, in the Secure Enclave on a phone) and seals it to
  /// the instance's throwaway keys `next` and `nextKem` for `nextContext` (v2).
  /// The share exists only here, and is wiped before returning.
  @available(iOS 26.0, macOS 26.0, *)
  static func reseal(
    _ sealed: Sealed, to: Data, context: Data, next: Data, nextKem: Data, nextContext: Data,
    agree: (P256.KeyAgreement.PublicKey) throws -> SharedSecret
  ) throws -> HybridSealed {
    let secret = try agree(P256.KeyAgreement.PublicKey(x963Representation: sealed.epk))
    let box = try AES.GCM.SealedBox(combined: sealed.iv + sealed.ct)
    var share = try AES.GCM.open(box, using: key(secret, epk: sealed.epk, to: to, context: context), authenticating: context)
    defer { share.resetBytes(in: 0..<share.count) }
    return try sealHybrid(share, to: next, toKem: nextKem, context: nextContext)
  }

  @available(iOS 26.0, macOS 26.0, *)
  static func sealHybrid(_ plaintext: Data, to: Data, toKem: Data, context: Data) throws -> HybridSealed {
    guard toKem.count == kemPublicKeyBytes else { throw SealError("not an ML-KEM-768 throwaway key") }
    let e = P256.KeyAgreement.PrivateKey()
    let epk = e.publicKey.x963Representation
    let ecdh = try e.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: to))
    let encapsulated = try MLKEM768.PublicKey(rawRepresentation: toKem).encapsulate()
    let key = try hybridKey(
      ecdh: ecdh, mlkem: encapsulated.sharedSecret, epk: epk, to: to, toKem: toKem,
      kem: encapsulated.encapsulated, context: context)
    let box = try AES.GCM.seal(plaintext, using: key, authenticating: context)
    return HybridSealed(epk: epk, kem: encapsulated.encapsulated, iv: Data(box.nonce), ct: box.ciphertext + box.tag)
  }
}
