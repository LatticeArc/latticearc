// Native-cleanup check for the Swift bindings, built only against the observer build (scripts/ffi/run-swift-sample.sh).
// Calls every secret-carrying entry point the cleanup inventory lists and checks that its wipe fired over the whole buffer:
// the wiped buffer held data, reads all-zero afterwards, and the wiped count equals the serialised length of the value sent
// or returned (4 length bytes plus the bytes; for a record, 4 bytes of enum plus each byte field with its 4 length bytes),
// which this program computes itself. Prints one `covered` line per scaffolding symbol; the script compares that list with
// the inventory.

import Foundation
import LatticeArc

var failures = 0

func fail(_ message: String) {
    print("FAIL \(message)")
    failures += 1
}

func bytes(_ value: UInt8, _ count: Int) -> Data { Data([UInt8](repeating: value, count: count)) }
func utf8(_ s: String) -> Data { Data(s.utf8) }

/// Serialised length of a byte value: a 4-byte length, then the bytes.
func sized(_ value: Data) -> Int { 4 + value.count }
func sized(_ parts: HybridKemSecretKeyParts) -> Int {
    4 + sized(parts.mlKemSecretKey) + sized(parts.mlKemPublicKey) + sized(parts.ecdhSeed)
}
func sized(_ parts: HybridSigningKeyParts) -> Int {
    4 + sized(parts.mlDsaPublicKey) + sized(parts.ed25519PublicKey) + sized(parts.mlDsaSecretKey) + sized(parts.ed25519SecretKey)
}

/// Runs `body`, which adds the exact byte count of each wipe it must cause to its argument, in order, before the call
/// that causes it (so an error path still knows what it expects).
func expectWipes(_ symbol: String, expectingError: Bool = false, _ body: (inout [Int]) throws -> Void) {
    var expected: [Int] = []
    _ = ffiCleanupTakeWipes()
    do {
        try body(&expected)
        if expectingError {
            fail("\(symbol): expected an error")
            return
        }
    } catch {
        if !expectingError {
            fail("\(symbol): \(error)")
            return
        }
    }
    let seen = ffiCleanupTakeWipes()
    if seen.count != expected.count {
        fail("\(symbol): \(seen.count) wipes, expected \(expected.count)")
        return
    }
    for (wipe, bytes) in zip(seen, expected)
    where !(wipe.heldData && wipe.zeroed && wipe.count == wipe.expected && wipe.count == bytes) {
        fail("\(symbol): incomplete \(wipe), expected \(bytes) bytes")
        return
    }
    if !expected.isEmpty && !expectingError {
        print("covered \(symbol)")
    }
}

let fn = "uniffi_latticearc_ffi_fn_"
var secret: SecretBytes?
expectWipes(fn + "constructor_secretbytes_import") { wipes in
    let input = bytes(0x5a, 32)
    wipes.append(sized(input))
    secret = SecretBytes.import(bytes: input)
}
expectWipes(fn + "method_secretbytes_export_bytes") { wipes in
    guard let out = secret?.exportBytes() else { return fail("no secret to export") }
    wipes.append(sized(out))
    if out != bytes(0x5a, 32) { fail("export_bytes round-trip") }
}

let kem = try HybridKemSecretKey.generate(level: .mlKem768)
var kemParts: HybridKemSecretKeyParts?
expectWipes(fn + "method_hybridkemsecretkey_export_parts") { wipes in
    let parts = try kem.exportParts()
    wipes.append(sized(parts))
    kemParts = parts
}
expectWipes(fn + "constructor_hybridkemsecretkey_from_parts") { wipes in
    if let parts = kemParts { wipes.append(sized(parts)) }
    if let parts = kemParts, try HybridKemSecretKey.fromParts(parts: parts).publicKey().toWire() != kem.publicKey().toWire() {
        fail("KEM parts round-trip")
    }
}

let signer = try HybridSigningKey.generate(parameterSet: .mlDsa65)
var sigParts: HybridSigningKeyParts?
expectWipes(fn + "method_hybridsigningkey_export_parts") { wipes in
    let parts = signer.exportParts()
    wipes.append(sized(parts))
    sigParts = parts
}
expectWipes(fn + "constructor_hybridsigningkey_from_parts") { wipes in
    if let parts = sigParts { wipes.append(sized(parts)) }
    if let parts = sigParts, try HybridSigningKey.fromParts(parts: parts).publicKey().toWire() != signer.publicKey().toWire() {
        fail("signing parts round-trip")
    }
}

let streamKey = try SecretBytes.random(len: 32)
let aad = utf8("cleanup-check/stream")
let enc = try StreamEncryptor(key: streamKey, aad: aad, segmentSize: 1024)
let first = bytes(0xa1, Int(enc.firstPlaintextSegmentSize()))
let tail = bytes(0xc3, 100)
var sealed = Data()
var last = Data()
expectWipes(fn + "method_streamencryptor_seal_segment") { wipes in wipes.append(sized(first)); sealed = try enc.sealSegment(plaintext: first) }
expectWipes(fn + "method_streamencryptor_finish") { wipes in wipes.append(sized(tail)); last = try enc.finish(lastPlaintext: tail) }
// The scratch of a secret argument is wiped on the error path too.
expectWipes(fn + "method_streamencryptor_seal_segment (error path)", expectingError: true) { wipes in
    wipes.append(sized(first))
    _ = try enc.sealSegment(plaintext: first)
}
let dec = try StreamDecryptor(key: streamKey, aad: aad, header: enc.header())
expectWipes(fn + "method_streamdecryptor_open_segment") { wipes in
    let out = try dec.openSegment(index: 0, segment: sealed, isLast: false)
    wipes.append(sized(out))
    if out != first { fail("open_segment") }
}
expectWipes(fn + "method_streamdecryptor_open_next") { wipes in
    let out = try dec.openNext(segment: sealed, isLast: false)
    wipes.append(sized(out))
    if out != first { fail("open_next") }
}
_ = last

let kemPublic = kem.publicKey()
var hybrid = Data()
expectWipes(fn + "func_encrypt_hybrid") { wipes in
    let plaintext = utf8("hello")
    wipes.append(sized(plaintext))
    hybrid = try encryptHybrid(publicKey: kemPublic, plaintext: plaintext, aad: nil)
}
expectWipes(fn + "func_decrypt_hybrid") { wipes in
    let out = try decryptHybrid(secretKey: kem, ciphertext: hybrid, aad: nil)
    wipes.append(sized(out))
    if out != utf8("hello") { fail("hybrid round-trip") }
}

// Control: a call that hands no secret bytes across records no wipe.
expectWipes("control: wrap_key") { _ in _ = try wrapKey(kek: streamKey, key: streamKey, context: utf8("cleanup-check/wrap")) }

if failures > 0 {
    print("\(failures) cleanup check(s) failed")
    exit(1)
}
print("cleanup check passed")
