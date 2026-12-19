// Native-cleanup check for the Swift bindings, built only against the observer build (scripts/ffi/run-swift-sample.sh).
// Calls every secret-carrying entry point the cleanup inventory lists and checks that its wipe fired: the wiped buffer held
// data, reads all-zero afterwards, and a scratch array stayed at the exact size it was reserved at. Prints one `covered`
// line per scaffolding symbol; the script compares that list with the inventory.

import Foundation
import LatticeArc

var failures = 0

func fail(_ message: String) {
    print("FAIL \(message)")
    failures += 1
}

func bytes(_ value: UInt8, _ count: Int) -> Data { Data([UInt8](repeating: value, count: count)) }
func utf8(_ s: String) -> Data { Data(s.utf8) }

/// Runs `body`, which must make exactly `wipes` wipes of secret buffers, each complete.
func expectWipes(_ symbol: String, _ wipes: Int, expectingError: Bool = false, _ body: () throws -> Void) {
    _ = ffiCleanupTakeWipes()
    do {
        try body()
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
    if seen.count != wipes {
        fail("\(symbol): \(seen.count) wipes, expected \(wipes)")
        return
    }
    for wipe in seen where !(wipe.heldData && wipe.zeroed && wipe.count == wipe.expected) {
        fail("\(symbol): incomplete \(wipe)")
        return
    }
    if wipes > 0 && !expectingError {
        print("covered \(symbol)")
    }
}

let fn = "uniffi_latticearc_ffi_fn_"
var secret: SecretBytes?
expectWipes(fn + "constructor_secretbytes_import", 1) { secret = SecretBytes.import(bytes: bytes(0x5a, 32)) }
expectWipes(fn + "method_secretbytes_export_bytes", 1) {
    if secret?.exportBytes() != bytes(0x5a, 32) { fail("export_bytes round-trip") }
}

let kem = try HybridKemSecretKey.generate(level: .mlKem768)
var kemParts: HybridKemSecretKeyParts?
expectWipes(fn + "method_hybridkemsecretkey_export_parts", 1) { kemParts = try kem.exportParts() }
expectWipes(fn + "constructor_hybridkemsecretkey_from_parts", 1) {
    if let parts = kemParts, try HybridKemSecretKey.fromParts(parts: parts).publicKey().toWire() != kem.publicKey().toWire() {
        fail("KEM parts round-trip")
    }
}

let signer = try HybridSigningKey.generate(parameterSet: .mlDsa65)
var sigParts: HybridSigningKeyParts?
expectWipes(fn + "method_hybridsigningkey_export_parts", 1) { sigParts = signer.exportParts() }
expectWipes(fn + "constructor_hybridsigningkey_from_parts", 1) {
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
expectWipes(fn + "method_streamencryptor_seal_segment", 1) { sealed = try enc.sealSegment(plaintext: first) }
expectWipes(fn + "method_streamencryptor_finish", 1) { last = try enc.finish(lastPlaintext: tail) }
// The scratch of a secret argument is wiped on the error path too.
expectWipes(fn + "method_streamencryptor_seal_segment (error path)", 1, expectingError: true) { _ = try enc.sealSegment(plaintext: first) }
let dec = try StreamDecryptor(key: streamKey, aad: aad, header: enc.header())
expectWipes(fn + "method_streamdecryptor_open_segment", 1) {
    if try dec.openSegment(index: 0, segment: sealed, isLast: false) != first { fail("open_segment") }
}
expectWipes(fn + "method_streamdecryptor_open_next", 1) {
    if try dec.openNext(segment: sealed, isLast: false) != first { fail("open_next") }
}
_ = last

let kemPublic = kem.publicKey()
var hybrid = Data()
expectWipes(fn + "func_encrypt_hybrid", 1) { hybrid = try encryptHybrid(publicKey: kemPublic, plaintext: utf8("hello"), aad: nil) }
expectWipes(fn + "func_decrypt_hybrid", 1) {
    if try decryptHybrid(secretKey: kem, ciphertext: hybrid, aad: nil) != utf8("hello") { fail("hybrid round-trip") }
}

// Control: a call that hands no secret bytes across records no wipe.
expectWipes("control: wrap_key", 0) { _ = try wrapKey(kek: streamKey, key: streamKey, context: utf8("cleanup-check/wrap")) }

if failures > 0 {
    print("\(failures) cleanup check(s) failed")
    exit(1)
}
print("cleanup check passed")
