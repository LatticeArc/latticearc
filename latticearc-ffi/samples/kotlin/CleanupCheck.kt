// Native-cleanup check for the Kotlin bindings, built only against the observer build (scripts/ffi/run-kotlin-sample.sh).
// Calls every secret-carrying entry point the cleanup inventory lists and checks that its wipe fired: the wiped Rust buffer
// held data and reads all-zero afterwards. Prints one `covered` line per scaffolding symbol; the script compares that list
// with the inventory. Secret arguments are written straight into a Rust-owned buffer, so they leave no Kotlin copy and
// record no wipe.

import com.latticearc.ffi.*
import kotlin.system.exitProcess

var failures = 0

fun fail(message: String) {
    println("FAIL $message")
    failures += 1
}

fun bytes(value: Int, count: Int) = ByteArray(count) { value.toByte() }
fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

/** Runs [body], which must make exactly [wipes] complete wipes of secret buffers. */
fun expectWipes(symbol: String, wipes: Int, body: () -> Unit) {
    ffiCleanupTakeWipes()
    try {
        body()
    } catch (e: LatticeArcException) {
        fail("$symbol: ${e::class.simpleName}: ${e.message}")
        return
    }
    val seen = ffiCleanupTakeWipes()
    if (seen.size != wipes) {
        fail("$symbol: ${seen.size} wipes, expected $wipes")
        return
    }
    seen.firstOrNull { !(it.heldData && it.zeroed && it.count > 0) }?.let {
        fail("$symbol: incomplete $it")
        return
    }
    if (wipes > 0) println("covered $symbol")
}

fun main() {
    val fn = "uniffi_latticearc_ffi_fn_"
    var secret: SecretBytes? = null
    expectWipes("${fn}constructor_secretbytes_import (argument, no Kotlin copy)", 0) { secret = SecretBytes.`import`(bytes(0x5a, 32)) }
    expectWipes("${fn}method_secretbytes_export_bytes", 1) {
        if (!secret!!.exportBytes().contentEquals(bytes(0x5a, 32))) fail("export_bytes round-trip")
    }

    val kem = HybridKemSecretKey.generate(MlKemSecurityLevel.ML_KEM768)
    var kemParts: HybridKemSecretKeyParts? = null
    expectWipes("${fn}method_hybridkemsecretkey_export_parts", 1) { kemParts = kem.exportParts() }
    expectWipes("${fn}constructor_hybridkemsecretkey_from_parts (argument, no Kotlin copy)", 0) {
        if (!HybridKemSecretKey.fromParts(kemParts!!).publicKey().toWire().contentEquals(kem.publicKey().toWire())) {
            fail("KEM parts round-trip")
        }
    }

    val signer = HybridSigningKey.generate(MlDsaParameterSet.ML_DSA65)
    expectWipes("${fn}method_hybridsigningkey_export_parts", 1) {
        val parts = signer.exportParts()
        if (!HybridSigningKey.fromParts(parts).publicKey().toWire().contentEquals(signer.publicKey().toWire())) {
            fail("signing parts round-trip")
        }
    }

    val streamKey = SecretBytes.random(32u)
    val aad = utf8("cleanup-check/stream")
    val enc = StreamEncryptor(streamKey, aad, 1024u)
    val first = bytes(0xa1, enc.firstPlaintextSegmentSize().toInt())
    var sealed = ByteArray(0)
    expectWipes("${fn}method_streamencryptor_seal_segment (argument, no Kotlin copy)", 0) { sealed = enc.sealSegment(first) }
    expectWipes("${fn}method_streamencryptor_finish (argument, no Kotlin copy)", 0) { enc.finish(bytes(0xc3, 100)) }
    val dec = StreamDecryptor(streamKey, aad, enc.header())
    expectWipes("${fn}method_streamdecryptor_open_segment", 1) {
        if (!dec.openSegment(0u, sealed, false).contentEquals(first)) fail("open_segment")
    }
    expectWipes("${fn}method_streamdecryptor_open_next", 1) {
        if (!dec.openNext(sealed, false).contentEquals(first)) fail("open_next")
    }

    val hybrid = encryptHybrid(kem.publicKey(), utf8("hello"), null)
    expectWipes("${fn}func_decrypt_hybrid", 1) {
        if (!decryptHybrid(kem, hybrid, null).contentEquals(utf8("hello"))) fail("hybrid round-trip")
    }

    // Control: a call that hands no secret bytes across records no wipe.
    expectWipes("control: wrap_key", 0) { wrapKey(streamKey, streamKey, utf8("cleanup-check/wrap")) }

    if (failures > 0) {
        println("$failures cleanup check(s) failed")
        exitProcess(1)
    }
    println("cleanup check passed")
}
