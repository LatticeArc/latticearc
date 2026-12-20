// Native-cleanup check for the Kotlin bindings, built only against the observer build (scripts/ffi/run-kotlin-sample.sh).
// Calls every secret-carrying entry point the cleanup inventory lists and checks that its wipe fired over the whole Rust
// buffer: the buffer held data, reads all-zero afterwards, and the wiped count equals the serialised length of the value
// returned (4 length bytes plus the bytes; for a record, 4 bytes of enum plus each byte field with its 4 length bytes).
// Prints one `covered` line per scaffolding symbol; the script compares that list with the inventory. Secret arguments are
// written straight into a Rust-owned buffer, so they leave no Kotlin copy and record no wipe.

import com.latticearc.ffi.*
import kotlin.system.exitProcess

var failures = 0

fun fail(message: String) {
    println("FAIL $message")
    failures += 1
}

fun bytes(value: Int, count: Int) = ByteArray(count) { value.toByte() }
fun utf8(s: String) = s.toByteArray(Charsets.UTF_8)

/** Serialised length of a byte value: a 4-byte length, then the bytes. */
fun sized(value: ByteArray) = 4L + value.size

fun sized(parts: HybridKemSecretKeyParts) =
    4L + sized(parts.mlKemSecretKey) + sized(parts.mlKemPublicKey) + sized(parts.ecdhSeed)

fun sized(parts: HybridSigningKeyParts) =
    4L + sized(parts.mlDsaPublicKey) + sized(parts.ed25519PublicKey) + sized(parts.mlDsaSecretKey) + sized(parts.ed25519SecretKey)

/** Runs [body], which adds the exact byte count of each wipe it must cause to its argument, in order. */
fun expectWipes(symbol: String, body: (MutableList<Long>) -> Unit) {
    val expected = mutableListOf<Long>()
    ffiCleanupTakeWipes()
    try {
        body(expected)
    } catch (e: LatticeArcException) {
        fail("$symbol: ${e::class.simpleName}: ${e.message}")
        return
    }
    val seen = ffiCleanupTakeWipes()
    if (seen.size != expected.size) {
        fail("$symbol: ${seen.size} wipes, expected ${expected.size}")
        return
    }
    seen.zip(expected).firstOrNull { (wipe, bytes) -> !(wipe.heldData && wipe.zeroed && wipe.count == bytes) }?.let {
        fail("$symbol: incomplete ${it.first}, expected ${it.second} bytes")
        return
    }
    if (expected.isNotEmpty()) println("covered $symbol")
}

fun main() {
    val fn = "uniffi_latticearc_ffi_fn_"
    var secret: SecretBytes? = null
    expectWipes("${fn}constructor_secretbytes_import (argument, no Kotlin copy)") { secret = SecretBytes.`import`(bytes(0x5a, 32)) }
    expectWipes("${fn}method_secretbytes_export_bytes") { wipes ->
        val out = secret!!.exportBytes()
        wipes += sized(out)
        if (!out.contentEquals(bytes(0x5a, 32))) fail("export_bytes round-trip")
    }

    val kem = HybridKemSecretKey.generate(MlKemSecurityLevel.ML_KEM768)
    var kemParts: HybridKemSecretKeyParts? = null
    expectWipes("${fn}method_hybridkemsecretkey_export_parts") { wipes -> kemParts = kem.exportParts().also { wipes += sized(it) } }
    expectWipes("${fn}constructor_hybridkemsecretkey_from_parts (argument, no Kotlin copy)") {
        if (!HybridKemSecretKey.fromParts(kemParts!!).publicKey().toWire().contentEquals(kem.publicKey().toWire())) {
            fail("KEM parts round-trip")
        }
    }

    val signer = HybridSigningKey.generate(MlDsaParameterSet.ML_DSA65)
    expectWipes("${fn}method_hybridsigningkey_export_parts") { wipes ->
        val parts = signer.exportParts()
        wipes += sized(parts)
        if (!HybridSigningKey.fromParts(parts).publicKey().toWire().contentEquals(signer.publicKey().toWire())) {
            fail("signing parts round-trip")
        }
    }

    val streamKey = SecretBytes.random(32u)
    val aad = utf8("cleanup-check/stream")
    val enc = StreamEncryptor(streamKey, aad, 1024u)
    val first = bytes(0xa1, enc.firstPlaintextSegmentSize().toInt())
    var sealed = ByteArray(0)
    expectWipes("${fn}method_streamencryptor_seal_segment (argument, no Kotlin copy)") { sealed = enc.sealSegment(first) }
    expectWipes("${fn}method_streamencryptor_finish (argument, no Kotlin copy)") { enc.finish(bytes(0xc3, 100)) }
    val dec = StreamDecryptor(streamKey, aad, enc.header())
    expectWipes("${fn}method_streamdecryptor_open_segment") { wipes ->
        val out = dec.openSegment(0u, sealed, false)
        wipes += sized(out)
        if (!out.contentEquals(first)) fail("open_segment")
    }
    expectWipes("${fn}method_streamdecryptor_open_next") { wipes ->
        val out = dec.openNext(sealed, false)
        wipes += sized(out)
        if (!out.contentEquals(first)) fail("open_next")
    }

    val hybrid = encryptHybrid(kem.publicKey(), utf8("hello"), null)
    expectWipes("${fn}func_decrypt_hybrid") { wipes ->
        val out = decryptHybrid(kem, hybrid, null)
        wipes += sized(out)
        if (!out.contentEquals(utf8("hello"))) fail("hybrid round-trip")
    }

    // Control: a call that hands no secret bytes across records no wipe.
    expectWipes("control: wrap_key") { wrapKey(streamKey, streamKey, utf8("cleanup-check/wrap")) }

    if (failures > 0) {
        println("$failures cleanup check(s) failed")
        exitProcess(1)
    }
    println("cleanup check passed")
}
