// Observer support for the native-cleanup check. Compiled only into the observer build of the Kotlin bindings, which the
// engine writes to an `observer*` directory and the pipeline never ships. It records every wipe of a secret buffer, so the
// check program can show that each listed wipe fired.

package com.latticearc.ffi

import com.sun.jna.Pointer

/** One wipe the bindings performed on a secret buffer. */
data class FfiCleanupWipe(
    /** Bytes the wipe covered. */
    val count: Long,
    /** At least one byte was non-zero before the wipe. */
    val heldData: Boolean,
    /** Every byte read zero after the wipe. */
    val zeroed: Boolean,
)

private val ffiCleanupLog = mutableListOf<FfiCleanupWipe>()
private var ffiCleanupHeld = false

private fun ffiCleanupBytes(buffer: Pointer, count: Long): ByteArray = buffer.getByteArray(0, Math.toIntExact(count))

internal fun ffiCleanupObserveBeforeWipe(buffer: Pointer, count: Long) {
    synchronized(ffiCleanupLog) {
        ffiCleanupHeld = ffiCleanupBytes(buffer, count).any { it != 0.toByte() }
    }
}

internal fun ffiCleanupObserveAfterWipe(buffer: Pointer, count: Long) {
    synchronized(ffiCleanupLog) {
        ffiCleanupLog.add(FfiCleanupWipe(count, ffiCleanupHeld, ffiCleanupBytes(buffer, count).all { it == 0.toByte() }))
    }
}

/** Returns the wipes recorded since the previous call and clears the record. */
fun ffiCleanupTakeWipes(): List<FfiCleanupWipe> = synchronized(ffiCleanupLog) {
    val wipes = ffiCleanupLog.toList()
    ffiCleanupLog.clear()
    wipes
}
