// Observer support for the native-cleanup check. Compiled only into the observer build of the Swift bindings, which the
// engine writes to an `observer*` directory and the pipeline never ships. It records every wipe of a secret buffer, so the
// check program can show that each listed wipe fired.

import Foundation

/// One wipe the bindings performed on a secret buffer.
public struct FfiCleanupWipe: Sendable, CustomStringConvertible {
    /// Bytes the wipe covered.
    public let count: Int
    /// Bytes the bindings expected: the buffer length, or the exact size a scratch array was reserved at.
    public let expected: Int
    /// At least one byte was non-zero before the wipe.
    public let heldData: Bool
    /// Every byte read zero after the wipe.
    public let zeroed: Bool

    public var description: String {
        "wipe(count: \(count), expected: \(expected), heldData: \(heldData), zeroed: \(zeroed))"
    }
}

private let ffiCleanupLock = NSLock()
nonisolated(unsafe) private var ffiCleanupHeld = false
nonisolated(unsafe) private var ffiCleanupLog: [FfiCleanupWipe] = []

func ffiCleanupObserveBeforeWipe(_ span: UnsafeMutableRawBufferPointer, _ count: Int) {
    ffiCleanupLock.lock()
    defer { ffiCleanupLock.unlock() }
    ffiCleanupHeld = span.contains { $0 != 0 }
}

func ffiCleanupObserveAfterWipe(_ span: UnsafeMutableRawBufferPointer, _ count: Int) {
    ffiCleanupLock.lock()
    defer { ffiCleanupLock.unlock() }
    ffiCleanupLog.append(FfiCleanupWipe(count: span.count, expected: count, heldData: ffiCleanupHeld,
                                        zeroed: span.allSatisfy { $0 == 0 }))
}

/// Returns the wipes recorded since the previous call and clears the record.
public func ffiCleanupTakeWipes() -> [FfiCleanupWipe] {
    ffiCleanupLock.lock()
    defer { ffiCleanupLock.unlock() }
    let wipes = ffiCleanupLog
    ffiCleanupLog = []
    return wipes
}
