//! Wipe-on-retire tests for the zeroizing `RustBuffer` patch series.
//!
//! Each test seeds an allocation with live bytes plus a nonzero sentinel in the
//! spare capacity, runs one real runtime path, then reads the thread-local
//! `retire_observer` log. The observer sees the allocation after the runtime has
//! wiped it and before it is dropped, using safe code only.

use super::retire_observer::{take, Retired};
use super::*;
use crate::ffi::RustCallStatusCode;
use crate::test_util::TestError;
use crate::{FfiConverter, Lift, Lower, UniFfiTag};
use std::mem::ManuallyDrop;

const SENTINEL: u8 = 0xa5;

/// `live` followed by `spare` sentinel bytes of spare capacity.
fn with_spare(mut live: Vec<u8>, spare: usize) -> Vec<u8> {
    let len = live.len();
    live.reserve_exact(spare);
    let capacity = live.capacity();
    live.resize(capacity, SENTINEL);
    live.truncate(len);
    live
}

fn serialized<T: Lower<UniFfiTag>>(value: T) -> Vec<u8> {
    <T as Lower<UniFfiTag>>::lower_into_rust_buffer(value).destroy_into_vec()
}

/// The buffer for `bytes` plus the identity of its allocation.
fn buffer(bytes: Vec<u8>) -> (RustBuffer, usize, usize) {
    let rb = RustBuffer::from_vec(bytes);
    let identity = (rb.data_pointer() as usize, rb.capacity());
    (rb, identity.0, identity.1)
}

/// The one observation, which must describe the allocation `(address, capacity)`,
/// wiped over its whole capacity.
fn assert_one_full_wipe(address: usize, capacity: usize) -> Retired {
    let observed = take();
    assert_eq!(observed.len(), 1, "exactly one retired allocation");
    let Some(retired) = observed.first().copied() else {
        panic!("no observation");
    };
    assert_eq!(retired.address, address, "the buffer that was passed in");
    assert_eq!(retired.capacity, capacity);
    assert!(retired.full, "the whole capacity must be covered");
    assert!(retired.all_zero, "every byte of the allocation is zero");
    retired
}

fn secret_names() -> Vec<String> {
    vec!["pattern-secret".to_owned(), "second-secret".to_owned()]
}

#[test]
fn destroy_wipes_full_capacity_when_len_is_below_capacity() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x11; 7], 57));
    assert!(capacity > 7);
    rb.destroy();
    let retired = assert_one_full_wipe(address, capacity);
    assert_eq!(retired.len_before, 7);
}

#[test]
fn destroy_wipes_full_capacity_when_len_is_zero() {
    let (rb, address, capacity) = buffer(with_spare(Vec::new(), 32));
    assert!(capacity >= 32);
    rb.destroy();
    let retired = assert_one_full_wipe(address, capacity);
    assert_eq!(retired.len_before, 0);
}

#[test]
fn exported_free_wipes_full_capacity() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x22; 9], 23));
    let mut status = RustCallStatus::default();
    uniffi_rustbuffer_free(rb, &mut status);
    assert_eq!(status.code, RustCallStatusCode::Success);
    assert_one_full_wipe(address, capacity);
}

#[test]
fn destroy_into_vec_stays_a_pure_ownership_transfer() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x33; 5], 11));
    let v = rb.destroy_into_vec();
    assert_eq!((v.as_ptr() as usize, v.capacity()), (address, capacity));
    assert_eq!(v, vec![0x33; 5]);
    assert!(take().is_empty(), "no wipe on a transfer");
}

// Trait-default lift path (`Vec<T>` here; `Option`, tuples and errors use the same default).

#[test]
fn generic_lift_wipes_serialized_valid() {
    let bytes = with_spare(serialized(secret_names()), 40);
    let (rb, address, capacity) = buffer(bytes);
    let lifted = <Vec<String> as Lift<UniFfiTag>>::try_lift_from_rust_buffer(rb)
        .expect("a valid block must lift");
    assert_eq!(lifted, secret_names(), "the decoded value stays intact");
    assert_one_full_wipe(address, capacity);
}

#[test]
fn generic_lift_wipes_serialized_truncated() {
    let mut bytes = serialized(secret_names());
    bytes.truncate(bytes.len() - 3);
    let (rb, address, capacity) = buffer(with_spare(bytes, 40));
    assert!(<Vec<String> as Lift<UniFfiTag>>::try_lift_from_rust_buffer(rb).is_err());
    assert_one_full_wipe(address, capacity);
}

#[test]
fn generic_lift_wipes_serialized_trailing() {
    let mut bytes = serialized(secret_names());
    bytes.push(0x7f);
    let (rb, address, capacity) = buffer(with_spare(bytes, 40));
    let error = <Vec<String> as Lift<UniFfiTag>>::try_lift_from_rust_buffer(rb)
        .expect_err("trailing bytes must be refused");
    assert_eq!(
        error.to_string(),
        "junk data left in buffer after lifting (count: 1)"
    );
    assert_one_full_wipe(address, capacity);
}

#[test]
fn string_lift_moves_bytes_unwiped() {
    let mut text = String::with_capacity(64);
    text.push_str("moved, not copied");
    let (rb, _, _) = buffer(text.into_bytes());
    let lifted = <String as FfiConverter<UniFfiTag>>::try_lift(rb).expect("a string lifts");
    assert_eq!(lifted, "moved, not copied");
    assert!(take().is_empty(), "a top-level String lift must not wipe");
}

// Record/enum macro path: `ffi_converter_rust_buffer_lift_and_lower!` inlines its own `try_lift`.
// `TestError` is implemented through that macro (see `lib.rs`, `test_util`).

#[test]
fn macro_lift_wipes_serialized_valid() {
    let bytes = with_spare(serialized(TestError("macro-secret".into())), 40);
    let (rb, address, capacity) = buffer(bytes);
    let lifted = <TestError as FfiConverter<UniFfiTag>>::try_lift(rb).expect("a valid block lifts");
    assert_eq!(lifted, TestError("macro-secret".into()));
    assert_one_full_wipe(address, capacity);
}

#[test]
fn macro_lift_wipes_serialized_truncated() {
    let mut bytes = serialized(TestError("macro-secret".into()));
    bytes.truncate(bytes.len() - 4);
    let (rb, address, capacity) = buffer(with_spare(bytes, 40));
    assert!(<TestError as FfiConverter<UniFfiTag>>::try_lift(rb).is_err());
    assert_one_full_wipe(address, capacity);
}

#[test]
fn macro_lift_wipes_serialized_trailing() {
    let mut bytes = serialized(TestError("macro-secret".into()));
    bytes.extend_from_slice(&[0x7f, 0x7e]);
    let (rb, address, capacity) = buffer(with_spare(bytes, 40));
    let error = <TestError as FfiConverter<UniFfiTag>>::try_lift(rb)
        .expect_err("trailing bytes must be refused");
    assert_eq!(
        error.to_string(),
        "junk data left in buffer after lifting (count: 2)"
    );
    assert_one_full_wipe(address, capacity);
}

#[test]
fn macro_lower_is_unchanged_r3() {
    // Known limit: the macro's `lower` still grows a `Vec::new()`. It must stay byte-identical
    // to the stock encoding and must not retire anything.
    let rb = <TestError as FfiConverter<UniFfiTag>>::lower(TestError("abc".into()));
    assert_eq!(rb.destroy_into_vec(), [0, 0, 0, 3, b'a', b'b', b'c']);
    assert!(take().is_empty());
}

#[test]
fn guarded_lift_wipes_when_the_reader_panics() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x44; 6], 26));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lift_from_rust_buffer_guarded(rb, |_cursor| -> anyhow::Result<()> {
            panic!("reader failed")
        })
    }));
    assert!(outcome.is_err());
    assert_one_full_wipe(address, capacity);
}

// `uniffi_rustbuffer_reserve`

fn refused_text(status: RustCallStatus) -> String {
    <String as Lift<UniFfiTag>>::try_lift(ManuallyDrop::into_inner(status.error_buf))
        .expect("the error buffer holds a string")
}

#[test]
fn reserve_same_capacity_keeps_pointer() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x55; 4], 60));
    let out = reserve_with(rb, 10, |_, _| panic!("a fitting reserve must not allocate"))
        .unwrap_or_else(|_| panic!("a fitting reserve succeeds"));
    assert_eq!(
        (out.data_pointer() as usize, out.capacity()),
        (address, capacity)
    );
    assert_eq!(out.destroy_into_vec(), vec![0x55; 4], "live bytes are kept");
    assert!(
        take().is_empty(),
        "nothing is wiped when the buffer is kept"
    );
}

#[test]
fn reserve_growth_wipes_old_and_copies_live_bytes() {
    let (rb, old_address, old_capacity) = buffer(with_spare(vec![0x66; 4], 4));
    let out = reserve_with(rb, 100, try_alloc).unwrap_or_else(|_| panic!("growth succeeds"));
    assert_ne!(out.data_pointer() as usize, old_address);
    assert!(out.capacity() >= 104);
    assert_one_full_wipe(old_address, old_capacity);
    assert_eq!(
        out.destroy_into_vec(),
        vec![0x66; 4],
        "live bytes are copied exactly"
    );
}

#[test]
fn reserve_overflow_consumes_and_reports_unexpected() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x77; 4], 12));
    let mut status = RustCallStatus::default();
    let out = uniffi_rustbuffer_reserve(rb, u64::MAX, &mut status);
    assert_eq!(status.code, RustCallStatusCode::UnexpectedError);
    assert!(out.data_pointer().is_null() || out.is_empty());
    assert_eq!(refused_text(status), "rustbuffer reserve refused");
    assert_one_full_wipe(address, capacity);
}

#[test]
fn reserve_refusal_consumes_and_reports_unexpected() {
    let (rb, address, capacity) = buffer(with_spare(vec![0x88; 4], 12));
    let refusal = Vec::<u8>::new()
        .try_reserve_exact(usize::MAX)
        .expect_err("an impossible reservation is refused");
    let outcome = reserve_with(rb, 100, move |_, _| Err(refusal));
    match outcome {
        Err(RustCallError::InternalError(text)) => assert_eq!(text, "rustbuffer reserve refused"),
        _ => panic!("a refused allocation must be an internal error with the fixed text"),
    }
    assert_one_full_wipe(address, capacity);
}
