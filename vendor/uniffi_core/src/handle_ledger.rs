//! Test-only ledger of Rust object handles (`handle-ledger`, off by default).
//!
//! Every Rust-owned object handle is created by `HandleAlloc::new_handle`, duplicated by `clone_handle` and released by
//! `consume_handle` (the generated `*_free_*` functions call it once per release). With the feature on, those three
//! methods report to this ledger: a per-handle balance (new and clone add one, consume removes one) and global counters.
//! A consume with no balance (a stale or repeated free) is counted as `unmatched_frees`, and the caller then adds the
//! strong count back first (`on_consume` returns `false`) so a testing control that deliberately frees twice cannot
//! corrupt memory it still owns. Foreign-owned handles (odd values) are not Rust allocations and are ignored.
//!
//! The `vf_ledger_*` C symbols let a native test read the counts without any generated binding. Without the feature the
//! hooks are empty `#[inline(always)]` functions and none of the rest exists. A release
//! check should refuse a shipped artifact that contains a `vf_ledger_` symbol.

#[cfg(feature = "handle-ledger")]
mod ledger {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};

    struct State {
        live: HashMap<u64, (&'static str, i64)>,
        created: HashMap<&'static str, u64>,
        unmatched_free: HashMap<&'static str, u64>,
        unmatched_clone: HashMap<&'static str, u64>,
        /// The last `EVENT_CAP` events, oldest first: `(kind, type, handle)` with kind N(ew), C(lone), F(ree), U(nmatched free).
        /// Per type: (new, clone, consume) call counts.
        stats: HashMap<&'static str, (u64, u64, u64)>,
        events: std::collections::VecDeque<(char, &'static str, u64)>,
    }

    const EVENT_CAP: usize = 16384;

    impl State {
        fn event(&mut self, kind: char, name: &'static str, handle: u64) {
            if self.events.len() == EVENT_CAP {
                self.events.pop_front();
            }
            self.events.push_back((kind, name, handle));
        }
    }

    static STATE: Mutex<Option<State>> = Mutex::new(None);
    static CREATED: AtomicU64 = AtomicU64::new(0);
    static CLONES: AtomicU64 = AtomicU64::new(0);
    static FREES: AtomicU64 = AtomicU64::new(0);
    static UNMATCHED_FREES: AtomicU64 = AtomicU64::new(0);
    static UNMATCHED_CLONES: AtomicU64 = AtomicU64::new(0);

    fn state() -> MutexGuard<'static, Option<State>> {
        let mut guard = STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = Some(State { live: HashMap::new(), created: HashMap::new(), unmatched_free: HashMap::new(), unmatched_clone: HashMap::new(), stats: HashMap::new(), events: std::collections::VecDeque::new() });
        }
        guard
    }

    pub fn on_new(type_name: &'static str, handle: u64) {
        if handle & 1 == 1 {
            return;
        }
        CREATED.fetch_add(1, Ordering::SeqCst);
        if let Some(s) = state().as_mut() {
            s.live.insert(handle, (type_name, 1));
            *s.created.entry(type_name).or_insert(0) += 1;
            s.event('N', type_name, handle);
            s.stats.entry(type_name).or_default().0 += 1;
        }
    }

    pub fn on_clone(type_name: &'static str, handle: u64) {
        if handle & 1 == 1 {
            return;
        }
        CLONES.fetch_add(1, Ordering::SeqCst);
        if let Some(s) = state().as_mut() {
            s.event('C', type_name, handle);
            s.stats.entry(type_name).or_default().1 += 1;
            match s.live.get_mut(&handle) {
                Some(entry) if entry.1 > 0 => entry.1 += 1,
                _ => {
                    UNMATCHED_CLONES.fetch_add(1, Ordering::SeqCst);
                    *s.unmatched_clone.entry(type_name).or_insert(0) += 1;
                    s.live.insert(handle, (type_name, 1));
                }
            }
        }
    }

    /// `true` when the consume matches a live balance; `false` records an unmatched free.
    pub fn on_consume(type_name: &'static str, handle: u64) -> bool {
        if handle & 1 == 1 {
            return true;
        }
        FREES.fetch_add(1, Ordering::SeqCst);
        if let Some(s) = state().as_mut() {
            s.event('F', type_name, handle);
            s.stats.entry(type_name).or_default().2 += 1;
            if let Some(entry) = s.live.get_mut(&handle) {
                if entry.1 > 0 {
                    entry.1 -= 1;
                    if entry.1 == 0 {
                        s.live.remove(&handle);
                    }
                    return true;
                }
            }
        }
        UNMATCHED_FREES.fetch_add(1, Ordering::SeqCst);
        if let Some(s) = state().as_mut() {
            *s.unmatched_free.entry(type_name).or_insert(0) += 1;
            s.event('U', type_name, handle);
        }
        false
    }

    fn name_matches(ptr: *const u8, len: usize) -> Option<String> {
        if ptr.is_null() || len > 256 {
            return None;
        }
        // SAFETY: the caller passes a readable UTF-8 span of `len` bytes (test-only export).
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }

    /// Clears the ledger and counters. Call at the start of a scenario.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_reset() {
        *STATE.lock().unwrap_or_else(|p| p.into_inner()) = None;
        for c in [&CREATED, &CLONES, &FREES, &UNMATCHED_FREES, &UNMATCHED_CLONES] {
            c.store(0, Ordering::SeqCst);
        }
    }
    /// `new_handle` calls since reset.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_created() -> u64 {
        CREATED.load(Ordering::SeqCst)
    }
    /// `clone_handle` calls since reset.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_clones() -> u64 {
        CLONES.load(Ordering::SeqCst)
    }
    /// `consume_handle` calls since reset.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_frees() -> u64 {
        FREES.load(Ordering::SeqCst)
    }
    /// Consumes that had no live balance (a repeated or stale free).
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_unmatched_frees() -> u64 {
        UNMATCHED_FREES.load(Ordering::SeqCst)
    }
    /// Clones of a handle with no live balance.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_unmatched_clones() -> u64 {
        UNMATCHED_CLONES.load(Ordering::SeqCst)
    }
    /// Sum of live balances over all Rust handles.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_total_live() -> u64 {
        state().as_ref().map_or(0, |s| s.live.values().map(|e| e.1.max(0) as u64).sum())
    }
    /// Sum of live balances for handle types whose Rust type name contains the given UTF-8 text.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_live_for(name: *const u8, len: usize) -> u64 {
        let Some(needle) = name_matches(name, len) else { return 0 };
        state().as_ref().map_or(0, |s| {
            s.live.values().filter(|e| e.0.contains(needle.as_str())).map(|e| e.1.max(0) as u64).sum()
        })
    }
    /// `new_handle` calls for handle types whose Rust type name contains the given UTF-8 text.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_created_for(name: *const u8, len: usize) -> u64 {
        let Some(needle) = name_matches(name, len) else { return 0 };
        state().as_ref().map_or(0, |s| s.created.iter().filter(|(k, _)| k.contains(needle.as_str())).map(|(_, v)| *v).sum())
    }

    /// Writes a text report (`live|unmatched_free|unmatched_clone|stat <type> ...` lines and the `event` history of the live or
    /// unmatched handles, or of every handle when `all_events` is nonzero) into `buf` (capacity `cap`) and returns
    /// the full length; a caller with a short buffer sees a prefix. For failure messages only.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_report(buf: *mut u8, cap: usize, all_events: u8) -> usize {
        let mut text = String::new();
        if let Some(s) = state().as_ref() {
            let mut live: HashMap<&str, i64> = HashMap::new();
            for (name, balance) in s.live.values() {
                *live.entry(name).or_insert(0) += balance;
            }
            for (label, map) in [("unmatched_free", &s.unmatched_free), ("unmatched_clone", &s.unmatched_clone)] {
                for (name, n) in map {
                    text.push_str(&format!("{label} {name} {n}\n"));
                }
            }
            for (name, n) in live {
                text.push_str(&format!("live {name} {n}\n"));
            }
            for (name, (new, clone, free)) in &s.stats {
                text.push_str(&format!("stat {name} new={new} clone={clone} free={free}\n"));
            }
            // The full history of every handle that is still live or had an unmatched free (within the event window).
            let interesting: std::collections::HashSet<u64> = s
                .live
                .keys()
                .copied()
                .chain(s.events.iter().filter(|e| e.0 == 'U').map(|e| e.2))
                .collect();
            for (kind, name, handle) in s.events.iter().filter(|e| all_events != 0 || interesting.contains(&e.2)) {
                text.push_str(&format!("event {kind} {handle:x} {name}\n"));
            }
        }
        let bytes = text.as_bytes();
        if !buf.is_null() {
            let n = bytes.len().min(cap);
            // SAFETY: the caller passes a writable span of `cap` bytes (test-only export); `n <= cap`.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
        }
        bytes.len()
    }

    struct Probe;
    static KEEP: Mutex<Vec<Arc<Probe>>> = Mutex::new(Vec::new());

    /// Positive control: lowers a fresh handle (balance 1) while Rust keeps one more strong count, so a deliberate
    /// repeat of `vf_ledger_control_free` is memory-safe.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_control_new() -> u64 {
        let probe = Arc::new(Probe);
        KEEP.lock().unwrap_or_else(|p| p.into_inner()).push(Arc::clone(&probe));
        <Probe as crate::HandleAlloc<()>>::new_handle(probe).as_raw()
    }
    /// Positive control: releases a control handle exactly as a generated `*_free_*` function does.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_control_free(handle: u64) {
        let handle = crate::Handle::from_raw_unchecked(handle);
        // SAFETY: only called with `vf_ledger_control_new` handles; a repeat is compensated in `consume_handle`.
        drop(unsafe { <Probe as crate::HandleAlloc<()>>::consume_handle(handle) });
    }
    /// Drops the strong counts `vf_ledger_control_new` kept.
    #[unsafe(no_mangle)]
    pub extern "C" fn vf_ledger_control_release_keep() {
        KEEP.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

#[cfg(feature = "handle-ledger")]
pub use ledger::*;

/// Hook for `new_handle` (empty without the `handle-ledger` feature).
#[cfg(not(feature = "handle-ledger"))]
#[inline(always)]
pub fn on_new(_type_name: &'static str, _handle: u64) {}
/// Hook for `clone_handle` (empty without the `handle-ledger` feature).
#[cfg(not(feature = "handle-ledger"))]
#[inline(always)]
pub fn on_clone(_type_name: &'static str, _handle: u64) {}
/// Hook for `consume_handle` (always `true` without the `handle-ledger` feature).
#[cfg(not(feature = "handle-ledger"))]
#[inline(always)]
pub fn on_consume(_type_name: &'static str, _handle: u64) -> bool {
    true
}
