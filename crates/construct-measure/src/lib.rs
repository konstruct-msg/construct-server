//! Measurement for the opt-in profile tests (`--features allocation-profile`): a counting
//! allocator and the process CPU clock.
//!
//! This is the only crate in the workspace that may contain `unsafe`. Every other member
//! inherits `unsafe_code = "forbid"` from `[workspace.lints]`. Counting allocations requires an
//! `unsafe impl GlobalAlloc`, and the process CPU clock is only available through
//! `clock_gettime`; neither can be written in safe Rust. Here `unsafe_code` is `deny`, allowed
//! only on the two items below, so a third use fails the build.
//!
//! No service binary links this crate: `tests/workspace_lints.rs` fails if a member depends on
//! it outside `[dev-dependencies]`, or if a member does not inherit the workspace lints.
//!
//! A profile installs the allocator in its own test binary, in safe code:
//! `#[global_allocator] static COUNTING: CountingAllocator = CountingAllocator;`

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

/// Counts calls, requested bytes, live bytes and the live peak; forwards everything to `System`.
pub struct CountingAllocator;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn allocated(size: usize) {
    ALLOCS.fetch_add(1, Relaxed);
    BYTES.fetch_add(size, Relaxed);
    let live = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(live, Relaxed);
}

// SAFETY: every operation forwards the original pointer/layout to System. Counters do not
// allocate, dereference pointers or change allocation results; failed allocations are ignored.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplies the layout required by the allocator contract.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            allocated(layout.size());
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same allocator contract as alloc, preserving zero-initialization.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            allocated(layout.size());
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: ptr/layout are passed unchanged to the allocator that created the block.
        unsafe { System.dealloc(ptr, layout) };
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: forwarding the caller's valid allocation and requested new size.
        let next = unsafe { System.realloc(ptr, layout, size) };
        if !next.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            allocated(size);
        }
        next
    }
}

/// Counters at the start of one measured section. Without `CountingAllocator` installed as
/// the global allocator every delta is zero.
pub struct AllocationSample {
    calls: usize,
    bytes: usize,
    live: usize,
}

pub struct AllocationDelta {
    pub calls: usize,
    pub bytes: usize,
    pub live: usize,
    pub peak: usize,
    pub peak_delta: usize,
}

impl AllocationSample {
    // Does not reset the peak of a sample already in progress.
    pub fn live_bytes() -> usize {
        LIVE.load(Relaxed)
    }

    // One isolated sample at a time. Counters are process-wide; peak resets here.
    pub fn start() -> Self {
        let live = Self::live_bytes();
        PEAK.store(live, Relaxed);
        Self {
            calls: ALLOCS.load(Relaxed),
            bytes: BYTES.load(Relaxed),
            live,
        }
    }

    pub fn finish(self) -> AllocationDelta {
        let peak = PEAK.load(Relaxed);
        AllocationDelta {
            calls: ALLOCS.load(Relaxed) - self.calls,
            bytes: BYTES.load(Relaxed) - self.bytes,
            live: Self::live_bytes(),
            peak,
            peak_delta: peak.saturating_sub(self.live),
        }
    }
}

/// CPU time consumed by this process (all threads), in seconds.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn process_cpu_seconds() -> std::io::Result<f64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid writable timespec for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9)
}
