//! The profiles trust these numbers; a counter that stayed at zero would report "no allocations".

use construct_measure::{AllocationSample, CountingAllocator, process_cpu_seconds};
use std::hint::black_box;

#[global_allocator]
static COUNTING: CountingAllocator = CountingAllocator;

#[test]
fn an_allocation_is_counted_with_its_size_and_peak() {
    let sample = AllocationSample::start();
    let held = black_box(vec![0u8; 1 << 20]);
    let delta = sample.finish();
    assert!(delta.calls >= 1, "calls={}", delta.calls);
    assert!(delta.bytes >= 1 << 20, "bytes={}", delta.bytes);
    assert!(
        delta.peak_delta >= 1 << 20,
        "peak_delta={}",
        delta.peak_delta
    );
    let live_with = AllocationSample::live_bytes();
    drop(held);
    assert!(
        AllocationSample::live_bytes() + (1 << 20) <= live_with,
        "freeing must lower the live count"
    );
}

#[test]
fn the_process_cpu_clock_advances_with_work() {
    let before = process_cpu_seconds().expect("CPU clock");
    let wall = std::time::Instant::now();
    let mut x = 0u64;
    while wall.elapsed().as_millis() < 200 {
        for i in 0..10_000u64 {
            x = black_box(x.wrapping_mul(31).wrapping_add(i));
        }
    }
    let spent = process_cpu_seconds().unwrap() - before;
    assert!(
        spent > 0.05,
        "200 ms of busy work showed {spent:.3}s of CPU"
    );
}
