//! Fixed 32 MiB Rust heap for every platform.
//!
//! One static array is the whole budget. The OS commits its pages as they are
//! touched, and this allocator never asks for another byte: every allocation
//! comes out of the array and every free goes back into it. That removes the
//! per-flow system alloc/free churn that leaves committed heap pages behind.
//!
//! This covers Rust allocations only. CRT/ObjC/DLL heaps, driver mappings,
//! thread stacks and images are outside `GlobalAlloc` and are not counted here.
//!
//! Exhaustion falls back to the system allocator rather than aborting; the
//! budget is a normal ceiling, not a guarantee that nothing else is ever used.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::ptr;
use std::sync::OnceLock;

use linked_list_allocator::Heap;
use spin::Mutex;

/// The whole Rust heap. 32 MiB is the budget agreed for 256 concurrent flows
/// (16 MiB socket buffers, 4 MiB copy buffers, and room for metadata/panel).
pub const ARENA_BYTES: usize = 32 * 1024 * 1024;

/// Keep this much unallocated so a burst can unwind instead of aborting.
pub const RESERVE_BYTES: usize = 4 * 1024 * 1024;

/// Bytes one admitted SYN can still cost after admission: four 16 KiB buffers
/// plus slack. The gate must leave this much on top of the reserve, because the
/// buffers are allocated later by the netstack task, not on the gate's thread.
pub const ADMIT_BURST_BYTES: usize = 4 * 16 * 1024;

#[repr(align(16))]
struct ArenaMem(UnsafeCell<[u8; ARENA_BYTES]>);
// Every access is serialized by the heap lock below.
unsafe impl Sync for ArenaMem {}

static ARENA_MEM: ArenaMem = ArenaMem(UnsafeCell::new([0; ARENA_BYTES]));

struct Arena {
    heap: Mutex<Heap>,
}

static ARENA: OnceLock<Option<Arena>> = OnceLock::new();

/// Only the resident engine opts in. Until `init()` runs, every allocation
/// goes straight to the system allocator; a one-shot CLI verb must not commit
/// 32 MB of pages for a command that runs for milliseconds.
static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn enabled() -> bool {
    ENABLED.load(std::sync::atomic::Ordering::Acquire)
}

fn arena() -> Option<&'static Arena> {
    ARENA
        .get_or_init(|| {
            let base = ARENA_MEM.0.get() as *mut u8;
            // The array is already zero-initialized by the loader; touching
            // every page here would commit all 32 MiB up front even on a
            // mostly-idle engine. Pages commit on first real use instead.
            let heap = unsafe { Heap::new(base, ARENA_BYTES) };
            Some(Arena { heap: Mutex::new(heap) })
        })
        .as_ref()
}

/// Opt the engine in to the fixed arena. Called once from the `Boot`/`Serve`
/// paths; before that every allocation goes to the system allocator.
pub fn init() {
    ENABLED.store(true, std::sync::atomic::Ordering::Release);
    let _ = arena();
}

pub fn free_bytes() -> usize {
    if !enabled() {
        return 0;
    }
    match ARENA.get() {
        None => ARENA_BYTES,
        Some(Some(a)) => a.heap.lock().free(),
        Some(None) => 0,
    }
}

/// Whether a new flow may be admitted. Reads never initialize the arena, so a
/// unit test that never set the global allocator is unaffected.
pub static REFUSED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn can_admit() -> bool {
    !enabled() || ARENA.get().is_none() || free_bytes() > RESERVE_BYTES + ADMIT_BURST_BYTES
}

pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    if !enabled() {
        return std::alloc::System.alloc(layout);
    }
    // Prefer the fixed arena. If it is exhausted, fall back to System rather
    // than letting `handle_alloc_error` abort the engine: the 32 MiB budget is
    // the normal ceiling, not a reason to kill a live VPN. A burst the gate did
    // not price can therefore still reach the system heap; the reserve plus
    // `ADMIT_BURST_BYTES` is what keeps that to the rare overrun.
    let p = arena().and_then(|a| a.heap.lock().allocate_first_fit(layout).ok());
    match p {
        Some(p) => p.as_ptr(),
        None => std::alloc::System.alloc(layout),
    }
}

fn in_arena(p: *mut u8) -> bool {
    let base = ARENA_MEM.0.get() as usize;
    let a = p as usize;
    a >= base && a < base + ARENA_BYTES
}

pub unsafe fn dealloc(p: *mut u8, layout: Layout) {
    if p.is_null() {
        return;
    }
    if enabled() && in_arena(p) {
        if let Some(a) = arena() {
            a.heap.lock().deallocate(std::ptr::NonNull::new_unchecked(p), layout);
        }
    } else {
        std::alloc::System.dealloc(p, layout);
    }
}

pub unsafe fn realloc(p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
    if p.is_null() {
        return alloc(new_layout);
    }
    let out = alloc(new_layout);
    if !out.is_null() {
        ptr::copy_nonoverlapping(p, out, layout.size().min(new_size));
        dealloc(p, layout);
    }
    out
}

/// Allocations made through this wrapper; diagnostics only.
pub fn used_bytes() -> usize {
    if !enabled() {
        return 0;
    }
    match ARENA.get() {
        Some(Some(a)) => a.heap.lock().used(),
        _ => 0,
    }
}

/// A `GlobalAlloc` that delegates to the fixed arena. Exhaustion falls back to
/// the system allocator, so the 32 MiB budget is a normal ceiling rather than a
/// promise; admission control in the relay keeps it above its reserve for
/// normal flow bursts.
pub struct ArenaAlloc;

unsafe impl GlobalAlloc for ArenaAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = alloc(layout);
        if !p.is_null() {
            ptr::write_bytes(p, 0, layout.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        dealloc(p, layout)
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        realloc(p, layout, new_size)
    }
}
