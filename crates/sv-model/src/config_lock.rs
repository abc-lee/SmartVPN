//! One process-wide lock around every config write.
//!
//! The panel, the CLI and the engine all write the same handful of files
//! (`policy.cfg`, `smart.json`, node groups). Each individual write is atomic,
//! but a swap is read-modify-write across two of them: two writers racing there
//! produce a file pair that never existed together. Every such swap therefore
//! runs inside `with_config_lock`.

use std::cell::Cell;
use std::sync::{Mutex, OnceLock};

static LOCK: OnceLock<Mutex<()>> = OnceLock::new();

// How many `with_config_lock` regions this thread is inside. A handler holds
// the lock across a read-modify-write of two config files and calls helpers
// that write one of them (the v1 store migration, for instance); the lock is
// not reentrant, so a nested call must run inline instead of parking the
// thread inside its own section.
thread_local! {
    static HELD: Cell<usize> = const { Cell::new(0) };
}

struct Held;

impl Held {
    fn enter() -> Self {
        HELD.with(|d| d.set(d.get() + 1));
        Held
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|d| d.set(d.get() - 1));
    }
}

/// Runs `f` while holding the process-wide config lock and returns its result.
/// A poisoned lock is not fatal: the guarded work is a file write, and the
/// panic that poisoned it already left its own write un-done.
///
/// Nesting on the same thread is free — the outer region is what serializes.
/// The depth is unwound by `Drop`, so a panicking section leaves both the mutex
/// and the counter behind for the next caller on that thread.
pub fn with_config_lock<T>(f: impl FnOnce() -> T) -> T {
    if HELD.with(|d| d.get()) > 0 {
        return f();
    }
    let guard = LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _held = Held::enter();
    let result = f();
    drop(_held);
    drop(guard);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    /// A handler that holds the lock across a two-file swap calls helpers that
    /// take it again (the store migration writes one of those files). The mutex
    /// is not reentrant, so a nested call that locked again would park the
    /// thread inside its own section forever.
    #[test]
    fn a_nested_section_runs_inline_on_the_same_thread() {
        let sum = with_config_lock(|| {
            with_config_lock(|| 1) + with_config_lock(|| with_config_lock(|| 2))
        });
        assert_eq!(sum, 3, "every nested body must run, in place");
    }

    /// A section that dies halfway leaves both the mutex and the depth behind:
    /// the next caller gets in, and its own nested section still runs inline.
    #[test]
    fn a_panicking_section_leaves_the_lock_open() {
        let caught = std::panic::catch_unwind(|| {
            with_config_lock(|| panic!("the guarded write died halfway"))
        });
        assert!(caught.is_err(), "the panic must still reach the caller");
        assert_eq!(
            with_config_lock(|| with_config_lock(|| "in")),
            "in",
            "a dead section must not lock the process out of its own config"
        );
    }

    /// Eight writers released at the same instant: without the lock they all
    /// sit inside the section at once, so `max` records the overlap.
    #[test]
    fn the_lock_serializes_concurrent_writers() {
        const N: usize = 8;
        let inside = Arc::new(AtomicUsize::new(0));
        let max = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(N));

        let handles: Vec<_> = (0..N)
            .map(|i| {
                let (inside, max, start) = (inside.clone(), max.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    with_config_lock(|| {
                        let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                        max.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        inside.fetch_sub(1, Ordering::SeqCst);
                        i
                    })
                })
            })
            .collect();

        let mut done = Vec::new();
        for h in handles {
            done.push(h.join().expect("writer thread must not panic"));
        }
        done.sort();
        let expected: Vec<usize> = (0..N).collect();
        assert_eq!(done, expected, "every writer must return its own value");
        assert_eq!(inside.load(Ordering::SeqCst), 0, "sections must be left");
        assert_eq!(max.load(Ordering::SeqCst), 1, "sections must not overlap");
    }
}
