// SPDX-License-Identifier: MIT
//! A persistent pool that splits a frame's rows into strips and runs one job on all of them at once (the owner's
//! rule: never single-threaded per-frame pixel work). The workers are made once, sleep on a condvar between frames,
//! and the caller runs the first strip itself, so a frame costs one wake per worker and no thread creation.

use std::ops::Range;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

/// A job over a range of rows. Called from several threads at once, each with a disjoint range.
pub type Job<'a> = dyn Fn(Range<usize>) + Sync + 'a;

struct State {
    gen: u64,
    /// The job of the current generation, its lifetime erased: valid until `remaining` is 0 (run() blocks until then).
    job: Option<(*const Job<'static>, usize, usize)>,
    remaining: usize,
    failure: Option<Box<dyn std::any::Any + Send>>,
    stop: bool,
}

// SAFETY: the job pointer is only dereferenced while run() keeps the job alive and blocks.
unsafe impl Send for State {}

struct Shared {
    mu: Mutex<State>,
    start: Condvar,
    done: Condvar,
}

/// The pool: `workers` threads (spawned lazily on first multi-strip `run()`) plus the caller, joined cleanly on `Drop`.
pub struct Strips {
    name: String,
    max_workers: usize,
    shared: Arc<Shared>,
    handles: Mutex<Option<Vec<JoinHandle<()>>>>,
    call: Mutex<()>,
}

/// Compute just this worker's rows. No per-worker allocation on a frame.
fn strip(rows: usize, parts: usize, index: usize) -> Range<usize> {
    let (base, extra) = (rows / parts, rows % parts);
    let first = index * base + index.min(extra);
    first..first + base + usize::from(index < extra)
}

fn worker(shared: Arc<Shared>, idx: usize) {
    let mut seen = 0u64;
    loop {
        let (job, rows, parts) = {
            let mut st = shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            while st.gen == seen && !st.stop {
                st = shared.start.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            if st.stop {
                break;
            }
            seen = st.gen;
            match st.job {
                Some(j) => j,
                None => continue,
            }
        };
        // Strip idx + 1: the caller runs strip 0.
        let result = catch_unwind(AssertUnwindSafe(|| {
            if idx + 1 >= parts {
                return;
            }
            // SAFETY: run() keeps the job alive until `remaining` is 0, which this worker's decrement below precedes.
            let f = unsafe { &*job };
            f(strip(rows, parts, idx + 1));
        }));
        let mut st = shared.mu.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(error) = result {
            st.failure.get_or_insert(error);
        }
        st.remaining -= 1;
        if st.remaining == 0 {
            shared.done.notify_all();
        }
    }
}

impl Strips {
    /// A pool of up to `workers` threads named `name-N`, spawned lazily on the first multi-strip [`Self::run`]
    /// (0: the caller does every row alone).
    pub fn new(name: &str, workers: usize) -> Strips {
        let shared = Arc::new(Shared {
            mu: Mutex::new(State { gen: 0, job: None, remaining: 0, failure: None, stop: false }),
            start: Condvar::new(),
            done: Condvar::new(),
        });
        Strips { name: name.to_owned(), max_workers: workers, shared, handles: Mutex::new(None), call: Mutex::new(()) }
    }

    /// The workers for this phone: one per CPU less the caller, at most 3 (a 1440x3120 frame is four strips of 4.5 MB).
    pub fn for_cpus(name: &str, cpus: usize) -> Strips {
        Strips::new(name, cpus.saturating_sub(1).min(3))
    }

    pub fn threads(&self) -> usize {
        let workers =
            self.handles.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(self.max_workers, Vec::len);
        workers + 1
    }

    fn ensure_workers(&self) -> usize {
        let mut handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        let list = handles.get_or_insert_with(|| {
            let mut spawned = Vec::with_capacity(self.max_workers);
            for i in 0..self.max_workers {
                let s = self.shared.clone();
                match std::thread::Builder::new().name(format!("{}-{}", self.name, i + 1)).spawn(move || worker(s, i)) {
                    Ok(h) => spawned.push(h),
                    Err(_) => break,
                }
            }
            spawned
        });
        list.len()
    }

    /// Runs `job` over `0..rows` in strips on every thread and returns when all are done.
    pub fn run(&self, rows: usize, job: &Job<'_>) {
        let _one = self.call.lock().unwrap_or_else(|e| e.into_inner());
        if self.max_workers == 0 || rows <= 1 {
            job(0..rows);
            return;
        }
        let workers = self.ensure_workers();
        let parts = (workers + 1).min(rows.max(1));
        if parts <= 1 || workers == 0 {
            job(0..rows);
            return;
        }
        // SAFETY: the lifetime is erased only for the workers, and this call waits for every worker below.
        let erased: *const Job<'static> = unsafe { std::mem::transmute::<*const Job<'_>, *const Job<'static>>(job) };
        {
            let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            st.gen += 1;
            st.job = Some((erased, rows, parts));
            st.remaining = workers;
            self.shared.start.notify_all();
        }
        // The borrowed job must remain alive even if the caller's strip panics.
        let result = catch_unwind(AssertUnwindSafe(|| job(strip(rows, parts, 0))));
        let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
        while st.remaining > 0 {
            st = self.shared.done.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.job = None;
        let failure = st.failure.take();
        drop(st);
        drop(_one);
        if let Some(error) = result.err().or(failure) {
            resume_unwind(error);
        }
    }
}

impl Drop for Strips {
    fn drop(&mut self) {
        let handles = self.handles.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handles) = handles {
            {
                let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
                st.stop = true;
                self.shared.start.notify_all();
            }
            for handle in handles {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn strips_cover_every_row_once() {
        let split = |rows: usize, parts: usize| {
            (0..parts.min(rows)).map(|i| strip(rows, parts.min(rows), i)).collect::<Vec<_>>()
        };
        assert_eq!(split(10, 4), [0..3, 3..6, 6..8, 8..10]);
        assert_eq!(split(2, 4), [0..1, 1..2]);
        assert_eq!(split(0, 4), Vec::<Range<usize>>::new());
        assert_eq!(split(5, 1), vec![0..5]);
    }

    #[test]
    fn a_panicking_strip_still_joins_the_frame_and_leaves_the_pool_usable() {
        let pool = Strips::new("t-unwind", 1);
        for failing in [0, 1] {
            let done = AtomicUsize::new(0);
            let result = catch_unwind(AssertUnwindSafe(|| {
                pool.run(2, &|r| {
                    assert_ne!(r.start, failing);
                    done.fetch_add(1, Ordering::Relaxed);
                })
            }));
            assert!(result.is_err());
            assert_eq!(done.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn every_row_runs_once_on_several_threads() {
        let pool = Strips::new("t-strip", 3);
        assert_eq!(pool.threads(), 4);
        for rows in [0usize, 1, 3, 4, 3120] {
            let hits: Vec<AtomicUsize> = (0..rows).map(|_| AtomicUsize::new(0)).collect();
            let threads = Mutex::new(std::collections::HashSet::new());
            pool.run(rows, &|r: Range<usize>| {
                threads.lock().unwrap().insert(std::thread::current().id());
                for y in r {
                    hits[y].fetch_add(1, Ordering::Relaxed);
                }
            });
            assert!(hits.iter().all(|h| h.load(Ordering::Relaxed) == 1), "rows {rows}");
            if rows >= 4 {
                assert_eq!(threads.lock().unwrap().len(), 4, "four strips on four threads");
            }
        }
    }

    #[test]
    fn workers_spawn_lazily_and_join_cleanly_on_drop() {
        let pool = Strips::new("t-lazy", 3);
        assert!(pool.handles.lock().unwrap().is_none(), "no idle threads spawned before first multi-strip run");
        assert_eq!(pool.threads(), 4);
        pool.run(0, &|_| {});
        pool.run(1, &|_| {});
        assert!(pool.handles.lock().unwrap().is_none(), "single-row work must not spawn worker pool");
        let shared = Arc::clone(&pool.shared);
        pool.run(8, &|_| {});
        assert_eq!(pool.handles.lock().unwrap().as_ref().map(Vec::len), Some(3));
        assert_eq!(Arc::strong_count(&shared), 5, "test + pool + 3 workers");
        drop(pool);
        assert_eq!(Arc::strong_count(&shared), 1, "all worker threads exited and joined on Drop");
    }
}
