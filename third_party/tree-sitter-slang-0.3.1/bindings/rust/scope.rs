//! Own a thread-affine cancellation and work boundary for the external scanner.
//! No callback pointer is stored in a reusable native scanner allocation.

use std::{cell::Cell, ffi::c_void, panic::{AssertUnwindSafe, catch_unwind}, rc::Rc};

/// Check cancellation with owned state that remains valid even if its guard leaks.
///
/// The native thread-local callback can outlive a forgotten guard. A borrowed
/// probe would become dangling when its referent leaves scope, so the bound is
/// part of the FFI safety contract rather than a native-operation lifetime.
///
/// ```compile_fail
/// use tree_sitter_slang::CancellationProbe;
/// struct Borrowed<'a>(&'a std::cell::Cell<bool>);
/// impl CancellationProbe for Borrowed<'_> {
///     fn is_cancelled(&self) -> bool { self.0.get() }
/// }
/// ```
pub trait CancellationProbe: 'static {
    fn is_cancelled(&self) -> bool;
}

/// A scanner refusal invalidates every native result from the active operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScannerRefusal {
    Allocation,
    MalformedState,
    WorkLimit,
    Cancelled,
    ScopeMissing,
    CallbackPanicked,
    ScopeConflict,
    UnsupportedDelimiter,
    StatusAbi(u32),
}

fn refusal(code: u32) -> ScannerRefusal {
    match code {
        1 => ScannerRefusal::Allocation,
        2 => ScannerRefusal::MalformedState,
        3 => ScannerRefusal::WorkLimit,
        4 => ScannerRefusal::Cancelled,
        5 => ScannerRefusal::ScopeMissing,
        6 => ScannerRefusal::CallbackPanicked,
        7 => ScannerRefusal::ScopeConflict,
        8 => ScannerRefusal::UnsupportedDelimiter,
        other => ScannerRefusal::StatusAbi(other),
    }
}

struct Owner<Probe> {
    probe: Probe,
    remaining: Cell<u64>,
    consumed: Cell<u64>,
    status: Cell<u32>,
    callback_active: Cell<bool>,
}

#[derive(Clone, Copy)]
struct Current {
    owner: *mut c_void,
    step: Option<unsafe fn(*mut c_void) -> bool>,
    fail: Option<unsafe fn(*mut c_void, u32)>,
}

const EMPTY: Current = Current { owner: std::ptr::null_mut(), step: None, fail: None };

thread_local! {
    static CURRENT: Cell<Current> = const { Cell::new(EMPTY) };
}

unsafe fn fail_owned<Probe>(pointer: *mut c_void, status: u32) {
    // SAFETY: CURRENT is cleared before its same-thread scope drops the owning Rc.
    let owner = unsafe { &*pointer.cast::<Owner<Probe>>() };
    if owner.status.get() == 0 {
        owner.status.set(status);
    }
}

struct CallbackGuard<'a>(&'a Cell<bool>);

impl Drop for CallbackGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

unsafe fn step_owned<Probe: CancellationProbe>(pointer: *mut c_void) -> bool {
    let pointer = pointer.cast::<Owner<Probe>>();
    // SAFETY: The active same-thread scope holds this Rc. Acquire a callback lease
    // before invoking caller code, which may safely finish or drop that scope.
    let owner = unsafe {
        Rc::increment_strong_count(pointer);
        Rc::from_raw(pointer)
    };
    if owner.status.get() != 0 {
        return false;
    }
    if owner.callback_active.replace(true) {
        owner.status.set(7);
        return false;
    }
    let _callback = CallbackGuard(&owner.callback_active);
    let cancelled = owner.probe.is_cancelled();
    if owner.status.get() != 0 {
        return false;
    }
    if cancelled {
        owner.status.set(4);
        return false;
    }
    if owner.remaining.get() == 0 {
        owner.status.set(3);
        return false;
    }
    owner.remaining.set(owner.remaining.get() - 1);
    owner.consumed.set(owner.consumed.get() + 1);
    true
}

fn record_failure(status: u32) {
    let _ = CURRENT.try_with(|slot| {
        let current = slot.get();
        if !current.owner.is_null() && let Some(fail) = current.fail {
            // SAFETY: CURRENT retains the callback paired with this guard's stable owner.
            unsafe { fail(current.owner, status) };
        }
    });
}

#[unsafe(no_mangle)]
extern "C" fn rootlight_slang_scanner_fail(status: u32) {
    record_failure(if status == 0 { 2 } else { status });
}

#[unsafe(no_mangle)]
extern "C" fn rootlight_slang_scanner_checkpoint() -> bool {
    let result = catch_unwind(AssertUnwindSafe(|| {
        CURRENT.try_with(|slot| {
            let current = slot.get();
            if current.owner.is_null() {
                return false;
            }
            let Some(step) = current.step else { return false };
            // SAFETY: A live thread-affine guard installed this exact owner/callback pair.
            unsafe { step(current.owner) }
        }).unwrap_or(false)
    }));
    match result {
        Ok(accepted) => accepted,
        Err(_) => {
            record_failure(6);
            false
        }
    }
}

/// Own scanner callbacks and finite external-step credit through one native operation.
///
/// The guard cannot move between threads. `finish` must succeed before the
/// native tree or parser is admitted for reuse; dropping always detaches first.
pub struct ScannerScope<Probe: CancellationProbe> {
    owner: Rc<Owner<Probe>>,
}

impl<Probe: CancellationProbe> ScannerScope<Probe> {
    /// Install one owned probe with at most two million scanner checkpoints.
    ///
    /// # Errors
    /// Refuses nested scopes or unavailable thread state. The small fixed owner uses\n    /// the standard Rust allocator; native allocation refusal is recorded separately.
    pub fn begin(probe: Probe, credit: u64) -> Result<Self, ScannerRefusal> {
        let occupied = CURRENT.try_with(|slot| !slot.get().owner.is_null()).map_err(|_| ScannerRefusal::ScopeMissing)?;
        if occupied {
            return Err(ScannerRefusal::ScopeConflict);
        }
        let owner = Rc::new(Owner { probe, remaining: Cell::new(credit.min(2_000_000)), consumed: Cell::new(0), status: Cell::new(0), callback_active: Cell::new(false) });
        let pointer = Rc::as_ptr(&owner).cast_mut().cast();
        CURRENT.try_with(|slot| slot.set(Current { owner: pointer, step: Some(step_owned::<Probe>), fail: Some(fail_owned::<Probe>) }))
            .map_err(|_| ScannerRefusal::ScopeMissing)?;
        Ok(Self { owner })
    }

    /// Return accepted external checkpoints, independently of native parser work.
    pub fn work(&self) -> u64 {
        self.owner.consumed.get()
    }

    /// Detach the owned callback and return the first recorded scanner refusal.
    ///
    /// # Errors
    /// Returns allocation, malformed state, cancellation, work or callback failures.
    pub fn finish(self) -> Result<(), ScannerRefusal> {
        let status = if self.owner.callback_active.get() { 7 } else { self.owner.status.get() };
        drop(self);
        if status == 0 { Ok(()) } else { Err(refusal(status)) }
    }
}

impl<Probe: CancellationProbe> Drop for ScannerScope<Probe> {
    fn drop(&mut self) {
        if self.owner.callback_active.get() && self.owner.status.get() == 0 { self.owner.status.set(7); }
        let pointer = Rc::as_ptr(&self.owner).cast_mut().cast();
        let _ = CURRENT.try_with(|slot| {
            if slot.get().owner == pointer {
                slot.set(EMPTY);
            }
        });
    }
}

impl<Probe: CancellationProbe> std::fmt::Debug for ScannerScope<Probe> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ScannerScope").field("consumed", &self.work()).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Never;

    impl CancellationProbe for Never {
        fn is_cancelled(&self) -> bool { false }
    }

    #[test]
    fn finite_credit_and_first_native_failure_are_preserved() {
        let scope = ScannerScope::begin(Never, 1).unwrap();
        assert!(rootlight_slang_scanner_checkpoint());
        assert!(!rootlight_slang_scanner_checkpoint());
        assert_eq!(scope.work(), 1);
        assert_eq!(scope.finish(), Err(ScannerRefusal::WorkLimit));
        let scope = ScannerScope::begin(Never, 4).unwrap();
        rootlight_slang_scanner_fail(1);
        rootlight_slang_scanner_fail(2);
        assert_eq!(scope.finish(), Err(ScannerRefusal::Allocation));
        assert!(!rootlight_slang_scanner_checkpoint());
    }

    struct Panics;

    impl CancellationProbe for Panics {
        fn is_cancelled(&self) -> bool { panic!("owned probe failure") }
    }

    #[test]
    fn callback_panic_cannot_unwind_into_native_scanning() {
        let scope = ScannerScope::begin(Panics, 4).unwrap();
        assert!(!rootlight_slang_scanner_checkpoint());
        assert_eq!(scope.finish(), Err(ScannerRefusal::CallbackPanicked));
        ScannerScope::begin(Never, 4).unwrap().finish().unwrap();
    }

    struct Cancelled;

    impl CancellationProbe for Cancelled {
        fn is_cancelled(&self) -> bool { true }
    }

    #[test]
    fn owned_cancellation_refuses_before_consuming_external_work() {
        let scope = ScannerScope::begin(Cancelled, 4).unwrap();
        assert!(!rootlight_slang_scanner_checkpoint());
        assert_eq!(scope.work(), 0);
        assert_eq!(scope.finish(), Err(ScannerRefusal::Cancelled));
    }

    struct Reenters;

    impl CancellationProbe for Reenters {
        fn is_cancelled(&self) -> bool {
            assert!(!rootlight_slang_scanner_checkpoint());
            false
        }
    }

    #[test]
    fn reentrant_callbacks_refuse_before_borrowing_the_probe_again() {
        let scope = ScannerScope::begin(Reenters, 4).unwrap();
        assert!(!rootlight_slang_scanner_checkpoint());
        assert_eq!(scope.finish(), Err(ScannerRefusal::ScopeConflict));
    }

    struct DropsScope(Rc<RefCell<Option<ScannerScope<DropsScope>>>>);

    impl CancellationProbe for DropsScope {
        fn is_cancelled(&self) -> bool {
            let scope = self.0.borrow_mut().take();
            drop(scope);
            false
        }
    }

    #[test]
    fn callback_lease_survives_safe_caller_destruction_of_its_scope() {
        let holder = Rc::new(RefCell::new(None));
        let scope = ScannerScope::begin(DropsScope(Rc::clone(&holder)), 4).unwrap();
        *holder.borrow_mut() = Some(scope);
        assert!(!rootlight_slang_scanner_checkpoint());
        assert!(holder.borrow().is_none());
        ScannerScope::begin(Never, 4).unwrap().finish().unwrap();
    }
}
