//! Explicit, shared credits for bytes retained along a terminal stream path.
//!
//! A budget accounts only for allocations whose owners carry a reservation or
//! [`StagingCredit`]. It does not automatically include the application
//! mailbox's separate limit. A stream owner must reserve a conservative upper
//! bound before allocation, then reconcile to the allocation's actual
//! capacity before retaining it. Reconciliation after allocation is a
//! fallback accounting step and cannot prevent transient allocation growth.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Browser terminal-path budget: 128 MiB.
pub const BROWSER_STREAM_PATH_BUDGET_BYTES: usize = 128 * 1024 * 1024;
/// Native gateway terminal-path budget: 256 MiB.
pub const NATIVE_GATEWAY_STREAM_PATH_BUDGET_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStagingBudgetError {
    /// The requested charge would exceed the selected path budget.
    BudgetExceeded,
    /// The reservation cannot be split by the requested amount.
    SplitExceedsReservation,
}

#[derive(Debug)]
struct Ledger {
    limit_bytes: usize,
    used_bytes: AtomicUsize,
}

/// A nonblocking, shared byte budget for one selected terminal stream path.
///
/// Cloning a budget shares the same ledger. Construct one budget at the path
/// owner and pass clones to all of its producers and consumers; this type
/// creates no hidden default or process-global budget.
#[derive(Clone, Debug)]
pub struct StreamStagingBudget(Arc<Ledger>);

impl StreamStagingBudget {
    /// Creates a budget for browser terminal-path staging (128 MiB).
    pub fn browser() -> Self {
        Self::with_limit(BROWSER_STREAM_PATH_BUDGET_BYTES)
    }

    /// Creates a budget for native-gateway terminal-path staging (256 MiB).
    pub fn native_gateway() -> Self {
        Self::with_limit(NATIVE_GATEWAY_STREAM_PATH_BUDGET_BYTES)
    }

    /// Creates an explicitly sized budget, primarily for deterministic tests.
    pub fn with_limit(limit_bytes: usize) -> Self {
        Self(Arc::new(Ledger {
            limit_bytes,
            used_bytes: AtomicUsize::new(0),
        }))
    }

    pub fn limit_bytes(&self) -> usize {
        self.0.limit_bytes
    }

    pub fn used_bytes(&self) -> usize {
        self.0.used_bytes.load(Ordering::Acquire)
    }

    /// Atomically reserves bytes without waiting for other owners.
    pub fn try_reserve(
        &self,
        bytes: usize,
    ) -> Result<StagingReservation, StreamStagingBudgetError> {
        self.charge(bytes)?;
        Ok(StagingReservation {
            ledger: Arc::clone(&self.0),
            bytes,
        })
    }

    fn charge(&self, bytes: usize) -> Result<(), StreamStagingBudgetError> {
        let mut used = self.0.used_bytes.load(Ordering::Acquire);
        loop {
            let next = used
                .checked_add(bytes)
                .filter(|next| *next <= self.0.limit_bytes)
                .ok_or(StreamStagingBudgetError::BudgetExceeded)?;
            match self.0.used_bytes.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => used = actual,
            }
        }
    }
}

/// An owned pre-allocation reservation that releases its charge on drop.
#[derive(Debug)]
pub struct StagingReservation {
    ledger: Arc<Ledger>,
    bytes: usize,
}

impl StagingReservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Resizes the reservation, leaving it unchanged if growth exceeds budget.
    pub fn try_resize(&mut self, new_bytes: usize) -> Result<(), StreamStagingBudgetError> {
        if new_bytes > self.bytes {
            let delta = new_bytes - self.bytes;
            StreamStagingBudget(Arc::clone(&self.ledger)).charge(delta)?;
        } else {
            self.ledger
                .used_bytes
                .fetch_sub(self.bytes - new_bytes, Ordering::AcqRel);
        }
        self.bytes = new_bytes;
        Ok(())
    }

    /// Reconciles a conservative reservation to the allocation's actual capacity.
    pub fn reconcile(&mut self, actual_capacity: usize) -> Result<(), StreamStagingBudgetError> {
        self.try_resize(actual_capacity)
    }

    /// Splits `bytes` into a new reservation; this reservation keeps the rest.
    pub fn split_off(&mut self, bytes: usize) -> Result<Self, StreamStagingBudgetError> {
        if bytes > self.bytes {
            return Err(StreamStagingBudgetError::SplitExceedsReservation);
        }
        self.bytes -= bytes;
        Ok(Self {
            ledger: Arc::clone(&self.ledger),
            bytes,
        })
    }

    /// Converts the reservation into a shared credit released after its last clone.
    pub fn commit(mut self) -> StagingCredit {
        let credit = StagingCredit(Arc::new(CreditInner {
            ledger: Arc::clone(&self.ledger),
            bytes: self.bytes,
        }));
        self.bytes = 0;
        credit
    }
}

impl Drop for StagingReservation {
    fn drop(&mut self) {
        self.ledger
            .used_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct CreditInner {
    ledger: Arc<Ledger>,
    bytes: usize,
}

impl Drop for CreditInner {
    fn drop(&mut self) {
        self.ledger
            .used_bytes
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// A cloneable, single-charge credit whose charge lasts through its final clone.
#[derive(Clone, Debug)]
pub struct StagingCredit(Arc<CreditInner>);

impl StagingCredit {
    pub fn bytes(&self) -> usize {
        self.0.bytes
    }

    /// Returns whether this credit belongs to the supplied shared ledger.
    #[must_use]
    pub fn belongs_to(&self, budget: &StreamStagingBudget) -> bool {
        Arc::ptr_eq(&self.0.ledger, &budget.0)
    }
}

/// An allocation owned by this wrapper and paired with its staging credit.
///
/// Cloning the wrapper preserves the credit with every wrapper-owned alias.
/// A consuming [`Self::into_parts`] handoff transfers both owners; its caller
/// must keep the returned credit alive for every alias of the returned `Arc`.
/// Callers must not put independently shared allocations inside `T` or attach
/// one credit to multiple allocations.
pub struct StagedArc<T> {
    value: Arc<T>,
    credit: StagingCredit,
}

impl<T> std::fmt::Debug for StagedArc<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedArc")
            .field("value", &"[REDACTED]")
            .field("credit_bytes", &self.credit.bytes())
            .finish()
    }
}

impl<T: PartialEq> PartialEq for StagedArc<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T: Eq> Eq for StagedArc<T> {}

impl<T> StagedArc<T> {
    pub fn new(value: T, credit: StagingCredit) -> Self {
        Self {
            value: Arc::new(value),
            credit,
        }
    }

    pub fn credit(&self) -> &StagingCredit {
        &self.credit
    }

    /// Transfers the exact shared allocation and its credit to another owner.
    /// The recipient must retain the credit until all allocation aliases drop.
    pub fn into_parts(self) -> (Arc<T>, StagingCredit) {
        (self.value, self.credit)
    }
}

impl<T> Clone for StagedArc<T> {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            credit: self.credit.clone(),
        }
    }
}

impl<T> Deref for StagedArc<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_budgets_have_exact_limits() {
        assert_eq!(
            StreamStagingBudget::browser().limit_bytes(),
            128 * 1024 * 1024
        );
        assert_eq!(
            StreamStagingBudget::native_gateway().limit_bytes(),
            256 * 1024 * 1024
        );
    }

    #[test]
    fn reservations_are_checked_and_released() {
        let budget = StreamStagingBudget::with_limit(10);
        let mut reservation = budget.try_reserve(8).unwrap();
        assert_eq!(budget.used_bytes(), 8);
        assert_eq!(
            reservation.try_resize(11),
            Err(StreamStagingBudgetError::BudgetExceeded)
        );
        assert_eq!(reservation.bytes(), 8);
        reservation.try_resize(5).unwrap();
        assert_eq!(budget.used_bytes(), 5);
        drop(reservation);
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(
            budget.try_reserve(usize::MAX).unwrap_err(),
            StreamStagingBudgetError::BudgetExceeded
        );
    }

    #[test]
    fn split_reconcile_and_commit_transfer_the_charge() {
        let budget = StreamStagingBudget::with_limit(12);
        let mut reservation = budget.try_reserve(10).unwrap();
        let mut second = reservation.split_off(4).unwrap();
        assert_eq!(reservation.bytes(), 6);
        assert_eq!(second.bytes(), 4);
        assert_eq!(
            second.split_off(5).unwrap_err(),
            StreamStagingBudgetError::SplitExceedsReservation
        );
        assert_eq!(budget.used_bytes(), 10);
        drop(second);
        reservation.reconcile(3).unwrap();
        let credit = reservation.commit();
        assert_eq!(budget.used_bytes(), 3);
        drop(credit);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn staged_arc_aliases_share_one_charge_until_last_drop() {
        let budget = StreamStagingBudget::with_limit(8);
        let credit = budget.try_reserve(8).unwrap().commit();
        let staged = StagedArc::new(String::from("snapshot"), credit);
        let alias = staged.clone();
        drop(staged);
        assert_eq!(budget.used_bytes(), 8);
        assert_eq!(alias.as_str(), "snapshot");
        drop(alias);
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn cloned_credits_release_only_after_last_owner() {
        let budget = StreamStagingBudget::with_limit(4);
        let credit = budget.try_reserve(4).unwrap().commit();
        let alias = credit.clone();
        drop(credit);
        assert_eq!(budget.used_bytes(), 4);
        drop(alias);
        assert_eq!(budget.used_bytes(), 0);
    }
}
