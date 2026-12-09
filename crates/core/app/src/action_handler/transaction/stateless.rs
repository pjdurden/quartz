use anyhow::Result;
use quartz_transaction::Transaction;

/// The public balance rule: the actions release exactly the fee.
pub(super) fn balance_is_zero(tx: &Transaction) -> Result<()> {
    tx.check_balance()
}

/// Every transaction carries between one and four transfers.
///
/// At least one, because transfer proofs are what bind a transaction together
/// and pay its fee; at most four, to bound the cost of checking it.
pub(super) fn transfer_count_is_valid(tx: &Transaction) -> Result<()> {
    tx.check_transfer_count()
}

/// The most staking and validator actions one transaction may carry.
///
/// These actions are cheap to make and each costs every validator state
/// reads and writes, so their number is bounded like that of transfers.
pub const MAX_PUBLIC_ACTIONS_PER_TRANSACTION: usize = 8;

pub(super) fn public_action_count_is_valid(tx: &Transaction) -> Result<()> {
    let n = tx.actions().count() - tx.transfers().count();
    anyhow::ensure!(
        n <= MAX_PUBLIC_ACTIONS_PER_TRANSACTION,
        "a transaction may carry at most {MAX_PUBLIC_ACTIONS_PER_TRANSACTION} staking and \
         validator actions, found {n}"
    );
    Ok(())
}

/// Every transaction carries a memo ciphertext, so that those with a message
/// and those without look alike.
pub(super) fn memo_is_present(tx: &Transaction) -> Result<()> {
    anyhow::ensure!(tx.memo().is_some(), "a transaction must carry a memo");
    Ok(())
}

use crate::app::MAX_TRANSACTION_SIZE_BYTES as MAX_TRANSACTION_SIZE;

pub(super) fn size_is_valid(tx: &Transaction) -> Result<()> {
    let size = tx.encode_to_vec().len();
    anyhow::ensure!(
        size <= MAX_TRANSACTION_SIZE,
        "transaction is {size} bytes; the limit is {MAX_TRANSACTION_SIZE}"
    );
    Ok(())
}
