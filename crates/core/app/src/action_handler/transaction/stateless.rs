use anyhow::Result;
use penumbra_sdk_transaction::Transaction;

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

use crate::app::MAX_TRANSACTION_SIZE_BYTES as MAX_TRANSACTION_SIZE;

pub(super) fn size_is_valid(tx: &Transaction) -> Result<()> {
    let size = tx.encode_to_vec().len();
    anyhow::ensure!(
        size <= MAX_TRANSACTION_SIZE,
        "transaction is {size} bytes; the limit is {MAX_TRANSACTION_SIZE}"
    );
    Ok(())
}
