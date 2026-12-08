#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum Error {
    #[error("Chain ID not set")]
    NoChainID,
    #[error("Value balance of this transaction is not zero")]
    NonZeroValueBalance,
    #[error("a transaction needs between one and {0} transfers")]
    TransferCount(usize),
}
