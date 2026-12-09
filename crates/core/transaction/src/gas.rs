use quartz_crypto::encrypt::OUTPUT_CIPHERTEXT_SIZE;
use quartz_fee::Gas;
use quartz_proto::DomainType;
use quartz_shielded_pool::Transfer;
use quartz_stake::{
    validator::Definition as ValidatorDefinition, Delegate, Undelegate, UndelegateClaim,
};

use crate::{Action, Transaction};

/// The bytes a transfer puts in a block, assuming a proof of the usual size.
///
/// Fees are estimated before the proof exists, so the cost uses this fixed
/// figure instead of the real encoding, which varies by a few hundred bytes.
pub const TRANSFER_BLOCK_SPACE: u64 = 180_000;
/// The bytes a transfer puts in a compact block: two nullifiers and two
/// outputs, each output with a copy of the transaction's memo.
pub const TRANSFER_COMPACT_BLOCK_SPACE: u64 = 2 * 34
    + 2 * (34 + 34 + OUTPUT_CIPHERTEXT_SIZE as u64 + 4 + crate::memo::MEMO_CIPHERTEXT_LEN_BYTES as u64 + 3);

pub trait GasCost {
    fn gas_cost(&self) -> Gas;
}

pub fn transfer_gas_cost() -> Gas {
    Gas {
        block_space: TRANSFER_BLOCK_SPACE,
        compact_block_space: TRANSFER_COMPACT_BLOCK_SPACE,
        // A transfer proof takes several milliseconds to check.
        verification: 10_000,
        execution: 20,
    }
}

impl GasCost for Transaction {
    fn gas_cost(&self) -> Gas {
        self.actions().map(GasCost::gas_cost).sum()
    }
}

impl GasCost for Action {
    fn gas_cost(&self) -> Gas {
        match self {
            Action::Transfer(x) => x.gas_cost(),
            Action::Delegate(x) => x.gas_cost(),
            Action::Undelegate(x) => x.gas_cost(),
            Action::UndelegateClaim(x) => x.gas_cost(),
            Action::ValidatorDefinition(x) => x.gas_cost(),
        }
    }
}

impl GasCost for Transfer {
    fn gas_cost(&self) -> Gas {
        transfer_gas_cost()
    }
}

fn plain(block_space: usize, verification: u64) -> Gas {
    Gas {
        block_space: block_space as u64,
        compact_block_space: 0,
        verification,
        execution: 10,
    }
}

impl GasCost for Delegate {
    fn gas_cost(&self) -> Gas {
        plain(self.encode_to_vec().len(), 0)
    }
}

impl GasCost for Undelegate {
    fn gas_cost(&self) -> Gas {
        plain(self.encode_to_vec().len(), 0)
    }
}

impl GasCost for UndelegateClaim {
    fn gas_cost(&self) -> Gas {
        plain(self.encode_to_vec().len(), 0)
    }
}

impl GasCost for ValidatorDefinition {
    fn gas_cost(&self) -> Gas {
        // Includes two ML-DSA signature checks, and leaves a validator
        // record in the state for good: priced like a payment, so that
        // filling the validator list is not cheap.
        Gas {
            execution: 180_000,
            ..plain(self.encode_to_vec().len(), 1_000)
        }
    }
}
