//! Transaction planning: turning "send 5 to this address" into a complete,
//! balanced, not-yet-proven transaction.
//!
//! The planner is pure. It reads the wallet state and the chain facts it is
//! given ([`ChainContext`], rate data, epochs, penalties) and returns an
//! [`UnprovenTransaction`]; calling `.prove()` on that finishes the job.
//!
//! # How transactions are put together
//!
//! Shielded value only moves through transfers. A transfer handles one asset,
//! spends at most two notes, creates at most two, and moves a public amount
//! into the pool (`pub_in`) or out of it (`pub_out`). The public amounts of
//! all transfers, the public actions (delegate and so on) and the fee must
//! cancel out for every asset. So the planner works out, per asset, how much
//! must leave the pool (what the actions consume, plus the fee for the staking
//! token) or enter it (what the actions produce), and builds transfers that
//! do exactly that while paying the recipient and returning change.
//!
//! A transaction holds at most [`MAX_TRANSFERS_PER_TRANSACTION`] transfers,
//! hence at most twice that many input notes. When a payment would need more,
//! the planner refuses and asks for a sweep, which merges notes pairwise.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{anyhow, Context};
use quartz_asset::{asset, Balance, Value, STAKING_TOKEN_ASSET_ID};
use quartz_fee::{Fee, Gas, GasPrices};
use quartz_keys::{Address, SpendKey};
use quartz_num::Amount;
use quartz_sct::epoch::Epoch;
use quartz_shielded_pool::{SpendAuthority, TransferInput, TransferRecipient, UnprovenTransfer};
use quartz_stake::{
    rate::RateData, validator, IdentityKey, Penalty, UnbondingToken, UndelegateClaim,
    UndelegateClaimBody,
};
use quartz_tct as tct;
use quartz_transaction::{
    gas::{transfer_gas_cost, GasCost as _},
    memo::{MemoCiphertext, MemoPlaintext},
    Action, TransactionParameters, UnprovenAction, UnprovenTransaction,
    MAX_TRANSFERS_PER_TRANSACTION,
};
use rand_core::{CryptoRng, RngCore};

use crate::state::{NoteRecord, WalletState};

/// The most notes one transaction can spend.
pub const MAX_INPUTS_PER_TRANSACTION: usize = 2 * MAX_TRANSFERS_PER_TRANSACTION;

/// Facts about the chain that every plan needs.
#[derive(Clone, Debug)]
pub struct ChainContext {
    pub chain_id: String,
    pub gas_prices: GasPrices,
    /// The last height at which the transaction may be included; 0 for no limit.
    pub expiry_height: u64,
}

/// Why a transaction could not be planned.
#[derive(Debug)]
pub enum PlanError {
    /// The wallet does not hold enough of an asset.
    InsufficientFunds {
        /// What the transaction needs, fee included, formatted for display.
        needed: String,
        /// What the wallet holds of that asset.
        available: String,
    },
    /// The funds exist but are spread over more notes than one transaction can spend.
    TooManyNotes {
        /// The amount that was needed, formatted for display.
        needed: String,
    },
    /// Anything else.
    Other(anyhow::Error),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::InsufficientFunds { needed, available } => write!(
                f,
                "not enough funds: the transaction needs {needed} (fee included) but the wallet holds {available}"
            ),
            PlanError::TooManyNotes { needed } => write!(
                f,
                "the wallet holds {needed}, but in too many small notes to spend in one \
                 transaction (at most {MAX_INPUTS_PER_TRANSACTION}); run `sweep` to merge them, then try again"
            ),
            PlanError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for PlanError {}

impl From<anyhow::Error> for PlanError {
    fn from(e: anyhow::Error) -> Self {
        PlanError::Other(e)
    }
}

/// One transfer to build: which notes go in, which notes come out, and the
/// public amount that enters or leaves the pool.
#[derive(Clone, Debug)]
struct TransferSpec {
    asset_id: asset::Id,
    inputs: Vec<NoteRecord>,
    recipients: Vec<(Address, u64)>,
    pub_in: u64,
    pub_out: u64,
}

impl TransferSpec {
    fn empty(asset_id: asset::Id) -> Self {
        Self {
            asset_id,
            inputs: Vec::new(),
            recipients: Vec::new(),
            pub_in: 0,
            pub_out: 0,
        }
    }
}

/// Plans transactions for one wallet.
pub struct Planner<'a> {
    state: &'a WalletState,
    spend_key: &'a SpendKey,
    chain: ChainContext,
}

impl<'a> Planner<'a> {
    /// Creates a planner. Fails if the spend key does not belong to the wallet state.
    pub fn new(
        state: &'a WalletState,
        spend_key: &'a SpendKey,
        chain: ChainContext,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            spend_key.full_viewing_key() == state.full_viewing_key(),
            "the spend key does not match the wallet state"
        );
        Ok(Self {
            state,
            spend_key,
            chain,
        })
    }

    /// The fee of a transaction with `transfers` transfers and the given other actions.
    pub fn fee_for(&self, transfers: usize, actions: &[Action]) -> Fee {
        let mut gas: Gas = actions.iter().map(|action| action.gas_cost()).sum();
        for _ in 0..transfers {
            gas += transfer_gas_cost();
        }
        self.chain.gas_prices.fee(&gas)
    }

    /// Pays `value` to `to`, with an optional memo the recipient can read.
    pub fn send(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        to: &Address,
        value: Value,
        memo: Option<String>,
    ) -> Result<UnprovenTransaction, PlanError> {
        if value.amount == Amount::zero() {
            return Err(anyhow!("the amount to send must be greater than zero").into());
        }
        self.build(rng, Vec::new(), Some((to.clone(), value)), memo)
    }

    /// Delegates `unbonded_amount` of the staking token to the validator that
    /// `rate_data` belongs to. `epoch` must be the chain's current epoch.
    pub fn delegate(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        rate_data: &RateData,
        epoch: Epoch,
        unbonded_amount: Amount,
    ) -> Result<UnprovenTransaction, PlanError> {
        let delegate = rate_data.build_delegate(epoch, unbonded_amount);
        if delegate.delegation_amount == Amount::zero() {
            return Err(anyhow!("the amount is too small to buy any delegation tokens").into());
        }
        self.build(rng, vec![Action::Delegate(delegate)], None, None)
    }

    /// Converts `delegation_amount` delegation tokens of the validator that
    /// `rate_data` belongs to into unbonding tokens. `epoch` must be the
    /// chain's current epoch.
    pub fn undelegate(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        rate_data: &RateData,
        epoch: Epoch,
        delegation_amount: Amount,
    ) -> Result<UnprovenTransaction, PlanError> {
        let undelegate = rate_data.build_undelegate(epoch, delegation_amount);
        if undelegate.unbonded_amount == Amount::zero() {
            return Err(anyhow!("the amount is too small to undelegate").into());
        }
        self.build(rng, vec![Action::Undelegate(undelegate)], None, None)
    }

    /// Converts the wallet's unbonding tokens of one validator and start
    /// height back into staking tokens. `penalty` must be the penalty the
    /// chain computes for that unbonding period.
    ///
    /// One transaction can claim the tokens of at most
    /// `2 * (MAX_TRANSFERS_PER_TRANSACTION - 1)` notes; if the wallet holds
    /// more, the largest are claimed and the call can be repeated.
    pub fn undelegate_claim(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        validator_identity: IdentityKey,
        unbonding_start_height: u64,
        penalty: Penalty,
    ) -> Result<UnprovenTransaction, PlanError> {
        let token = UnbondingToken::new(validator_identity, unbonding_start_height);
        // One transfer is reserved for the staking tokens coming back.
        let max_notes = 2 * (MAX_TRANSFERS_PER_TRANSACTION - 1);
        let unbonding_amount: u128 = self
            .state
            .unspent_notes_of(token.id())
            .iter()
            .take(max_notes)
            .map(|record| record.amount() as u128)
            .sum();
        if unbonding_amount == 0 {
            return Err(anyhow!("the wallet holds no {} to claim", token.denom()).into());
        }
        let claim = UndelegateClaim {
            body: UndelegateClaimBody {
                validator_identity,
                penalty,
                unbonding_amount: unbonding_amount.into(),
                unbonding_start_height,
            },
        };
        self.build(rng, vec![Action::UndelegateClaim(claim)], None, None)
    }

    /// Uploads a validator definition, signed with this wallet's validator
    /// identity key. The definition's identity key must be this wallet's.
    ///
    /// `consensus_key_sig` is the consensus key's signature over
    /// [`validator::Definition::consensus_key_sign_bytes`]; it may be empty
    /// when the definition keeps the validator's current consensus key.
    pub fn validator_definition(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        validator: validator::Validator,
        consensus_key_sig: Vec<u8>,
    ) -> Result<UnprovenTransaction, PlanError> {
        let signing_key = self.spend_key.validator_identity_key();
        if IdentityKey::from_verification_key(&signing_key.verification_key())
            != validator.identity_key
        {
            return Err(anyhow!(
                "the definition is for validator {}, which is not this wallet's validator identity",
                validator.identity_key
            )
            .into());
        }
        let auth_sig = signing_key.sign(&validator::Definition::sign_bytes(
            &self.chain.chain_id,
            &validator,
        ));
        let definition = validator::Definition {
            validator,
            auth_sig,
            consensus_key_sig,
        };
        self.build(
            rng,
            vec![Action::ValidatorDefinition(definition)],
            None,
            None,
        )
    }

    /// Plans one round of consolidation: transactions that each merge pairs
    /// of notes of the same asset into single notes.
    ///
    /// Every returned transaction spends different notes, so they can all be
    /// submitted one after another. Afterwards the wallet should sync and call
    /// this again; an empty result means every asset is down to one note (or
    /// to notes that cannot be merged because the fee would exceed them).
    pub fn sweep(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<UnprovenTransaction>, PlanError> {
        let staking = *STAKING_TOKEN_ASSET_ID;
        let mut transactions = Vec::new();
        // Notes already used by a transaction of this round.
        let mut used: BTreeSet<tct::Position> = BTreeSet::new();

        // Staking token first: these transactions pay their own fee out of
        // the notes they merge.
        let mut staking_notes = self.state.unspent_notes_of(staking);
        staking_notes.reverse(); // smallest first, so dust is merged first
        if staking_notes.len() >= 2 {
            for chunk in staking_notes.chunks(MAX_INPUTS_PER_TRANSACTION) {
                let pairs: Vec<&[&NoteRecord]> = chunk.chunks_exact(2).collect();
                if pairs.is_empty() {
                    continue;
                }
                let mut fee_left = self.fee_for(pairs.len(), &[]).amount().value();
                let total: u128 = pairs
                    .iter()
                    .flat_map(|p| p.iter())
                    .map(|r| r.amount() as u128)
                    .sum();
                if total <= fee_left {
                    // Merging these notes would cost more than they hold.
                    continue;
                }
                // The fee comes out of the largest pairs first (the last
                // ones), so that it is normally a single transfer's public
                // amount and no pair of small notes has its sum published.
                let mut specs = Vec::new();
                for pair in pairs.into_iter().rev() {
                    let sum = pair.iter().map(|r| r.amount() as u128).sum::<u128>();
                    let pub_out = sum.min(fee_left);
                    fee_left -= pub_out;
                    let kept = (sum - pub_out) as u64;
                    specs.push(TransferSpec {
                        asset_id: staking,
                        inputs: pair.iter().map(|r| (*r).clone()).collect(),
                        recipients: if kept > 0 {
                            vec![(self.state.address(), kept)]
                        } else {
                            vec![]
                        },
                        pub_in: 0,
                        pub_out: pub_out as u64,
                    });
                    used.extend(pair.iter().map(|r| r.position));
                }
                transactions.push(self.assemble(rng, specs, Vec::new(), None)?);
            }
        }

        // Other assets: up to three merges per transaction, plus one transfer
        // of staking tokens to pay the fee.
        let mut pairs: Vec<(asset::Id, Vec<NoteRecord>)> = Vec::new();
        for asset_id in self
            .state
            .balances()
            .into_keys()
            .filter(|id| *id != staking)
        {
            let mut notes = self.state.unspent_notes_of(asset_id);
            notes.reverse();
            for pair in notes.chunks_exact(2) {
                pairs.push((asset_id, pair.iter().map(|r| (*r).clone()).collect()));
            }
        }
        for group in pairs.chunks(MAX_TRANSFERS_PER_TRANSACTION - 1) {
            let fee = self.fee_for(group.len() + 1, &[]).amount().value();
            // Pay the fee from at most two staking notes not used elsewhere in this round.
            let free: Vec<&NoteRecord> = self
                .state
                .unspent_notes_of(staking)
                .into_iter()
                .filter(|r| !used.contains(&r.position))
                .collect();
            let fee_inputs: Vec<NoteRecord> = match free.first() {
                Some(first) if first.amount() as u128 >= fee => vec![(*first).clone()],
                Some(first) => match free.get(1) {
                    Some(second) if first.amount() as u128 + second.amount() as u128 >= fee => {
                        vec![(*first).clone(), (*second).clone()]
                    }
                    _ => Vec::new(),
                },
                None => Vec::new(),
            };
            let fee_sum: u128 = fee_inputs.iter().map(|r| r.amount() as u128).sum();
            if fee_sum < fee {
                if transactions.is_empty() {
                    // Nothing else is happening this round, so say why.
                    return Err(PlanError::InsufficientFunds {
                        needed: self.format(Value {
                            amount: fee.into(),
                            asset_id: staking,
                        }),
                        available: self.format(Value {
                            amount: fee_sum.into(),
                            asset_id: staking,
                        }),
                    });
                }
                // The staking notes are being merged this round; the other
                // assets get their turn in the next one.
                break;
            }
            used.extend(fee_inputs.iter().map(|r| r.position));
            let change = (fee_sum - fee) as u64;
            let mut specs = vec![TransferSpec {
                asset_id: staking,
                inputs: fee_inputs,
                recipients: if change > 0 {
                    vec![(self.state.address(), change)]
                } else {
                    vec![]
                },
                pub_in: 0,
                pub_out: fee as u64,
            }];
            for (asset_id, notes) in group {
                let sum: u128 = notes.iter().map(|r| r.amount() as u128).sum();
                let sum = u64::try_from(sum)
                    .map_err(|_| anyhow!("merged note would exceed the largest note amount"))?;
                specs.push(TransferSpec {
                    asset_id: *asset_id,
                    inputs: notes.clone(),
                    recipients: vec![(self.state.address(), sum)],
                    pub_in: 0,
                    pub_out: 0,
                });
            }
            transactions.push(self.assemble(rng, specs, Vec::new(), None)?);
        }

        Ok(transactions)
    }

    /// Plans a transaction that performs `actions` and makes at most one
    /// private payment, funding everything (fee included) from the wallet.
    fn build(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        actions: Vec<Action>,
        payment: Option<(Address, Value)>,
        memo: Option<String>,
    ) -> Result<UnprovenTransaction, PlanError> {
        let staking = *STAKING_TOKEN_ASSET_ID;

        // What the public actions take from the pool and give to it, per asset.
        let action_balance = actions
            .iter()
            .fold(Balance::zero(), |acc, action| acc + action.balance());
        let mut consumed: BTreeMap<asset::Id, u128> = BTreeMap::new();
        let mut produced: BTreeMap<asset::Id, u128> = BTreeMap::new();
        for value in action_balance.required() {
            consumed.insert(value.asset_id, value.amount.value());
        }
        for value in action_balance.provided() {
            produced.insert(value.asset_id, value.amount.value());
        }
        let mut assets: BTreeSet<asset::Id> =
            consumed.keys().chain(produced.keys()).copied().collect();
        assets.insert(staking);
        if let Some((_, value)) = &payment {
            assets.insert(value.asset_id);
        }

        // The fee depends on the number of transfers, and the number of
        // transfers can depend on the fee (a larger fee may need another
        // note). Start from one transfer and grow until the guess holds.
        let mut guess = 1;
        let specs = loop {
            let fee = self.fee_for(guess, &actions).amount().value();
            let mut specs = Vec::new();
            for asset_id in &assets {
                let mut out = consumed.get(asset_id).copied().unwrap_or(0);
                if *asset_id == staking {
                    out += fee;
                }
                let inn = produced.get(asset_id).copied().unwrap_or(0);
                let pay = payment
                    .as_ref()
                    .filter(|(_, value)| value.asset_id == *asset_id)
                    .map(|(address, value)| (address.clone(), value.amount.value()));
                specs.extend(self.plan_asset(*asset_id, out, inn, pay)?);
            }
            if specs.is_empty() {
                // Nothing moves and nothing is owed (possible only when gas
                // is free), but a transaction must carry a transfer.
                specs.push(TransferSpec::empty(staking));
            }
            if specs.len() > MAX_TRANSFERS_PER_TRANSACTION {
                let needed = match &payment {
                    Some((_, value)) => self.format(*value),
                    None => "the required amount".to_string(),
                };
                return Err(PlanError::TooManyNotes { needed });
            }
            if specs.len() == guess {
                break specs;
            }
            // More transfers than assumed means a larger fee; try again with
            // the new count. The count only grows, so this ends quickly.
            if specs.len() < guess {
                return Err(anyhow!("could not settle on a fee for the transaction").into());
            }
            guess = specs.len();
        };

        self.assemble(rng, specs, actions, memo)
    }

    /// Plans the transfers of one asset.
    ///
    /// `out` is what must leave the pool publicly, `inn` what enters it, and
    /// `payment` an amount to hand to another address privately.
    fn plan_asset(
        &self,
        asset_id: asset::Id,
        out: u128,
        inn: u128,
        payment: Option<(Address, u128)>,
    ) -> Result<Vec<TransferSpec>, PlanError> {
        let pay_amount = payment.as_ref().map_or(0, |(_, amount)| *amount);
        let value = |amount: u128| Value {
            amount: amount.into(),
            asset_id,
        };

        // More enters the pool than leaves it: no notes are spent, and the
        // surplus becomes a new note of ours.
        if inn > out {
            if pay_amount > 0 {
                // Paying someone out of freshly produced value is something
                // no plan here needs.
                return Err(
                    anyhow!("unsupported combination of public and private amounts").into(),
                );
            }
            let pub_in = u64::try_from(inn - out)
                .map_err(|_| anyhow!("{} does not fit in a note", self.format(value(inn - out))))?;
            return Ok(vec![TransferSpec {
                pub_in,
                recipients: vec![(self.state.address(), pub_in)],
                ..TransferSpec::empty(asset_id)
            }]);
        }

        // Otherwise notes must be spent to cover what leaves publicly and
        // what is paid privately.
        let mut pub_left = out - inn;
        let mut pay_left = pay_amount;
        let needed = pub_left + pay_left;
        if needed == 0 {
            return Ok(Vec::new());
        }

        // Largest notes first, which uses the fewest notes.
        let candidates = self.state.unspent_notes_of(asset_id);
        let available: u128 = candidates.iter().map(|r| r.amount() as u128).sum();
        if available < needed {
            return Err(PlanError::InsufficientFunds {
                needed: self.format(value(needed)),
                available: self.format(value(available)),
            });
        }
        let mut selected: Vec<NoteRecord> = Vec::new();
        let mut sum = 0u128;
        for record in candidates {
            if sum >= needed {
                break;
            }
            sum += record.amount() as u128;
            selected.push(record.clone());
        }
        if selected.len() > MAX_INPUTS_PER_TRANSACTION {
            return Err(PlanError::TooManyNotes {
                needed: self.format(value(needed)),
            });
        }

        // Two notes per transfer. Each transfer first releases what is still
        // owed publicly, then pays the payee, and returns the rest as change.
        // Only the last transfer can have all three, and it has two outputs.
        //
        // A transfer's public amount is visible to everyone. If it equalled
        // the sum of the transfer's two notes, that sum would be public too,
        // and someone who sent us notes of chosen amounts could find our
        // transaction by it. So when several transfers share the public
        // amount, it is split between them at random, leaving each transfer
        // some change wherever the notes allow.
        let pair_sums: Vec<u128> = selected
            .chunks(2)
            .map(|pair| pair.iter().map(|r| r.amount() as u128).sum())
            .collect();
        let mut specs = Vec::new();
        for (index, pair) in selected.chunks(2).enumerate() {
            let mut left: u128 = pair_sums[index];
            let mut spec = TransferSpec::empty(asset_id);
            spec.inputs = pair.to_vec();

            let later: u128 = pair_sums[index + 1..].iter().sum();
            let lowest = pub_left.saturating_sub(later);
            let mut highest = left.min(pub_left);
            if highest == left && lowest < highest {
                highest -= 1;
            }
            let pub_out = if lowest == highest {
                lowest
            } else {
                use rand_core::RngCore as _;
                let mut rng = rand_core::OsRng;
                let random = ((rng.next_u64() as u128) << 64) | rng.next_u64() as u128;
                lowest + random % (highest - lowest + 1)
            };
            pub_left -= pub_out;
            left -= pub_out;
            spec.pub_out = pub_out as u64;

            let pay = left.min(pay_left);
            pay_left -= pay;
            left -= pay;
            if pay > 0 {
                let (address, _) = payment.as_ref().expect("a payment is being made");
                spec.recipients.push((address.clone(), pay as u64));
            }
            if left > 0 {
                spec.recipients.push((self.state.address(), left as u64));
            }
            specs.push(spec);
        }
        debug_assert_eq!((pub_left, pay_left), (0, 0));
        Ok(specs)
    }

    /// Turns transfer specifications and ready actions into a transaction
    /// whose fee matches its size.
    fn assemble(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
        specs: Vec<TransferSpec>,
        actions: Vec<Action>,
        memo: Option<String>,
    ) -> Result<UnprovenTransaction, PlanError> {
        let authority = SpendAuthority::from_spend_key(self.spend_key.inner());
        let anchor = self.state.anchor();
        let fee = self.fee_for(specs.len(), &actions);

        // Every output carries the memo key, so each recipient (and we, for
        // our change) can read the memo. Without a memo the key is unused.
        let mut memo_key = [0u8; 32];
        rng.fill_bytes(&mut memo_key);
        // Every transaction carries a memo ciphertext, so that an observer
        // cannot tell payments with a message from other transactions. With
        // nothing to say it is a blank memo with a throwaway return address:
        // the payee of a payment without a message does not learn who paid.
        let plaintext = match memo {
            Some(text) => MemoPlaintext::new(self.state.address(), text),
            None => {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                Ok(MemoPlaintext::blank_memo(
                    quartz_keys::keys::SpendKey::new(seed, 0)
                        .full_viewing_key()
                        .address(),
                ))
            }
        }
        .context("could not attach the memo")?;
        let memo = Some(
            MemoCiphertext::encrypt(memo_key, &plaintext).context("could not attach the memo")?,
        );

        let mut unproven: Vec<UnprovenAction> = Vec::new();
        for spec in specs {
            let inputs = spec
                .inputs
                .iter()
                .map(|record| {
                    Ok(TransferInput {
                        note: record.note,
                        proof: self.state.witness(record)?,
                    })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let recipients: Vec<TransferRecipient> = spec
                .recipients
                .iter()
                .map(|(address, amount)| TransferRecipient {
                    address: address.inner().clone(),
                    amount: *amount,
                })
                .collect();
            let transfer = UnprovenTransfer::new(
                rng,
                &authority,
                spec.asset_id,
                anchor,
                &inputs,
                &recipients,
                spec.pub_in,
                spec.pub_out,
                memo_key,
            )
            .context("could not build a transfer")?;
            unproven.push(transfer.into());
        }
        // Transfers first, then the public actions, in the order given.
        unproven.extend(actions.into_iter().map(UnprovenAction::from));

        let transaction = UnprovenTransaction {
            actions: unproven,
            transaction_parameters: TransactionParameters {
                expiry_height: self.chain.expiry_height,
                chain_id: self.chain.chain_id.clone(),
                fee,
            },
            memo,
        };
        debug_assert_eq!(
            self.chain.gas_prices.fee(&transaction.gas_cost()).amount(),
            fee.amount()
        );
        Ok(transaction)
    }

    fn format(&self, value: Value) -> String {
        value.format(&self.state.asset_cache())
    }
}
