#![deny(clippy::unwrap_used)]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
//! The shielded pool: notes, private transfers between them, and the chain
//! component that tracks commitments and nullifiers.

#[cfg(feature = "component")]
pub mod component;

pub mod event;
pub mod genesis;
pub mod params;
pub mod state_key;

pub mod note;
pub mod transfer;

pub use note::{Note, NotePayload};
pub use transfer::{
    SpendAuthority, Transfer, TransferBody, TransferInput, TransferOutput, TransferRecipient,
    UnprovenTransfer,
};
