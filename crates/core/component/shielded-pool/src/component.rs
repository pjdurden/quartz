//! The shielded pool component: genesis notes, transfer validation and the
//! per-block list of new notes.

mod action_handler;
mod assets;
mod metrics;
mod note_manager;
mod shielded_pool;

pub use self::metrics::register_metrics;
pub use assets::{AssetRegistry, AssetRegistryRead};
pub use note_manager::NoteManager;
pub use shielded_pool::{ShieldedPool, StateReadExt, StateWriteExt};

pub mod rpc;
